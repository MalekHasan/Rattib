// Package wincollect gathers a read-only snapshot of a Windows server:
// registry values (native API), secedit / auditpol exports, and a set of
// small, independent PowerShell queries (compatible with Windows PowerShell
// 3.0+, i.e. Windows Server 2012 and later).
package wincollect

import "time"

// psPrelude wraps every PowerShell section. Scripts contain no double quotes
// (so command-line quoting is unambiguous) and output ASCII-only JSON after a
// marker line, which avoids console code-page problems on localized Windows.
const psPrelude = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
function SgOut($o) {
  $j = ConvertTo-Json -InputObject $o -Depth 6 -Compress
  $j = [regex]::Replace($j, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
  [Console]::Out.WriteLine('SGJSON:' + $j)
}
try {
`

const psEpilogue = `
} catch {
  [Console]::Out.WriteLine('SGERR:' + $_.Exception.Message)
  exit 1
}
`

// Section is one PowerShell query.
type Section struct {
	Name    string
	Timeout time.Duration
	Script  string
	NotOnDC bool
}

// Sections are the PowerShell queries run by the collector.
var Sections = []Section{
	{Name: "computer", Timeout: 60 * time.Second, Script: `
$cs = Get-WmiObject -Class Win32_ComputerSystem
$os = Get-WmiObject -Class Win32_OperatingSystem
$boot = ''
try { $boot = ([Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime)).ToUniversalTime().ToString('o') } catch {}
SgOut ([ordered]@{
  PartOfDomain = [bool]$cs.PartOfDomain; Domain = [string]$cs.Domain; DomainRole = [int]$cs.DomainRole
  Manufacturer = [string]$cs.Manufacturer; Model = [string]$cs.Model
  Caption = [string]$os.Caption; Version = [string]$os.Version; BuildNumber = [string]$os.BuildNumber
  LastBoot = $boot; DEP = [int]$os.DataExecutionPrevention_SupportPolicy
  PSVersion = $PSVersionTable.PSVersion.ToString()
})`},

	{Name: "firewall", Timeout: 90 * time.Second, Script: `
$list = New-Object System.Collections.ArrayList
foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
  [void]$list.Add([ordered]@{
    Name = [string]$p.Name; Enabled = [string]$p.Enabled
    DefaultInboundAction = [string]$p.DefaultInboundAction; DefaultOutboundAction = [string]$p.DefaultOutboundAction
    LogBlocked = [string]$p.LogBlocked; LogAllowed = [string]$p.LogAllowed
    LogMaxSizeKilobytes = [int64]$p.LogMaxSizeKilobytes; LogFileName = [string]$p.LogFileName
    AllowLocalFirewallRules = [string]$p.AllowLocalFirewallRules
  })
}
SgOut @($list)`},

	{Name: "fwrules", Timeout: 180 * time.Second, Script: `
$pf = @{}
foreach ($f in @(Get-NetFirewallPortFilter -All -PolicyStore ActiveStore)) { $pf[[string]$f.InstanceID] = $f }
$af = @{}
foreach ($f in @(Get-NetFirewallAddressFilter -All -PolicyStore ActiveStore)) { $af[[string]$f.InstanceID] = $f }
$list = New-Object System.Collections.ArrayList
foreach ($r in @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Action Allow -Enabled True)) {
  $id = [string]$r.Name
  $p = $pf[$id]; $a = $af[$id]
  $lp = @(); $ra = @(); $proto = ''
  if ($p) { $proto = [string]$p.Protocol; $lp = @($p.LocalPort | ForEach-Object { [string]$_ }) }
  if ($a) { $ra = @($a.RemoteAddress | ForEach-Object { [string]$_ }) }
  [void]$list.Add([ordered]@{ Name = $id; DisplayName = [string]$r.DisplayName; Group = [string]$r.Group; Profile = [string]$r.Profile; Protocol = $proto; LocalPort = $lp; RemoteAddress = $ra })
}
SgOut @($list)`},

	{Name: "listeners", Timeout: 60 * time.Second, Script: `
$names = @{}
foreach ($pr in @(Get-Process)) { $names[[int]$pr.Id] = [string]$pr.ProcessName }
$list = New-Object System.Collections.ArrayList
try { foreach ($c in @(Get-NetTCPConnection -State Listen)) { [void]$list.Add([ordered]@{ Proto = 'tcp'; Address = [string]$c.LocalAddress; Port = [int]$c.LocalPort; PID = [int]$c.OwningProcess; Process = [string]$names[[int]$c.OwningProcess] }) } } catch {}
try { foreach ($c in @(Get-NetUDPEndpoint)) { [void]$list.Add([ordered]@{ Proto = 'udp'; Address = [string]$c.LocalAddress; Port = [int]$c.LocalPort; PID = [int]$c.OwningProcess; Process = [string]$names[[int]$c.OwningProcess] }) } } catch {}
SgOut @($list)`},

	{Name: "defender", Timeout: 60 * time.Second, Script: `
$r = [ordered]@{ Present = $false }
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  $r.Present = $true
  try {
    $s = Get-MpComputerStatus
    $r.AMServiceEnabled = [bool]$s.AMServiceEnabled
    $r.AntivirusEnabled = [bool]$s.AntivirusEnabled
    $r.RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
    $r.SignatureAgeDays = [int]$s.AntivirusSignatureAge
    $r.ProductVersion = [string]$s.AMProductVersion
    if ($s.PSObject.Properties['IsTamperProtected']) { $r.IsTamperProtected = [bool]$s.IsTamperProtected }
    if ($s.PSObject.Properties['AMRunningMode']) { $r.RunningMode = [string]$s.AMRunningMode }
  } catch { $r.Error = $_.Exception.Message }
  try {
    $p = Get-MpPreference
    $r.MAPSReporting = [int]$p.MAPSReporting
    $r.PUAProtection = [int]$p.PUAProtection
    $r.DisableRealtimeMonitoring = [bool]$p.DisableRealtimeMonitoring
    $r.ExclusionPath = @($p.ExclusionPath | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $r.ExclusionProcess = @($p.ExclusionProcess | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $ids = @($p.AttackSurfaceReductionRules_Ids | Where-Object { $_ })
    $acts = @($p.AttackSurfaceReductionRules_Actions | Where-Object { $_ -ne $null })
    $blk = 0
    foreach ($x in $acts) { if ([int]$x -eq 1) { $blk++ } }
    $r.ASRRules = $ids.Count
    $r.ASRBlock = $blk
  } catch { $r.PrefError = $_.Exception.Message }
}
SgOut $r`},

	{Name: "services", Timeout: 60 * time.Second, Script: `
$list = New-Object System.Collections.ArrayList
foreach ($s in @(Get-WmiObject -Class Win32_Service)) {
  [void]$list.Add([ordered]@{ Name = [string]$s.Name; DisplayName = [string]$s.DisplayName; State = [string]$s.State; StartMode = [string]$s.StartMode; PathName = [string]$s.PathName; StartName = [string]$s.StartName })
}
SgOut @($list)`},

	{Name: "features", Timeout: 180 * time.Second, Script: `
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
  $names = @(Get-WindowsFeature | Where-Object { $_.Installed } | ForEach-Object { [string]$_.Name })
  SgOut ([ordered]@{ Available = $true; Installed = $names })
} else {
  SgOut ([ordered]@{ Available = $false; Installed = @() })
}`},

	{Name: "smb", Timeout: 120 * time.Second, Script: `
$r = [ordered]@{}
try {
  $s = Get-SmbServerConfiguration
  $r.Server = [ordered]@{ EnableSMB1Protocol = [bool]$s.EnableSMB1Protocol; EnableSMB2Protocol = [bool]$s.EnableSMB2Protocol; RequireSecuritySignature = [bool]$s.RequireSecuritySignature; EnableSecuritySignature = [bool]$s.EnableSecuritySignature; EncryptData = [bool]$s.EncryptData; RejectUnencryptedAccess = [bool]$s.RejectUnencryptedAccess }
} catch { $r.ServerError = $_.Exception.Message }
try {
  $c = Get-SmbClientConfiguration
  $cl = [ordered]@{ RequireSecuritySignature = [bool]$c.RequireSecuritySignature; EnableSecuritySignature = [bool]$c.EnableSecuritySignature }
  if ($c.PSObject.Properties['EnableInsecureGuestLogons']) { $cl.EnableInsecureGuestLogons = [bool]$c.EnableInsecureGuestLogons }
  $r.Client = $cl
} catch { $r.ClientError = $_.Exception.Message }
$shares = New-Object System.Collections.ArrayList
try {
  foreach ($sh in @(Get-SmbShare)) {
    $acc = New-Object System.Collections.ArrayList
    if (-not $sh.Special) {
      foreach ($a in @(Get-SmbShareAccess -Name $sh.Name -ErrorAction SilentlyContinue)) {
        $sid = ''
        try { $sid = (New-Object System.Security.Principal.NTAccount([string]$a.AccountName)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
        [void]$acc.Add([ordered]@{ Account = [string]$a.AccountName; SID = $sid; Type = [string]$a.AccessControlType; Right = [string]$a.AccessRight })
      }
    }
    [void]$shares.Add([ordered]@{ Name = [string]$sh.Name; Path = [string]$sh.Path; Special = [bool]$sh.Special; Access = @($acc) })
  }
} catch { $r.ShareError = $_.Exception.Message }
$r.Shares = @($shares)
SgOut $r`},

	{Name: "admins", Timeout: 90 * time.Second, Script: `
$sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$name = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
$g = [ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + $name + ',group')
$list = New-Object System.Collections.ArrayList
foreach ($m in @($g.psbase.Invoke('Members'))) {
  $t = $m.GetType()
  $n = [string]$t.InvokeMember('Name', 'GetProperty', $null, $m, $null)
  $path = [string]$t.InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
  $cls = [string]$t.InvokeMember('Class', 'GetProperty', $null, $m, $null)
  $s = ''
  try { $b = [byte[]]$t.InvokeMember('objectSid', 'GetProperty', $null, $m, $null); $s = (New-Object System.Security.Principal.SecurityIdentifier($b, 0)).Value } catch {}
  [void]$list.Add([ordered]@{ Name = $n; Path = $path; Class = $cls; SID = $s })
}
SgOut ([ordered]@{ Group = $name; Members = @($list) })`},

	{Name: "users", Timeout: 90 * time.Second, NotOnDC: true, Script: `
function V($x) { if ($x -is [System.DirectoryServices.PropertyValueCollection]) { return $x.Value }; return $x }
$c = [ADSI]('WinNT://' + $env:COMPUTERNAME)
$list = New-Object System.Collections.ArrayList
foreach ($u in $c.Children) {
  if ([string]$u.SchemaClassName -ne 'User') { continue }
  $flags = 0; try { $flags = [int](V $u.UserFlags) } catch {}
  $age = 0; try { $age = [int]([double](V $u.PasswordAge) / 86400) } catch {}
  $last = ''
  try { $ll = V $u.LastLogin; if ($ll) { $last = ([datetime]$ll).ToUniversalTime().ToString('o') } } catch {}
  $sid = ''
  try { $sid = (New-Object System.Security.Principal.SecurityIdentifier([byte[]](V $u.objectSid), 0)).Value } catch {}
  $nm = ''; try { $nm = [string](V $u.Name) } catch {}
  if (-not $nm) { $nm = [string]$u.psbase.Name }
  [void]$list.Add([ordered]@{ Name = $nm; SID = $sid; Flags = $flags; PasswordAgeDays = $age; LastLogon = $last })
}
SgOut @($list)`},

	{Name: "deviceguard", Timeout: 60 * time.Second, Script: `
$d = Get-WmiObject -Namespace 'root\Microsoft\Windows\DeviceGuard' -Class Win32_DeviceGuard
SgOut ([ordered]@{ VBS = [int]$d.VirtualizationBasedSecurityStatus; Running = @($d.SecurityServicesRunning | ForEach-Object { [int]$_ }); Configured = @($d.SecurityServicesConfigured | ForEach-Object { [int]$_ }) })`},

	{Name: "bitlocker", Timeout: 60 * time.Second, Script: `
$list = New-Object System.Collections.ArrayList
foreach ($v in @(Get-WmiObject -Namespace 'root\cimv2\security\microsoftvolumeencryption' -Class Win32_EncryptableVolume)) {
  $t = -1; try { $t = [int]$v.VolumeType } catch {}
  [void]$list.Add([ordered]@{ Drive = [string]$v.DriveLetter; Protection = [int]$v.ProtectionStatus; Type = $t })
}
SgOut @($list)`},

	{Name: "updates", Timeout: 120 * time.Second, Script: `
$r = [ordered]@{}
try {
  $hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn)
  $r.HotfixCount = $hf.Count
  if ($hf.Count -gt 0) { $r.LastHotfix = ([datetime]$hf[-1].InstalledOn).ToUniversalTime().ToString('o'); $r.LastHotfixId = [string]$hf[-1].HotFixID }
} catch { $r.HotfixError = $_.Exception.Message }
try {
  $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $n = $s.GetTotalHistoryCount()
  if ($n -gt 0) {
    $last = $null
    foreach ($e in $s.QueryHistory(0, [Math]::Min($n, 300))) {
      if ($e.ResultCode -eq 2 -and $e.Operation -eq 1) { if ($last -eq $null -or $e.Date -gt $last) { $last = $e.Date } }
    }
    if ($last) { $r.LastWUInstall = ([datetime]$last).ToUniversalTime().ToString('o') }
  }
} catch { $r.HistoryError = $_.Exception.Message }
SgOut $r`},

	{Name: "wsman", Timeout: 60 * time.Second, Script: `
$r = [ordered]@{ Running = $false }
$svc = Get-Service -Name WinRM -ErrorAction SilentlyContinue
if ($svc -and [string]$svc.Status -eq 'Running') {
  $r.Running = $true
  try {
    $r.AllowUnencrypted = [string](Get-Item WSMan:\localhost\Service\AllowUnencrypted).Value
    $r.Basic = [string](Get-Item WSMan:\localhost\Service\Auth\Basic).Value
    $l = New-Object System.Collections.ArrayList
    foreach ($x in @(Get-ChildItem WSMan:\localhost\Listener)) {
      $t = ''
      foreach ($k in @($x.Keys)) { if ([string]$k -like 'Transport=*') { $t = ([string]$k).Substring(10) } }
      [void]$l.Add($t)
    }
    $r.Listeners = @($l)
  } catch { $r.Error = $_.Exception.Message }
}
SgOut $r`},

	{Name: "eventlogs", Timeout: 60 * time.Second, Script: `
$list = New-Object System.Collections.ArrayList
foreach ($n in @('Application', 'Security', 'System', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational')) {
  try {
    $l = Get-WinEvent -ListLog $n -ErrorAction Stop
    [void]$list.Add([ordered]@{ Name = $n; MaxBytes = [int64]$l.MaximumSizeInBytes; Enabled = [bool]$l.IsEnabled; Mode = [string]$l.LogMode; Records = [int64]$l.RecordCount })
  } catch {}
}
SgOut @($list)`},

	{Name: "netbios", Timeout: 60 * time.Second, Script: `
$list = New-Object System.Collections.ArrayList
foreach ($a in @(Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')) {
  [void]$list.Add([ordered]@{ Description = [string]$a.Description; Netbios = [int]$a.TcpipNetbiosOptions; IP = @($a.IPAddress | ForEach-Object { [string]$_ }) })
}
SgOut @($list)`},
}

// WUSection searches Windows Update / WSUS for missing updates (slow; may
// contact the update server, read-only).
var WUSection = Section{Name: "wu", Timeout: 5 * time.Minute, Script: `
$s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$res = $s.Search('IsInstalled=0 and IsHidden=0 and Type=''Software''')
$list = New-Object System.Collections.ArrayList
foreach ($u in $res.Updates) {
  $cats = New-Object System.Collections.ArrayList
  foreach ($c in $u.Categories) { [void]$cats.Add([string]$c.CategoryID) }
  $kbs = New-Object System.Collections.ArrayList
  foreach ($k in $u.KBArticleIDs) { [void]$kbs.Add([string]$k) }
  [void]$list.Add([ordered]@{ Title = [string]$u.Title; Severity = [string]$u.MsrcSeverity; Categories = @($cats); KB = @($kbs) })
}
$sel = ''
try { $sel = [string]$s.ServerSelection } catch {}
SgOut ([ordered]@{ Updates = @($list); ServerSelection = $sel })`}

// FullScript returns the complete PowerShell text for a section.
func FullScript(sec Section) string { return psPrelude + sec.Script + psEpilogue }
