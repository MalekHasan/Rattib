package wincheck

// Registry keys read by the collector. Every value of each key is read
// (not recursively). Keys that do not exist are simply absent.
const (
	kLsa           = `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`
	kMSV10         = `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0`
	kWDigest       = `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`
	kLanmanServer  = `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	kLanmanWks     = `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`
	kMrxSmb10      = `HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10`
	kTcpip         = `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`
	kTcpip6        = `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`
	kNetBT         = `HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters`
	kDnscache      = `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`
	kTermServer    = `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`
	kRDPTcp        = `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	kTSPolicy      = `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`
	kSystemPol     = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	kAuditPol      = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`
	kKerberosPol   = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters`
	kWinlogon      = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	kDNSClientPol  = `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`
	kWUPol         = `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`
	kWUAUPol       = `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
	kWUAuto        = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update`
	kCBS           = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing`
	kEvtSecPol     = `HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security`
	kEvtSysPol     = `HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System`
	kEvtAppPol     = `HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application`
	kEvtSec        = `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security`
	kEvtSys        = `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\System`
	kEvtApp        = `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application`
	kPSSBL         = `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
	kPSTrans       = `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription`
	kPSModLog      = `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging`
	kWEF           = `HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager`
	kLAPSLegacy    = `HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd`
	kLAPSGPO       = `HKLM\SOFTWARE\Policies\Microsoft Windows\LAPS`
	kLAPSCSP       = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS`
	kInstallerPol  = `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer`
	kExplorerPol   = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`
	kExplorerPol2  = `HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer`
	kHardenedPaths = `HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths`
	kLanmanWksPol  = `HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation`
	kWinRMSvcPol   = `HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service`
	kWinRMCliPol   = `HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client`
	kSchannel      = `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL`
	kNet4          = `HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319`
	kNet4Wow       = `HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319`
	kSecureBoot    = `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`
	kDeviceGuard   = `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard`
	kHVCI          = `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`
	kNTDS          = `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters`
	kNetlogon      = `HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters`
	kSNMPComm      = `HKLM\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities`
	kW32Time       = `HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters`
	kPointPrint    = `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint`
	kDefenderPol   = `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`
	kDefenderRTP   = `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`
	kSessionMgr    = `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`
	kSessionKernel = `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel`
	kCredSSPPol    = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters`
	kRpcPol        = `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Rpc`
	kFWPol         = `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall`
	kFWLocal       = `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
)

// firewall profile key names: display name, policy key, local key
var fwProfileKeys = [][3]string{{"Domain", "DomainProfile", "DomainProfile"}, {"Private", "PrivateProfile", "StandardProfile"}, {"Public", "PublicProfile", "PublicProfile"}}

var schannelProtocols = []string{"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}
var schannelCiphers = []string{"NULL", "DES 56/56", "RC2 40/128", "RC2 56/128", "RC2 128/128", "RC4 40/128", "RC4 56/128", "RC4 64/128", "RC4 128/128", "Triple DES 168"}

// RegistryKeys lists every key the collector must read.
func RegistryKeys() []string {
	keys := []string{
		keyCurrentVersion, keyProductOptions, kLsa, kMSV10, kWDigest, kLanmanServer, kLanmanWks, kMrxSmb10, kTcpip, kTcpip6,
		kNetBT, kDnscache, kTermServer, kRDPTcp, kTSPolicy, kSystemPol, kAuditPol, kKerberosPol, kWinlogon,
		kDNSClientPol, kWUPol, kWUAUPol, kWUAuto, kEvtSecPol, kEvtSysPol, kEvtAppPol, kEvtSec, kEvtSys, kEvtApp,
		kPSSBL, kPSTrans, kPSModLog, kWEF, kLAPSLegacy, kLAPSGPO, kLAPSCSP, kInstallerPol, kExplorerPol, kExplorerPol2,
		kHardenedPaths, kLanmanWksPol, kWinRMSvcPol, kWinRMCliPol, kNet4, kNet4Wow, kSecureBoot, kDeviceGuard, kHVCI,
		kNTDS, kNetlogon, kSNMPComm, kW32Time, kPointPrint, kDefenderPol, kDefenderRTP, kSessionMgr, kSessionKernel,
		kCredSSPPol, kRpcPol,
	}
	for _, f := range fwProfileKeys {
		keys = append(keys, kFWPol+`\`+f[1], kFWPol+`\`+f[1]+`\Logging`, kFWLocal+`\`+f[2], kFWLocal+`\`+f[2]+`\Logging`)
	}
	for _, p := range schannelProtocols {
		keys = append(keys, kSchannel+`\Protocols\`+p+`\Server`, kSchannel+`\Protocols\`+p+`\Client`)
	}
	for _, c := range schannelCiphers {
		keys = append(keys, kSchannel+`\Ciphers\`+c)
	}
	return keys
}

// SubKeyLists lists keys whose subkey names must be enumerated.
func SubKeyLists() []string {
	return []string{kWUAuto, kCBS, `HKLM\SYSTEM\CurrentControlSet\Services`}
}
