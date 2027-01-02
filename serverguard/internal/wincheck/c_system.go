package wincheck

import (
	"fmt"
	"strings"
)

var thirdPartyAV = []struct{ svc, name string }{
	{"CSFalconService", "CrowdStrike Falcon"}, {"SentinelAgent", "SentinelOne"}, {"SAVService", "Sophos Anti-Virus"},
	{"Sophos Endpoint Defense Service", "Sophos Endpoint"}, {"SepMasterService", "Symantec Endpoint Protection"},
	{"mfemms", "Trellix/McAfee"}, {"masvc", "Trellix/McAfee Agent"}, {"ekrn", "ESET"}, {"AVP", "Kaspersky"},
	{"klnagent", "Kaspersky Network Agent"}, {"EPSecurityService", "Bitdefender"}, {"EPProtectedService", "Bitdefender"},
	{"ds_agent", "Trend Micro Deep Security"}, {"ntrtscan", "Trend Micro Apex One"}, {"TMBMServer", "Trend Micro"},
	{"CbDefense", "VMware Carbon Black"}, {"cyserver", "Palo Alto Cortex XDR"}, {"MsMpSvc", "System Center Endpoint Protection"},
	{"CylanceSvc", "Cylance"}, {"WRSVC", "Webroot"}, {"CybereasonActiveProbe", "Cybereason"}, {"HarfangLab", "HarfangLab"},
}

var edrServices = []struct{ svc, name string }{
	{"Sense", "Microsoft Defender for Endpoint"}, {"CSFalconService", "CrowdStrike Falcon"}, {"SentinelAgent", "SentinelOne"},
	{"CbDefense", "Carbon Black"}, {"cyserver", "Cortex XDR"}, {"CybereasonActiveProbe", "Cybereason"},
	{"ElasticEndpoint", "Elastic Defend"}, {"Sophos MCS Agent", "Sophos Intercept X / MDR"}, {"WazuhSvc", "Wazuh (HIDS)"},
	{"Trend Micro Endpoint Basecamp", "Trend Vision One"}, {"HarfangLab", "HarfangLab"}, {"ds_agent", "Trend Micro Deep Security"},
	{"QualysAgent", "Qualys Cloud Agent (EDR module)"}, {"Tanium Client", "Tanium"},
}

func runningAV(s *Snapshot) []string {
	var out []string
	for _, a := range thirdPartyAV {
		if _, ok := s.ServiceRunning(a.svc); ok {
			out = append(out, a.name)
		}
	}
	return out
}

func defenderActive(d Defender) bool {
	return d.Present && d.Error == "" && d.AntivirusEnabled != nil && *d.AntivirusEnabled &&
		d.RealTimeProtectionEnabled != nil && *d.RealTimeProtectionEnabled && !strings.Contains(strings.ToLower(d.RunningMode), "passive")
}

func defenseChecks() []Check {
	return []Check{
		{
			ID: "DEF-01", Category: "defense", Severity: sCrit,
			Title:      "Antivirus with real-time protection is active",
			Rationale:  "Real-time malware protection is a baseline requirement (PCI-DSS 5, ISO 27001, CIS Controls 10).",
			References: []string{"CIS 18.10.43.x Microsoft Defender Antivirus", "PCI-DSS 5.2"},
			Run: func(s *Snapshot) R {
				third := runningAV(s)
				d, err := psDecode[Defender](s, "defender")
				var det []string
				if err == nil && d.Present {
					rtp := d.RealTimeProtectionEnabled != nil && *d.RealTimeProtectionEnabled
					det = append(det, fmt.Sprintf("Microsoft Defender: real-time %v, mode %q, version %s", rtp, d.RunningMode, d.ProductVersion))
					if d.Error != "" {
						det = append(det, "Defender status error: "+firstLine(d.Error))
					}
				}
				if len(third) > 0 {
					det = append(det, "third-party AV running: "+strings.Join(third, ", "))
				}
				if err == nil && defenderActive(d) || len(third) > 0 {
					return pass(det...)
				}
				if v, _ := s.RegNum(kDefenderPol, "DisableAntiSpyware"); v == 1 {
					det = append(det, "Defender disabled by policy (DisableAntiSpyware = 1)")
				}
				if v, _ := s.RegNum(kDefenderRTP, "DisableRealtimeMonitoring"); v == 1 {
					det = append(det, "real-time monitoring disabled by policy")
				}
				if len(det) == 0 {
					det = []string{"no active antivirus detected"}
				}
				fix := "Set-MpPreference -DisableRealtimeMonitoring $false\n# remove 'Turn off Microsoft Defender Antivirus' / 'Turn off real-time protection' from GPO"
				if !s.AtLeast(build2016) {
					fix = "# Windows Server 2012/2012 R2 has no built-in AV: deploy Microsoft Defender for Endpoint (unified agent) or your corporate AV"
				}
				return fail(det...).WithFix(fix)
			},
		},
		{
			ID: "DEF-02", Category: "defense", Severity: sHigh,
			Title:      "Antivirus signatures are up to date (<= 3 days)",
			Rationale:  "Outdated signatures miss current malware campaigns.",
			References: []string{"PCI-DSS 5.3.1"},
			Run: func(s *Snapshot) R {
				d, err := psDecode[Defender](s, "defender")
				if err != nil || !defenderActive(d) || d.SignatureAgeDays == nil {
					if len(runningAV(s)) > 0 {
						return skip("third-party antivirus: verify signature age in its management console")
					}
					if err != nil {
						return psErr(err)
					}
					return skip("Microsoft Defender is not the active antivirus")
				}
				age := *d.SignatureAgeDays
				det := fmt.Sprintf("Defender signatures are %d day(s) old", age)
				fix := "Update-MpSignature\n# check access to Microsoft Update / WSUS definition updates / your Defender update source"
				switch {
				case age <= 3:
					return pass(det)
				case age <= 7:
					return warn(det).WithFix(fix)
				}
				return fail(det).WithFix(fix)
			},
		},
		{
			ID: "DEF-03", Category: "defense", Severity: sMed,
			Title:      "An EDR agent is installed and running",
			Rationale:  "EDR (Defender for Endpoint, CrowdStrike, SentinelOne...) provides behavioural detection, investigation and remote isolation - standard in large organisations.",
			References: []string{"CIS Controls v8 13.2/13.7", "NIST 800-53 SI-4"},
			Run: func(s *Snapshot) R {
				var d []string
				for _, e := range edrServices {
					if _, ok := s.ServiceRunning(e.svc); ok {
						d = append(d, e.name)
					}
				}
				if len(d) > 0 {
					return pass("running: " + strings.Join(d, ", "))
				}
				if _, err := s.Services(); err != nil {
					return psErr(err)
				}
				return warn("no EDR agent detected").WithFix("# onboard the server to your EDR (e.g. Microsoft Defender for Endpoint onboarding package via GPO/Intune/Arc)")
			},
		},
		{
			ID: "DEF-04", Category: "defense", Severity: sMed,
			Title:      "Microsoft Defender is hardened (tamper protection, cloud protection, PUA, ASR, no broad exclusions)",
			Rationale:  "Attackers routinely add exclusions or switch Defender off; tamper protection and ASR rules stop the most common techniques.",
			References: []string{"CIS 18.10.43.x", "Microsoft Defender security baseline"},
			Run: func(s *Snapshot) R {
				d, err := psDecode[Defender](s, "defender")
				if err != nil {
					return psErr(err)
				}
				if !defenderActive(d) {
					return skip("Microsoft Defender is not the active antivirus")
				}
				var bad, good []string
				if d.IsTamperProtected != nil {
					if *d.IsTamperProtected {
						good = append(good, "tamper protection on")
					} else {
						bad = append(bad, "tamper protection off")
					}
				}
				if d.MAPSReporting != nil {
					if *d.MAPSReporting >= 1 {
						good = append(good, "cloud protection on")
					} else {
						bad = append(bad, "cloud-delivered protection (MAPS) disabled")
					}
				}
				if d.PUAProtection != nil {
					if *d.PUAProtection == 1 {
						good = append(good, "PUA blocking on")
					} else {
						bad = append(bad, "PUA protection not in block mode")
					}
				}
				if s.AtLeast(build2019) {
					if d.ASRBlock > 0 {
						good = append(good, fmt.Sprintf("%d ASR rule(s) in block mode", d.ASRBlock))
					} else {
						bad = append(bad, "no Attack Surface Reduction rules in block mode")
					}
				}
				for _, x := range append(d.ExclusionPath, d.ExclusionProcess...) {
					l := strings.ToLower(strings.TrimRight(x, `\`))
					if len(l) <= 2 || l == `c:\windows` || l == `c:\windows\temp` || strings.Contains(l, `%temp%`) || strings.Contains(l, `\appdata\local\temp`) || l == `c:\users` || l == `c:\programdata` || strings.HasSuffix(l, "powershell.exe") || strings.HasSuffix(l, "cmd.exe") {
						bad = append(bad, "dangerous exclusion: "+x)
					}
				}
				if len(d.ExclusionPath)+len(d.ExclusionProcess) > 0 {
					good = append(good, fmt.Sprintf("%d path / %d process exclusions", len(d.ExclusionPath), len(d.ExclusionProcess)))
				}
				if len(bad) > 0 {
					return warn(append(bad, good...)...).WithFix("Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -PUAProtection Enabled\n# enable tamper protection from Microsoft Defender portal / Intune\n# ASR (2019+): Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions Enabled   # block credential stealing from LSASS\n# remove broad exclusions: Remove-MpPreference -ExclusionPath '<path>'")
				}
				return pass(good...)
			},
		},
	}
}

// ---------------------------------------------------------------- services

type svcRule struct{ name, label string }

var legacyServices = []svcRule{{"TlntSvr", "Telnet Server"}, {"simptcp", "Simple TCP/IP Services"}, {"tftpd", "TFTP server"}, {"iprip", "RIP Listener"}}

var optionalServices = []svcRule{
	{"FTPSVC", "IIS FTP (clear text unless FTPS is enforced)"}, {"RemoteAccess", "Routing and Remote Access"},
	{"RemoteRegistry", "Remote Registry"}, {"Browser", "Computer Browser"}, {"SSDPSRV", "SSDP Discovery"}, {"upnphost", "UPnP Device Host"},
	{"SharedAccess", "Internet Connection Sharing"}, {"lltdsvc", "Link-Layer Topology Discovery Mapper"}, {"MapsBroker", "Downloaded Maps Manager"},
	{"lfsvc", "Geolocation"}, {"XblAuthManager", "Xbox Live Auth Manager"}, {"XblGameSave", "Xbox Live Game Save"},
	{"WMPNetworkSvc", "Windows Media Player Network Sharing"}, {"icssvc", "Windows Mobile Hotspot"}, {"PNRPsvc", "Peer Name Resolution"},
	{"p2psvc", "Peer Networking Grouping"}, {"Fax", "Fax"}, {"W3SVC", "IIS Web Server (confirm it is required)"},
}

func enabledSvc(v Service) bool {
	return strings.EqualFold(v.State, "Running") || strings.EqualFold(v.StartMode, "Auto")
}

func serviceChecks() []Check {
	return []Check{
		{
			ID: "SVC-01", Category: "services", Severity: sMed,
			Title:      "Print Spooler is disabled unless the server is a print server (PrintNightmare)",
			Rationale:  "The Print Spooler has had repeated critical RCE/LPE flaws (PrintNightmare) and is used for NTLM coercion (PrinterBug).",
			References: []string{"CIS 5.x Print Spooler (L2 member / L1 DC)", "CVE-2021-34527"},
			Run: func(s *Snapshot) R {
				if s.IsDC() {
					return skip("domain controller: see DC-03")
				}
				sp, ok := s.Service("Spooler")
				if !ok {
					if _, err := s.Services(); err != nil {
						return psErr(err)
					}
					return pass("Print Spooler service not present")
				}
				var d []string
				if v, ok := s.RegNum(kPointPrint, "RestrictDriverInstallationToAdministrators"); ok && v == 0 {
					d = append(d, "Point and Print: RestrictDriverInstallationToAdministrators = 0 (PrintNightmare mitigation disabled)")
				}
				if v, _ := s.RegNum(kPointPrint, "NoWarningNoElevationOnInstall"); v == 1 {
					d = append(d, "Point and Print: NoWarningNoElevationOnInstall = 1")
				}
				if !enabledSvc(sp) {
					return pass(append([]string{"Spooler is " + sp.State + " / " + sp.StartMode}, d...)...)
				}
				fix := "Stop-Service Spooler; Set-Service Spooler -StartupType Disabled\n" + regDword(kPointPrint, "RestrictDriverInstallationToAdministrators", 1)
				if len(d) > 0 {
					return fail(append([]string{"Spooler is running"}, d...)...).WithFix(fix)
				}
				if inst, _ := s.FeatureInstalled("Print-Server"); inst {
					return pass("Spooler running on a print server (Print-Server role installed)")
				}
				return warn("Spooler is running but this is not a print server").WithFix(fix)
			},
		},
		{
			ID: "SVC-02", Category: "services", Severity: sHigh,
			Title:      "Legacy insecure services are not running (Telnet, Simple TCP/IP, TFTP, RIP)",
			Rationale:  "These services use clear-text protocols with no modern authentication.",
			References: []string{"CIS Controls v8 4.8", "NIST 800-53 CM-7"},
			Run: func(s *Snapshot) R {
				if _, err := s.Services(); err != nil {
					return psErr(err)
				}
				var bad []string
				for _, r := range legacyServices {
					if v, ok := s.Service(r.name); ok && enabledSvc(v) {
						bad = append(bad, fmt.Sprintf("%s (%s) is %s/%s", r.label, r.name, v.State, v.StartMode))
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("Stop-Service <name>; Set-Service <name> -StartupType Disabled\n# remove the feature: Uninstall-WindowsFeature Telnet-Server, Simple-TCPIP")
				}
				return pass("no telnet, Simple TCP/IP, TFTP or RIP listener services running")
			},
		},
		{
			ID: "SVC-03", Category: "services", Severity: sMed,
			Title:      "Windows PowerShell 2.0 engine is removed",
			Rationale:  "Attackers downgrade to PowerShell 2.0 to bypass script block logging and AMSI.",
			References: []string{"Microsoft: PowerShell 2.0 deprecation", "MITRE ATT&CK T1059.001"},
			Run: func(s *Snapshot) R {
				inst, known := s.FeatureInstalled("PowerShell-V2")
				if !known {
					return skip("installed features could not be listed")
				}
				if inst {
					return fail("PowerShell-V2 feature is installed").WithFix("Uninstall-WindowsFeature PowerShell-V2")
				}
				return pass("PowerShell 2.0 engine not installed")
			},
		},
		{
			ID: "SVC-04", Category: "services", Severity: sLow,
			Title:      "Unneeded services are disabled",
			Rationale:  "Each enabled service adds attack surface; disable those not required by the server role (least functionality).",
			References: []string{"CIS 5.x System Services", "NIST 800-53 CM-7"},
			Run: func(s *Snapshot) R {
				if _, err := s.Services(); err != nil {
					return psErr(err)
				}
				var on []string
				for _, r := range optionalServices {
					if v, ok := s.Service(r.name); ok && enabledSvc(v) {
						on = append(on, fmt.Sprintf("%s (%s): %s/%s", r.label, r.name, v.State, v.StartMode))
					}
				}
				if len(on) > 0 {
					return warn(append(on, "disable those this server does not need")...).WithFix("Stop-Service <name>; Set-Service <name> -StartupType Disabled\n# GPO: Computer Configuration > Policies > Windows Settings > Security Settings > System Services")
				}
				return pass("no common unneeded services enabled")
			},
		},
		{
			ID: "SVC-05", Category: "services", Severity: sMed,
			Title:      "No services with unquoted paths containing spaces",
			Rationale:  "An unquoted path like C:\\Program Files\\App\\svc.exe lets anyone who can write C:\\Program.exe run code as the service account (often SYSTEM).",
			References: []string{"MITRE ATT&CK T1574.009", "CVE-class: unquoted service path"},
			Run: func(s *Snapshot) R {
				svcs, err := s.Services()
				if err != nil {
					return psErr(err)
				}
				var bad []string
				for _, v := range svcs {
					p := strings.TrimSpace(v.PathName)
					if p == "" || strings.HasPrefix(p, `"`) {
						continue
					}
					low := strings.ToLower(p)
					i := strings.Index(low, ".exe")
					if i < 0 {
						continue
					}
					exe := p[:i+4]
					if strings.Contains(exe, " ") {
						bad = append(bad, fmt.Sprintf("%s: %s (runs as %s)", v.Name, p, v.StartName))
					}
				}
				if len(bad) > 0 {
					return fail(truncate(bad, 15)...).WithFix("# quote the executable path, e.g.:\nsc.exe config \"<service>\" binPath= \"\\\"C:\\Program Files\\Vendor\\svc.exe\\\" <args>\"")
				}
				return pass(fmt.Sprintf("%d services checked", len(svcs)))
			},
		},
		{
			ID: "SVC-06", Category: "services", Severity: sLow,
			Title:      "Telnet and TFTP clients are not installed",
			Rationale:  "Clear-text clients are used for lateral movement and data exfiltration and encourage insecure practices.",
			References: []string{"CIS Controls v8 2.x"},
			Run: func(s *Snapshot) R {
				var on []string
				known := false
				for _, f := range []string{"Telnet-Client", "TFTP-Client"} {
					inst, k := s.FeatureInstalled(f)
					known = known || k
					if inst {
						on = append(on, f)
					}
				}
				if !known {
					return skip("installed features could not be listed")
				}
				if len(on) > 0 {
					return fail("installed: " + strings.Join(on, ", ")).WithFix("Uninstall-WindowsFeature " + strings.Join(on, ","))
				}
				return pass("Telnet/TFTP clients not installed")
			},
		},
		{
			ID: "SVC-07", Category: "services", Severity: sInfo,
			Title:      "Inventory: installed server roles",
			Rationale:  "Know which roles run on the server; every role should have an owner and a hardening guide.",
			References: []string{"CIS Controls v8 2.1"},
			Run: func(s *Snapshot) R {
				f, err := psDecode[Features](s, "features")
				if err != nil || !f.Available {
					return skip("installed features could not be listed")
				}
				roles := map[string]string{"AD-Domain-Services": "Active Directory DS", "DNS": "DNS Server", "DHCP": "DHCP Server", "Web-Server": "IIS",
					"FS-FileServer": "File Server", "Print-Server": "Print Server", "Hyper-V": "Hyper-V", "RDS-RD-Server": "RD Session Host",
					"ADCS-Cert-Authority": "Certificate Authority", "ADFS-Federation": "AD FS", "UpdateServices": "WSUS", "NPAS": "Network Policy Server",
					"DirectAccess-VPN": "Remote Access/VPN", "Failover-Clustering": "Failover Clustering", "Windows-Server-Backup": "Windows Server Backup", "Containers": "Containers"}
				var d []string
				for _, n := range f.Installed {
					if r, ok := roles[n]; ok {
						d = append(d, r+" ("+n+")")
					}
				}
				d = append(d, fmt.Sprintf("%d features/roles installed in total", len(f.Installed)))
				return info(d...)
			},
		},
	}
}

// ------------------------------------------------------------------ system

func systemChecks() []Check {
	return []Check{
		{
			ID: "SYS-01", Category: "system", Severity: sCrit,
			Title:      "'Always install with elevated privileges' is disabled",
			Rationale:  "AlwaysInstallElevated lets any user install an MSI as SYSTEM - an instant privilege escalation.",
			References: []string{"CIS 18.10.81.2 Always install with elevated privileges = Disabled"},
			Run: func(s *Snapshot) R {
				if v, _ := s.RegNum(kInstallerPol, "AlwaysInstallElevated"); v == 1 {
					return fail("HKLM AlwaysInstallElevated = 1").WithFix(regDword(kInstallerPol, "AlwaysInstallElevated", 0) + "\n# also check HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer for each user")
				}
				return pass(dw(s, kInstallerPol, "AlwaysInstallElevated"))
			},
		},
		{
			ID: "SYS-02", Category: "system", Severity: sMed,
			Title:      "Memory protections are on (DEP OptOut/AlwaysOn, SEHOP, safe DLL search)",
			Rationale:  "DEP and SEHOP block entire classes of memory-corruption exploits.",
			References: []string{"Microsoft Security Baseline", "CIS 18.4.x SEHOP"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				if c, err := s.Computer(); err == nil {
					name := map[int]string{0: "AlwaysOff", 1: "AlwaysOn", 2: "OptIn", 3: "OptOut"}[c.DEP]
					if c.DEP == 1 || c.DEP == 3 {
						good = append(good, "DEP "+name)
					} else {
						bad = append(bad, "DEP "+name+" (expected OptOut or AlwaysOn)")
					}
				}
				if v, ok := s.RegNum(kSessionKernel, "DisableExceptionChainValidation"); ok && v == 1 {
					bad = append(bad, "SEHOP disabled (DisableExceptionChainValidation = 1)")
				} else {
					good = append(good, "SEHOP on")
				}
				if v, ok := s.RegNum(kSessionMgr, "SafeDllSearchMode"); ok && v == 0 {
					bad = append(bad, "SafeDllSearchMode = 0")
				} else {
					good = append(good, "safe DLL search mode on")
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix("bcdedit /set {current} nx OptOut   # reboot required\n" + regDword(kSessionKernel, "DisableExceptionChainValidation", 0) + "\n" + regDword(kSessionMgr, "SafeDllSearchMode", 1))
				}
				return pass(good...)
			},
		},
		{
			ID: "SYS-03", Category: "system", Severity: sLow,
			Title:      "AutoRun and AutoPlay are disabled",
			Rationale:  "AutoRun executes code from inserted media automatically.",
			References: []string{"CIS 18.10.8.x AutoPlay Policies"},
			Run: func(s *Snapshot) R {
				var bad []string
				if v, _ := s.RegNum(kExplorerPol, "NoDriveTypeAutoRun"); v != 255 {
					bad = append(bad, dw(s, kExplorerPol, "NoDriveTypeAutoRun")+" (expected 255)")
				}
				if v, _ := s.RegNum(kExplorerPol, "NoAutorun"); v != 1 {
					bad = append(bad, dw(s, kExplorerPol, "NoAutorun")+" (expected 1)")
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix(regDword(kExplorerPol, "NoDriveTypeAutoRun", 255) + "\n" + regDword(kExplorerPol, "NoAutorun", 1))
				}
				return pass("AutoRun disabled for all drives")
			},
		},
		{
			ID: "SYS-04", Category: "system", Severity: sLow,
			Title:      "UEFI Secure Boot is enabled",
			Rationale:  "Secure Boot blocks bootkits and is a prerequisite for Credential Guard / HVCI.",
			References: []string{"NIST SP 800-147/800-193"},
			Run: func(s *Snapshot) R {
				v, ok := s.RegNum(kSecureBoot, "UEFISecureBootEnabled")
				switch {
				case ok && v == 1:
					return pass("Secure Boot enabled")
				case ok:
					return warn("UEFI firmware, Secure Boot disabled").WithFix("# enable Secure Boot in firmware / hypervisor VM settings (Hyper-V Gen2, VMware EFI + Secure Boot, Azure Trusted Launch)")
				}
				return warn("legacy BIOS boot or Secure Boot state unavailable").WithFix("# use UEFI + Secure Boot for new builds and VM templates")
			},
		},
		{
			ID: "SYS-05", Category: "system", Severity: sLow,
			Title:      "The OS volume is encrypted with BitLocker",
			Rationale:  "Protects data on stolen disks, decommissioned hardware and copied VM disks. In clouds, provider disk encryption is an accepted alternative.",
			References: []string{"CIS 18.10.9.x BitLocker", "PCI-DSS 3.5"},
			Run: func(s *Snapshot) R {
				vols, err := psList[Volume](s, "bitlocker")
				if err != nil {
					return warn("BitLocker status unavailable (feature not installed?): "+firstLine(err.Error()), "confirm disks are encrypted by the hypervisor/cloud if BitLocker is not used").
						WithFix("Install-WindowsFeature BitLocker -IncludeAllSubFeature -Restart\nEnable-BitLocker -MountPoint C: -TpmProtector -EncryptionMethod XtsAes256")
				}
				for _, v := range vols {
					if v.Type == 0 {
						if v.Protection == 1 {
							return pass("OS volume " + v.Drive + " protected by BitLocker")
						}
						return warn("OS volume " + v.Drive + " is not protected").WithFix("Enable-BitLocker -MountPoint " + v.Drive + " -TpmProtector -EncryptionMethod XtsAes256\n# back up the recovery key to AD / Entra ID first")
					}
				}
				return warn("no BitLocker OS volume found").WithFix("Enable-BitLocker -MountPoint C: -TpmProtector -EncryptionMethod XtsAes256")
			},
		},
		{
			ID: "SYS-06", Category: "system", Severity: sLow,
			Title:      "Interactive logon hardening (legal notice, inactivity lock, hide last user, CTRL+ALT+DEL)",
			Rationale:  "A legal banner supports prosecution; screen lock and hidden user names protect unattended consoles.",
			References: []string{"CIS 2.3.7.x Interactive logon"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				if t, _ := s.RegStr(kSystemPol, "LegalNoticeText"); strings.TrimSpace(t) != "" {
					good = append(good, "legal notice configured")
				} else {
					bad = append(bad, "no legal notice text")
				}
				if v, ok := s.RegNum(kSystemPol, "InactivityTimeoutSecs"); ok && v > 0 && v <= 900 {
					good = append(good, fmt.Sprintf("machine inactivity limit %d s", v))
				} else {
					bad = append(bad, "machine inactivity limit not <= 900 s")
				}
				if v, _ := s.RegNum(kSystemPol, "DontDisplayLastUserName"); v == 1 {
					good = append(good, "last user name hidden")
				} else {
					bad = append(bad, "last signed-in user name is displayed")
				}
				if v, _ := s.RegNum(kSystemPol, "DisableCAD"); v == 1 {
					bad = append(bad, "CTRL+ALT+DEL not required (DisableCAD = 1)")
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(secOptGPO + " > Interactive logon: ...\nreg add \"" + kSystemPol + "\" /v LegalNoticeCaption /t REG_SZ /d \"Authorized use only\" /f\nreg add \"" + kSystemPol + "\" /v LegalNoticeText /t REG_SZ /d \"This system is for authorized use only. Activity is monitored.\" /f\n" + regDword(kSystemPol, "InactivityTimeoutSecs", 900) + "\n" + regDword(kSystemPol, "DontDisplayLastUserName", 1) + "\n" + regDword(kSystemPol, "DisableCAD", 0))
				}
				return pass(good...)
			},
		},
		{
			ID: "SYS-07", Category: "system", Severity: sMed,
			Title:      "Time synchronisation is configured (W32Time)",
			Rationale:  "Kerberos fails beyond 5 minutes of skew, and log correlation across systems needs accurate time.",
			References: []string{"CIS Controls v8 8.4", "PCI-DSS 10.6"},
			Run: func(s *Snapshot) R {
				typ, _ := s.RegStr(kW32Time, "Type")
				srv, _ := s.RegStr(kW32Time, "NtpServer")
				d := []string{"W32Time Type = " + typ}
				if srv != "" {
					d = append(d, "NtpServer = "+srv)
				}
				sv, ok := s.Service("W32Time")
				if ok {
					d = append(d, "service "+sv.State+"/"+sv.StartMode)
				}
				fix := "# domain members: w32tm /config /syncfromflags:domhier /update\n# PDC emulator / stand-alone: w32tm /config /manualpeerlist:\"time1.example.com,0x8 time2.example.com,0x8\" /syncfromflags:manual /reliable:yes /update\nSet-Service W32Time -StartupType Automatic; Start-Service W32Time; w32tm /resync"
				if strings.EqualFold(typ, "NoSync") {
					return fail(d...).WithFix(fix)
				}
				if ok && !strings.EqualFold(sv.State, "Running") {
					return fail(append(d, "Windows Time service is not running")...).WithFix(fix)
				}
				if typ == "" {
					return skip("W32Time configuration not found")
				}
				return pass(d...)
			},
		},
	}
}

// ---------------------------------------------------------------------- DC

func dcChecks() []Check {
	onlyDC := func(s *Snapshot) (R, bool) {
		if !s.IsDC() {
			return skip("not a domain controller"), true
		}
		return R{}, false
	}
	return []Check{
		{
			ID: "DC-01", Category: "dc", Severity: sHigh,
			Title:      "LDAP server signing is required",
			Rationale:  "Unsigned LDAP binds can be relayed and tampered with (NTLM relay to LDAP is a common domain takeover path).",
			References: []string{"CIS 2.3.5.4 Domain controller: LDAP server signing requirements = Require signing", "ADV190023"},
			Run: func(s *Snapshot) R {
				if r, ok := onlyDC(s); ok {
					return r
				}
				if v, _ := s.RegNum(kNTDS, "LDAPServerIntegrity"); v == 2 {
					return pass("LDAPServerIntegrity = 2 (require signing)")
				}
				return fail(dw(s, kNTDS, "LDAPServerIntegrity") + " (1 = negotiate)").WithFix(secOptGPO + " > Domain controller: LDAP server signing requirements = Require signing\n" + regDword(kNTDS, "LDAPServerIntegrity", 2) + "\n# first check Directory Service event 2889 for clients using unsigned binds")
			},
		},
		{
			ID: "DC-02", Category: "dc", Severity: sMed,
			Title:      "LDAP channel binding is enforced",
			Rationale:  "Channel binding ties LDAPS sessions to the TLS channel, blocking relay attacks against LDAPS.",
			References: []string{"ADV190023", "CIS 2.3.5.x Domain controller: LDAP server channel binding token requirements = Always"},
			Run: func(s *Snapshot) R {
				if r, ok := onlyDC(s); ok {
					return r
				}
				v, _ := s.RegNum(kNTDS, "LdapEnforceChannelBinding")
				switch v {
				case 2:
					return pass("LdapEnforceChannelBinding = 2 (always)")
				case 1:
					return warn("LdapEnforceChannelBinding = 1 (when supported)").WithFix(regDword(kNTDS, "LdapEnforceChannelBinding", 2))
				}
				return fail(dw(s, kNTDS, "LdapEnforceChannelBinding")).WithFix(regDword(kNTDS, "LdapEnforceChannelBinding", 2) + "\n# start with 1 and monitor event 3039 before enforcing 2")
			},
		},
		{
			ID: "DC-03", Category: "dc", Severity: sHigh,
			Title:      "Print Spooler is disabled on domain controllers",
			Rationale:  "PrintNightmare and the PrinterBug (forced DC authentication) make the spooler on a DC a direct path to domain compromise.",
			References: []string{"CIS 5.x Print Spooler (DC) = Disabled", "Microsoft guidance for PrintNightmare"},
			Run: func(s *Snapshot) R {
				if r, ok := onlyDC(s); ok {
					return r
				}
				sp, ok := s.Service("Spooler")
				if !ok {
					if _, err := s.Services(); err != nil {
						return psErr(err)
					}
					return pass("Print Spooler not present")
				}
				if enabledSvc(sp) {
					return fail("Spooler is " + sp.State + "/" + sp.StartMode).WithFix("Stop-Service Spooler -Force; Set-Service Spooler -StartupType Disabled")
				}
				return pass("Spooler is " + sp.State + "/" + sp.StartMode)
			},
		},
		{
			ID: "DC-04", Category: "dc", Severity: sCrit,
			Title:      "Netlogon secure channel protection is enforced (Zerologon)",
			Rationale:  "CVE-2020-1472 (Zerologon) lets an unauthenticated attacker become domain admin when secure RPC enforcement is disabled.",
			References: []string{"CVE-2020-1472", "KB4557222"},
			Run: func(s *Snapshot) R {
				if r, ok := onlyDC(s); ok {
					return r
				}
				var bad, good []string
				if v, ok := s.RegNum(kNetlogon, "FullSecureChannelProtection"); ok && v == 0 {
					bad = append(bad, "FullSecureChannelProtection = 0 (enforcement disabled)")
				} else {
					good = append(good, "secure RPC enforced (FullSecureChannelProtection default/1)")
				}
				if v, ok := s.RegGet(kNetlogon, "vulnerablechannelallowlist"); ok && (v.S != "" || len(v.M) > 0) {
					bad = append(bad, "vulnerable channel allow-list is configured")
				}
				for _, n := range []string{"RequireSignOrSeal", "RequireStrongKey"} {
					if v, ok := s.RegNum(kNetlogon, n); ok && v == 0 {
						bad = append(bad, n+" = 0")
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(regDword(kNetlogon, "FullSecureChannelProtection", 1) + "\n" + regDword(kNetlogon, "RequireSignOrSeal", 1) + "\n" + regDword(kNetlogon, "RequireStrongKey", 1) + "\n# remove the 'Domain controller: Allow vulnerable Netlogon secure channel connections' GPO setting")
				}
				return pass(good...)
			},
		},
	}
}
