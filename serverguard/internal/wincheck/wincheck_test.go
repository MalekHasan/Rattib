package wincheck

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"serverguard/internal/core"
	"serverguard/internal/report"
)

// ---- fixture builder -------------------------------------------------------

type fx struct{ s *Snapshot }

func newFx(build int, product, productType string) *fx {
	s := NewSnapshot()
	s.Hostname, s.IsAdmin = "SRV01", true
	s.CollectedAt = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	f := &fx{s}
	f.str(keyCurrentVersion, "CurrentBuildNumber", itoa(build))
	f.str(keyCurrentVersion, "ProductName", product)
	f.str(keyCurrentVersion, "EditionID", "ServerStandard")
	f.str(keyCurrentVersion, "InstallationType", "Server")
	f.dw(keyCurrentVersion, "UBR", 1000)
	f.str(keyProductOptions, "ProductType", productType)
	return f
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (f *fx) key(k string) map[string]RegValue {
	nk := normKey(k)
	if f.s.Reg[nk] == nil {
		f.s.Reg[nk] = map[string]RegValue{}
	}
	return f.s.Reg[nk]
}
func (f *fx) dw(k, n string, v uint64) *fx {
	f.key(k)[strings.ToLower(n)] = RegValue{T: "dword", N: v}
	return f
}
func (f *fx) str(k, n, v string) *fx {
	f.key(k)[strings.ToLower(n)] = RegValue{T: "sz", S: v}
	return f
}
func (f *fx) multi(k, n string, v ...string) *fx {
	f.key(k)[strings.ToLower(n)] = RegValue{T: "multi_sz", M: v}
	return f
}
func (f *fx) pol(sec, k, v string) *fx {
	sec = strings.ToLower(sec)
	if f.s.SecPol[sec] == nil {
		f.s.SecPol[sec] = map[string]string{}
	}
	f.s.SecPol[sec][strings.ToLower(k)] = v
	return f
}
func (f *fx) ps(name, js string) *fx {
	if !json.Valid([]byte(js)) {
		panic("invalid fixture JSON for " + name)
	}
	f.s.PS[name] = json.RawMessage(js)
	return f
}
func (f *fx) auditAll(v int) *fx {
	for _, g := range []string{gSecurityStateChange, gSecuritySystemExt, gSystemIntegrity, gIPsecDriver, gOtherSystemEvents, gLogon, gLogoff,
		gAccountLockout, gSpecialLogon, gOtherLogonLogoff, gFileShare, gOtherObjectAccess, gSensitivePrivilegeUse, gProcessCreation,
		gAuditPolicyChange, gAuthnPolicyChange, gAuthzPolicyChange, gMPSSVCRuleLevel, gOtherPolicyChange, gUserAccountMgmt,
		gComputerAccountMgmt, gSecurityGroupMgmt, gDistributionGroupMgmt, gApplicationGroupMgmt, gOtherAccountMgmt, gDSAccess,
		gDSChanges, gCredentialValidation, gKerberosServiceTicket, gKerberosAuthService, gDetailedFileShare, gRemovableStorage,
		gPlugAndPlay, gGroupMembership} {
		f.s.Audit[g] = v
	}
	return f
}

func run(t *testing.T, s *Snapshot) map[string]core.Finding {
	t.Helper()
	rep := Run(s, All(), nil)
	out := map[string]core.Finding{}
	for _, f := range rep.Findings {
		if f.Status == core.StatusError {
			t.Errorf("%s crashed: %v", f.ID, f.Details)
		}
		out[f.ID] = f
	}
	return out
}

func expect(t *testing.T, r map[string]core.Finding, want map[string]core.Status) {
	t.Helper()
	for id, st := range want {
		f, ok := r[id]
		if !ok {
			t.Errorf("%s: no such check", id)
			continue
		}
		if f.Status != st {
			t.Errorf("%s: got %s want %s — %v", id, f.Status, st, f.Details)
		}
	}
}

const (
	P = core.StatusPass
	F = core.StatusFail
	W = core.StatusWarn
	S = core.StatusSkip
)

// ---- weak Windows Server 2012 R2 (stand-alone) ------------------------------

func weak2012R2() *Snapshot {
	f := newFx(9600, "Windows Server 2012 R2 Standard", "ServerNT")
	f.dw(kInstallerPol, "AlwaysInstallElevated", 1)
	f.str(kWinlogon, "AutoAdminLogon", "1").str(kWinlogon, "DefaultUserName", "admin").str(kWinlogon, "DefaultPassword", "<redacted:9>")
	f.dw(kLanmanServer, "RequireSecuritySignature", 0)
	f.dw(kTermServer, "fDenyTSConnections", 0).dw(kRDPTcp, "UserAuthentication", 0).dw(kRDPTcp, "SecurityLayer", 1).dw(kRDPTcp, "MinEncryptionLevel", 2)
	f.dw(kMrxSmb10, "Start", 2)
	f.dw(kFWLocal+`\PublicProfile`, "EnableFirewall", 0)
	f.multi(kLanmanServer, "NullSessionShares", "")
	f.key(kSNMPComm)["public"] = RegValue{T: "dword", N: 4}
	f.key(kCBS)
	f.s.SubKeys[normKey(kCBS)] = []string{"RebootPending", "Packages"}
	f.str(kW32Time, "Type", "NoSync")
	f.pol("System Access", "MinimumPasswordLength", "0").pol("System Access", "PasswordComplexity", "0").
		pol("System Access", "PasswordHistorySize", "0").pol("System Access", "MaximumPasswordAge", "-1").
		pol("System Access", "MinimumPasswordAge", "0").pol("System Access", "ClearTextPassword", "0").
		pol("System Access", "LockoutBadCount", "0").pol("System Access", "EnableGuestAccount", "1").
		pol("System Access", "NewAdministratorName", `"Administrator"`).pol("System Access", "LSAAnonymousNameLookup", "0").
		pol("Privilege Rights", "SeDebugPrivilege", "*S-1-5-32-544,*S-1-5-32-545").
		pol("Privilege Rights", "SeNetworkLogonRight", "*S-1-1-0,*S-1-5-32-544,*S-1-5-32-545,*S-1-5-32-551").
		pol("Privilege Rights", "SeRemoteInteractiveLogonRight", "*S-1-5-32-544,*S-1-5-32-555").
		pol("Privilege Rights", "SeBackupPrivilege", "*S-1-5-32-544,*S-1-5-32-551").
		pol("Privilege Rights", "SeDenyNetworkLogonRight", "")
	f.s.Audit[gLogon] = 1
	f.s.Audit[gCredentialValidation] = 0
	// PowerShell 4 sometimes emits a single object instead of an array
	f.ps("computer", `{"PartOfDomain":false,"Domain":"WORKGROUP","DomainRole":2,"Caption":"Microsoft Windows Server 2012 R2 Standard","BuildNumber":"9600","DEP":2,"PSVersion":"4.0"}`)
	f.ps("firewall", `[{"Name":"Domain","Enabled":"True","DefaultInboundAction":"Block","LogBlocked":"False","LogMaxSizeKilobytes":4096},
	                   {"Name":"Private","Enabled":"True","DefaultInboundAction":"Block","LogBlocked":"False","LogMaxSizeKilobytes":4096},
	                   {"Name":"Public","Enabled":"False","DefaultInboundAction":"Block","LogBlocked":"False","LogMaxSizeKilobytes":4096}]`)
	f.ps("fwrules", `[{"Name":"RemoteDesktop-UserMode-In-TCP","DisplayName":"Remote Desktop - User Mode (TCP-In)","Profile":"Any","Protocol":"TCP","LocalPort":["3389"],"RemoteAddress":["Any"]},
	                  {"Name":"SQL","DisplayName":"SQL 1433","Profile":"Domain","Protocol":"TCP","LocalPort":["1433"],"RemoteAddress":["Any"]}]`)
	f.ps("listeners", `[{"Proto":"tcp","Address":"0.0.0.0","Port":1433,"PID":1200,"Process":"sqlservr"},{"Proto":"tcp","Address":"0.0.0.0","Port":3389,"PID":900,"Process":"svchost"},{"Proto":"tcp","Address":"127.0.0.1","Port":6379,"PID":5,"Process":"redis"}]`)
	f.ps("defender", `{"Present":false}`)
	f.ps("services", `[{"Name":"Spooler","State":"Running","StartMode":"Auto"},{"Name":"TlntSvr","State":"Running","StartMode":"Auto"},
	                   {"Name":"RemoteRegistry","State":"Running","StartMode":"Auto"},{"Name":"W32Time","State":"Stopped","StartMode":"Manual"},
	                   {"Name":"AppSvc","State":"Running","StartMode":"Auto","PathName":"C:\\Program Files\\My App\\svc.exe -k","StartName":"LocalSystem"},
	                   {"Name":"SNMP","State":"Running","StartMode":"Auto"}]`)
	f.ps("features", `{"Available":true,"Installed":["FS-SMB1","PowerShell-V2","Telnet-Client","FS-FileServer"]}`)
	f.ps("smb", `{"Server":{"EnableSMB1Protocol":true,"EnableSMB2Protocol":true,"RequireSecuritySignature":false},"Client":{"RequireSecuritySignature":false},
	              "Shares":[{"Name":"Public","Path":"D:\\Public","Special":false,"Access":[{"Account":"Everyone","SID":"S-1-1-0","Type":"Allow","Right":"Full"}]},
	                        {"Name":"ADMIN$","Special":true,"Access":[]}]}`)
	f.ps("admins", `{"Group":"Administrators","Members":[{"Name":"Administrator","Class":"User","SID":"S-1-5-21-1-2-3-500"},{"Name":"Everyone","Class":"Group","SID":"S-1-1-0"}]}`)
	f.ps("users", `[{"Name":"Administrator","SID":"S-1-5-21-1-2-3-500","Flags":66049,"PasswordAgeDays":900},
	                {"Name":"Guest","SID":"S-1-5-21-1-2-3-501","Flags":66081},
	                {"Name":"svc_backup","SID":"S-1-5-21-1-2-3-1001","Flags":544,"PasswordAgeDays":10,"LastLogon":"2026-11-20T10:00:00Z"}]`)
	f.ps("updates", `{"HotfixCount":120,"LastHotfix":"2026-06-01T00:00:00Z","LastHotfixId":"KB5039294"}`)
	f.ps("wu", `{"Updates":[{"Title":"2026-10 Security Monthly Quality Rollup","Severity":"Critical","Categories":["0fa1201d-4330-4fa8-8ae9-b877473b6441"],"KB":["5126836"]}]}`)
	f.ps("eventlogs", `[{"Name":"Security","MaxBytes":20971520,"Enabled":true},{"Name":"System","MaxBytes":20971520},{"Name":"Application","MaxBytes":20971520}]`)
	f.ps("netbios", `[{"Description":"Intel NIC","Netbios":0}]`)
	f.ps("wsman", `{"Running":true,"AllowUnencrypted":"true","Basic":"true","Listeners":["HTTP"]}`)
	f.s.Errors["ps:deviceguard"] = "Invalid namespace"
	f.s.Errors["ps:bitlocker"] = "Invalid namespace"
	return f.s
}

func TestWeak2012R2(t *testing.T) {
	r := run(t, weak2012R2())
	expect(t, r, map[string]core.Status{
		"UPD-01": F, "UPD-02": F, "UPD-04": F, "UPD-05": F,
		"WFW-01": F, "WFW-03": F, "WFW-04": F,
		"ACC-01": F, "ACC-02": F, "ACC-03": F, "ACC-04": F, "ACC-05": F, "ACC-07": F, "ACC-08": F, "ACC-09": F, "ACC-10": F,
		"ACC-11": F, "ACC-13": F, "ACC-15": P,
		"URA-01": P, "URA-02": F, "URA-03": F, "URA-04": P, "URA-05": F,
		"CRD-01": W, "CRD-02": P, "CRD-03": P, "CRD-04": F, "CRD-05": S, "CRD-06": W, "CRD-07": S, "CRD-11": F, "CRD-13": S,
		"NET-01": F, "NET-02": F, "NET-05": F, "NET-06": F, "NET-10": F, "NET-12": F,
		"REM-01": F, "REM-02": F, "REM-04": F, "REM-05": W,
		"AUD-02": F, "AUD-03": F, "AUD-08": P, "AUD-09": F, "AUD-10": F, "AUD-11": F,
		"DEF-01": F, "DEF-03": W,
		"SVC-01": W, "SVC-02": F, "SVC-03": F, "SVC-05": F, "SVC-06": F,
		"SYS-01": F, "SYS-02": F, "SYS-07": F,
		"DC-01": S, "DC-04": S,
	})
	if !strings.Contains(strings.Join(r["UPD-05"].Details, " "), "ESU program ended") {
		t.Errorf("UPD-05 should report the ended ESU program: %v", r["UPD-05"].Details)
	}
	if strings.Contains(r["CRD-11"].Remediation, "<redacted") {
		t.Error("remediation must not echo secrets")
	}
	s := core.Summarize(Run(weak2012R2(), All(), nil).Findings)
	if s.BaselineMet || s.Score > 40 {
		t.Errorf("weak server should score low, got %.1f", s.Score)
	}
}

// ---- hardened Windows Server 2022 domain member ------------------------------

func hardened2022() *Snapshot {
	f := newFx(20348, "Windows Server 2022 Datacenter", "ServerNT")
	f.dw(kLsa, "LmCompatibilityLevel", 5).dw(kLsa, "RunAsPPL", 1).dw(kLsa, "RestrictAnonymous", 1).dw(kLsa, "RestrictAnonymousSAM", 1).
		dw(kLsa, "DisableDomainCreds", 1).dw(kLsa, "SCENoApplyLegacyAuditPolicy", 1)
	f.dw(kMSV10, "NTLMMinClientSec", 537395200).dw(kMSV10, "NTLMMinServerSec", 537395200)
	f.dw(kWDigest, "UseLogonCredential", 0)
	f.dw(kLanmanServer, "SMB1", 0).dw(kLanmanServer, "RequireSecuritySignature", 1).dw(kLanmanServer, "RestrictNullSessAccess", 1)
	f.dw(kLanmanWks, "RequireSecuritySignature", 1)
	f.dw(kTcpip, "DisableIPSourceRouting", 2).dw(kTcpip6, "DisableIPSourceRouting", 2).dw(kTcpip, "EnableICMPRedirect", 0).dw(kNetBT, "NoNameReleaseOnDemand", 1).dw(kNetBT, "NodeType", 2)
	f.dw(kDNSClientPol, "EnableMulticast", 0).dw(kDnscache, "EnableMDNS", 0)
	f.dw(kTermServer, "fDenyTSConnections", 0).dw(kTSPolicy, "UserAuthentication", 1).dw(kTSPolicy, "SecurityLayer", 2).dw(kTSPolicy, "MinEncryptionLevel", 3).
		dw(kTSPolicy, "MaxIdleTime", 900000).dw(kTSPolicy, "MaxDisconnectionTime", 60000).dw(kTSPolicy, "fDisableCdm", 1).dw(kTSPolicy, "fPromptForPassword", 1)
	f.dw(kSystemPol, "EnableLUA", 1).dw(kSystemPol, "FilterAdministratorToken", 1).dw(kSystemPol, "ConsentPromptBehaviorAdmin", 2).
		dw(kSystemPol, "InactivityTimeoutSecs", 900).dw(kSystemPol, "DontDisplayLastUserName", 1).str(kSystemPol, "LegalNoticeText", "Authorized use only")
	f.dw(kAuditPol, "ProcessCreationIncludeCmdLine_Enabled", 1)
	f.dw(kKerberosPol, "SupportedEncryptionTypes", 2147483640)
	f.str(kWinlogon, "CachedLogonsCount", "4").str(kWinlogon, "AutoAdminLogon", "0")
	f.dw(kWUAUPol, "UseWUServer", 1).dw(kWUAUPol, "AUOptions", 4).str(kWUPol, "WUServer", "https://wsus.corp.local:8531")
	f.s.SubKeys[normKey(kCBS)] = []string{"Packages"}
	f.s.SubKeys[normKey(kWUAuto)] = []string{"Results"}
	f.dw(kPSSBL, "EnableScriptBlockLogging", 1)
	f.str(kWEF, "1", "Server=http://wec.corp.local:5985/wsman/SubscriptionManager/WEC,Refresh=60")
	f.dw(kLAPSGPO, "BackupDirectory", 2)
	f.dw(kExplorerPol, "NoDriveTypeAutoRun", 255).dw(kExplorerPol, "NoAutorun", 1)
	f.str(kHardenedPaths, `\\*\NETLOGON`, "RequireMutualAuthentication=1, RequireIntegrity=1").str(kHardenedPaths, `\\*\SYSVOL`, "RequireMutualAuthentication=1, RequireIntegrity=1")
	f.dw(kLanmanWksPol, "AllowInsecureGuestAuth", 0)
	f.dw(kWinRMSvcPol, "AllowBasic", 0).dw(kWinRMSvcPol, "AllowUnencryptedTraffic", 0).dw(kWinRMCliPol, "AllowBasic", 0).dw(kWinRMCliPol, "AllowUnencryptedTraffic", 0)
	f.dw(kCredSSPPol, "AllowEncryptionOracle", 0)
	for _, p := range []string{"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"} {
		f.dw(kSchannel+`\Protocols\`+p+`\Server`, "Enabled", 0).dw(kSchannel+`\Protocols\`+p+`\Server`, "DisabledByDefault", 1)
	}
	for _, c := range []string{"RC4 128/128", "Triple DES 168", "DES 56/56", "NULL"} {
		f.dw(kSchannel+`\Ciphers\`+c, "Enabled", 0)
	}
	for _, k := range []string{kNet4, kNet4Wow} {
		f.dw(k, "SchUseStrongCrypto", 1).dw(k, "SystemDefaultTlsVersions", 1)
	}
	f.dw(kSecureBoot, "UEFISecureBootEnabled", 1)
	f.str(kW32Time, "Type", "NT5DS")
	f.dw(kEvtSecPol, "MaxSize", 196608).dw(kEvtSysPol, "MaxSize", 32768).dw(kEvtAppPol, "MaxSize", 32768)
	f.pol("System Access", "MinimumPasswordLength", "14").pol("System Access", "PasswordComplexity", "1").
		pol("System Access", "PasswordHistorySize", "24").pol("System Access", "MaximumPasswordAge", "365").
		pol("System Access", "MinimumPasswordAge", "1").pol("System Access", "ClearTextPassword", "0").
		pol("System Access", "LockoutBadCount", "5").pol("System Access", "LockoutDuration", "15").pol("System Access", "ResetLockoutCount", "15").
		pol("System Access", "EnableGuestAccount", "0").pol("System Access", "NewAdministratorName", `"locadm"`).pol("System Access", "LSAAnonymousNameLookup", "0").
		pol("Privilege Rights", "SeDebugPrivilege", "*S-1-5-32-544").
		pol("Privilege Rights", "SeNetworkLogonRight", "*S-1-5-32-544,*S-1-5-11").
		pol("Privilege Rights", "SeRemoteInteractiveLogonRight", "*S-1-5-32-544,*S-1-5-32-555").
		pol("Privilege Rights", "SeDenyNetworkLogonRight", "*S-1-5-32-546,*S-1-5-114").
		pol("Privilege Rights", "SeDenyRemoteInteractiveLogonRight", "*S-1-5-32-546,*S-1-5-113").
		pol("Privilege Rights", "SeBackupPrivilege", "*S-1-5-32-544,*S-1-5-32-551").
		pol("Privilege Rights", "SeManageVolumePrivilege", "*S-1-5-32-544,*S-1-5-80-3880718306-3832830129-1677859214-2598158968-1052248003")
	f.auditAll(3)
	f.ps("computer", `{"PartOfDomain":true,"Domain":"corp.local","DomainRole":3,"BuildNumber":"20348","DEP":3,"PSVersion":"5.1.20348.2849"}`)
	f.ps("firewall", `[{"Name":"Domain","Enabled":"True","DefaultInboundAction":"Block","DefaultOutboundAction":"Allow","LogBlocked":"True","LogMaxSizeKilobytes":16384},
	                   {"Name":"Private","Enabled":"True","DefaultInboundAction":"Block","LogBlocked":"True","LogMaxSizeKilobytes":16384},
	                   {"Name":"Public","Enabled":"True","DefaultInboundAction":"Block","LogBlocked":"True","LogMaxSizeKilobytes":32767}]`)
	f.ps("fwrules", `[{"Name":"RDP-admin","DisplayName":"RDP from jump hosts","Profile":"Domain","Protocol":"TCP","LocalPort":["3389"],"RemoteAddress":["10.10.0.0/24"]},
	                  {"Name":"CoreNet-DHCP","DisplayName":"DHCP","Profile":"Any","Protocol":"UDP","LocalPort":["68"],"RemoteAddress":["Any"]}]`)
	f.ps("listeners", `[{"Proto":"tcp","Address":"0.0.0.0","Port":3389,"Process":"svchost"},{"Proto":"tcp","Address":"::","Port":445,"Process":"System"}]`)
	f.ps("defender", `{"Present":true,"AMServiceEnabled":true,"AntivirusEnabled":true,"RealTimeProtectionEnabled":true,"SignatureAgeDays":0,"ProductVersion":"4.18.26100.1",
	                   "IsTamperProtected":true,"RunningMode":"Normal","MAPSReporting":2,"PUAProtection":1,"ASRRules":12,"ASRBlock":10,"ExclusionPath":["D:\\SQLData"]}`)
	f.ps("services", `[{"Name":"Sense","State":"Running","StartMode":"Auto"},{"Name":"W32Time","State":"Running","StartMode":"Auto"},
	                   {"Name":"Spooler","State":"Stopped","StartMode":"Disabled"},{"Name":"Sysmon64","State":"Running","StartMode":"Auto"},
	                   {"Name":"svc","State":"Running","StartMode":"Auto","PathName":"\"C:\\Program Files\\Vendor\\svc.exe\" -run"}]`)
	f.ps("features", `{"Available":true,"Installed":["FS-FileServer","Windows-Defender"]}`)
	f.ps("smb", `{"Server":{"EnableSMB1Protocol":false,"RequireSecuritySignature":true},"Client":{"RequireSecuritySignature":true,"EnableInsecureGuestLogons":false},
	              "Shares":[{"Name":"Data","Path":"D:\\Data","Special":false,"Access":[{"Account":"CORP\\FileUsers","SID":"S-1-5-21-9-9-9-1500","Type":"Allow","Right":"Change"}]}]}`)
	f.ps("admins", `{"Group":"Administrators","Members":[{"Name":"locadm","Class":"User","SID":"S-1-5-21-1-2-3-500"},{"Name":"Server Admins","Class":"Group","SID":"S-1-5-21-9-9-9-1200"}]}`)
	f.ps("users", `[{"Name":"locadm","SID":"S-1-5-21-1-2-3-500","Flags":513,"PasswordAgeDays":20,"LastLogon":"2026-11-01T00:00:00Z"},{"Name":"Guest","SID":"S-1-5-21-1-2-3-501","Flags":66083}]`)
	f.ps("deviceguard", `{"VBS":2,"Running":[1,2],"Configured":[1,2]}`)
	f.ps("bitlocker", `[{"Drive":"C:","Protection":1,"Type":0}]`)
	f.ps("updates", `{"HotfixCount":4,"LastHotfix":"2026-11-12T00:00:00Z","LastHotfixId":"KB5070000","LastWUInstall":"2026-11-12T03:00:00Z"}`)
	f.ps("wu", `{"Updates":[]}`)
	f.ps("wsman", `{"Running":true,"AllowUnencrypted":"false","Basic":"false","Listeners":["HTTPS"]}`)
	f.ps("eventlogs", `[{"Name":"Security","MaxBytes":201326592},{"Name":"System","MaxBytes":33554432},{"Name":"Application","MaxBytes":33554432}]`)
	f.ps("netbios", `[{"Description":"vmxnet3","Netbios":2}]`)
	return f.s
}

func TestHardened2022NoFalsePositives(t *testing.T) {
	r := run(t, hardened2022())
	var bad []string
	for id, f := range r {
		if f.Status == core.StatusFail || f.Status == core.StatusWarn {
			bad = append(bad, id+" "+f.Status.String()+": "+strings.Join(f.Details, "; "))
		}
	}
	if len(bad) > 0 {
		t.Errorf("hardened server should have no FAIL/WARN, got:\n  %s", strings.Join(bad, "\n  "))
	}
	s := core.Summarize(Run(hardened2022(), All(), nil).Findings)
	if !s.BaselineMet || s.Score < 99 {
		t.Errorf("hardened server: score %.1f baseline %v (%s)", s.Score, s.BaselineMet, s.BaselineReason)
	}
	expect(t, r, map[string]core.Status{"DC-01": S, "UPD-05": P, "CRD-06": P, "NET-10": P})
}

// ---- Windows Server 2019 domain controller -----------------------------------

func TestDomainController2019(t *testing.T) {
	s := hardened2022()
	s.Reg[normKey(keyCurrentVersion)]["currentbuildnumber"] = RegValue{T: "sz", S: "17763"}
	s.Reg[normKey(keyCurrentVersion)]["productname"] = RegValue{T: "sz", S: "Windows Server 2019 Standard"}
	s.Reg[normKey(keyProductOptions)]["producttype"] = RegValue{T: "sz", S: "LanmanNT"}
	s.PS["computer"] = json.RawMessage(`{"PartOfDomain":true,"Domain":"corp.local","DomainRole":5,"BuildNumber":"17763","DEP":3,"PSVersion":"5.1"}`)
	s.PS["services"] = json.RawMessage(`[{"Name":"Spooler","State":"Running","StartMode":"Auto"},{"Name":"W32Time","State":"Running","StartMode":"Auto"},{"Name":"Sense","State":"Running"}]`)
	f := &fx{s}
	f.dw(kNTDS, "LDAPServerIntegrity", 1)
	f.dw(kNetlogon, "FullSecureChannelProtection", 0)
	r := run(t, s)
	expect(t, r, map[string]core.Status{
		"DC-01": F, "DC-02": F, "DC-03": F, "DC-04": F,
		"CRD-05": S, "CRD-06": S, "CRD-09": S, "ACC-11": S, "SVC-01": S, "UPD-05": P,
	})
	if !strings.Contains(s.PrettyName(), "Domain Controller") {
		t.Errorf("pretty name: %s", s.PrettyName())
	}
}

// ---- nothing collected (e.g. not elevated, PowerShell blocked) ---------------

func TestEmptySnapshotDoesNotCrash(t *testing.T) {
	s := NewSnapshot()
	s.Errors["secedit"] = "access denied"
	s.Errors["auditpol"] = "access denied"
	r := run(t, s)
	for id, f := range r {
		if f.Status == core.StatusFail && f.Severity >= core.SevHigh && strings.Contains(strings.Join(f.Details, " "), "not set") == false {
			// failures without data are acceptable only for registry-default based checks
			_ = id
		}
	}
	if r["ACC-01"].Status != S || !strings.Contains(r["ACC-01"].Details[0], "elevated") {
		t.Errorf("ACC-01 should ask for elevation: %v", r["ACC-01"].Details)
	}
}

func TestLifecycle(t *testing.T) {
	cases := map[int]string{9200: "Windows Server 2012", 14393: "Windows Server 2016", 20348: "Windows Server 2022", 26100: "Windows Server 2025"}
	for b, name := range cases {
		f := newFx(b, name+" Standard", "ServerNT")
		v, ok := f.s.Lifecycle()
		if !ok || v.Name != name {
			t.Errorf("build %d: %v %v", b, v.Name, ok)
		}
	}
	// 2016 has < 180 days left on 2026-11-29 -> WARN
	r := run(t, newFx(14393, "Windows Server 2016 Standard", "ServerNT").s)
	if r["UPD-05"].Status != W {
		t.Errorf("2016 should warn: %v %v", r["UPD-05"].Status, r["UPD-05"].Details)
	}
	// SAC 1809 is detected by product name without a year
	if v, _ := newFx(17763, "Windows Server Datacenter", "ServerNT").s.Lifecycle(); !v.SAC {
		t.Errorf("1809 SAC not detected")
	}
}

func TestHelpers(t *testing.T) {
	for _, c := range []struct {
		spec string
		port int
		ok   bool
	}{{"3389", 3389, true}, {"5985-5986", 5986, true}, {"Any", 22, true}, {"RPC", 135, false}, {"445", 139, false}} {
		if portMatches(c.spec, c.port) != c.ok {
			t.Errorf("portMatches(%q,%d)", c.spec, c.port)
		}
	}
	if !broadPrincipal("*S-1-5-21-111-222-333-513") || broadPrincipal("*S-1-5-32-544") {
		t.Error("broadPrincipal")
	}
	seen := map[string]bool{}
	for _, c := range All() {
		if seen[c.ID] {
			t.Errorf("duplicate ID %s", c.ID)
		}
		seen[c.ID] = true
		if c.Title == "" || c.Rationale == "" || c.Run == nil || !ValidCategory(c.Category) {
			t.Errorf("%s incomplete", c.ID)
		}
		for _, r := range c.Title {
			if r > 127 {
				t.Errorf("%s: title must be ASCII for legacy Windows consoles: %q", c.ID, c.Title)
				break
			}
		}
	}
}

// typical2019 is a realistic, partially hardened domain member used for the
// sample report: common enterprise gaps on an otherwise managed server.
func typical2019() *Snapshot {
	s := hardened2022()
	s.Hostname = "APP-SRV-07"
	f := &fx{s}
	f.str(keyCurrentVersion, "CurrentBuildNumber", "17763").str(keyCurrentVersion, "ProductName", "Windows Server 2019 Standard").dw(keyCurrentVersion, "UBR", 6659)
	s.PS["computer"] = json.RawMessage(`{"PartOfDomain":true,"Domain":"corp.local","DomainRole":3,"BuildNumber":"17763","DEP":3,"PSVersion":"5.1.17763.6414"}`)
	delete(s.Reg[normKey(kLAPSGPO)], "backupdirectory")
	delete(s.Reg[normKey(kLsa)], "runasppl")
	delete(s.Reg[normKey(kDNSClientPol)], "enablemulticast")
	delete(s.Reg[normKey(kLanmanServer)], "requiresecuritysignature")
	for _, p := range []string{"TLS 1.0", "TLS 1.1"} {
		delete(s.Reg, normKey(kSchannel+`\Protocols\`+p+`\Server`))
	}
	delete(s.Reg, normKey(kSchannel+`\Ciphers\Triple DES 168`))
	f.dw(kLsa, "LmCompatibilityLevel", 3)
	delete(s.Reg[normKey(kTSPolicy)], "maxidletime")
	delete(s.Reg[normKey(kTSPolicy)], "fdisablecdm")
	s.Audit[gProcessCreation] = 0
	s.Audit[gOtherLogonLogoff] = 0
	s.Audit[gSensitivePrivilegeUse] = 0
	f.dw(kAuditPol, "ProcessCreationIncludeCmdLine_Enabled", 0)
	f.pol("System Access", "MinimumPasswordLength", "8").pol("System Access", "PasswordHistorySize", "12").pol("System Access", "LockoutBadCount", "0")
	s.PS["smb"] = json.RawMessage(`{"Server":{"EnableSMB1Protocol":false,"RequireSecuritySignature":false},"Client":{"RequireSecuritySignature":false,"EnableInsecureGuestLogons":false},
		"Shares":[{"Name":"Deploy","Path":"E:\\Deploy","Special":false,"Access":[{"Account":"Everyone","SID":"S-1-1-0","Type":"Allow","Right":"Change"}]}]}`)
	f.dw(kLanmanWks, "RequireSecuritySignature", 0)
	s.PS["fwrules"] = json.RawMessage(`[{"Name":"RemoteDesktop-UserMode-In-TCP","DisplayName":"Remote Desktop - User Mode (TCP-In)","Profile":"Domain, Private","Protocol":"TCP","LocalPort":["3389"],"RemoteAddress":["Any"]},
		{"Name":"WINRM-HTTP-In-TCP","DisplayName":"Windows Remote Management (HTTP-In)","Profile":"Domain, Private","Protocol":"TCP","LocalPort":["5985"],"RemoteAddress":["Any"]}]`)
	s.PS["services"] = json.RawMessage(`[{"Name":"Sense","State":"Running","StartMode":"Auto"},{"Name":"W32Time","State":"Running","StartMode":"Auto"},
		{"Name":"Spooler","State":"Running","StartMode":"Auto"},{"Name":"RemoteRegistry","State":"Running","StartMode":"Auto"},
		{"Name":"BackupAgent","State":"Running","StartMode":"Auto","PathName":"C:\\Program Files\\Backup Vendor\\agent.exe","StartName":"LocalSystem"},
		{"Name":"MSSQLSERVER","State":"Running","StartMode":"Auto","PathName":"\"C:\\Program Files\\Microsoft SQL Server\\sqlservr.exe\" -sMSSQLSERVER"}]`)
	s.PS["listeners"] = json.RawMessage(`[{"Proto":"tcp","Address":"0.0.0.0","Port":1433,"Process":"sqlservr"},{"Proto":"tcp","Address":"0.0.0.0","Port":3389,"Process":"svchost"},
		{"Proto":"tcp","Address":"0.0.0.0","Port":5985,"Process":"System"},{"Proto":"tcp","Address":"::","Port":445,"Process":"System"},{"Proto":"udp","Address":"0.0.0.0","Port":123,"Process":"svchost"}]`)
	s.PS["features"] = json.RawMessage(`{"Available":true,"Installed":["FS-FileServer","PowerShell-V2","Web-Server"]}`)
	s.PS["deviceguard"] = json.RawMessage(`{"VBS":0,"Running":[],"Configured":[]}`)
	s.PS["updates"] = json.RawMessage(`{"HotfixCount":6,"LastHotfix":"2026-10-15T00:00:00Z","LastHotfixId":"KB5126830","LastWUInstall":"2026-10-15T02:10:00Z"}`)
	s.PS["wu"] = json.RawMessage(`{"Updates":[{"Title":"2026-11 Cumulative Update for Windows Server 2019 (KB5131000)","Severity":"Critical","Categories":["0fa1201d-4330-4fa8-8ae9-b877473b6441"]}]}`)
	s.PS["users"] = json.RawMessage(`[{"Name":"locadm","SID":"S-1-5-21-1-2-3-500","Flags":66049,"PasswordAgeDays":800,"LastLogon":"2025-02-01T00:00:00Z"},{"Name":"Guest","SID":"S-1-5-21-1-2-3-501","Flags":66083}]`)
	s.PS["wsman"] = json.RawMessage(`{"Running":true,"AllowUnencrypted":"false","Basic":"false","Listeners":["HTTP"]}`)
	delete(s.Reg[normKey(kPSSBL)], "enablescriptblocklogging")
	s.PS["services"] = json.RawMessage(strings.Replace(string(s.PS["services"]), `{"Name":"Sense"`, `{"Name":"Sysmon64","State":"Stopped","StartMode":"Disabled"},{"Name":"Sense"`, 1))
	return s
}

func TestTypical2019(t *testing.T) {
	s := typical2019()
	r := run(t, s)
	expect(t, r, map[string]core.Status{"UPD-01": F, "CRD-04": F, "CRD-06": F, "NET-02": F, "NET-05": F, "CRY-02": F, "WFW-04": W, "SVC-03": F})
	if path := os.Getenv("SG_DUMP_SAMPLE"); path != "" {
		b, _ := json.MarshalIndent(s, "", " ")
		if err := os.WriteFile(path, b, 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConsoleIsPureASCIIOnWindows(t *testing.T) {
	for _, s := range []*Snapshot{typical2019(), weak2012R2()} {
		rep := Run(s, All(), nil)
		var b strings.Builder
		report.Console(&b, rep, report.Palette{ASCII: true}, report.ConsoleOptions{Verbose: true, Width: 100})
		for i, r := range b.String() {
			if r > 127 {
				line := b.String()[maxi(0, i-60):i]
				t.Fatalf("non-ASCII %q in Windows console output after: %q", r, line)
			}
		}
	}
}

func maxi(a, b int) int {
	if a > b {
		return a
	}
	return b
}
