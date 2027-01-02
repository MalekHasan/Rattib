package wincheck

import (
	"fmt"
	"strconv"
	"strings"

	"serverguard/internal/core"
)

// Advanced audit policy subcategory GUIDs (language independent).
const (
	gSecurityStateChange   = "0CCE9210-69AE-11D9-BED3-505054503030"
	gSecuritySystemExt     = "0CCE9211-69AE-11D9-BED3-505054503030"
	gSystemIntegrity       = "0CCE9212-69AE-11D9-BED3-505054503030"
	gIPsecDriver           = "0CCE9213-69AE-11D9-BED3-505054503030"
	gOtherSystemEvents     = "0CCE9214-69AE-11D9-BED3-505054503030"
	gLogon                 = "0CCE9215-69AE-11D9-BED3-505054503030"
	gLogoff                = "0CCE9216-69AE-11D9-BED3-505054503030"
	gAccountLockout        = "0CCE9217-69AE-11D9-BED3-505054503030"
	gSpecialLogon          = "0CCE921B-69AE-11D9-BED3-505054503030"
	gOtherLogonLogoff      = "0CCE921C-69AE-11D9-BED3-505054503030"
	gFileShare             = "0CCE9224-69AE-11D9-BED3-505054503030"
	gOtherObjectAccess     = "0CCE9227-69AE-11D9-BED3-505054503030"
	gSensitivePrivilegeUse = "0CCE9228-69AE-11D9-BED3-505054503030"
	gProcessCreation       = "0CCE922B-69AE-11D9-BED3-505054503030"
	gAuditPolicyChange     = "0CCE922F-69AE-11D9-BED3-505054503030"
	gAuthnPolicyChange     = "0CCE9230-69AE-11D9-BED3-505054503030"
	gAuthzPolicyChange     = "0CCE9231-69AE-11D9-BED3-505054503030"
	gMPSSVCRuleLevel       = "0CCE9232-69AE-11D9-BED3-505054503030"
	gOtherPolicyChange     = "0CCE9234-69AE-11D9-BED3-505054503030"
	gUserAccountMgmt       = "0CCE9235-69AE-11D9-BED3-505054503030"
	gComputerAccountMgmt   = "0CCE9236-69AE-11D9-BED3-505054503030"
	gSecurityGroupMgmt     = "0CCE9237-69AE-11D9-BED3-505054503030"
	gDistributionGroupMgmt = "0CCE9238-69AE-11D9-BED3-505054503030"
	gApplicationGroupMgmt  = "0CCE9239-69AE-11D9-BED3-505054503030"
	gOtherAccountMgmt      = "0CCE923A-69AE-11D9-BED3-505054503030"
	gDSAccess              = "0CCE923B-69AE-11D9-BED3-505054503030"
	gDSChanges             = "0CCE923C-69AE-11D9-BED3-505054503030"
	gCredentialValidation  = "0CCE923F-69AE-11D9-BED3-505054503030"
	gKerberosServiceTicket = "0CCE9240-69AE-11D9-BED3-505054503030"
	gKerberosAuthService   = "0CCE9242-69AE-11D9-BED3-505054503030"
	gDetailedFileShare     = "0CCE9244-69AE-11D9-BED3-505054503030"
	gRemovableStorage      = "0CCE9245-69AE-11D9-BED3-505054503030"
	gPlugAndPlay           = "0CCE9248-69AE-11D9-BED3-505054503030"
	gGroupMembership       = "0CCE9249-69AE-11D9-BED3-505054503030"
)

// subcategories introduced with Windows Server 2016
var auditNew2016 = map[string]bool{gPlugAndPlay: true, gGroupMembership: true}

const (
	aS  = 1 // success
	aF  = 2 // failure
	aSF = 3
)

type auditReq struct {
	guid, name string
	want       int
	dcOnly     bool
}

func auditText(v int) string {
	switch v {
	case 1:
		return "Success"
	case 2:
		return "Failure"
	case 3:
		return "Success and Failure"
	}
	return "No Auditing"
}

func auditCheck(id string, sev core.Severity, title, rationale string, reqs []auditReq, refs ...string) Check {
	return Check{ID: id, Category: "audit", Title: title, Severity: sev, Rationale: rationale, References: refs,
		Run: func(s *Snapshot) R {
			if len(s.Audit) == 0 {
				if !s.IsAdmin {
					return needAdmin("auditpol")
				}
				if e, ok := s.Errors["auditpol"]; ok {
					return skip("audit policy could not be read: " + firstLine(e))
				}
				return skip("audit policy not collected")
			}
			var bad, good []string
			var fix []string
			for _, r := range reqs {
				if r.dcOnly && !s.IsDC() {
					continue
				}
				v, ok := s.Audit[r.guid]
				if !ok && auditNew2016[r.guid] && !s.AtLeast(build2016) {
					continue
				}
				line := fmt.Sprintf("%s: %s (required: %s)", r.name, auditText(v), auditText(r.want))
				if v&r.want == r.want {
					good = append(good, fmt.Sprintf("%s: %s", r.name, auditText(v)))
				} else {
					bad = append(bad, line)
					sf := map[int]string{1: "/success:enable", 2: "/failure:enable", 3: "/success:enable /failure:enable"}[r.want]
					fix = append(fix, fmt.Sprintf("auditpol /set /subcategory:\"{%s}\" %s", r.guid, sf))
				}
			}
			if len(bad) > 0 {
				return fail(append(bad, good...)...).WithFix("# GPO: Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration\n" + strings.Join(fix, "\n"))
			}
			return pass(good...)
		}}
}

func logSize(s *Snapshot, name, polKey, svcKey string) (int64, string) {
	if ls, err := psList[EventLog](s, "eventlogs"); err == nil {
		for _, l := range ls {
			if strings.EqualFold(l.Name, name) {
				return l.MaxBytes / 1024, "effective"
			}
		}
	}
	if v, ok := s.RegNum(polKey, "MaxSize"); ok {
		return int64(v), "policy"
	}
	if v, ok := s.RegNum(svcKey, "MaxSize"); ok {
		return int64(v) / 1024, "registry"
	}
	return 0, ""
}

var siemAgents = []struct{ svc, name string }{
	{"SplunkForwarder", "Splunk Universal Forwarder"}, {"WazuhSvc", "Wazuh agent"}, {"OssecSvc", "OSSEC agent"},
	{"nxlog", "NXLog"}, {"winlogbeat", "Elastic Winlogbeat"}, {"Elastic Agent", "Elastic Agent"}, {"ElasticEndpoint", "Elastic Endpoint"},
	{"AzureMonitorAgent", "Azure Monitor Agent"}, {"HealthService", "Microsoft Monitoring Agent"}, {"AmazonCloudWatchAgent", "AWS CloudWatch agent"},
	{"WinCollect", "IBM QRadar WinCollect"}, {"fluent-bit", "Fluent Bit"}, {"AATPSensor", "Defender for Identity sensor"},
	{"Sense", "Defender for Endpoint (telemetry)"}, {"CSFalconService", "CrowdStrike Falcon (telemetry)"}, {"LogRhythmSystemMonitor", "LogRhythm agent"},
	{"ArcSight Connector", "ArcSight connector"}, {"datadogagent", "Datadog agent"}, {"google-cloud-ops-agent", "Google Ops Agent"},
}

func auditChecks() []Check {
	return []Check{
		{
			ID: "AUD-01", Category: "audit", Severity: sHigh,
			Title:      "Advanced audit policy subcategories override legacy categories",
			Rationale:  "Without this setting, legacy category-level audit settings can silently overwrite the detailed (advanced) audit policy.",
			References: []string{"CIS 2.3.2.1 Audit: Force audit policy subcategory settings"},
			Run: func(s *Snapshot) R {
				if v, ok := s.RegNum(kLsa, "SCENoApplyLegacyAuditPolicy"); ok && v == 0 {
					return fail("SCENoApplyLegacyAuditPolicy = 0").WithFix(secOptGPO + " > Audit: Force audit policy subcategory settings ... = Enabled\n" + regDword(kLsa, "SCENoApplyLegacyAuditPolicy", 1))
				}
				return pass(dw(s, kLsa, "SCENoApplyLegacyAuditPolicy") + " (enabled by default)")
			},
		},
		auditCheck("AUD-02", sHigh, "Logon and logoff events are audited",
			"Logon auditing is the primary source for detecting brute force, lateral movement and account misuse (event IDs 4624/4625/4672).",
			[]auditReq{{gLogon, "Logon", aSF, false}, {gLogoff, "Logoff", aS, false}, {gAccountLockout, "Account Lockout", aF, false},
				{gSpecialLogon, "Special Logon", aS, false}, {gOtherLogonLogoff, "Other Logon/Logoff Events", aSF, false}, {gGroupMembership, "Group Membership", aS, false}},
			"CIS 17.5.x"),
		auditCheck("AUD-03", sHigh, "Account logon and account management events are audited",
			"Records credential validation, Kerberos activity and every user/group change (e.g. a user added to Administrators).",
			[]auditReq{{gCredentialValidation, "Credential Validation", aSF, false}, {gUserAccountMgmt, "User Account Management", aSF, false},
				{gSecurityGroupMgmt, "Security Group Management", aS, false}, {gOtherAccountMgmt, "Other Account Management Events", aS, false},
				{gApplicationGroupMgmt, "Application Group Management", aSF, false},
				{gKerberosAuthService, "Kerberos Authentication Service", aSF, true}, {gKerberosServiceTicket, "Kerberos Service Ticket Operations", aSF, true},
				{gComputerAccountMgmt, "Computer Account Management", aS, true}, {gDistributionGroupMgmt, "Distribution Group Management", aS, true}},
			"CIS 17.1.x / 17.2.x"),
		{
			ID: "AUD-04", Category: "audit", Severity: sHigh,
			Title:      "Process creation is audited including the command line",
			Rationale:  "Event 4688 with command lines is how SOCs detect malicious PowerShell, LOLBins and ransomware execution.",
			References: []string{"CIS 17.3.x / 18.9.3.1 Include command line in process creation events"},
			Run: func(s *Snapshot) R {
				r := auditCheck("", sHigh, "", "", []auditReq{{gProcessCreation, "Process Creation", aS, false}, {gPlugAndPlay, "Plug and Play Events", aS, false}}).Run(s)
				if r.Status == core.StatusSkip {
					return r
				}
				if v, _ := s.RegNum(kAuditPol, "ProcessCreationIncludeCmdLine_Enabled"); v != 1 {
					r.Status = core.StatusFail
					r.Details = append([]string{"command line is NOT included in process creation events"}, r.Details...)
					r.Remediation = strings.TrimSpace(r.Remediation + "\n# GPO: Administrative Templates > System > Audit Process Creation > Include command line in process creation events = Enabled\n" + regDword(kAuditPol, "ProcessCreationIncludeCmdLine_Enabled", 1))
				} else {
					r.Details = append(r.Details, "command line included in 4688 events")
				}
				return r
			},
		},
		auditCheck("AUD-05", sMed, "Policy changes and sensitive privilege use are audited",
			"Detects attackers disabling auditing, changing firewall or Kerberos policy, and abusing privileges.",
			[]auditReq{{gAuditPolicyChange, "Audit Policy Change", aS, false}, {gAuthnPolicyChange, "Authentication Policy Change", aS, false},
				{gAuthzPolicyChange, "Authorization Policy Change", aS, false}, {gMPSSVCRuleLevel, "MPSSVC Rule-Level Policy Change", aSF, false},
				{gOtherPolicyChange, "Other Policy Change Events", aF, false}, {gSensitivePrivilegeUse, "Sensitive Privilege Use", aSF, false}},
			"CIS 17.7.x / 17.8.1"),
		auditCheck("AUD-06", sMed, "System integrity and security state events are audited",
			"Records security subsystem changes, log clearing and integrity violations.",
			[]auditReq{{gSecurityStateChange, "Security State Change", aS, false}, {gSecuritySystemExt, "Security System Extension", aS, false},
				{gSystemIntegrity, "System Integrity", aSF, false}, {gIPsecDriver, "IPsec Driver", aSF, false}, {gOtherSystemEvents, "Other System Events", aSF, false}},
			"CIS 17.9.x"),
		auditCheck("AUD-07", sLow, "File share and removable storage access is audited",
			"Helps detect data theft over SMB and via USB drives.",
			[]auditReq{{gDetailedFileShare, "Detailed File Share", aF, false}, {gFileShare, "File Share", aSF, false},
				{gOtherObjectAccess, "Other Object Access Events", aSF, false}, {gRemovableStorage, "Removable Storage", aSF, false}},
			"CIS 17.6.x"),
		auditCheck("AUD-08", sMed, "Directory Service access and changes are audited (DC)",
			"Records changes to AD objects and failed access attempts on domain controllers.",
			[]auditReq{{gDSAccess, "Directory Service Access", aF, true}, {gDSChanges, "Directory Service Changes", aS, true}},
			"CIS 17.4.x"),
		{
			ID: "AUD-09", Category: "audit", Severity: sMed,
			Title:      "Event logs are large enough (Security >= 192 MB, System/Application >= 32 MB)",
			Rationale:  "Small logs overwrite evidence within hours on busy servers.",
			References: []string{"CIS 18.10.26.x Event Log Service: Specify the maximum log file size"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				for _, l := range []struct {
					name, pol, svc string
					min            int64
				}{{"Security", kEvtSecPol, kEvtSec, 196608}, {"System", kEvtSysPol, kEvtSys, 32768}, {"Application", kEvtAppPol, kEvtApp, 32768}} {
					kb, src := logSize(s, l.name, l.pol, l.svc)
					line := fmt.Sprintf("%s: %d MB (%s)", l.name, kb/1024, src)
					if src == "" {
						line = l.name + ": size unknown"
					}
					if kb >= l.min {
						good = append(good, line)
					} else {
						bad = append(bad, line+fmt.Sprintf(" - minimum %d MB", l.min/1024))
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix("# GPO: Administrative Templates > Windows Components > Event Log Service > <log> > Specify the maximum log file size (KB)\nwevtutil sl Security /ms:201326592\nwevtutil sl System /ms:33554432\nwevtutil sl Application /ms:33554432")
				}
				return pass(good...)
			},
		},
		{
			ID: "AUD-10", Category: "audit", Severity: sMed,
			Title:      "PowerShell script block logging is enabled",
			Rationale:  "PowerShell is the attacker's favourite tool on Windows; script block logging (event 4104) records de-obfuscated code.",
			References: []string{"CIS 18.10.87.1 Turn on PowerShell Script Block Logging"},
			Run: func(s *Snapshot) R {
				var d []string
				if c, err := s.Computer(); err == nil && c.PSVersion != "" {
					d = append(d, "PowerShell "+c.PSVersion)
					if maj, _ := strconv.Atoi(strings.Split(c.PSVersion, ".")[0]); maj > 0 && maj < 5 {
						return fail(append(d, "script block logging requires PowerShell 5.x (install WMF 5.1)")...).WithFix("# install Windows Management Framework 5.1 (2012 / 2012 R2), then enable script block logging")
					}
				}
				if v, _ := s.RegNum(kPSModLog, "EnableModuleLogging"); v == 1 {
					d = append(d, "module logging enabled")
				}
				if v, _ := s.RegNum(kPSTrans, "EnableTranscripting"); v == 1 {
					d = append(d, "transcription enabled")
				}
				if v, _ := s.RegNum(kPSSBL, "EnableScriptBlockLogging"); v == 1 {
					return pass(append([]string{"script block logging enabled"}, d...)...)
				}
				return fail(append([]string{"script block logging is not enabled"}, d...)...).WithFix("# GPO: Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging = Enabled\n" + regDword(kPSSBL, "EnableScriptBlockLogging", 1))
			},
		},
		{
			ID: "AUD-11", Category: "audit", Severity: sMed,
			Title:      "Event logs are forwarded to a central collector / SIEM",
			Rationale:  "Attackers clear local logs (event 1102). Enterprises forward events in near real-time (WEF, Splunk, Sentinel, QRadar, Elastic, Wazuh).",
			References: []string{"CIS Controls v8 8.9", "PCI-DSS 10.3.3", "NIST 800-53 AU-4(1)"},
			Run: func(s *Snapshot) R {
				var d []string
				for _, v := range s.RegValues(kWEF) {
					if v.S != "" {
						d = append(d, "Windows Event Forwarding subscription manager: "+v.S)
					}
				}
				for _, a := range siemAgents {
					if _, ok := s.ServiceRunning(a.svc); ok {
						d = append(d, a.name+" running")
					}
				}
				if len(d) > 0 {
					return pass(truncate(d, 8)...)
				}
				return fail("no event forwarding (WEF) or SIEM/log agent detected").WithFix("# GPO: Administrative Templates > Windows Components > Event Forwarding > Configure target Subscription Manager\n#   Server=http://<wec-server>:5985/wsman/SubscriptionManager/WEC,Refresh=60\n# or deploy your SIEM agent (Splunk UF, Azure Monitor Agent, Elastic Agent, Wazuh, ...)")
			},
		},
		{
			ID: "AUD-12", Category: "audit", Severity: sLow,
			Title:      "Sysmon is installed and running",
			Rationale:  "Sysmon adds high-value telemetry (process hashes, network connections, image loads) used by most SOCs and threat-hunting rules.",
			References: []string{"Microsoft Sysinternals Sysmon", "MITRE ATT&CK data sources"},
			Run: func(s *Snapshot) R {
				if sv, ok := s.ServiceRunning("Sysmon64", "Sysmon"); ok {
					return pass(sv.Name + " is running")
				}
				return warn("Sysmon is not running").WithFix("# download Sysmon from Sysinternals and install with a maintained config (e.g. SwiftOnSecurity / Olaf Hartong):\nsysmon64.exe -accepteula -i sysmonconfig.xml")
			},
		},
	}
}
