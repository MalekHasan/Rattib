package wincheck

import (
	"fmt"
	"strings"

	"serverguard/internal/core"
)

const uraGPO = "# GPO: Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > User Rights Assignment"

const (
	sidAdmins = "S-1-5-32-544"
	sidBackup = "S-1-5-32-551"
	sidSrvOps = "S-1-5-32-549"
	sidRDU    = "S-1-5-32-555"
	sidGuests = "S-1-5-32-546"
	sidLocal  = "S-1-5-113"
	sidLocAdm = "S-1-5-114"
)

func hasSID(list []string, sid string) bool {
	for _, p := range list {
		if strings.EqualFold(principal(p), sid) {
			return true
		}
	}
	return false
}

// outside returns principals not in the allowed list (service SIDs optional).
func outside(list []string, allowServiceSIDs bool, allowed ...string) []string {
	var out []string
	for _, p := range list {
		sid := principal(p)
		ok := false
		for _, a := range allowed {
			if strings.EqualFold(sid, a) {
				ok = true
			}
		}
		if allowServiceSIDs && strings.HasPrefix(strings.ToUpper(sid), "S-1-5-80-") {
			ok = true
		}
		if !ok {
			out = append(out, describePrincipal(p))
		}
	}
	return out
}

func rightCheck(id string, sev core.Severity, title, rationale, priv string, eval func(s *Snapshot, holders []string) R, refs ...string) Check {
	return Check{ID: id, Category: "rights", Title: title, Severity: sev, Rationale: rationale, References: refs,
		Run: func(s *Snapshot) R {
			if r, bad := secpolOrSkip(s); bad {
				return r
			}
			return eval(s, s.Rights(priv))
		}}
}

func rightsChecks() []Check {
	return []Check{
		rightCheck("URA-01", sHigh, "'Act as part of the operating system' is assigned to no one",
			"SeTcbPrivilege lets a process impersonate any user without credentials - full SYSTEM-level control.",
			"SeTcbPrivilege", func(s *Snapshot, h []string) R {
				if len(h) > 0 {
					return fail("SeTcbPrivilege held by: " + describeAll(h)).WithFix(uraGPO + " > Act as part of the operating system = (no one)")
				}
				return pass("SeTcbPrivilege: no one")
			}, "CIS 2.2.3"),
		rightCheck("URA-02", sHigh, "'Debug programs' is limited to Administrators",
			"SeDebugPrivilege allows reading LSASS memory (credential dumping with Mimikatz).",
			"SeDebugPrivilege", func(s *Snapshot, h []string) R {
				if o := outside(h, false, sidAdmins); len(o) > 0 {
					return fail("SeDebugPrivilege also held by: " + strings.Join(o, ", ")).WithFix(uraGPO + " > Debug programs = Administrators")
				}
				return pass("SeDebugPrivilege: " + describeAll(h))
			}, "CIS 2.2.21"),
		rightCheck("URA-03", sMed, "'Access this computer from the network' excludes Everyone, Guests and Anonymous",
			"Network logon is how SMB, RPC and WinRM authenticate; it should be limited to Administrators and Authenticated Users.",
			"SeNetworkLogonRight", func(s *Snapshot, h []string) R {
				var bad, soft []string
				for _, p := range h {
					switch strings.ToUpper(principal(p)) {
					case "S-1-1-0", "S-1-5-7", sidGuests:
						bad = append(bad, describePrincipal(p))
					case "S-1-5-32-545":
						soft = append(soft, describePrincipal(p))
					}
				}
				d := "SeNetworkLogonRight: " + describeAll(h)
				fix := uraGPO + " > Access this computer from the network = Administrators, Authenticated Users (DC: + ENTERPRISE DOMAIN CONTROLLERS)"
				if len(bad) > 0 {
					return fail(d).WithFix(fix)
				}
				if len(soft) > 0 {
					return warn(d, "CIS recommends Administrators, Authenticated Users only").WithFix(fix)
				}
				return pass(d)
			}, "CIS 2.2.2/2.2.3"),
		rightCheck("URA-04", sMed, "'Allow log on through Remote Desktop Services' is limited to admins (and Remote Desktop Users)",
			"RDP logon rights for broad groups expose the server to every user's compromised credentials.",
			"SeRemoteInteractiveLogonRight", func(s *Snapshot, h []string) R {
				allowed := []string{sidAdmins, sidRDU}
				if s.IsDC() {
					allowed = []string{sidAdmins}
				}
				var broad []string
				for _, p := range h {
					if broadPrincipal(p) {
						broad = append(broad, describePrincipal(p))
					}
				}
				d := "SeRemoteInteractiveLogonRight: " + describeAll(h)
				fix := uraGPO + " > Allow log on through Remote Desktop Services = Administrators (member servers: + Remote Desktop Users)"
				if len(broad) > 0 {
					return fail(d).WithFix(fix)
				}
				if o := outside(h, false, allowed...); len(o) > 0 {
					return warn(d, "review: "+strings.Join(o, ", ")).WithFix(fix)
				}
				return pass(d)
			}, "CIS 2.2.8/2.2.9"),
		rightCheck("URA-05", sMed, "Guests (and local admin accounts) are denied network logon",
			"Denying network logon to local administrator accounts blocks pass-the-hash lateral movement between servers that share a local admin password.",
			"SeDenyNetworkLogonRight", func(s *Snapshot, h []string) R {
				var miss []string
				if !hasSID(h, sidGuests) {
					miss = append(miss, "Guests")
				}
				joined, _ := s.DomainJoined()
				if joined && !s.IsDC() && !hasSID(h, sidLocAdm) && !hasSID(h, sidLocal) {
					miss = append(miss, "Local account and member of Administrators group (S-1-5-114)")
				}
				d := "SeDenyNetworkLogonRight: " + describeAll(h)
				if len(miss) > 0 {
					return fail(d, "missing: "+strings.Join(miss, ", ")).WithFix(uraGPO + " > Deny access to this computer from the network = Guests, Local account and member of Administrators group")
				}
				return pass(d)
			}, "CIS 2.2.21/2.2.22"),
		rightCheck("URA-06", sMed, "Guests (and local accounts) are denied Remote Desktop logon",
			"On domain-joined servers admins should RDP with domain accounts; local accounts are a lateral-movement path.",
			"SeDenyRemoteInteractiveLogonRight", func(s *Snapshot, h []string) R {
				var miss []string
				if !hasSID(h, sidGuests) {
					miss = append(miss, "Guests")
				}
				joined, _ := s.DomainJoined()
				if joined && !s.IsDC() && !hasSID(h, sidLocal) {
					miss = append(miss, "Local account (S-1-5-113)")
				}
				d := "SeDenyRemoteInteractiveLogonRight: " + describeAll(h)
				if len(miss) > 0 {
					return fail(d, "missing: "+strings.Join(miss, ", ")).WithFix(uraGPO + " > Deny log on through Remote Desktop Services = Guests, Local account\n# only add 'Local account' once admins can log on with domain accounts")
				}
				return pass(d)
			}, "CIS 2.2.25/2.2.26"),
		{
			ID: "URA-07", Category: "rights", Severity: sHigh,
			Title:      "Sensitive privileges (create token, load driver, take ownership, backup/restore...) are restricted",
			Rationale:  "Each of these privileges is a known path to SYSTEM (e.g. SeLoadDriver -> vulnerable kernel driver, SeBackup -> read SAM/NTDS.dit).",
			References: []string{"CIS 2.2.x", "Microsoft Security Baseline"},
			Run: func(s *Snapshot) R {
				if r, bad := secpolOrSkip(s); bad {
					return r
				}
				dc := s.IsDC()
				type rule struct {
					priv, label string
					allowed     []string
					svc         bool
				}
				rules := []rule{
					{"SeCreateTokenPrivilege", "Create a token object", nil, false},
					{"SeTrustedCredManAccessPrivilege", "Access Credential Manager as a trusted caller", nil, false},
					{"SeCreatePermanentPrivilege", "Create permanent shared objects", nil, false},
					{"SeLockMemoryPrivilege", "Lock pages in memory", nil, true},
					{"SeLoadDriverPrivilege", "Load and unload device drivers", []string{sidAdmins}, false},
					{"SeTakeOwnershipPrivilege", "Take ownership of files or other objects", []string{sidAdmins}, false},
					{"SeSecurityPrivilege", "Manage auditing and security log", []string{sidAdmins}, false},
					{"SeSystemEnvironmentPrivilege", "Modify firmware environment values", []string{sidAdmins}, false},
					{"SeManageVolumePrivilege", "Perform volume maintenance tasks", []string{sidAdmins}, true},
					{"SeBackupPrivilege", "Back up files and directories", []string{sidAdmins, sidBackup, sidSrvOps}, false},
					{"SeRestorePrivilege", "Restore files and directories", []string{sidAdmins, sidBackup, sidSrvOps}, false},
				}
				if !dc {
					rules = append(rules, rule{"SeEnableDelegationPrivilege", "Enable accounts to be trusted for delegation", nil, false})
				}
				var bad, broad []string
				for _, r := range rules {
					h := s.Rights(r.priv)
					o := outside(h, r.svc, r.allowed...)
					if len(o) == 0 {
						continue
					}
					line := fmt.Sprintf("%s (%s): %s", r.label, r.priv, strings.Join(o, ", "))
					bad = append(bad, line)
					for _, p := range h {
						if broadPrincipal(p) {
							broad = append(broad, line)
							break
						}
					}
				}
				fix := uraGPO + "\n# remove unexpected principals from the rights listed above (service SIDs NT SERVICE\\* are allowed for SQL Server)"
				switch {
				case len(broad) > 0 || hasAny(bad, "SeCreateTokenPrivilege", "SeTrustedCredManAccessPrivilege"):
					return fail(bad...).WithFix(fix)
				case len(bad) > 0:
					return warn(append(bad, "verify each principal is required (backup software, SQL Server, etc.)")...).WithFix(fix)
				}
				return pass("all sensitive privileges are limited to Administrators / built-in operators")
			},
		},
	}
}

func hasAny(lines []string, subs ...string) bool {
	for _, l := range lines {
		for _, s := range subs {
			if strings.Contains(l, s) {
				return true
			}
		}
	}
	return false
}

// ------------------------------------------------------------ credentials

const secOptGPO = "# GPO: Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > Security Options"

func credentialChecks() []Check {
	return []Check{
		{
			ID: "CRD-01", Category: "credentials", Severity: sHigh,
			Title:      "LAN Manager authentication level: send NTLMv2 only, refuse LM & NTLM (level 5)",
			Rationale:  "LM and NTLMv1 responses can be cracked or relayed trivially. Level 5 forces NTLMv2.",
			References: []string{"CIS 2.3.11.7 Network security: LAN Manager authentication level"},
			Run: func(s *Snapshot) R {
				v, ok := s.RegNum(kLsa, "LmCompatibilityLevel")
				if !ok {
					v = 3
				}
				d := fmt.Sprintf("LmCompatibilityLevel = %d%s", v, map[bool]string{true: "", false: " (OS default)"}[ok])
				fix := secOptGPO + " > Network security: LAN Manager authentication level = Send NTLMv2 response only. Refuse LM & NTLM\n" + regDword(kLsa, "LmCompatibilityLevel", 5) + "\n# test first: very old clients/NAS devices that only speak NTLMv1 will fail"
				switch {
				case v == 5:
					return pass(d)
				case v >= 3:
					return warn(d, "NTLMv2 is sent but LM/NTLMv1 are still accepted").WithFix(fix)
				}
				return fail(d).WithFix(fix)
			},
		},
		{
			ID: "CRD-02", Category: "credentials", Severity: sHigh,
			Title:      "LM hashes are not stored",
			Rationale:  "LM hashes are split into 7-character DES halves and crack in seconds.",
			References: []string{"CIS 2.3.11.6 Network security: Do not store LAN Manager hash value"},
			Run: func(s *Snapshot) R {
				if v, ok := s.RegNum(kLsa, "NoLMHash"); ok && v == 0 {
					return fail("NoLMHash = 0").WithFix(regDword(kLsa, "NoLMHash", 1) + "\n# then have users change passwords so old LM hashes are discarded")
				}
				return pass(dw(s, kLsa, "NoLMHash") + " (enabled by default)")
			},
		},
		{
			ID: "CRD-03", Category: "credentials", Severity: sHigh,
			Title:      "WDigest does not keep clear-text passwords in memory",
			Rationale:  "With UseLogonCredential=1, LSASS keeps every logged-on user's password in clear text (Mimikatz 'sekurlsa::wdigest').",
			References: []string{"Microsoft KB2871997", "CIS 18.4.x WDigest Authentication = Disabled"},
			Run: func(s *Snapshot) R {
				v, ok := s.RegNum(kWDigest, "UseLogonCredential")
				fix := regDword(kWDigest, "UseLogonCredential", 0)
				switch {
				case ok && v == 1:
					return fail("UseLogonCredential = 1 (clear-text passwords cached)").WithFix(fix)
				case ok:
					return pass("UseLogonCredential = 0")
				case s.AtLeast(build2012R2):
					return pass("UseLogonCredential not set (disabled by default on 2012 R2 and later)")
				}
				return fail("UseLogonCredential not set: Windows Server 2012 caches clear-text passwords by default").WithFix(fix)
			},
		},
		{
			ID: "CRD-04", Category: "credentials", Severity: sHigh,
			Title:      "LSA protection (RunAsPPL) is enabled",
			Rationale:  "Running LSASS as a protected process blocks most credential-dumping tools from reading its memory.",
			References: []string{"Microsoft Security Baseline", "CIS 18.4.x LSA Protection"},
			Run: func(s *Snapshot) R {
				if !s.AtLeast(build2012R2) {
					return skip("LSA protection requires Windows Server 2012 R2 or later")
				}
				v, ok := s.RegNum(kLsa, "RunAsPPL")
				if ok && (v == 1 || v == 2) {
					return pass(fmt.Sprintf("RunAsPPL = %d", v))
				}
				return fail(dw(s, kLsa, "RunAsPPL")).WithFix(regDword(kLsa, "RunAsPPL", 1) + "\n# reboot required; test first: unsigned LSA plug-ins (some smart-card / password filters) will stop loading")
			},
		},
		{
			ID: "CRD-05", Category: "credentials", Severity: sMed,
			Title:      "Credential Guard (virtualization-based security) is running",
			Rationale:  "Credential Guard isolates NTLM hashes and Kerberos tickets in a VBS enclave, defeating pass-the-hash and pass-the-ticket.",
			References: []string{"Microsoft Security Baseline", "CIS 18.9.5.x Device Guard (L1 member server)"},
			Run: func(s *Snapshot) R {
				if !s.AtLeast(build2016) {
					return skip("Credential Guard requires Windows Server 2016 or later")
				}
				if s.IsDC() {
					return skip("Credential Guard is not supported/recommended on domain controllers")
				}
				dg, err := psDecode[DeviceGuard](s, "deviceguard")
				if err != nil {
					return psErr(err)
				}
				cg, hvci := false, false
				for _, r := range dg.Running {
					cg = cg || r == 1
					hvci = hvci || r == 2
				}
				d := []string{fmt.Sprintf("VBS status %d (2 = running), Credential Guard running: %v, HVCI running: %v", dg.VBS, cg, hvci)}
				if cg {
					return pass(d...)
				}
				return warn(d...).WithFix("# GPO: Computer Configuration > Administrative Templates > System > Device Guard > Turn On Virtualization Based Security\n#   Credential Guard Configuration = Enabled with UEFI lock\n# requires UEFI, Secure Boot and (for VMs) nested virtualization / vTPM support")
			},
		},
		{
			ID: "CRD-06", Category: "credentials", Severity: sHigh,
			Title:      "LAPS manages the local Administrator password",
			Rationale:  "Identical local admin passwords on all servers let one compromised server unlock all of them (pass-the-hash). LAPS rotates a unique password per machine.",
			References: []string{"CIS 18.3.x / 18.9.25.x LAPS", "Microsoft Security Baseline"},
			Run: func(s *Snapshot) R {
				if s.IsDC() {
					return skip("domain controller: use Windows LAPS DSRM password backup instead")
				}
				joined, known := s.DomainJoined()
				var d []string
				if v, _ := s.RegNum(kLAPSLegacy, "AdmPwdEnabled"); v == 1 {
					d = append(d, "legacy Microsoft LAPS enabled (AdmPwdEnabled = 1)")
				}
				for _, k := range []string{kLAPSGPO, kLAPSCSP} {
					if v, ok := s.RegNum(k, "BackupDirectory"); ok && (v == 1 || v == 2) {
						d = append(d, fmt.Sprintf("Windows LAPS BackupDirectory = %d (%s)", v, map[uint64]string{1: "Entra ID", 2: "Active Directory"}[v]))
					}
				}
				if len(d) > 0 {
					return pass(d...)
				}
				if known && !joined {
					return warn("not domain-joined: LAPS is unavailable — make sure the local Administrator password is unique and vaulted (PAM)").
						WithFix("# store a unique, rotated local admin password in your PAM / password vault")
				}
				return fail("LAPS is not configured").WithFix("# Windows LAPS is built in since the April 2023 updates (2019/2022) and in 2025:\n# GPO: Computer Configuration > Administrative Templates > System > LAPS > Configure password backup directory = Active Directory\n# and run once in AD: Update-LapsADSchema; Set-LapsADComputerSelfPermission -Identity '<OU>'\n# 2012 R2/2016: deploy legacy Microsoft LAPS (AdmPwd) or migrate to Windows LAPS")
			},
		},
		{
			ID: "CRD-07", Category: "credentials", Severity: sLow,
			Title:      "Cached domain logons are limited to 4 or fewer",
			Rationale:  "Cached credentials (DCC2 hashes) can be extracted and cracked offline.",
			References: []string{"CIS 2.3.7.x Interactive logon: Number of previous logons to cache (L2)"},
			Run: func(s *Snapshot) R {
				if joined, _ := s.DomainJoined(); !joined || s.IsDC() {
					return skip("not a domain member server")
				}
				v, ok := s.RegNum(kWinlogon, "CachedLogonsCount")
				if !ok {
					v = 10
				}
				d := fmt.Sprintf("CachedLogonsCount = %d", v)
				if v <= 4 {
					return pass(d)
				}
				return fail(d).WithFix(secOptGPO + " > Interactive logon: Number of previous logons to cache = 4\nreg add \"" + kWinlogon + "\" /v CachedLogonsCount /t REG_SZ /d 4 /f")
			},
		},
		{
			ID: "CRD-08", Category: "credentials", Severity: sHigh,
			Title:      "User Account Control (UAC) is enabled",
			Rationale:  "Without UAC every process started by an administrator runs with full admin rights, and remote token filtering is off.",
			References: []string{"CIS 2.3.17.x User Account Control: Run all administrators in Admin Approval Mode"},
			Run: func(s *Snapshot) R {
				if v, ok := s.RegNum(kSystemPol, "EnableLUA"); ok && v == 0 {
					return fail("EnableLUA = 0 (UAC disabled)").WithFix(secOptGPO + " > User Account Control: Run all administrators in Admin Approval Mode = Enabled\n" + regDword(kSystemPol, "EnableLUA", 1) + "\n# reboot required")
				}
				return pass(dw(s, kSystemPol, "EnableLUA") + " (UAC on)")
			},
		},
		{
			ID: "CRD-09", Category: "credentials", Severity: sHigh,
			Title:      "Remote UAC restrictions apply to local accounts (pass-the-hash mitigation)",
			Rationale:  "LocalAccountTokenFilterPolicy=1 gives local admin accounts full rights over the network, enabling pass-the-hash with shared local passwords.",
			References: []string{"CIS 18.4.1 Apply UAC restrictions to local accounts on network logons"},
			Run: func(s *Snapshot) R {
				if s.IsDC() {
					return skip("domain controller: no local accounts")
				}
				if v, ok := s.RegNum(kSystemPol, "LocalAccountTokenFilterPolicy"); ok && v == 1 {
					return fail("LocalAccountTokenFilterPolicy = 1").WithFix(regDword(kSystemPol, "LocalAccountTokenFilterPolicy", 0) + "\n# GPO (MS Security Guide ADMX): Apply UAC restrictions to local accounts on network logons = Enabled")
				}
				return pass(dw(s, kSystemPol, "LocalAccountTokenFilterPolicy") + " (restricted)")
			},
		},
		{
			ID: "CRD-10", Category: "credentials", Severity: sLow,
			Title:      "UAC prompts admins on the secure desktop and covers the built-in Administrator",
			Rationale:  "Silent elevation (ConsentPromptBehaviorAdmin=0/5) and an unfiltered built-in Administrator let malware elevate without the admin noticing.",
			References: []string{"CIS 2.3.17.1/2.3.17.2"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				if v, ok := s.RegNum(kSystemPol, "FilterAdministratorToken"); ok && v == 1 {
					good = append(good, "FilterAdministratorToken = 1")
				} else {
					bad = append(bad, dw(s, kSystemPol, "FilterAdministratorToken")+" (built-in Administrator not in Admin Approval Mode)")
				}
				v, ok := s.RegNum(kSystemPol, "ConsentPromptBehaviorAdmin")
				if !ok {
					v = 5
				}
				if v == 1 || v == 2 {
					good = append(good, fmt.Sprintf("ConsentPromptBehaviorAdmin = %d", v))
				} else {
					bad = append(bad, fmt.Sprintf("ConsentPromptBehaviorAdmin = %d (expected 2: consent on secure desktop)", v))
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(regDword(kSystemPol, "FilterAdministratorToken", 1) + "\n" + regDword(kSystemPol, "ConsentPromptBehaviorAdmin", 2))
				}
				return pass(good...)
			},
		},
		{
			ID: "CRD-11", Category: "credentials", Severity: sCrit,
			Title:      "No automatic logon with a stored password",
			Rationale:  "AutoAdminLogon stores the password in the registry (DefaultPassword) in clear text, readable by any administrator or backup.",
			References: []string{"CIS 18.5.1 MSS: AutoAdminLogon = Disabled"},
			Run: func(s *Snapshot) R {
				var bad []string
				if v, _ := s.RegStr(kWinlogon, "AutoAdminLogon"); strings.TrimSpace(v) == "1" {
					u, _ := s.RegStr(kWinlogon, "DefaultUserName")
					bad = append(bad, "AutoAdminLogon = 1 (user "+u+")")
				}
				if v, ok := s.RegGet(kWinlogon, "DefaultPassword"); ok && v.S != "" && v.S != "<redacted:0>" {
					bad = append(bad, "DefaultPassword is stored in clear text in the registry (value redacted)")
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix(fmt.Sprintf("reg add \"%s\" /v AutoAdminLogon /t REG_SZ /d 0 /f\nreg delete \"%s\" /v DefaultPassword /f\n# then change that account's password - assume it is compromised", kWinlogon, kWinlogon))
				}
				return pass("automatic logon is not configured")
			},
		},
		{
			ID: "CRD-12", Category: "credentials", Severity: sMed,
			Title:      "NTLM SSP requires NTLMv2 session security and 128-bit encryption",
			Rationale:  "Protects NTLM-based sessions against downgrade and weak session keys.",
			References: []string{"CIS 2.3.11.9/2.3.11.10 Minimum session security for NTLM SSP"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				for _, n := range []string{"NTLMMinClientSec", "NTLMMinServerSec"} {
					v, _ := s.RegNum(kMSV10, n)
					if v&0x20080000 == 0x20080000 {
						good = append(good, fmt.Sprintf("%s = 0x%x", n, v))
					} else {
						bad = append(bad, fmt.Sprintf("%s = 0x%x (expected 0x20080000)", n, v))
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(regDword(kMSV10, "NTLMMinClientSec", 537395200) + "\n" + regDword(kMSV10, "NTLMMinServerSec", 537395200))
				}
				return pass(good...)
			},
		},
		{
			ID: "CRD-13", Category: "credentials", Severity: sMed,
			Title:      "Kerberos uses AES only (no DES / RC4)",
			Rationale:  "RC4-encrypted Kerberos tickets enable fast offline cracking (Kerberoasting); DES is broken.",
			References: []string{"CIS 2.3.11.4 Configure encryption types allowed for Kerberos"},
			Run: func(s *Snapshot) R {
				if joined, _ := s.DomainJoined(); !joined {
					return skip("not domain-joined")
				}
				v, ok := s.RegNum(kKerberosPol, "SupportedEncryptionTypes")
				fix := secOptGPO + " > Network security: Configure encryption types allowed for Kerberos = AES128, AES256, Future\n" + regDword(kKerberosPol, "SupportedEncryptionTypes", 2147483640) + "\n# check first that no service account still needs RC4 (msDS-SupportedEncryptionTypes)"
				if !ok {
					return warn("SupportedEncryptionTypes not configured (RC4 still allowed by default)").WithFix(fix)
				}
				d := fmt.Sprintf("SupportedEncryptionTypes = 0x%x", v)
				if v&0x7 != 0 {
					var w []string
					if v&0x3 != 0 {
						w = append(w, "DES")
					}
					if v&0x4 != 0 {
						w = append(w, "RC4")
					}
					return fail(d, "weak types enabled: "+strings.Join(w, ", ")).WithFix(fix)
				}
				if v&0x18 == 0 {
					return fail(d, "AES not enabled").WithFix(fix)
				}
				return pass(d)
			},
		},
		{
			ID: "CRD-14", Category: "credentials", Severity: sLow,
			Title:      "Network credentials are not stored in Credential Manager",
			Rationale:  "Saved domain credentials can be extracted by an attacker with admin access.",
			References: []string{"CIS 2.3.10.4 Network access: Do not allow storage of passwords and credentials for network authentication"},
			Run: func(s *Snapshot) R {
				if v, _ := s.RegNum(kLsa, "DisableDomainCreds"); v == 1 {
					return pass("DisableDomainCreds = 1")
				}
				return fail(dw(s, kLsa, "DisableDomainCreds")).WithFix(regDword(kLsa, "DisableDomainCreds", 1))
			},
		},
	}
}
