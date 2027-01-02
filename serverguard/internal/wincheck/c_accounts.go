package wincheck

import (
	"fmt"
	"strings"

	"serverguard/internal/core"
)

const secpolGPO = "# GPO: Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies"
const localNote = "applies to local accounts on member servers; domain accounts follow the domain (or fine-grained) password policy"

// secpolFix builds a secedit-based remediation for [System Access] settings.
func secpolFix(settings ...string) string {
	var b strings.Builder
	b.WriteString(secpolGPO + "\n# or locally (stand-alone servers):\n")
	b.WriteString("$inf = \"$env:TEMP\\sg-fix.inf\"\n")
	b.WriteString("Set-Content $inf \"[Unicode]`r`nUnicode=yes`r`n[System Access]`r`n" + strings.Join(settings, "`r`n") + "`r`n[Version]`r`nsignature=`\"`$CHICAGO`$`\"`r`nRevision=1\" -Encoding Unicode\n")
	b.WriteString("secedit /configure /db \"$env:TEMP\\sg-fix.sdb\" /cfg $inf /areas SECURITYPOLICY")
	return b.String()
}

func accountChecks() []Check {
	return []Check{
		policyNum("ACC-01", sHigh, "Minimum password length is 14 or more characters",
			"Short passwords are cracked or guessed quickly; CIS and Microsoft baselines require at least 14 characters ("+localNote+").",
			"MinimumPasswordLength", func(n int64) bool { return n >= 14 }, "MinimumPasswordLength = 14", "CIS 1.1.4"),
		policyNum("ACC-02", sHigh, "Password complexity requirements are enabled",
			"Complexity rules block trivial passwords such as 'Password1'.",
			"PasswordComplexity", func(n int64) bool { return n == 1 }, "PasswordComplexity = 1", "CIS 1.1.5"),
		policyNum("ACC-03", sMed, "Password history remembers 24 passwords",
			"Prevents users from cycling back to a previously compromised password.",
			"PasswordHistorySize", func(n int64) bool { return n >= 24 }, "PasswordHistorySize = 24", "CIS 1.1.1"),
		policyNum("ACC-04", sMed, "Maximum password age is 365 days or less (not 'never')",
			"Limits how long a leaked password remains usable.",
			"MaximumPasswordAge", func(n int64) bool { return n > 0 && n <= 365 }, "MaximumPasswordAge = 365", "CIS 1.1.2"),
		policyNum("ACC-05", sLow, "Minimum password age is at least 1 day",
			"Stops users from changing their password repeatedly to defeat password history.",
			"MinimumPasswordAge", func(n int64) bool { return n >= 1 }, "MinimumPasswordAge = 1", "CIS 1.1.3"),
		policyNum("ACC-06", sHigh, "Passwords are not stored using reversible encryption",
			"Reversible encryption is equivalent to storing passwords in clear text.",
			"ClearTextPassword", func(n int64) bool { return n == 0 }, "ClearTextPassword = 0", "CIS 1.1.7"),
		policyNum("ACC-07", sHigh, "Account lockout threshold is 1-5 failed attempts",
			"Without lockout, attackers can guess passwords of local accounts indefinitely.",
			"LockoutBadCount", func(n int64) bool { return n >= 1 && n <= 5 }, "LockoutBadCount = 5", "CIS 1.2.2"),
		{
			ID: "ACC-08", Category: "accounts", Severity: sMed,
			Title:      "Account lockout duration and counter reset are 15 minutes or more",
			Rationale:  "Short lockout windows let password-spraying tools resume quickly.",
			References: []string{"CIS 1.2.1/1.2.4"},
			Run: func(s *Snapshot) R {
				if r, bad := secpolOrSkip(s); bad {
					return r
				}
				th, _ := s.PolicyNum("System Access", "LockoutBadCount")
				if th == 0 {
					return fail("account lockout is disabled (see ACC-07)").WithFix(secpolFix("LockoutBadCount = 5", "LockoutDuration = 15", "ResetLockoutCount = 15"))
				}
				du, hasD := s.PolicyNum("System Access", "LockoutDuration")
				rc, hasR := s.PolicyNum("System Access", "ResetLockoutCount")
				d := fmt.Sprintf("LockoutDuration = %d min, ResetLockoutCount = %d min", du, rc)
				if hasD && hasR && (du >= 15 || du == -1) && rc >= 15 {
					return pass(d)
				}
				return fail(d).WithFix(secpolFix("LockoutDuration = 15", "ResetLockoutCount = 15"))
			},
		},
		{
			ID: "ACC-09", Category: "accounts", Severity: sHigh,
			Title:      "The built-in Guest account is disabled",
			Rationale:  "The Guest account allows unauthenticated access to the server.",
			References: []string{"CIS 2.3.1.x Accounts: Guest account status = Disabled"},
			Run: func(s *Snapshot) R {
				if v, ok := s.PolicyNum("System Access", "EnableGuestAccount"); ok {
					if v == 0 {
						return pass("EnableGuestAccount = 0")
					}
					return fail("Guest account is ENABLED").WithFix("# GPO: Security Options > Accounts: Guest account status = Disabled\nnet user Guest /active:no   # use the localized name if renamed")
				}
				if users, err := psList[LocalUser](s, "users"); err == nil {
					for _, u := range users {
						if u.IsBuiltinGuest() {
							if u.Disabled() {
								return pass("Guest account (" + u.Name + ") is disabled")
							}
							return fail("Guest account (" + u.Name + ") is ENABLED").WithFix("net user \"" + u.Name + "\" /active:no")
						}
					}
				}
				if r, bad := secpolOrSkip(s); bad {
					return r
				}
				return skip("Guest account status not found")
			},
		},
		{
			ID: "ACC-10", Category: "accounts", Severity: sLow,
			Title:      "The built-in Administrator account is renamed",
			Rationale:  "Attackers target the well-known 'Administrator' name first; renaming removes half of the credential pair.",
			References: []string{"CIS 2.3.1.x Accounts: Rename administrator account"},
			Run: func(s *Snapshot) R {
				name, ok := s.Policy("System Access", "NewAdministratorName")
				name = strings.Trim(strings.TrimSpace(name), `"`)
				if !ok || name == "" {
					if users, err := psList[LocalUser](s, "users"); err == nil {
						for _, u := range users {
							if u.IsBuiltinAdmin() {
								name, ok = u.Name, true
							}
						}
					}
				}
				if !ok {
					if r, bad := secpolOrSkip(s); bad {
						return r
					}
					return skip("built-in Administrator name not found")
				}
				for _, def := range []string{"Administrator", "Administrateur", "Administrador", "Administratör", "Administratore", "Администратор", "Rendszergazda", "Järjestelmänvalvoja", "Administratorius"} {
					if strings.EqualFold(name, def) {
						return fail("built-in Administrator (RID 500) is still named '" + name + "'").
							WithFix("# GPO: Security Options > Accounts: Rename administrator account\nRename-LocalUser -Name '" + name + "' -NewName '<new-name>'   # 2016+; 2012: wmic useraccount where name='" + name + "' rename <new-name>")
					}
				}
				return pass("built-in Administrator is renamed to '" + name + "'")
			},
		},
		{
			ID: "ACC-11", Category: "accounts", Severity: sHigh,
			Title:      "No enabled local account can have an empty password",
			Rationale:  "Accounts flagged 'password not required' (PASSWD_NOTREQD) may have a blank password and can be logged into without credentials.",
			References: []string{"CIS Controls v8 5.2", "STIG"},
			Run: func(s *Snapshot) R {
				if s.IsDC() {
					return skip("domain controller: there are no local accounts")
				}
				users, err := psList[LocalUser](s, "users")
				if err != nil {
					return psErr(err)
				}
				var bad []string
				for _, u := range users {
					if !u.Disabled() && u.PasswordNotReq() {
						bad = append(bad, u.Name)
					}
				}
				if len(bad) > 0 {
					return fail("enabled accounts with 'password not required': " + strings.Join(bad, ", ")).
						WithFix("# set a strong password and clear the flag for each account:\nnet user <name> *\n$u = [ADSI]\"WinNT://$env:COMPUTERNAME/<name>,user\"; $u.UserFlags = $u.UserFlags.Value -band -bnot 0x20; $u.SetInfo()")
				}
				return pass(fmt.Sprintf("%d local accounts checked", len(users)))
			},
		},
		{
			ID: "ACC-12", Category: "accounts", Severity: sLow,
			Title:      "No stale or never-expiring enabled local accounts",
			Rationale:  "Forgotten local accounts and passwords that never change are common persistence and lateral-movement paths.",
			References: []string{"CIS Controls v8 5.3"},
			Run: func(s *Snapshot) R {
				if s.IsDC() {
					return skip("domain controller: there are no local accounts")
				}
				users, err := psList[LocalUser](s, "users")
				if err != nil {
					return psErr(err)
				}
				var d []string
				now := s.now()
				for _, u := range users {
					if u.Disabled() || u.IsSystemManaged() {
						continue
					}
					var why []string
					if u.PasswordNoExpire() {
						why = append(why, "password never expires")
					}
					if u.PasswordAgeDays > 365 {
						why = append(why, fmt.Sprintf("password %d days old", u.PasswordAgeDays))
					}
					if t, ok := parseTime(u.LastLogon); ok {
						if dd := daysSince(t, now); dd > 90 {
							why = append(why, fmt.Sprintf("last logon %d days ago", dd))
						}
					} else {
						why = append(why, "never logged on")
					}
					if len(why) > 0 {
						d = append(d, u.Name+": "+strings.Join(why, ", "))
					}
				}
				if len(d) > 0 {
					return warn(truncate(d, 15)...).WithFix("# disable accounts that are not needed:\nnet user <name> /active:no\n# require password expiry: $u=[ADSI]\"WinNT://$env:COMPUTERNAME/<name>,user\"; $u.UserFlags=$u.UserFlags.Value -band -bnot 0x10000; $u.SetInfo()\n# use LAPS for the built-in Administrator (see CRD-06)")
				}
				return pass(fmt.Sprintf("%d local accounts checked", len(users)))
			},
		},
		{
			ID: "ACC-13", Category: "accounts", Severity: sCrit,
			Title:      "The Administrators group contains no broad groups (Everyone, Users, Domain Users...)",
			Rationale:  "If Everyone, Authenticated Users or Domain Users are local administrators, every user in the company is admin on this server.",
			References: []string{"CIS Controls v8 5.4", "Microsoft tiered administration model"},
			Run: func(s *Snapshot) R {
				a, err := psDecode[Admins](s, "admins")
				if err != nil {
					return psErr(err)
				}
				var bad, all []string
				for _, m := range a.Members {
					all = append(all, m.Name)
					if broadPrincipal(m.SID) {
						bad = append(bad, fmt.Sprintf("%s (%s)", m.Name, describePrincipal(m.SID)))
					}
				}
				d := fmt.Sprintf("members of %s: %s", a.Group, strings.Join(all, ", "))
				if len(bad) > 0 {
					return fail("broad groups are local administrators: "+strings.Join(bad, ", "), d).
						WithFix("Remove-LocalGroupMember -SID S-1-5-32-544 -Member '<group>'   # 2016+\n# 2012: net localgroup Administrators \"<group>\" /delete\n# manage membership with GPO Restricted Groups / Group Policy Preferences")
				}
				return pass(d)
			},
		},
		{
			ID: "ACC-14", Category: "accounts", Severity: sInfo,
			Title:      "Inventory: local administrators and enabled local accounts",
			Rationale:  "Review periodically that only current, named administrators hold admin rights (least privilege).",
			References: []string{"CIS Controls v8 5.1/5.4"},
			Run: func(s *Snapshot) R {
				var d []string
				if a, err := psDecode[Admins](s, "admins"); err == nil {
					for _, m := range a.Members {
						d = append(d, fmt.Sprintf("admin: %s [%s] %s", m.Name, m.Class, m.SID))
					}
				}
				if users, err := psList[LocalUser](s, "users"); err == nil {
					var en []string
					for _, u := range users {
						if !u.Disabled() {
							en = append(en, u.Name)
						}
					}
					d = append(d, "enabled local accounts: "+strings.Join(en, ", "))
				}
				if len(d) == 0 {
					return skip("membership data not available")
				}
				return info(d...)
			},
		},
		policyNum("ACC-15", sMed, "Anonymous SID/name translation is disabled",
			"Anonymous SID-to-name lookups let unauthenticated attackers enumerate account names (including a renamed Administrator).",
			"LSAAnonymousNameLookup", func(n int64) bool { return n == 0 }, "LSAAnonymousNameLookup = 0", "CIS 2.3.10.1"),
	}
}

// policyNum builds a check on a numeric [System Access] value.
func policyNum(id string, sev core.Severity, title, rationale, key string, ok func(int64) bool, fixLine string, refs ...string) Check {
	return Check{
		ID: id, Category: "accounts", Title: title, Severity: sev, Rationale: rationale, References: refs,
		Run: func(s *Snapshot) R {
			if r, bad := secpolOrSkip(s); bad {
				return r
			}
			n, has := s.PolicyNum("System Access", key)
			if !has {
				return fail(key + " is not defined").WithFix(secpolFix(fixLine))
			}
			d := fmt.Sprintf("%s = %d", key, n)
			if key == "MaximumPasswordAge" && n <= 0 {
				d += " (passwords never expire)"
			}
			if ok(n) {
				return pass(d)
			}
			return fail(d).WithFix(secpolFix(fixLine))
		},
	}
}
