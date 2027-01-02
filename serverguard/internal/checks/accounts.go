//go:build !windows

package checks

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"serverguard/internal/core"
)

type shadowEntry struct {
	Name, Hash         string
	Min, Max, Warn, In string
}

func shadow(e *E) ([]shadowEntry, bool) {
	type res struct {
		s  []shadowEntry
		ok bool
	}
	r := e.Cached("shadow", func() any {
		lines := e.ReadLines("/etc/shadow")
		if lines == nil {
			return res{nil, false}
		}
		var out []shadowEntry
		for _, l := range lines {
			f := strings.Split(l, ":")
			if len(f) < 8 {
				continue
			}
			out = append(out, shadowEntry{f[0], f[1], f[3], f[4], f[5], f[6]})
		}
		return res{out, true}
	}).(res)
	return r.s, r.ok
}

// hasPassword reports whether a shadow hash is a usable password.
func hasPassword(h string) bool {
	return h != "" && !strings.HasPrefix(h, "!") && !strings.HasPrefix(h, "*")
}

func pamStackFiles(e *E) []string {
	var out []string
	for _, f := range []string{"/etc/pam.d/common-auth", "/etc/pam.d/common-password", "/etc/pam.d/common-account",
		"/etc/pam.d/system-auth", "/etc/pam.d/password-auth", "/etc/pam.d/login", "/etc/pam.d/sshd"} {
		if e.Exists(f) {
			out = append(out, f)
		}
	}
	return out
}

// pamLines returns active PAM lines mentioning module across the auth stacks.
func pamLines(e *E, module string) []string {
	var out []string
	for _, f := range pamStackFiles(e) {
		for _, l := range e.ConfigLines(f) {
			if strings.Contains(l, module) {
				out = append(out, f+": "+strings.Join(strings.Fields(l), " "))
			}
		}
	}
	return out
}

var optRe = regexp.MustCompile(`\b([a-z_]+)=(-?\w+)`)

func pamOpt(lines []string, key string) (string, bool) {
	for _, l := range lines {
		for _, m := range optRe.FindAllStringSubmatch(l, -1) {
			if m[1] == key {
				return m[2], true
			}
		}
	}
	return "", false
}

func loginShell(sh string) bool {
	return !(strings.HasSuffix(sh, "/nologin") || strings.HasSuffix(sh, "/false") || sh == "" || strings.HasSuffix(sh, "/sync") ||
		strings.HasSuffix(sh, "/shutdown") || strings.HasSuffix(sh, "/halt"))
}

func sudoersContent(e *E) (string, bool) {
	type res struct {
		s  string
		ok bool
	}
	r := e.Cached("sudoers", func() any {
		if !e.Readable("/etc/sudoers") {
			return res{"", false}
		}
		s, files := readConfDir(e, "/etc/sudoers", "/etc/sudoers.d/*")
		_ = files
		return res{s, true}
	}).(res)
	return r.s, r.ok
}

func sudoersLines(e *E) []string {
	var out []string
	for _, f := range append([]string{"/etc/sudoers"}, e.Glob("/etc/sudoers.d/*")...) {
		for _, l := range e.ConfigLines(f) {
			out = append(out, f+": "+l)
		}
	}
	return out
}

func accountChecks() []C {
	return []C{
		{
			ID: "ACC-01", Category: "accounts", Severity: sCrit,
			Title:      "Only root has UID 0",
			Rationale:  "Any additional UID 0 account is a full root backdoor that bypasses sudo logging.",
			References: []string{"CIS 6.2.x Ensure root is the only UID 0 account"},
			Run: func(e *E) R {
				var bad []string
				for _, u := range e.Users() {
					if u.UID == 0 && u.Name != "root" {
						bad = append(bad, u.Name+" has UID 0")
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("usermod -u <new-uid> <user>   # or remove the account: userdel <user>")
				}
				return pass("root is the only UID 0 account")
			},
		},
		{
			ID: "ACC-02", Category: "accounts", Severity: sCrit,
			Title:      "No account has an empty password",
			Rationale:  "An empty password lets anyone log in on the console or via su.",
			References: []string{"CIS 6.2.x Ensure password fields are not empty"},
			Run: func(e *E) R {
				sh, ok := shadow(e)
				if !ok {
					return core.NeedRoot("/etc/shadow")
				}
				var bad []string
				for _, s := range sh {
					if s.Hash == "" {
						bad = append(bad, s.Name)
					}
				}
				if len(bad) > 0 {
					return fail("accounts without password: " + strings.Join(bad, ", ")).WithFix("passwd -l <user>   # lock the account, or set a password with: passwd <user>")
				}
				return pass("all accounts have a password hash or are locked")
			},
		},
		{
			ID: "ACC-03", Category: "accounts", Severity: sHigh,
			Title:      "Passwords are shadowed (not stored in /etc/passwd)",
			Rationale:  "/etc/passwd is world-readable; hashes stored there can be cracked offline by any user.",
			References: []string{"CIS 6.2.x Ensure accounts in /etc/passwd use shadowed passwords"},
			Run: func(e *E) R {
				var bad []string
				for _, u := range e.Users() {
					if u.Passwd != "x" && u.Passwd != "*" && u.Passwd != "!" {
						bad = append(bad, u.Name)
					}
				}
				if len(bad) > 0 {
					return fail("non-shadowed: " + strings.Join(bad, ", ")).WithFix("pwconv")
				}
				return pass("all accounts use /etc/shadow")
			},
		},
		{
			ID: "ACC-04", Category: "accounts", Severity: sMed,
			Title:      "Password maximum age is 365 days or less",
			Rationale:  "Forces periodic rotation of passwords that may have leaked (CIS: ≤ 365 days).",
			References: []string{"CIS 5.5.1.x Ensure password expiration is 365 days or less"},
			Run: func(e *E) R {
				v := e.LoginDefs()["PASS_MAX_DAYS"]
				n := core.Atoi(v, 99999)
				d := []string{"login.defs PASS_MAX_DAYS " + v}
				var bad []string
				if sh, ok := shadow(e); ok {
					for _, s := range sh {
						if hasPassword(s.Hash) && core.Atoi(s.Max, 99999) > 365 {
							bad = append(bad, s.Name+" (max "+s.Max+")")
						}
					}
				}
				if len(bad) > 0 {
					d = append(d, "users with password age > 365: "+strings.Join(core.Truncate(bad, 10), ", "))
				}
				if n <= 365 && n > 0 && len(bad) == 0 {
					return pass(d...)
				}
				return fail(d...).WithFix("sed -ri 's/^\\s*PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/' /etc/login.defs\nchage --maxdays 365 <user>   # for each existing user listed")
			},
		},
		{
			ID: "ACC-05", Category: "accounts", Severity: sLow,
			Title:      "Password minimum age and expiry warning are set",
			Rationale:  "PASS_MIN_DAYS ≥ 1 prevents instantly cycling back to an old password; PASS_WARN_AGE ≥ 7 warns users in time.",
			References: []string{"CIS 5.5.1.x"},
			Run: func(e *E) R {
				ld := e.LoginDefs()
				mn, wa := core.Atoi(ld["PASS_MIN_DAYS"], 0), core.Atoi(ld["PASS_WARN_AGE"], 0)
				d := []string{fmt.Sprintf("PASS_MIN_DAYS %d, PASS_WARN_AGE %d", mn, wa)}
				if mn >= 1 && wa >= 7 {
					return pass(d...)
				}
				return fail(d...).WithFix("sed -ri 's/^\\s*PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/; s/^\\s*PASS_WARN_AGE.*/PASS_WARN_AGE   7/' /etc/login.defs")
			},
		},
		{
			ID: "ACC-06", Category: "accounts", Severity: sHigh,
			Title:      "Strong password hashing (SHA-512 / yescrypt) is used",
			Rationale:  "MD5 and DES crypt hashes can be cracked in minutes with commodity GPUs.",
			References: []string{"CIS 5.4.x Ensure password hashing algorithm is SHA-512 or yescrypt"},
			Run: func(e *E) R {
				m := strings.ToUpper(e.LoginDefs()["ENCRYPT_METHOD"])
				var d, bad []string
				unix := pamLines(e, "pam_unix.so")
				pamAlgo := ""
				for _, l := range unix {
					for _, a := range []string{"yescrypt", "sha512", "blowfish", "md5", "sha256"} {
						if strings.Contains(l, " password ") || strings.Contains(l, ": password") {
							if regexp.MustCompile(`\b` + a + `\b`).MatchString(l) {
								pamAlgo = a
							}
						}
					}
				}
				d = append(d, "login.defs ENCRYPT_METHOD "+orDash(m))
				if pamAlgo != "" {
					d = append(d, "pam_unix password hashing: "+pamAlgo)
				}
				okAlgo := m == "SHA512" || m == "YESCRYPT" || pamAlgo == "sha512" || pamAlgo == "yescrypt"
				if pamAlgo == "md5" || m == "MD5" || m == "DES" {
					okAlgo = false
				}
				if sh, ok := shadow(e); ok {
					for _, s := range sh {
						if !hasPassword(s.Hash) {
							continue
						}
						switch {
						case strings.HasPrefix(s.Hash, "$6$"), strings.HasPrefix(s.Hash, "$y$"), strings.HasPrefix(s.Hash, "$gy$"),
							strings.HasPrefix(s.Hash, "$7$"), strings.HasPrefix(s.Hash, "$2b$"), strings.HasPrefix(s.Hash, "$2y$"):
						default:
							bad = append(bad, s.Name)
						}
					}
				}
				if len(bad) > 0 {
					d = append(d, "accounts with weak hash (MD5/SHA-256/DES): "+strings.Join(bad, ", "))
				}
				if okAlgo && len(bad) == 0 {
					return pass(d...)
				}
				return fail(d...).WithFix("sed -ri 's/^\\s*ENCRYPT_METHOD.*/ENCRYPT_METHOD SHA512/' /etc/login.defs\n# ensure pam_unix.so in the password stack uses sha512 or yescrypt\n# then force affected users to change password: chage -d 0 <user>")
			},
		},
		{
			ID: "ACC-07", Category: "accounts", Severity: sHigh,
			Title:      "Password complexity is enforced (pwquality, min length ≥ 14)",
			Rationale:  "Enterprise password policies (CIS, NIST 800-63B) require long passwords and dictionary checks.",
			References: []string{"CIS 5.4.1/5.3.3.2 Ensure password creation requirements are configured", "NIST 800-63B"},
			Run: func(e *E) R {
				lines := append(pamLines(e, "pam_pwquality.so"), pamLines(e, "pam_cracklib.so")...)
				if len(lines) == 0 {
					return fail("pam_pwquality is not used in the PAM password stack").WithFix(pwqualityFix(e))
				}
				conf, _ := readConfDir(e, "/etc/security/pwquality.conf", "/etc/security/pwquality.conf.d/*.conf")
				kv := core.ParseKV(conf)
				minlen := core.Atoi(kv["minlen"], 0)
				if v, ok := pamOpt(lines, "minlen"); ok {
					minlen = core.Atoi(v, minlen)
				}
				if minlen == 0 {
					minlen = 8 // pwquality default
				}
				d := []string{fmt.Sprintf("pwquality minlen = %d", minlen)}
				for _, k := range []string{"minclass", "dcredit", "ucredit", "lcredit", "ocredit", "dictcheck", "enforce_for_root"} {
					if v, ok := kv[k]; ok {
						d = append(d, k+" = "+v)
					}
				}
				switch {
				case minlen >= 14:
					return pass(d...)
				case minlen >= 12:
					return warn(append(d, "CIS requires ≥ 14")...).WithFix("sed -ri 's/^#?\\s*minlen.*/minlen = 14/' /etc/security/pwquality.conf")
				}
				return fail(d...).WithFix("sed -ri 's/^#?\\s*minlen.*/minlen = 14/' /etc/security/pwquality.conf\ngrep -q '^minclass' /etc/security/pwquality.conf || echo 'minclass = 4' >> /etc/security/pwquality.conf")
			},
		},
		{
			ID: "ACC-08", Category: "accounts", Severity: sHigh,
			Title:      "Accounts are locked after repeated failed logins",
			Rationale:  "pam_faillock stops online password guessing against local accounts (CIS: deny ≤ 5, unlock_time ≥ 900s).",
			References: []string{"CIS 5.4.2/5.3.3.1 Ensure lockout for failed password attempts is configured", "STIG V-238234"},
			Run: func(e *E) R {
				lines := append(pamLines(e, "pam_faillock.so"), pamLines(e, "pam_tally2.so")...)
				if len(lines) == 0 {
					return fail("neither pam_faillock nor pam_tally2 is in the PAM auth stack").WithFix(faillockFix(e))
				}
				conf := core.ParseKV(strings.Join(e.ReadLines("/etc/security/faillock.conf"), "\n"))
				deny, unlock := conf["deny"], conf["unlock_time"]
				if v, ok := pamOpt(lines, "deny"); ok {
					deny = v
				}
				if v, ok := pamOpt(lines, "unlock_time"); ok {
					unlock = v
				}
				if deny == "" {
					deny = "3" // faillock default
				}
				if unlock == "" {
					unlock = "600"
				}
				dn, ut := core.Atoi(deny, 99), core.Atoi(unlock, 0)
				d := []string{fmt.Sprintf("deny = %s, unlock_time = %s", deny, unlock)}
				if dn >= 1 && dn <= 5 && (ut == 0 || ut >= 900) {
					return pass(d...)
				}
				return warn(d...).WithFix("printf 'deny = 5\\nunlock_time = 900\\nfail_interval = 900\\n' >> /etc/security/faillock.conf")
			},
		},
		{
			ID: "ACC-09", Category: "accounts", Severity: sMed,
			Title:      "Password reuse is restricted (remember ≥ 5)",
			Rationale:  "Prevents users from rotating back to a previously compromised password.",
			References: []string{"CIS 5.4.3/5.3.3.3 Ensure password reuse is limited"},
			Run: func(e *E) R {
				lines := append(pamLines(e, "pam_pwhistory.so"), pamLines(e, "pam_unix.so")...)
				rem := 0
				if v, ok := pamOpt(lines, "remember"); ok {
					rem = core.Atoi(v, 0)
				}
				conf := core.ParseKV(strings.Join(e.ReadLines("/etc/security/pwhistory.conf"), "\n"))
				if len(pamLines(e, "pam_pwhistory.so")) > 0 && rem == 0 {
					rem = core.Atoi(conf["remember"], 10)
				}
				d := []string{fmt.Sprintf("remember = %d", rem)}
				if rem >= 5 {
					return pass(d...)
				}
				fix := "# Debian/Ubuntu: add before pam_unix.so in /etc/pam.d/common-password:\n#   password required pam_pwhistory.so remember=24 enforce_for_root use_authtok\n# RHEL 8/9: authselect enable-feature with-pwhistory && echo 'remember = 24' >> /etc/security/pwhistory.conf"
				return fail(d...).WithFix(fix)
			},
		},
		{
			ID: "ACC-10", Category: "accounts", Severity: sLow,
			Title:      "Default umask is 027 or more restrictive",
			Rationale:  "A permissive umask (022) makes every new file readable by all users.",
			References: []string{"CIS 5.5.x Ensure default user umask is 027 or more restrictive"},
			Run: func(e *E) R {
				var d []string
				good, bad := 0, 0
				check := func(src, v string) {
					n, err := strconv.ParseInt(v, 8, 32)
					if err != nil {
						return
					}
					d = append(d, src+": umask "+v)
					if int(n)&027 == 027 {
						good++
					} else {
						bad++
					}
				}
				check("/etc/login.defs", e.LoginDefs()["UMASK"])
				re := regexp.MustCompile(`^\s*umask\s+([0-7]{3,4})`)
				for _, f := range append([]string{"/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"}, e.Glob("/etc/profile.d/*.sh")...) {
					for _, l := range e.ReadLines(f) {
						if m := re.FindStringSubmatch(l); m != nil {
							check(f, m[1])
						}
					}
				}
				if good > 0 && bad == 0 {
					return pass(d...)
				}
				if good > 0 {
					return warn(append(d, "some files still set a permissive umask")...).WithFix("# change the permissive 'umask 022' lines listed above to 'umask 027'")
				}
				if len(d) == 0 {
					d = []string{"no umask configured (system default 022)"}
				}
				return fail(d...).WithFix("sed -ri 's/^\\s*UMASK.*/UMASK           027/' /etc/login.defs\necho 'umask 027' > /etc/profile.d/99-umask.sh")
			},
		},
		{
			ID: "ACC-11", Category: "accounts", Severity: sLow,
			Title:      "Idle shell sessions time out (TMOUT ≤ 900)",
			Rationale:  "Automatically logs out unattended shells, including root shells.",
			References: []string{"CIS 5.5.x Ensure default user shell timeout is 900 seconds or less"},
			Run: func(e *E) R {
				re := regexp.MustCompile(`^\s*(readonly\s+|export\s+|declare\s+-[a-z]*r[a-z]*\s+)*TMOUT=(\d+)`)
				var d []string
				ok := false
				for _, f := range append([]string{"/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"}, e.Glob("/etc/profile.d/*.sh")...) {
					for _, l := range e.ReadLines(f) {
						if m := re.FindStringSubmatch(l); m != nil {
							n := core.Atoi(m[2], 0)
							d = append(d, fmt.Sprintf("%s: TMOUT=%d", f, n))
							if n > 0 && n <= 900 {
								ok = true
							}
						}
					}
				}
				if ok {
					return pass(d...)
				}
				if len(d) == 0 {
					d = []string{"TMOUT is not set"}
				}
				return fail(d...).WithFix("printf 'TMOUT=900\\nreadonly TMOUT\\nexport TMOUT\\n' > /etc/profile.d/99-tmout.sh")
			},
		},
		{
			ID: "ACC-12", Category: "accounts", Severity: sMed,
			Title:      "System accounts cannot log in interactively",
			Rationale:  "Service accounts (www-data, mysql, …) with a real shell can be abused for interactive access after a service compromise.",
			References: []string{"CIS 5.5.2/5.4.2.x Ensure system accounts are secured"},
			Run: func(e *E) R {
				min := e.UIDMin()
				var bad []string
				for _, u := range e.Users() {
					if u.UID < 0 || u.UID >= min || u.Name == "root" {
						continue
					}
					if contains([]string{"sync", "shutdown", "halt"}, u.Name) {
						continue
					}
					if loginShell(u.Shell) {
						bad = append(bad, fmt.Sprintf("%s (uid %d, %s)", u.Name, u.UID, u.Shell))
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("usermod -s $(command -v nologin) <account>")
				}
				return pass(fmt.Sprintf("all accounts below UID %d use nologin/false", min))
			},
		},
		{
			ID: "ACC-13", Category: "accounts", Severity: sMed,
			Title:      "sudo uses a pseudo-terminal and keeps its own log",
			Rationale:  "use_pty prevents background processes escaping the sudo session; a sudo logfile gives an audit trail of privileged commands.",
			References: []string{"CIS 5.3.2/5.3.3 Ensure sudo commands use pty / sudo log file exists"},
			Run: func(e *E) R {
				if !e.HasCmd("sudo") {
					return warn("sudo is not installed: admins must log in as root, losing accountability").WithFix(e.Install("sudo", "sudo"))
				}
				s, ok := sudoersContent(e)
				if !ok {
					return core.NeedRoot("/etc/sudoers")
				}
				pty := regexp.MustCompile(`(?m)^\s*Defaults\s+.*\buse_pty\b`).MatchString(s)
				logf := regexp.MustCompile(`(?m)^\s*Defaults\s+.*\blogfile\s*=`).MatchString(s)
				iol := regexp.MustCompile(`(?m)^\s*Defaults\s+.*\blog_(output|input)\b`).MatchString(s)
				d := []string{fmt.Sprintf("use_pty: %v, logfile: %v, I/O logging: %v", pty, logf, iol)}
				if pty && logf {
					return pass(d...)
				}
				var fix []string
				if !pty {
					fix = append(fix, "Defaults use_pty")
				}
				if !logf {
					fix = append(fix, `Defaults logfile="/var/log/sudo.log"`)
				}
				return fail(d...).WithFix("printf '" + strings.Join(fix, "\\n") + "\\n' > /etc/sudoers.d/00-hardening && chmod 0440 /etc/sudoers.d/00-hardening && visudo -c")
			},
		},
		{
			ID: "ACC-14", Category: "accounts", Severity: sMed,
			Title:      "sudo always requires re-authentication (no NOPASSWD / !authenticate)",
			Rationale:  "Password-less sudo turns any stolen session or SSH key directly into root.",
			References: []string{"CIS 5.3.4/5.3.5 Ensure users must provide password for privilege escalation", "STIG V-238208"},
			Run: func(e *E) R {
				if !e.HasCmd("sudo") {
					return skip("sudo not installed")
				}
				if _, ok := sudoersContent(e); !ok {
					return core.NeedRoot("/etc/sudoers")
				}
				var bad []string
				for _, l := range sudoersLines(e) {
					if strings.Contains(l, "NOPASSWD") || strings.Contains(l, "!authenticate") {
						bad = append(bad, l)
					}
				}
				s, _ := sudoersContent(e)
				if m := regexp.MustCompile(`timestamp_timeout\s*=\s*(-?\d+)`).FindStringSubmatch(s); m != nil {
					if n := core.Atoi(m[1], 0); n < 0 || n > 15 {
						bad = append(bad, "timestamp_timeout="+m[1]+" (should be ≤ 15 minutes)")
					}
				}
				if len(bad) > 0 {
					return warn(core.Truncate(bad, 10)...).WithFix("visudo -f <file>   # remove NOPASSWD / !authenticate except for tightly-scoped automation commands")
				}
				return pass("no NOPASSWD or !authenticate rules")
			},
		},
		{
			ID: "ACC-15", Category: "accounts", Severity: sMed,
			Title:      "Access to su is restricted to an admin group (pam_wheel)",
			Rationale:  "Without pam_wheel any user who learns the root password can become root via su.",
			References: []string{"CIS 5.3.7/5.2.7 Ensure access to the su command is restricted"},
			Run: func(e *E) R {
				for _, l := range e.ConfigLines("/etc/pam.d/su") {
					if strings.Contains(l, "pam_wheel.so") && strings.Contains(l, "use_uid") && strings.HasPrefix(l, "auth") {
						return pass(l)
					}
				}
				return fail("pam_wheel.so use_uid is not enabled in /etc/pam.d/su").
					WithFix("groupadd sugroup   # keep it empty, or add admins\necho 'auth required pam_wheel.so use_uid group=sugroup' >> /etc/pam.d/su")
			},
		},
		{
			ID: "ACC-16", Category: "accounts", Severity: sLow,
			Title:      "Inactive accounts are locked automatically (INACTIVE ≤ 30)",
			Rationale:  "Accounts of people who left keep working forever if the password is never used again.",
			References: []string{"CIS 5.5.1.x Ensure inactive password lock is 30 days or less"},
			Run: func(e *E) R {
				kv := core.ParseKV(strings.Join(e.ReadLines("/etc/default/useradd"), "\n"))
				v := kv["inactive"]
				n := core.Atoi(v, -1)
				if n >= 0 && n <= 30 {
					return pass("useradd INACTIVE=" + v)
				}
				return fail("useradd INACTIVE=" + orDash(v) + " (never)").WithFix("useradd -D -f 30\nchage --inactive 30 <user>   # for existing users")
			},
		},
		{
			ID: "ACC-17", Category: "accounts", Severity: sMed,
			Title:      "User home directories are private (≤ 0750) and owned by their users",
			Rationale:  "World- or group-readable homes leak SSH keys, history files and credentials.",
			References: []string{"CIS 6.2.x Ensure users' home directories permissions are 750 or more restrictive"},
			Run: func(e *E) R {
				min := e.UIDMin()
				var bad, fixes []string
				n := 0
				for _, u := range e.Users() {
					if u.UID < min || u.UID == 65534 || !loginShell(u.Shell) || u.Home == "" || u.Home == "/" {
						continue
					}
					fi, err := e.Stat(u.Home)
					if err != nil {
						continue
					}
					n++
					if fi.UID != uint32(u.UID) {
						bad = append(bad, fmt.Sprintf("%s: owned by %s, not %s", u.Home, e.UserName(fi.UID), u.Name))
						fixes = append(fixes, fmt.Sprintf("chown %s %s", core.ShellQuote(u.Name), core.ShellQuote(u.Home)))
					}
					if fi.Mode&0027 != 0 {
						bad = append(bad, fmt.Sprintf("%s: mode %s", u.Home, core.Octal(fi.Mode)))
						fixes = append(fixes, "chmod 0750 "+core.ShellQuote(u.Home))
					}
				}
				if len(bad) > 0 {
					return fail(core.Truncate(bad, 15)...).WithFix(strings.Join(core.Truncate(fixes, 15), "\n") + "\n# Debian/Ubuntu: also set HOME_MODE 0750 in /etc/login.defs (DIR_MODE in /etc/adduser.conf)")
				}
				if n == 0 {
					return skip("no interactive user home directories found")
				}
				return pass(fmt.Sprintf("%d home directories checked", n))
			},
		},
		{
			ID: "ACC-18", Category: "accounts", Severity: sMed,
			Title:      "No dangerous dot-files; SSH key files are private",
			Rationale:  ".rhosts/.shosts allow password-less trust, .netrc stores clear-text passwords; writable authorized_keys allows key injection.",
			References: []string{"CIS 6.2.x Ensure no users have .netrc, .rhosts, .forward files"},
			Run: func(e *E) R {
				var bad, fixes []string
				homes := map[string]bool{}
				for _, u := range e.Users() {
					if u.Home != "" && u.Home != "/" && !homes[u.Home] && (u.UID == 0 || u.UID >= e.UIDMin()) {
						homes[u.Home] = true
						for _, f := range []string{".rhosts", ".shosts", ".netrc", ".forward"} {
							p := u.Home + "/" + f
							if e.Exists(p) {
								bad = append(bad, p+" exists")
								fixes = append(fixes, "rm -i "+core.ShellQuote(p))
							}
						}
						if fi, err := e.Stat(u.Home + "/.ssh"); err == nil && fi.Mode&0077 != 0 {
							bad = append(bad, fmt.Sprintf("%s/.ssh: mode %s", u.Home, core.Octal(fi.Mode)))
							fixes = append(fixes, "chmod 0700 "+core.ShellQuote(u.Home+"/.ssh"))
						}
						for _, k := range []string{"/.ssh/authorized_keys", "/.ssh/authorized_keys2"} {
							if fi, err := e.Stat(u.Home + k); err == nil && fi.Mode&0022 != 0 {
								bad = append(bad, fmt.Sprintf("%s%s: mode %s (writable by others)", u.Home, k, core.Octal(fi.Mode)))
								fixes = append(fixes, "chmod 0600 "+core.ShellQuote(u.Home+k))
							}
						}
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix(strings.Join(fixes, "\n"))
				}
				return pass(fmt.Sprintf("%d home directories checked", len(homes)))
			},
		},
		{
			ID: "ACC-19", Category: "accounts", Severity: sLow,
			Title:      "No duplicate user names, UIDs or GIDs",
			Rationale:  "Duplicate IDs give two accounts the same file access and break auditing.",
			References: []string{"CIS 6.2.x Ensure no duplicate UIDs/GIDs/user names/group names exist"},
			Run: func(e *E) R {
				var bad []string
				uids, names := map[int][]string{}, map[string]int{}
				for _, u := range e.Users() {
					uids[u.UID] = append(uids[u.UID], u.Name)
					names[u.Name]++
				}
				for id, n := range uids {
					if len(n) > 1 {
						bad = append(bad, fmt.Sprintf("UID %d: %s", id, strings.Join(n, ", ")))
					}
				}
				for n, c := range names {
					if c > 1 {
						bad = append(bad, "duplicate user name "+n)
					}
				}
				gids := map[int][]string{}
				for _, g := range e.Groups() {
					gids[g.GID] = append(gids[g.GID], g.Name)
				}
				for id, n := range gids {
					if len(n) > 1 {
						bad = append(bad, fmt.Sprintf("GID %d: %s", id, strings.Join(n, ", ")))
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("usermod -u <unique-uid> <user> / groupmod -g <unique-gid> <group>")
				}
				return pass("all user names, UIDs and GIDs are unique")
			},
		},
		{
			ID: "ACC-20", Category: "accounts", Severity: sMed,
			Title:      "Multi-factor authentication is configured for remote/admin access",
			Rationale:  "Large organisations require MFA (TOTP, FIDO2/U2F, Duo, or short-lived SSH certificates from an SSO-backed CA) for privileged access.",
			References: []string{"NIST 800-53 IA-2(1)", "PCI-DSS 8.4", "CIS Controls v8 6.5"},
			Run: func(e *E) R {
				mods := []string{"pam_google_authenticator.so", "pam_duo.so", "pam_u2f.so", "pam_oath.so", "pam_yubico.so", "pam_radius_auth.so", "pam_privacyidea.so", "pam_sss_gss.so"}
				var found []string
				for _, f := range []string{"/etc/pam.d/sshd", "/etc/pam.d/sudo", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"} {
					for _, l := range e.ConfigLines(f) {
						for _, m := range mods {
							if strings.Contains(l, m) {
								found = append(found, f+": "+m)
							}
						}
					}
				}
				if sshInstalled(e) {
					c := sshConfig(e)
					if am := c.Values["authenticationmethods"]; strings.Contains(am, ",") {
						found = append(found, "sshd AuthenticationMethods "+am)
					}
					if ca := c.Values["trustedusercakeys"]; ca != "" && !strings.EqualFold(ca, "none") {
						found = append(found, "SSH user certificates via TrustedUserCAKeys "+ca)
					}
				}
				if len(found) > 0 {
					return pass(found...)
				}
				return warn("no MFA module (TOTP/U2F/Duo) or SSH certificate authority detected").
					WithFix(e.Install("libpam-google-authenticator", "google-authenticator") + "\n# /etc/pam.d/sshd: auth required pam_google_authenticator.so\n# sshd: KbdInteractiveAuthentication yes + AuthenticationMethods publickey,keyboard-interactive\n# or use an SSH CA (TrustedUserCAKeys) backed by your SSO")
			},
		},
		{
			ID: "ACC-21", Category: "accounts", Severity: sInfo,
			Title:      "Inventory: accounts with administrative rights",
			Rationale:  "Review periodically that only current administrators hold sudo/wheel/docker/lxd membership.",
			References: []string{"CIS Controls v8 5.4"},
			Run: func(e *E) R {
				var d []string
				for _, g := range []string{"sudo", "wheel", "admin", "adm", "docker", "lxd", "libvirt", "disk"} {
					if grp, ok := e.GroupByName(g); ok && len(grp.Members) > 0 {
						d = append(d, g+": "+strings.Join(grp.Members, ", "))
					}
				}
				var interactive []string
				for _, u := range e.Users() {
					if (u.UID == 0 || u.UID >= e.UIDMin()) && u.UID != 65534 && loginShell(u.Shell) {
						interactive = append(interactive, u.Name)
					}
				}
				d = append(d, "interactive accounts: "+strings.Join(interactive, ", "))
				return info(d...)
			},
		},
	}
}

func pwqualityFix(e *E) string {
	if e.OS.Family == "debian" {
		return e.Install("libpam-pwquality", "") + "\n# pam-auth-update adds pam_pwquality to common-password automatically\nsed -ri 's/^#?\\s*minlen.*/minlen = 14/' /etc/security/pwquality.conf"
	}
	return e.Install("libpwquality", "libpwquality") + "\nauthselect select sssd --force   # or keep current profile; pwquality is part of system-auth\nsed -ri 's/^#?\\s*minlen.*/minlen = 14/' /etc/security/pwquality.conf"
}

func faillockFix(e *E) string {
	if e.OS.Family == "rhel" {
		return "authselect enable-feature with-faillock && authselect apply-changes\nprintf 'deny = 5\\nunlock_time = 900\\n' >> /etc/security/faillock.conf"
	}
	return "# Ubuntu 22.04+/Debian 12: add to /etc/pam.d/common-auth (see CIS 5.3.3.1):\n#   auth required pam_faillock.so preauth\n#   auth [default=die] pam_faillock.so authfail\n#   auth sufficient pam_faillock.so authsucc\n# and 'account required pam_faillock.so' in common-account\nprintf 'deny = 5\\nunlock_time = 900\\n' >> /etc/security/faillock.conf"
}

func orDash(s string) string {
	if s == "" {
		return "(not set)"
	}
	return s
}
