//go:build !windows

package checks

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"serverguard/internal/core"
)

func miscChecks() []C {
	return []C{
		{
			ID: "MISC-01", Category: "misc", Severity: sLow,
			Title:      "Login banners exist and do not disclose OS details",
			Rationale:  "A legal warning banner is required by policy; banners showing OS/kernel versions help attackers pick exploits.",
			References: []string{"CIS 1.7.x Configure Command Line Warning Banners"},
			Run: func(e *E) R {
				leak := regexp.MustCompile(`\\[mrsv]|(?i)\b(ubuntu|debian|centos|red hat|rhel|rocky|alma|fedora|suse|kernel)\b`)
				var bad, good []string
				for _, f := range []string{"/etc/issue", "/etc/issue.net"} {
					s, err := e.ReadFile(f)
					switch {
					case err != nil || strings.TrimSpace(s) == "":
						bad = append(bad, f+" is missing or empty")
					case leak.MatchString(s):
						bad = append(bad, f+" discloses OS information: "+strings.TrimSpace(firstLine(s)))
					default:
						good = append(good, f+" ok")
					}
				}
				_, _, permFix := checkPerms(e, []permSpec{{Path: "/etc/issue", MaxMode: 0644, Optional: true}, {Path: "/etc/issue.net", MaxMode: 0644, Optional: true}, {Path: "/etc/motd", MaxMode: 0644, Optional: true}})
				if len(permFix) > 0 {
					bad = append(bad, "banner file permissions too open")
				}
				if len(bad) > 0 {
					banner := "Authorized use only. All activity may be monitored and reported."
					return fail(append(bad, good...)...).WithFix(fmt.Sprintf("echo '%s' > /etc/issue\necho '%s' > /etc/issue.net\n%s", banner, banner, strings.Join(permFix, "\n")))
				}
				return pass(good...)
			},
		},
		{
			ID: "MISC-02", Category: "misc", Severity: sMed,
			Title:      "System-wide TLS/crypto policy does not allow legacy protocols",
			Rationale:  "TLS 1.0/1.1, SHA-1 signatures and small DH/RSA keys are prohibited by PCI-DSS and NIST; the system crypto policy governs OpenSSL, GnuTLS, SSH and Kerberos defaults.",
			References: []string{"CIS 1.10 Ensure system-wide crypto policy is not legacy", "NIST SP 800-52r2"},
			Run: func(e *E) R {
				if e.HasCmd("update-crypto-policies") || e.Exists("/etc/crypto-policies/config") {
					pol := strings.TrimSpace(strings.Join(e.ConfigLines("/etc/crypto-policies/config"), " "))
					if e.HasCmd("update-crypto-policies") {
						if r := e.Run("update-crypto-policies", "--show"); r.OK() {
							pol = strings.TrimSpace(r.Out)
						}
					}
					d := "crypto policy: " + orDash(pol)
					if strings.HasPrefix(strings.ToUpper(pol), "LEGACY") || strings.Contains(strings.ToUpper(pol), ":SHA1") {
						return fail(d).WithFix("update-crypto-policies --set DEFAULT   # or FUTURE / FIPS; then reboot")
					}
					return pass(d)
				}
				// Debian/Ubuntu: OpenSSL configuration
				s, err := e.ReadFile("/etc/ssl/openssl.cnf")
				if err != nil {
					return skip("no system crypto policy or OpenSSL config found")
				}
				var bad []string
				if m := regexp.MustCompile(`(?mi)^\s*MinProtocol\s*=\s*(\S+)`).FindStringSubmatch(s); m != nil && (strings.EqualFold(m[1], "TLSv1") || strings.EqualFold(m[1], "TLSv1.1")) {
					bad = append(bad, "openssl.cnf MinProtocol = "+m[1])
				}
				if m := regexp.MustCompile(`(?mi)^\s*CipherString\s*=\s*\S*@SECLEVEL=([01])`).FindStringSubmatch(s); m != nil {
					bad = append(bad, "openssl.cnf CipherString lowers SECLEVEL to "+m[1])
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("# in /etc/ssl/openssl.cnf [system_default_sect]:\n#   MinProtocol = TLSv1.2\n#   CipherString = DEFAULT@SECLEVEL=2")
				}
				return pass("OpenSSL defaults not weakened (TLS ≥ 1.2, SECLEVEL ≥ 2)")
			},
		},
		{
			ID: "MISC-03", Category: "misc", Severity: sMed,
			Title:      "root's PATH contains no writable or relative directories",
			Rationale:  "A '.' or writable directory in root's PATH lets any user plant a trojan 'ls' or 'sudo' that root later runs.",
			References: []string{"CIS 6.2.x Ensure root PATH Integrity"},
			Run: func(e *E) R {
				path := ""
				if e.IsRoot && e.Root == "/" {
					path = os.Getenv("PATH")
				}
				if path == "" {
					for _, l := range e.ConfigLines("/etc/environment") {
						if strings.HasPrefix(l, "PATH=") {
							path = strings.Trim(strings.TrimPrefix(l, "PATH="), `"`)
						}
					}
				}
				if path == "" {
					return skip("could not determine root's PATH")
				}
				var bad []string
				for _, d := range strings.Split(path, ":") {
					switch {
					case d == "" || d == "." || !strings.HasPrefix(d, "/"):
						bad = append(bad, fmt.Sprintf("relative/empty entry %q", d))
						continue
					}
					fi, err := e.Stat(d)
					if err != nil {
						continue
					}
					if fi.UID != 0 {
						bad = append(bad, d+" owned by "+e.UserName(fi.UID))
					}
					if fi.Mode&0022 != 0 {
						bad = append(bad, d+" is group/world-writable ("+core.Octal(fi.Mode)+")")
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, "PATH="+path)...).WithFix("# remove the entries from PATH (/etc/environment, /root/.bashrc, /root/.profile) and fix ownership: chown root:root <dir>; chmod go-w <dir>")
				}
				return pass("PATH=" + path)
			},
		},
		{
			ID: "MISC-04", Category: "misc", Severity: sLow,
			Title:      "No compilers or build tools on the production server",
			Rationale:  "Attackers who get a shell often compile local exploits on the target. Hardened production builds ship without gcc/cc/make.",
			References: []string{"PCI-DSS hardening guidance", "Lynis HRDN-7222"},
			Run: func(e *E) R {
				var found []string
				for _, c := range []string{"gcc", "cc", "g++", "clang", "make", "as", "tcc"} {
					if p, ok := e.LookPath(c); ok {
						found = append(found, p)
					}
				}
				if len(found) > 0 {
					return warn("found: "+strings.Join(found, ", "), "remove them, or restrict execution to root: chmod 0750 <compiler>").WithFix(e.Remove("gcc g++ make") + "   # if not needed on this host")
				}
				return pass("no compilers found")
			},
		},
	}
}
