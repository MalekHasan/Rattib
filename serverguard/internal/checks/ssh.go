//go:build !windows

package checks

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"serverguard/internal/core"
)

// SSHDConfig holds sshd settings with sshd's "first value wins" semantics.
type SSHDConfig struct {
	Values     map[string]string   // lower-case key -> value
	Multi      map[string][]string // allowusers/allowgroups/denyusers/denygroups, port, listenaddress
	Origin     map[string]string   // key -> file that set it
	Effective  bool                // true when obtained from `sshd -T`
	Files      []string
	HasDropIn  bool     // main config includes sshd_config.d
	TErr       string   // why `sshd -T` could not be used
	Unreadable []string // config files that exist but could not be read
}

var sshMulti = map[string]bool{"allowusers": true, "allowgroups": true, "denyusers": true, "denygroups": true,
	"port": true, "listenaddress": true}

var sshAlias = map[string]string{"challengeresponseauthentication": "kbdinteractiveauthentication"}

// OpenSSH compiled-in defaults (used when a key is not set in the files).
var sshDefaults = map[string]string{
	"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
	"kbdinteractiveauthentication": "yes", "permitemptypasswords": "no", "maxauthtries": "6",
	"x11forwarding": "no", "allowtcpforwarding": "yes", "clientaliveinterval": "0",
	"clientalivecountmax": "3", "logingracetime": "120", "loglevel": "INFO",
	"maxstartups": "10:30:100", "maxsessions": "10", "ignorerhosts": "yes",
	"hostbasedauthentication": "no", "permituserenvironment": "no", "usepam": "no",
	"banner": "none", "allowagentforwarding": "yes", "gatewayports": "no", "permittunnel": "no",
}

// Get returns the effective value and whether it was explicitly known.
func (c *SSHDConfig) Get(key string) (string, bool) {
	if v, ok := c.Values[key]; ok {
		return v, true
	}
	return sshDefaults[key], c.Effective
}

func (c *SSHDConfig) describe(key string) string {
	v, _ := c.Get(key)
	src := "OpenSSH default"
	if c.Effective {
		src = "effective, sshd -T"
	}
	if o, ok := c.Origin[key]; ok {
		src = o
	}
	return fmt.Sprintf("%s %s (%s)", key, v, src)
}

// ParseSSHDFiles parses sshd_config and its Include files.
func ParseSSHDFiles(e *E, path string) *SSHDConfig {
	c := &SSHDConfig{Values: map[string]string{}, Multi: map[string][]string{}, Origin: map[string]string{}}
	seen := map[string]bool{}
	var parse func(p string, depth int)
	parse = func(p string, depth int) {
		if depth > 8 || seen[p] {
			return
		}
		seen[p] = true
		lines := e.ReadLines(p)
		if lines == nil {
			if e.Exists(p) {
				c.Unreadable = append(c.Unreadable, p)
			}
			return
		}
		c.Files = append(c.Files, p)
		for _, raw := range lines {
			l := strings.TrimSpace(raw)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			kv := strings.SplitN(strings.Join(strings.Fields(strings.Replace(l, "=", " ", 1)), " "), " ", 2)
			key := strings.ToLower(kv[0])
			val := ""
			if len(kv) > 1 {
				val = strings.Trim(strings.TrimSpace(kv[1]), `"`)
			}
			if a, ok := sshAlias[key]; ok {
				key = a
			}
			switch key {
			case "match":
				return // conditional block: rest of this file applies only to matching sessions
			case "include":
				for _, pat := range strings.Fields(val) {
					if !strings.HasPrefix(pat, "/") {
						pat = "/etc/ssh/" + pat
					}
					if strings.Contains(pat, "sshd_config.d") {
						c.HasDropIn = true
					}
					for _, f := range e.Glob(pat) {
						parse(f, depth+1)
					}
				}
				continue
			}
			if sshMulti[key] {
				c.Multi[key] = append(c.Multi[key], strings.Fields(val)...)
				if _, ok := c.Origin[key]; !ok {
					c.Origin[key] = p
				}
				continue
			}
			if _, ok := c.Values[key]; !ok {
				c.Values[key] = val
				c.Origin[key] = p
			}
		}
	}
	parse(path, 0)
	return c
}

// ParseSSHDEffective parses `sshd -T` output.
func ParseSSHDEffective(out string) *SSHDConfig {
	c := &SSHDConfig{Values: map[string]string{}, Multi: map[string][]string{}, Origin: map[string]string{}, Effective: true}
	for _, l := range core.SplitLines(out) {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok {
			continue
		}
		k = strings.ToLower(k)
		if sshMulti[k] {
			c.Multi[k] = append(c.Multi[k], strings.Fields(v)...)
			continue
		}
		if _, exists := c.Values[k]; !exists {
			c.Values[k] = v
		}
	}
	return c
}

func sshInstalled(e *E) bool {
	return e.HasCmd("sshd") || e.Exists("/etc/ssh/sshd_config")
}

func sshConfig(e *E) *SSHDConfig {
	return e.Cached("sshd", func() any {
		files := ParseSSHDFiles(e, "/etc/ssh/sshd_config")
		if e.IsRoot && e.HasCmd("sshd") {
			r := e.Run("sshd", "-T")
			if r.OK() && strings.Contains(r.Out, "permitrootlogin") {
				c := ParseSSHDEffective(r.Out)
				c.Origin, c.Files, c.HasDropIn = files.Origin, files.Files, files.HasDropIn
				return c
			}
			files.TErr = strings.TrimSpace(firstLine(r.Stderr + "\n" + r.Out))
			if files.TErr == "" && r.Err != nil {
				files.TErr = r.Err.Error()
			}
		}
		return files
	}).(*SSHDConfig)
}

// sshPorts returns the ports sshd is reached on, so that no suggested firewall
// rule locks the administrator out: what the configuration says, what sshd
// listens on right now, and the port this very session came in through (which
// is all there is to go by when the SSH server is another one, like dropbear).
func sshPorts(e *E) []string {
	seen := map[int]bool{}
	add := func(p string) {
		if n := core.Atoi(p, 0); n > 0 && n < 65536 {
			seen[n] = true
		}
	}
	if sshInstalled(e) {
		c := sshConfig(e)
		for _, p := range c.Multi["port"] {
			add(p)
		}
		for _, a := range c.Multi["listenaddress"] {
			// "host:port" and "[v6]:port" name a port; a bare address does not
			if _, p, err := net.SplitHostPort(a); err == nil {
				add(p)
			}
		}
	}
	for _, l := range listeners(e) {
		if l.Process == "sshd" && strings.HasPrefix(l.Proto, "tcp") && !l.Loopback() {
			seen[l.Port] = true
		}
	}
	if f := strings.Fields(os.Getenv("SSH_CONNECTION")); len(f) == 4 && e.Root == "/" {
		add(f[3])
	}
	add(strconv.Itoa(e.SSHPort))
	if len(seen) == 0 {
		return []string{"22"}
	}
	var ns []int
	for n := range seen {
		ns = append(ns, n)
	}
	sort.Ints(ns)
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = strconv.Itoa(n)
	}
	return out
}

func sshService(e *E) string {
	if e.OS.Family == "debian" {
		return "ssh"
	}
	return "sshd"
}

// sshFix produces a safe remediation snippet for sshd directives.
// Entries starting with "#" are emitted as comments, entries starting with
// "!" as raw shell commands; everything else is an sshd directive.
func sshFix(e *E, directives ...string) string {
	c := sshConfig(e)
	var b strings.Builder
	if c.HasDropIn {
		b.WriteString("# 00- prefix: sshd uses the FIRST value it reads, so this file must sort first\n")
		b.WriteString("F=/etc/ssh/sshd_config.d/00-hardening.conf; [ -e $F ] || install -m 0600 /dev/null $F\n")
		for _, d := range directives {
			if strings.HasPrefix(d, "#") || strings.HasPrefix(d, "!") {
				b.WriteString(strings.TrimPrefix(d, "!") + "\n")
				continue
			}
			fmt.Fprintf(&b, "echo '%s' >> /etc/ssh/sshd_config.d/00-hardening.conf\n", d)
		}
	} else {
		b.WriteString("# add near the TOP of /etc/ssh/sshd_config (before any Match block):\n")
		for _, d := range directives {
			if strings.HasPrefix(d, "#") || strings.HasPrefix(d, "!") {
				b.WriteString(strings.TrimPrefix(d, "!") + "\n")
				continue
			}
			b.WriteString("#   " + d + "\n")
		}
	}
	b.WriteString("sshd -t && systemctl reload " + sshService(e) + "   # validate before reloading")
	return b.String()
}

type sshRule struct {
	id, title, rationale string
	sev                  core.Severity
	refs                 []string
	eval                 func(c *SSHDConfig) (ok bool, warn bool, detail []string, fix []string)
}

func sshCheck(r sshRule) C {
	return C{
		ID: r.id, Category: "ssh", Title: r.title, Severity: r.sev, Rationale: r.rationale, References: r.refs,
		Run: func(e *E) R {
			if !sshInstalled(e) {
				return skip("OpenSSH server is not installed")
			}
			c := sshConfig(e)
			if !c.Effective && len(c.Unreadable) > 0 {
				return core.NeedRoot("cannot read " + strings.Join(c.Unreadable, ", "))
			}
			ok, w, d, fix := r.eval(c)
			switch {
			case !c.Effective && !e.IsRoot:
				d = append(d, "note: evaluated from config files; run as root for effective values (sshd -T)")
			case !c.Effective && c.TErr != "" && e.Root == "/":
				d = append(d, "note: 'sshd -T' failed ("+c.TErr+") — evaluated from config files + OpenSSH defaults")
			}
			switch {
			case ok:
				return pass(d...)
			case w:
				return warn(d...).WithFix(sshFix(e, fix...))
			default:
				return fail(d...).WithFix(sshFix(e, fix...))
			}
		},
	}
}

func eqRule(key string, want ...string) func(c *SSHDConfig) (bool, bool, []string, []string) {
	return func(c *SSHDConfig) (bool, bool, []string, []string) {
		v, _ := c.Get(key)
		return containsFold(want, v), false, []string{c.describe(key)}, []string{canonical(key) + " " + want[0]}
	}
}

var sshCanon = map[string]string{
	"permitrootlogin": "PermitRootLogin", "passwordauthentication": "PasswordAuthentication",
	"kbdinteractiveauthentication": "KbdInteractiveAuthentication", "permitemptypasswords": "PermitEmptyPasswords",
	"maxauthtries": "MaxAuthTries", "x11forwarding": "X11Forwarding", "allowtcpforwarding": "AllowTcpForwarding",
	"clientaliveinterval": "ClientAliveInterval", "clientalivecountmax": "ClientAliveCountMax",
	"logingracetime": "LoginGraceTime", "loglevel": "LogLevel", "maxstartups": "MaxStartups",
	"maxsessions": "MaxSessions", "ignorerhosts": "IgnoreRhosts", "hostbasedauthentication": "HostbasedAuthentication",
	"permituserenvironment": "PermitUserEnvironment", "usepam": "UsePAM", "banner": "Banner",
	"allowagentforwarding": "AllowAgentForwarding", "gatewayports": "GatewayPorts", "permittunnel": "PermitTunnel",
}

func canonical(k string) string {
	if c, ok := sshCanon[k]; ok {
		return c
	}
	return k
}

var (
	weakCiphers = []string{"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128", "arcfour256", "rijndael-cbc@lysator.liu.se"}
	weakMACs    = []string{"hmac-md5", "hmac-md5-96", "hmac-ripemd160", "hmac-sha1", "hmac-sha1-96", "umac-64@openssh.com", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-ripemd160-etm@openssh.com", "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com", "umac-64-etm@openssh.com"}
	weakKex     = []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "gss-gex-sha1-", "gss-group1-sha1-", "gss-group14-sha1-"}
)

const (
	strongCiphers = "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
	strongMACs    = "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256"
	strongKex     = "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256"
)

func weakIn(list string, weak []string) []string {
	var out []string
	for _, a := range strings.Split(list, ",") {
		a = strings.TrimSpace(strings.ToLower(a))
		for _, w := range weak {
			if a == w || (strings.HasSuffix(w, "-") && strings.HasPrefix(a, w)) {
				out = append(out, a)
			}
		}
	}
	return out
}

func sshChecks() []C {
	rules := []sshRule{
		{id: "SSH-01", sev: sCrit, title: "Direct root login over SSH is disabled",
			rationale: "Admins must log in as named users and escalate with sudo, giving accountability and removing the most-attacked account name.",
			refs:      []string{"CIS 5.2.x Ensure SSH root login is disabled", "STIG V-238218"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				v, _ := c.Get("permitrootlogin")
				d := []string{c.describe("permitrootlogin")}
				fix := []string{"PermitRootLogin no"}
				switch strings.ToLower(v) {
				case "no":
					return true, false, d, nil
				case "prohibit-password", "without-password", "forced-commands-only":
					return false, true, append(d, "root can still log in with a key; enterprise baselines require 'no'"), fix
				}
				return false, false, d, fix
			}},
		{id: "SSH-02", sev: sHigh, title: "SSH password authentication is disabled (keys only)",
			rationale: "Password logins are exposed to brute-force and credential-stuffing; public-key (or certificate/MFA) authentication is the enterprise standard.",
			refs:      []string{"CIS 5.2.x", "NIST 800-53 IA-2"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				v, _ := c.Get("passwordauthentication")
				return strings.EqualFold(v, "no"), false, []string{c.describe("passwordauthentication")},
					[]string{"# FIRST make sure every admin can log in with a key (~/.ssh/authorized_keys)", "PasswordAuthentication no"}
			}},
		{id: "SSH-03", sev: sHigh, title: "Keyboard-interactive / challenge-response auth is disabled",
			rationale: "Keyboard-interactive via PAM re-enables password prompts even when PasswordAuthentication is 'no' (unless deliberately used for MFA).",
			refs:      []string{"CIS 5.2.x"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				v, _ := c.Get("kbdinteractiveauthentication")
				d := []string{c.describe("kbdinteractiveauthentication")}
				if strings.EqualFold(v, "no") {
					return true, false, d, nil
				}
				am := c.Values["authenticationmethods"]
				if strings.Contains(am, "publickey,keyboard-interactive") {
					return true, false, append(d, "used as second factor: AuthenticationMethods "+am), nil
				}
				return false, false, d, []string{"KbdInteractiveAuthentication no"}
			}},
		{id: "SSH-04", sev: sCrit, title: "SSH does not allow empty passwords",
			rationale: "Accounts with empty passwords would be reachable remotely without any credential.",
			refs:      []string{"CIS 5.2.x Ensure SSH PermitEmptyPasswords is disabled"},
			eval:      eqRule("permitemptypasswords", "no")},
		{id: "SSH-05", sev: sMed, title: "SSH MaxAuthTries is 4 or less",
			rationale: "Limits password/key guesses per connection and makes brute force noisy.",
			refs:      []string{"CIS 5.2.x Ensure SSH MaxAuthTries is set to 4 or less"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				v, _ := c.Get("maxauthtries")
				n := core.Atoi(v, 99)
				return n >= 1 && n <= 4, false, []string{c.describe("maxauthtries")}, []string{"MaxAuthTries 3"}
			}},
		{id: "SSH-06", sev: sLow, title: "SSH X11 forwarding is disabled",
			rationale: "X11 forwarding lets a compromised server attack the admin's desktop session; servers do not need it.",
			refs:      []string{"CIS 5.2.x Ensure SSH X11 forwarding is disabled"},
			eval:      eqRule("x11forwarding", "no")},
		{id: "SSH-07", sev: sLow, title: "SSH TCP/agent forwarding and tunnelling are disabled",
			rationale: "Forwarding turns the server into a pivot point into internal networks.",
			refs:      []string{"CIS 5.2.x Ensure SSH AllowTcpForwarding is disabled (L2)"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				var d, fix []string
				ok := true
				for _, k := range []string{"allowtcpforwarding", "allowagentforwarding", "permittunnel", "gatewayports"} {
					v, _ := c.Get(k)
					d = append(d, c.describe(k))
					if !strings.EqualFold(v, "no") {
						ok = false
						fix = append(fix, canonical(k)+" no")
					}
				}
				return ok, !ok, d, fix
			}},
		{id: "SSH-08", sev: sMed, title: "Idle SSH sessions are terminated",
			rationale: "Abandoned sessions on unlocked admin workstations are a common takeover vector. CIS: ClientAliveInterval ≤ 900 (15 min) with ClientAliveCountMax ≤ 3.",
			refs:      []string{"CIS 5.2.x Ensure SSH Idle Timeout Interval is configured"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				iv, _ := c.Get("clientaliveinterval")
				cm, _ := c.Get("clientalivecountmax")
				i, n := core.Atoi(iv, 0), core.Atoi(cm, 3)
				ok := i > 0 && i <= 900 && n >= 1 && n <= 3 && i*n <= 900
				return ok, false, []string{c.describe("clientaliveinterval"), c.describe("clientalivecountmax")},
					[]string{"ClientAliveInterval 300", "ClientAliveCountMax 3"}
			}},
		{id: "SSH-09", sev: sLow, title: "SSH LoginGraceTime is 60 seconds or less",
			rationale: "Shortens the window for unauthenticated connections and reduces DoS exposure.",
			refs:      []string{"CIS 5.2.x Ensure SSH LoginGraceTime is set to one minute or less"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				v, _ := c.Get("logingracetime")
				n := parseSSHTime(v)
				return n >= 1 && n <= 60, false, []string{c.describe("logingracetime")}, []string{"LoginGraceTime 60"}
			}},
		{id: "SSH-10", sev: sHigh, title: "Weak SSH ciphers, MACs and key-exchange algorithms are disabled",
			rationale: "CBC ciphers, MD5/SHA-1 MACs and SHA-1 Diffie-Hellman are deprecated and flagged by every compliance scanner (PCI-DSS, ssh-audit, Qualys).",
			refs:      []string{"CIS 5.2.x Ensure only strong Ciphers/MACs/KEX are used", "NIST SP 800-131A"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				var d, fix []string
				for _, a := range []struct {
					key, line string
					weak      []string
				}{{"ciphers", strongCiphers, weakCiphers}, {"macs", strongMACs, weakMACs}, {"kexalgorithms", strongKex, weakKex}} {
					v, known := c.Values[a.key]
					if !known {
						if a.key == "macs" {
							// OpenSSH's default MAC list includes hmac-sha1 and umac-64
							d = append(d, "macs: not set explicitly — OpenSSH defaults include hmac-sha1 and umac-64")
							fix = append(fix, a.line)
						} else {
							d = append(d, a.key+": not set explicitly — OpenSSH defaults apply")
						}
						continue
					}
					if w := weakIn(v, a.weak); len(w) > 0 {
						d = append(d, a.key+" weak: "+strings.Join(w, ", "))
						fix = append(fix, a.line)
					} else {
						d = append(d, a.key+": no weak algorithms")
					}
				}
				return len(fix) == 0, false, d, fix
			}},
		{id: "SSH-11", sev: sMed, title: "SSH access is limited to specific users or groups",
			rationale: "AllowGroups/AllowUsers ensures only intended administrators can log in, even if another account gets a key or password.",
			refs:      []string{"CIS 5.2.x Ensure SSH access is limited"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				var d []string
				for _, k := range []string{"allowusers", "allowgroups", "denyusers", "denygroups"} {
					if v := c.Multi[k]; len(v) > 0 {
						d = append(d, k+": "+strings.Join(v, " "))
					}
				}
				if len(d) > 0 {
					return true, false, d, nil
				}
				return false, false, []string{"no AllowUsers / AllowGroups / DenyUsers / DenyGroups directive"},
					[]string{"# FIRST add your admins, or you will be locked out:", "!groupadd -f sshusers && usermod -aG sshusers <admin-user>", "AllowGroups sshusers"}
			}},
		{id: "SSH-12", sev: sLow, title: "SSH pre-login warning banner is configured",
			rationale: "A legal 'authorised use only' banner is required by most corporate and regulatory policies.",
			refs:      []string{"CIS 5.2.x Ensure SSH warning banner is configured"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				v, _ := c.Get("banner")
				return v != "" && !strings.EqualFold(v, "none"), false, []string{c.describe("banner")}, []string{"Banner /etc/issue.net"}
			}},
		{id: "SSH-13", sev: sLow, title: "SSH LogLevel is INFO or VERBOSE",
			rationale: "VERBOSE logs the key fingerprint used for each login, which incident responders rely on.",
			refs:      []string{"CIS 5.2.x Ensure SSH LogLevel is appropriate"},
			eval:      eqRule("loglevel", "VERBOSE", "INFO")},
		{id: "SSH-14", sev: sLow, title: "SSH MaxStartups and MaxSessions are limited",
			rationale: "Limits unauthenticated connection floods and per-connection session multiplexing.",
			refs:      []string{"CIS 5.2.x Ensure SSH MaxStartups / MaxSessions are configured"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				ms, _ := c.Get("maxstartups")
				se, _ := c.Get("maxsessions")
				p := strings.Split(ms, ":")
				ok := core.Atoi(se, 99) <= 10
				if len(p) == 3 {
					ok = ok && core.Atoi(p[0], 99) <= 10 && core.Atoi(p[1], 99) <= 30 && core.Atoi(p[2], 999) <= 60
				} else {
					ok = ok && core.Atoi(ms, 99) <= 10
				}
				return ok, false, []string{c.describe("maxstartups"), c.describe("maxsessions")}, []string{"MaxStartups 10:30:60", "MaxSessions 10"}
			}},
		{id: "SSH-15", sev: sMed, title: "Host-based and rhosts authentication are disabled",
			rationale: "Legacy trust-relationship authentication lets one compromised host log into others without credentials.",
			refs:      []string{"CIS 5.2.x Ensure SSH IgnoreRhosts / HostbasedAuthentication"},
			eval: func(c *SSHDConfig) (bool, bool, []string, []string) {
				ir, _ := c.Get("ignorerhosts")
				hb, _ := c.Get("hostbasedauthentication")
				return strings.EqualFold(ir, "yes") && strings.EqualFold(hb, "no"), false,
					[]string{c.describe("ignorerhosts"), c.describe("hostbasedauthentication")},
					[]string{"IgnoreRhosts yes", "HostbasedAuthentication no"}
			}},
		{id: "SSH-16", sev: sLow, title: "Users cannot set environment options for sshd",
			rationale: "PermitUserEnvironment can be abused to bypass restrictions (e.g. LD_PRELOAD).",
			refs:      []string{"CIS 5.2.x Ensure SSH PermitUserEnvironment is disabled"},
			eval:      eqRule("permituserenvironment", "no")},
		{id: "SSH-17", sev: sLow, title: "SSH uses PAM",
			rationale: "PAM enforces account lockout, password expiry and session limits for SSH logins.",
			refs:      []string{"CIS 5.2.x Ensure SSH PAM is enabled"},
			eval:      eqRule("usepam", "yes")},
	}
	out := make([]C, 0, len(rules)+1)
	for _, r := range rules {
		out = append(out, sshCheck(r))
	}
	out = append(out, C{
		ID: "SSH-18", Category: "ssh", Severity: sHigh,
		Title:      "SSH daemon config and host private keys are protected",
		Rationale:  "Readable host private keys allow server impersonation (MITM); a writable sshd_config allows backdoors.",
		References: []string{"CIS 5.2.1-5.2.3 Ensure permissions on SSH files"},
		Run: func(e *E) R {
			if !sshInstalled(e) {
				return skip("OpenSSH server is not installed")
			}
			specs := []permSpec{{Path: "/etc/ssh/sshd_config", MaxMode: 0600}}
			for _, f := range e.Glob("/etc/ssh/sshd_config.d/*.conf") {
				specs = append(specs, permSpec{Path: f, MaxMode: 0600})
			}
			for _, f := range e.Glob("/etc/ssh/ssh_host_*_key") {
				specs = append(specs, permSpec{Path: f, MaxMode: 0640, Groups: []string{"root", "ssh_keys"}})
			}
			for _, f := range e.Glob("/etc/ssh/ssh_host_*_key.pub") {
				specs = append(specs, permSpec{Path: f, MaxMode: 0644})
			}
			res := permResult(e, specs)
			// private keys owned by group root must be 0600
			for _, f := range e.Glob("/etc/ssh/ssh_host_*_key") {
				if fi, err := e.Stat(f); err == nil && e.GroupName(fi.GID) == "root" && fi.Mode&0040 != 0 {
					res.Status = core.StatusFail
					res.Details = append(res.Details, f+": group-readable by root group; should be 0600")
					res.Remediation = strings.TrimSpace(res.Remediation + "\nchmod 0600 " + core.ShellQuote(f))
				}
			}
			return res
		},
	})
	out = append(out, C{
		ID: "SSH-19", Category: "ssh", Severity: sMed,
		Title:      "No weak (DSA or short RSA) SSH host keys",
		Rationale:  "DSA keys and RSA keys below 3072 bits fall short of current NIST guidance.",
		References: []string{"NIST SP 800-57", "ssh-audit"},
		Run: func(e *E) R {
			if !sshInstalled(e) {
				return skip("OpenSSH server is not installed")
			}
			var bad, good []string
			for _, f := range e.Glob("/etc/ssh/ssh_host_*_key.pub") {
				base := filepath.Base(f)
				if strings.Contains(base, "_dsa_") {
					bad = append(bad, base+": DSA key (deprecated)")
					continue
				}
				if strings.Contains(base, "_rsa_") && e.HasCmd("ssh-keygen") {
					r := e.Run("ssh-keygen", "-l", "-f", f)
					if f := strings.Fields(r.Out); len(f) > 0 {
						if bits := core.Atoi(f[0], 0); bits > 0 && bits < 3072 {
							bad = append(bad, fmt.Sprintf("%s: RSA %d bits (< 3072)", base, bits))
							continue
						}
					}
				}
				good = append(good, base)
			}
			if len(bad) > 0 {
				return fail(bad...).WithFix("rm /etc/ssh/ssh_host_dsa_key*   # if present\nssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N '' # (replace weak RSA; clients will see a new host key)\nsystemctl reload " + sshService(e))
			}
			if len(good) == 0 {
				return skip("no host public keys readable")
			}
			return pass(good...)
		},
	})
	return out
}

// parseSSHTime converts sshd time format (e.g. 2m, 90, 1m30s) to seconds.
func parseSSHTime(v string) int {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return 0
	}
	total, cur := 0, 0
	digits := false
	for _, ch := range v {
		switch {
		case ch >= '0' && ch <= '9':
			cur = cur*10 + int(ch-'0')
			digits = true
		default:
			mult := map[rune]int{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[ch]
			if mult == 0 {
				return -1
			}
			total += cur * mult
			cur, digits = 0, false
		}
	}
	if digits {
		total += cur
	}
	return total
}
