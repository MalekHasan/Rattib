//go:build !windows

package checks

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"serverguard/internal/core"
)

// writeTree creates files under dir. Keys are paths, values are content;
// a value of the form "mode:0600:<content>" sets permissions.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0644)
		if strings.HasPrefix(c, "mode:") {
			var m uint32
			for _, ch := range c[5:9] {
				m = m*8 + uint32(ch-'0')
			}
			mode = os.FileMode(m)
			c = c[10:]
		}
		if err := os.WriteFile(full, []byte(c), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(full, mode)
	}
}

func baseTree() map[string]string {
	return map[string]string{
		"etc/os-release":                           "ID=ubuntu\nID_LIKE=debian\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n",
		"etc/passwd":                               "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www:/var/www:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/bash\n",
		"etc/group":                                "root:x:0:\nshadow:x:42:\nsudo:x:27:alice\nalice:x:1000:\ndocker:x:999:alice\n",
		"etc/shadow":                               "mode:0640:root:$6$abc$def:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\nwww-data:*:19000:0:99999:7:::\ntoor::19000:0:99999:7:::\nalice:$1$md5$hash:19000:0:99999:7:::\n",
		"etc/login.defs":                           "PASS_MAX_DAYS 365\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nUMASK 027\nENCRYPT_METHOD SHA512\nUID_MIN 1000\n",
		"etc/issue":                                "Ubuntu 22.04 LTS \\n \\l\n",
		"etc/issue.net":                            "Authorized use only.\n",
		"proc/sys/kernel/randomize_va_space":       "2\n",
		"proc/sys/net/ipv4/ip_forward":             "1\n",
		"proc/sys/net/ipv4/tcp_syncookies":         "1\n",
		"etc/ssh/sshd_config":                      "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication no\nMaxAuthTries 3\nMatch User backup\n  PasswordAuthentication yes\n",
		"etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
	}
}

func runAll(t *testing.T, dir string) map[string]core.Finding {
	t.Helper()
	e := core.NewTestEnv(dir)
	rep := core.Run(e, All(), nil)
	out := map[string]core.Finding{}
	for _, f := range rep.Findings {
		if f.Status == core.StatusError {
			t.Errorf("%s crashed: %v", f.ID, f.Details)
		}
		out[f.ID] = f
	}
	return out
}

func TestFullRunOnFakeRoot(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, baseTree())
	r := runAll(t, dir)

	expect := map[string]core.Status{
		"ACC-01":  core.StatusFail, // toor has UID 0
		"ACC-02":  core.StatusFail, // toor has empty password
		"ACC-06":  core.StatusFail, // alice uses MD5
		"ACC-12":  core.StatusFail, // www-data has /bin/bash
		"ACC-04":  core.StatusFail, // shadow max 99999 for users with passwords
		"SSH-01":  core.StatusFail, // PermitRootLogin yes
		"SSH-02":  core.StatusFail, // cloud-init drop-in wins (first value)
		"SSH-05":  core.StatusPass, // MaxAuthTries 3
		"KRN-01":  core.StatusPass,
		"NET-01":  core.StatusFail,
		"NET-06":  core.StatusPass,
		"MISC-01": core.StatusFail, // /etc/issue discloses OS
		"UPD-05":  core.StatusPass, // 24.04 supported until 2029
	}
	for id, want := range expect {
		if got := r[id].Status; got != want {
			t.Errorf("%s: got %s want %s (details %v)", id, got, want, r[id].Details)
		}
	}
	if !strings.Contains(strings.Join(r["SSH-02"].Details, " "), "50-cloud-init.conf") {
		t.Errorf("SSH-02 should name the file that set the value: %v", r["SSH-02"].Details)
	}
	if !strings.Contains(r["SSH-02"].Remediation, "00-hardening.conf") {
		t.Errorf("SSH-02 fix should use a drop-in that sorts first: %s", r["SSH-02"].Remediation)
	}
}

func TestSSHFirstValueWinsAndMatchIgnored(t *testing.T) {
	dir := t.TempDir()
	tree := baseTree()
	tree["etc/ssh/sshd_config.d/00-hardening.conf"] = "PasswordAuthentication no\nPermitRootLogin no\n"
	writeTree(t, dir, tree)
	c := ParseSSHDFiles(core.NewTestEnv(dir), "/etc/ssh/sshd_config")
	if v, _ := c.Get("passwordauthentication"); v != "no" {
		t.Fatalf("PasswordAuthentication = %q, want no", v)
	}
	if v, _ := c.Get("permitrootlogin"); v != "no" {
		t.Fatalf("PermitRootLogin = %q, want no", v)
	}
	if !c.HasDropIn {
		t.Fatal("drop-in include not detected")
	}
}

func TestSSHEffective(t *testing.T) {
	c := ParseSSHDEffective("port 22\npermitrootlogin no\nallowgroups admins\nallowgroups ops\nciphers aes128-cbc,aes256-gcm@openssh.com\n")
	if v, ok := c.Get("permitrootlogin"); v != "no" || !ok {
		t.Fatal("permitrootlogin")
	}
	if len(c.Multi["allowgroups"]) != 2 {
		t.Fatal("allowgroups not accumulated")
	}
	if w := weakIn(c.Values["ciphers"], weakCiphers); len(w) != 1 || w[0] != "aes128-cbc" {
		t.Fatalf("weak ciphers: %v", w)
	}
}

func TestParseSSHTime(t *testing.T) {
	for in, want := range map[string]int{"60": 60, "2m": 120, "1m30s": 90, "0": 0, "1h": 3600} {
		if got := parseSSHTime(in); got != want {
			t.Errorf("%s: got %d want %d", in, got, want)
		}
	}
}

func TestNftParse(t *testing.T) {
	rs := `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		tcp dport 22 accept
	}
}`
	has, deny, v6, _ := ParseNftInput(rs)
	if !has || !deny || !v6 {
		t.Fatalf("policy drop inet: has=%v deny=%v v6=%v", has, deny, v6)
	}
	rs2 := `table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
		iif "lo" accept
		counter packets 10 bytes 600 drop
	}
}`
	has, deny, v6, _ = ParseNftInput(rs2)
	if !has || !deny || v6 {
		t.Fatalf("final drop ip: has=%v deny=%v v6=%v", has, deny, v6)
	}
	_, deny, _, _ = ParseNftInput(strings.Replace(rs2, "counter packets 10 bytes 600 drop", "ct state invalid drop\n\t\ttcp dport 22 accept", 1))
	if deny {
		t.Fatal("conditional drop must not count as default deny")
	}
	docker := "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n\tchain DOCKER {\n\t}\n}"
	if has, _, _, _ := ParseNftInput(docker); has {
		t.Fatal("empty accept INPUT chain (docker) must not count as a firewall")
	}
}

func TestIptablesParse(t *testing.T) {
	n, deny, _ := ParseIptablesInput("-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -j DROP\n")
	if n != 2 || !deny {
		t.Fatalf("n=%d deny=%v", n, deny)
	}
	_, deny, _ = ParseIptablesInput("-P INPUT ACCEPT\n")
	if deny {
		t.Fatal("accept policy")
	}
}

func TestProcNet(t *testing.T) {
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234 1 0 100 0 0 10 0\n" +
		"   1: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 5678 1 0 100 0 0 10 0\n" +
		"   2: 0F02000A:0016 0202000A:D3A4 01 00000000:00000000 00:00000000 00000000     0        0 9999 1 0 100 0 0 10 0\n"
	ls := ParseProcNet("tcp", tcp)
	if len(ls) != 2 {
		t.Fatalf("want 2 listeners, got %d", len(ls))
	}
	if !ls[0].Wildcard() || ls[0].Port != 22 {
		t.Fatalf("first: %v", ls[0])
	}
	if !ls[1].Loopback() || ls[1].Port != 6379 {
		t.Fatalf("second: %v", ls[1])
	}
	tcp6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4321 1 0 100 0 0 10 0\n"
	l6 := ParseProcNet("tcp6", tcp6)
	if len(l6) != 1 || !l6[0].Loopback() || l6[0].Port != 80 {
		t.Fatalf("ipv6 ::1:80 parse: %v", l6)
	}
}

func TestVersionLessAndEOL(t *testing.T) {
	if !versionLess("5.15.0-91-generic", "5.15.0-101-generic") {
		t.Fatal("numeric compare")
	}
	if versionLess("6.8.0-50", "6.8.0-50") {
		t.Fatal("equal")
	}
	d, v := EOLFor(core.OSInfo{ID: "rhel", VersionID: "8.9"})
	if d != "2029-05-31" || v != "8" {
		t.Fatalf("rhel 8.9 -> %s %s", d, v)
	}
	d, _ = EOLFor(core.OSInfo{ID: "centos", Name: "CentOS Stream", VersionID: "9"})
	if d != "2027-05-31" {
		t.Fatalf("stream 9 -> %s", d)
	}
}

func TestGTFO(t *testing.T) {
	for _, p := range []string{"/usr/bin/python3.12", "/bin/bash", "/usr/bin/find"} {
		if !isGTFO(p) {
			t.Errorf("%s should be dangerous", p)
		}
	}
	for _, p := range []string{"/usr/bin/sudo", "/usr/sbin/shutdown", "/usr/bin/ncat-helper"} {
		if isGTFO(p) {
			t.Errorf("%s should not be flagged", p)
		}
	}
}

func TestPermissionCheck(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"etc/passwd": "root:x:0:0::/root:/bin/bash\n", "etc/group": "root:x:0:\n", "etc/x": "mode:0666:data"})
	e := core.NewTestEnv(dir)
	bad, _, fixes := checkPerms(e, []permSpec{{Path: "/etc/x", MaxMode: 0644, Owners: []string{e.UserName(uint32(os.Getuid()))}, Groups: []string{e.GroupName(uint32(os.Getgid()))}}})
	if len(bad) != 1 || !strings.Contains(strings.Join(fixes, " "), "chmod 0644 /etc/x") {
		t.Fatalf("bad=%v fixes=%v", bad, fixes)
	}
}

func TestUniqueIDs(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range All() {
		if seen[c.ID] {
			t.Errorf("duplicate check ID %s", c.ID)
		}
		seen[c.ID] = true
		if c.Title == "" || c.Rationale == "" || c.Run == nil || core.CategoryIndex(c.Category) == len(core.Categories) {
			t.Errorf("%s: incomplete definition", c.ID)
		}
	}
}

// Suggested commands are pasted into a root shell: a file that any user can
// create must not be able to put a command of its own in there.
func TestSuggestedCommandsQuoteHostileNames(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/bash": "/usr/bin/bash", "/tmp/a b": "'/tmp/a b'", "/tmp/$(id)/bash": "'/tmp/$(id)/bash'",
		"/tmp/`id`": "'/tmp/`id`'", "/tmp/it's": `'/tmp/it'\''s'`, "": "''", "/tmp/a;id": "'/tmp/a;id'", "/tmp/a\nid": "'/tmp/a\nid'",
	} {
		if got := core.ShellQuote(in); got != want {
			t.Errorf("ShellQuote(%q) = %s, want %s", in, got, want)
		}
	}

	dir := t.TempDir()
	tree := baseTree()
	tree["tmp/$(touch PWNED)/bash"] = "x"
	tree["home/$(touch PWNED)/.rhosts"] = "x"
	tree["etc/passwd"] += "eve:x:1001:1001::/home/$(touch PWNED):/bin/bash\n"
	writeTree(t, dir, tree)
	if err := os.Chmod(filepath.Join(dir, "tmp/$(touch PWNED)/bash"), 0755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	r := runAll(t, dir)
	for _, id := range []string{"FILE-07", "ACC-17", "ACC-18"} {
		if r[id].Status != core.StatusFail || !strings.Contains(r[id].Remediation, "PWNED") {
			t.Fatalf("%s does not mention the file: %+v", id, r[id])
		}
	}
	// the real test: a shell runs every suggestion, with the commands themselves taken out
	sh := t.TempDir()
	for id, f := range r {
		if !strings.Contains(f.Remediation, "PWNED") {
			continue
		}
		script := "chmod() { :; }; chown() { :; }; rm() { :; }\n" + f.Remediation + "\n"
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Dir = sh
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", id, err, out)
		}
		if _, err := os.Stat(filepath.Join(sh, "PWNED")); err == nil {
			t.Fatalf("%s: the suggested fix ran a command from a file name:\n%s", id, f.Remediation)
		}
	}
}

// A firewall that only lets port 22 in, on a server whose SSH is elsewhere, locks its owner out.
func TestFirewallFixesKeepTheRealSSHPort(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "")
	ports := func(conf string, more map[string]string) []string {
		dir := t.TempDir()
		tree := baseTree()
		tree["etc/ssh/sshd_config"] = conf
		for k, v := range more {
			tree[k] = v
		}
		writeTree(t, dir, tree)
		return sshPorts(core.NewTestEnv(dir))
	}
	for _, c := range []struct {
		conf string
		more map[string]string
		want string
	}{
		{"PermitRootLogin no\n", nil, "22"},
		{"Port 2222\n", nil, "2222"},
		{"Port 2222\nPort 22\n", nil, "22 2222"},
		{"ListenAddress 10.0.0.1:2200\nListenAddress [::1]:2201\nListenAddress 10.0.0.1\n", nil, "2200 2201"},
		{"Include /etc/ssh/sshd_config.d/*.conf\n", map[string]string{"etc/ssh/sshd_config.d/port.conf": "Port 4422\n"}, "4422"},
		{"Port nonsense\nPort 99999\n", nil, "22"},
	} {
		if got := strings.Join(ports(c.conf, c.more), " "); got != c.want {
			t.Errorf("%q: ports %q, want %q", c.conf, got, c.want)
		}
	}
	// the port somebody is connected through stays open, whatever listens there
	dropbear := core.NewTestEnv(t.TempDir())
	dropbear.SSHPort = 2222
	if got := sshPorts(dropbear); len(got) != 1 || got[0] != "2222" {
		t.Errorf("another SSH server on port 2222: ports %q", got)
	}

	for family, os := range map[string]string{
		"debian": "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n",
		"rhel":   "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n",
	} {
		dir := t.TempDir()
		tree := baseTree()
		tree["etc/os-release"] = os
		tree["etc/ssh/sshd_config"] = "Port 2222\n"
		writeTree(t, dir, tree)
		r := runAll(t, dir)
		for _, id := range []string{"FW-01", "INT-03"} {
			fix := r[id].Remediation
			if !strings.Contains(fix, "2222") || strings.Contains(fix, "OpenSSH") || strings.Contains(fix, "service=ssh") {
				t.Errorf("%s %s: does not keep port 2222 open:\n%s", family, id, fix)
			}
		}
		// the port is opened before the firewall starts
		fix := r["FW-01"].Remediation
		start := strings.Index(fix, map[string]string{"debian": "ufw enable", "rhel": "systemctl enable --now firewalld"}[family])
		if open := strings.Index(fix, "2222"); start < 0 || open > start {
			t.Errorf("%s: port opened after the firewall starts:\n%s", family, fix)
		}
	}
}
