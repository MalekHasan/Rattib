//go:build !windows

package checks

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"

	"serverguard/internal/core"
)

const auditRulesFix = `# Quickest: install the STIG/CIS sample rules shipped with auditd
#   RHEL:   cp /usr/share/audit/sample-rules/{10-base-config,30-stig,99-finalize}.rules /etc/audit/rules.d/
#   Debian: cp /usr/share/doc/auditd/examples/rules/{10-base-config,30-stig,99-finalize}.rules* /etc/audit/rules.d/ (gunzip if needed)
# or minimal x86_64 rules:
cat > /etc/audit/rules.d/50-baseline.rules <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/selinux -p wa -k MAC-policy
-w /etc/apparmor.d -p wa -k MAC-policy
-a always,exit -F arch=b64 -S fchmodat,fchownat,setxattr,removexattr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b64 -S unlinkat,renameat -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation
-w /usr/bin/sudo -p x -k privileged
EOF
augenrules --load`

type auditGroup struct {
	name string
	re   *regexp.Regexp
}

var auditGroups = []auditGroup{
	{"identity (/etc/passwd, /etc/shadow, /etc/group)", regexp.MustCompile(`/etc/shadow`)},
	{"sudoers changes", regexp.MustCompile(`/etc/sudoers`)},
	{"login records (lastlog/faillock)", regexp.MustCompile(`/var/log/lastlog|/var/run/faillock|/var/log/faillog|/var/log/tallylog`)},
	{"session records (wtmp/btmp/utmp)", regexp.MustCompile(`wtmp|btmp|utmp`)},
	{"time changes", regexp.MustCompile(`adjtimex|settimeofday|clock_settime|/etc/localtime`)},
	{"network/hostname changes", regexp.MustCompile(`sethostname|setdomainname|/etc/hosts\b|/etc/hostname`)},
	{"MAC policy changes", regexp.MustCompile(`/etc/selinux|/etc/apparmor`)},
	{"permission/ownership changes", regexp.MustCompile(`chmod|chown|setxattr`)},
	{"failed file access (EACCES/EPERM)", regexp.MustCompile(`EACCES|EPERM`)},
	{"filesystem mounts", regexp.MustCompile(`-S\s+\S*mount|\bmount\b.*-k`)},
	{"file deletion", regexp.MustCompile(`unlink|rename`)},
	{"kernel module loading", regexp.MustCompile(`init_module|finit_module|delete_module|/insmod|/modprobe|/kmod`)},
	{"privilege escalation / sudo", regexp.MustCompile(`execve|/usr/bin/sudo|/usr/bin/su\b|privileged`)},
}

func auditRules(e *E) (string, string) {
	if e.IsRoot && e.HasCmd("auditctl") {
		r := e.Run("auditctl", "-l")
		if r.OK() && !strings.Contains(r.Out, "No rules") {
			return r.Out, "auditctl -l (loaded rules)"
		}
	}
	s, _ := readConfDir(e, "/etc/audit/audit.rules", "/etc/audit/rules.d/*.rules")
	return s, "rule files in /etc/audit"
}

var logAgents = []struct{ proc, unit, name string }{
	{"filebeat", "filebeat", "Elastic Filebeat"}, {"auditbeat", "auditbeat", "Elastic Auditbeat"},
	{"elastic-agent", "elastic-agent", "Elastic Agent"}, {"fluent-bit", "fluent-bit", "Fluent Bit"},
	{"td-agent-bit", "td-agent-bit", "Fluent Bit"}, {"fluentd", "fluentd", "Fluentd"}, {"td-agent", "td-agent", "Fluentd"},
	{"splunkd", "SplunkForwarder", "Splunk Universal Forwarder"}, {"vector", "vector", "Vector"},
	{"wazuh-agentd", "wazuh-agent", "Wazuh agent"}, {"ossec-agentd", "ossec", "OSSEC agent"},
	{"agent", "datadog-agent", "Datadog agent"}, {"promtail", "promtail", "Grafana Promtail"}, {"alloy", "alloy", "Grafana Alloy"},
	{"otelcol", "otelcol", "OpenTelemetry Collector"}, {"otelcol-contrib", "otelcol-contrib", "OpenTelemetry Collector"},
	{"nxlog", "nxlog", "NXLog"}, {"amazon-cloudwatch-agent", "amazon-cloudwatch-agent", "AWS CloudWatch agent"},
	{"google_cloud_ops_agent_engine", "google-cloud-ops-agent", "Google Ops Agent"}, {"mdsd", "azuremonitoragent", "Azure Monitor Agent"},
	{"falcon-sensor", "falcon-sensor", "CrowdStrike Falcon (telemetry)"},
}

func loggingChecks() []C {
	return []C{
		{
			ID: "LOG-01", Category: "logging", Severity: sHigh,
			Title:      "auditd is installed and running",
			Rationale:  "The Linux audit framework records security-relevant events (logins, privilege use, file tampering) needed for forensics and compliance (PCI-DSS 10, SOX, ISO 27001).",
			References: []string{"CIS 4.1.1.x Ensure auditd is installed and enabled", "NIST 800-53 AU-2/AU-12"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container: auditing is done by the host kernel")
				}
				inst := e.HasCmd("auditd") || e.HasCmd("auditctl")
				run := e.ServiceRunning("auditd", "auditd")
				en := e.UnitEnabled("auditd")
				d := []string{fmt.Sprintf("installed: %v, running: %v, enabled at boot: %v", inst, run, en)}
				if inst && run && (en || !e.Systemd()) {
					return pass(d...)
				}
				return fail(d...).WithFix(e.Install("auditd audispd-plugins", "audit") + "\nsystemctl enable --now auditd")
			},
		},
		{
			ID: "LOG-02", Category: "logging", Severity: sLow,
			Title:      "Auditing starts at boot (audit=1, adequate backlog)",
			Rationale:  "Without audit=1 processes started before auditd are not auditable; a small backlog drops events under load.",
			References: []string{"CIS 4.1.1.3-4.1.1.4 Ensure auditing for processes prior to auditd / audit_backlog_limit"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				cl := e.KernelCmdline()
				a := regexp.MustCompile(`\baudit=1\b`).MatchString(cl)
				m := regexp.MustCompile(`audit_backlog_limit=(\d+)`).FindStringSubmatch(cl)
				bl := 0
				if m != nil {
					bl = core.Atoi(m[1], 0)
				}
				d := []string{fmt.Sprintf("audit=1: %v, audit_backlog_limit: %d", a, bl)}
				if a && bl >= 8192 {
					return pass(d...)
				}
				fix := "# add to GRUB_CMDLINE_LINUX in /etc/default/grub:  audit=1 audit_backlog_limit=8192\n"
				if e.OS.Family == "rhel" {
					fix += "grubby --update-kernel ALL --args 'audit=1 audit_backlog_limit=8192'"
				} else {
					fix += "update-grub"
				}
				return warn(d...).WithFix(fix)
			},
		},
		{
			ID: "LOG-03", Category: "logging", Severity: sHigh,
			Title:      "Audit rules cover the key security events",
			Rationale:  "auditd without rules records almost nothing. CIS/STIG require rules for identity changes, sudoers, logins, time, permission changes, module loading and privileged commands.",
			References: []string{"CIS 4.1.3.x Configure auditd rules", "DISA STIG"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				if !e.HasCmd("auditctl") && !e.Exists("/etc/audit") {
					return fail("auditd is not installed (see LOG-01)").WithFix(auditRulesFix)
				}
				rules, src := auditRules(e)
				var miss, have []string
				for _, g := range auditGroups {
					if g.re.MatchString(rules) {
						have = append(have, g.name)
					} else {
						miss = append(miss, g.name)
					}
				}
				d := []string{fmt.Sprintf("source: %s — %d/%d event groups covered", src, len(have), len(auditGroups))}
				if len(miss) > 0 {
					d = append(d, "missing: "+strings.Join(miss, "; "))
				}
				if !regexp.MustCompile(`(?m)^\s*-e\s+2`).MatchString(rules) && !strings.Contains(rules, "enabled 2") {
					d = append(d, "note: rules are not immutable (-e 2) — an attacker with root can silently remove them")
				}
				switch {
				case len(miss) == 0:
					return pass(d...)
				case len(have) >= len(auditGroups)/2:
					return warn(d...).WithFix(auditRulesFix)
				}
				return fail(d...).WithFix(auditRulesFix)
			},
		},
		{
			ID: "LOG-04", Category: "logging", Severity: sLow,
			Title:      "Audit logs are retained and disk-full is handled",
			Rationale:  "Default rotation silently deletes old audit evidence; when the disk fills auditing must not stop silently.",
			References: []string{"CIS 4.1.2.x Configure Data Retention"},
			Run: func(e *E) R {
				if !e.Exists("/etc/audit/auditd.conf") {
					return skip("auditd not installed")
				}
				kv := core.ParseKV(strings.Join(e.ReadLines("/etc/audit/auditd.conf"), "\n"))
				var bad []string
				d := []string{}
				for _, c := range []struct {
					k    string
					good []string
				}{
					{"max_log_file_action", []string{"keep_logs", "rotate"}},
					{"space_left_action", []string{"email", "exec", "single", "halt", "syslog"}},
					{"admin_space_left_action", []string{"single", "halt", "suspend"}},
					{"disk_full_action", []string{"single", "halt", "suspend", "syslog"}},
				} {
					v := strings.ToLower(kv[c.k])
					d = append(d, c.k+" = "+orDash(v))
					if !contains(c.good, v) {
						bad = append(bad, c.k)
					}
				}
				if strings.ToLower(kv["max_log_file_action"]) == "rotate" && core.Atoi(kv["num_logs"], 5) < 10 {
					d = append(d, "num_logs = "+orDash(kv["num_logs"])+" (rotation keeps few files — ship logs off-host)")
				}
				if len(bad) == 0 {
					return pass(d...)
				}
				return warn(d...).WithFix("sed -ri 's/^\\s*max_log_file_action.*/max_log_file_action = keep_logs/; s/^\\s*space_left_action.*/space_left_action = email/; s/^\\s*admin_space_left_action.*/admin_space_left_action = single/' /etc/audit/auditd.conf\nsystemctl restart auditd || service auditd restart")
			},
		},
		{
			ID: "LOG-05", Category: "logging", Severity: sHigh,
			Title:      "A system logging service is active with persistent logs",
			Rationale:  "Logs must survive reboots for incident investigation; volatile journald storage loses everything at reboot.",
			References: []string{"CIS 4.2.x Configure Logging"},
			Run: func(e *E) R {
				var d []string
				ok := false
				for _, u := range []string{"rsyslog", "syslog-ng"} {
					if e.ServiceRunning(u, strings.ReplaceAll(u, "rsyslog", "rsyslogd")) {
						ok = true
						d = append(d, u+" is running")
					}
				}
				jc, _ := readConfDir(e, "/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/*.conf", "/usr/lib/systemd/journald.conf.d/*.conf")
				storage := strings.ToLower(core.ParseKV(jc)["storage"])
				persistent := storage == "persistent" || ((storage == "" || storage == "auto") && e.IsDir("/var/log/journal"))
				if e.ProcessRunning("systemd-journald") || e.UnitActive("systemd-journald") {
					d = append(d, fmt.Sprintf("journald running, Storage=%s, persistent: %v", orDash(storage), persistent))
					if persistent {
						ok = true
					}
				}
				if ok {
					return pass(d...)
				}
				if len(d) == 0 {
					d = []string{"no syslog daemon or persistent journal found"}
				}
				return fail(d...).WithFix(e.Install("rsyslog", "rsyslog") + "\nsystemctl enable --now rsyslog\n# or persistent journal:\nmkdir -p /var/log/journal && systemd-tmpfiles --create --prefix /var/log/journal && systemctl restart systemd-journald")
			},
		},
		{
			ID: "LOG-06", Category: "logging", Severity: sMed,
			Title:      "Logs are forwarded to a central log server / SIEM",
			Rationale:  "Attackers with root delete local logs. Enterprises ship logs in near real-time to a SIEM (Splunk, Elastic, Sentinel, QRadar, Wazuh) for detection and tamper-proof retention.",
			References: []string{"CIS 4.2.1.x Ensure rsyslog is configured to send logs to a remote log host", "PCI-DSS 10.3.3", "NIST 800-53 AU-4(1)/AU-9(2)"},
			Run: func(e *E) R {
				var d []string
				for _, l := range grepFiles(e, regexp.MustCompile(`(^|\s)@@?[\[\w]|omfwd|omrelp|omelasticsearch|omkafka`), "/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf") {
					d = append(d, "rsyslog forwarding: "+l)
				}
				for _, l := range grepFiles(e, regexp.MustCompile(`\b(network|tcp|udp|syslog)\s*\(`), "/etc/syslog-ng/syslog-ng.conf", "/etc/syslog-ng/conf.d/*.conf") {
					if strings.Contains(l, "destination") || strings.Contains(l, "network(") || strings.Contains(l, "tcp(") {
						d = append(d, "syslog-ng destination: "+l)
					}
				}
				if e.UnitActive("systemd-journal-upload") {
					d = append(d, "systemd-journal-upload is active")
				}
				for _, a := range logAgents {
					if e.UnitActive(a.unit) || (a.proc != "agent" && e.ProcessRunning(a.proc)) {
						d = append(d, a.name+" is running")
					}
				}
				if len(d) > 0 {
					return pass(core.Truncate(d, 8)...)
				}
				return fail("no remote syslog target or log-shipping agent found").WithFix(
					"# rsyslog over TCP (use TLS/RELP in production):\necho '*.* @@siem.example.com:514' > /etc/rsyslog.d/90-remote.conf && systemctl restart rsyslog\n# or deploy your SIEM agent (Wazuh, Splunk UF, Elastic Agent, Fluent Bit, Azure Monitor Agent, ...)")
			},
		},
		{
			ID: "LOG-07", Category: "logging", Severity: sMed,
			Title:      "Log files are not writable or readable by unprivileged users",
			Rationale:  "World-readable auth logs leak usernames and mistyped passwords; writable logs can be falsified.",
			References: []string{"CIS 4.2.3 Ensure all logfiles have appropriate access configured"},
			Run: func(e *E) R {
				sensitive := regexp.MustCompile(`^(auth\.log|secure|messages|syslog|kern\.log|sudo\.log|audit\.log|btmp|faillog|cloud-init\.log|daemon\.log|maillog|mail\.log)(\.\d+)?$`)
				var ww, wr []string
				root := e.P("/var/log")
				_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
					if err != nil {
						return nil
					}
					if d.IsDir() && strings.Count(strings.TrimPrefix(p, root), "/") > 2 {
						return filepath.SkipDir
					}
					if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
						return nil
					}
					hp := "/var/log" + strings.TrimPrefix(p, root)
					fi, err := e.Stat(hp)
					if err != nil {
						return nil
					}
					if fi.Mode&0002 != 0 {
						ww = append(ww, hp+" "+core.Octal(fi.Mode))
					} else if fi.Mode&0004 != 0 && sensitive.MatchString(d.Name()) {
						wr = append(wr, hp+" "+core.Octal(fi.Mode))
					}
					return nil
				})
				switch {
				case len(ww) > 0:
					return fail(append(core.Truncate(ww, 10), core.Truncate(wr, 10)...)...).WithFix("chmod o-rwx <file>   # for each file listed\n# and fix the creating service / logrotate 'create' mode")
				case len(wr) > 0:
					return warn(core.Truncate(wr, 15)...).WithFix("chmod o-r <file>   # for each file listed; in rsyslog set $FileCreateMode 0640")
				}
				return pass("no world-writable log files; sensitive logs are not world-readable")
			},
		},
		{
			ID: "LOG-08", Category: "logging", Severity: sLow,
			Title:      "Log rotation is configured",
			Rationale:  "Without rotation logs fill the disk and can stop services or auditing.",
			References: []string{"CIS 4.3 Ensure logrotate is configured"},
			Run: func(e *E) R {
				if e.Exists("/etc/logrotate.conf") && (e.HasCmd("logrotate")) {
					if e.Systemd() && !e.UnitEnabled("logrotate.timer") && !e.UnitActive("logrotate.timer") && !e.Exists("/etc/cron.daily/logrotate") {
						return warn("logrotate installed but neither logrotate.timer nor a cron.daily job is enabled").WithFix("systemctl enable --now logrotate.timer")
					}
					return pass("logrotate is installed and scheduled")
				}
				return fail("logrotate is not installed/configured").WithFix(e.Install("logrotate", "logrotate"))
			},
		},
		{
			ID: "LOG-09", Category: "logging", Severity: sMed,
			Title:      "Time is synchronised (chrony / timesyncd / ntpd)",
			Rationale:  "Accurate time is essential for log correlation across systems, Kerberos and TLS certificate validation.",
			References: []string{"CIS 2.1.x Ensure time synchronization is in use", "PCI-DSS 10.6"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container: the host clock is used")
				}
				svc := ""
				for _, u := range []string{"chronyd", "chrony", "systemd-timesyncd", "ntpd", "ntp", "ntpsec", "openntpd"} {
					if e.UnitActive(u) {
						svc = u
						break
					}
				}
				if svc == "" {
					if p, ok := e.FindProcess("chronyd", "ntpd", "systemd-timesyncd", "openntpd"); ok {
						svc = p.Comm
					}
				}
				if svc == "" {
					return fail("no time synchronisation service is running").WithFix(e.Install("chrony", "chrony") + "\nsystemctl enable --now " + map[bool]string{true: "chronyd", false: "chrony"}[e.OS.Family == "rhel"])
				}
				d := []string{svc + " is running"}
				if e.HasCmd("timedatectl") {
					r := e.Run("timedatectl", "show", "-p", "NTPSynchronized", "--value")
					if strings.TrimSpace(r.Out) == "no" {
						return warn(append(d, "clock is NOT synchronised yet (check NTP server reachability)")...).WithFix("chronyc sources -v   # or: timedatectl timesync-status")
					}
					if strings.TrimSpace(r.Out) == "yes" {
						d = append(d, "clock is synchronised")
					}
				}
				return pass(d...)
			},
		},
	}
}
