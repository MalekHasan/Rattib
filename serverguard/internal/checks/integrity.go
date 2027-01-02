//go:build !windows

package checks

import (
	"strings"
	"time"
)

var edrAgents = []struct{ unit, proc, name string }{
	{"falcon-sensor", "falcon-sensor", "CrowdStrike Falcon"}, {"sentinelone", "sentinelone-agent", "SentinelOne"},
	{"mdatp", "wdavdaemon", "Microsoft Defender for Endpoint"}, {"cbagentd", "cbagentd", "Carbon Black"},
	{"ds_agent", "ds_agent", "Trend Micro Deep Security"}, {"tmxbc", "tmxbc", "Trend Micro Vision One"},
	{"sophos-spl", "sophos_threat_detector", "Sophos"}, {"esets", "esets_daemon", "ESET"},
	{"cylancesvc", "cylancesvc", "Cylance"}, {"elastic-agent", "elastic-endpoint", "Elastic Defend"},
	{"wazuh-agent", "wazuh-agentd", "Wazuh"}, {"ossec", "ossec-agentd", "OSSEC"},
	{"osqueryd", "osqueryd", "osquery"}, {"clamav-daemon", "clamd", "ClamAV"}, {"clamd@scan", "clamd", "ClamAV"},
	{"qualys-cloud-agent", "qualys-cloud-ag", "Qualys Cloud Agent"}, {"nessusagent", "nessus-agent-mod", "Tenable Nessus Agent"},
	{"rapid7-ir-agent", "ir_agent", "Rapid7 Insight Agent"}, {"aws-guardduty-agent", "amazon-guardduty-agent", "AWS GuardDuty runtime agent"},
	{"falco", "falco", "Falco"}, {"auoms", "auoms", "Azure Defender (auoms)"},
}

func fimTools(e *E) []string {
	var out []string
	if e.HasCmd("aide") {
		db := ""
		for _, p := range []string{"/var/lib/aide/aide.db", "/var/lib/aide/aide.db.gz", "/var/lib/aide/aide.db.new"} {
			if e.Exists(p) {
				db = p
				break
			}
		}
		if db != "" {
			out = append(out, "AIDE (database "+db+")")
		} else {
			out = append(out, "AIDE installed but database NOT initialised")
		}
	}
	if e.HasCmd("tripwire") {
		out = append(out, "Tripwire")
	}
	if e.HasCmd("samhain") {
		out = append(out, "Samhain")
	}
	for _, a := range []struct{ unit, proc, name string }{{"wazuh-agent", "wazuh-syscheckd", "Wazuh syscheck"}, {"ossec", "ossec-syscheckd", "OSSEC syscheck"}} {
		if e.UnitActive(a.unit) || e.ProcessRunning(a.proc) {
			out = append(out, a.name)
		}
	}
	return out
}

func integrityChecks() []C {
	return []C{
		{
			ID: "INT-01", Category: "integrity", Severity: sHigh,
			Title:      "File integrity monitoring (AIDE/Tripwire/Wazuh) is installed and initialised",
			Rationale:  "FIM detects tampering with binaries and configuration (rootkits, backdoored sshd). Required by PCI-DSS 11.5 and most enterprise baselines.",
			References: []string{"CIS 1.3.1 Ensure AIDE is installed", "PCI-DSS 11.5.2"},
			Run: func(e *E) R {
				t := fimTools(e)
				ok := false
				for _, x := range t {
					if !strings.Contains(x, "NOT initialised") {
						ok = true
					}
				}
				if ok {
					return pass(t...)
				}
				fix := e.Install("aide", "aide")
				if e.OS.Family == "debian" {
					fix += "\naideinit && cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db"
				} else {
					fix += "\naide --init && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz"
				}
				if len(t) == 0 {
					t = []string{"no file integrity monitoring tool found"}
				}
				return fail(t...).WithFix(fix)
			},
		},
		{
			ID: "INT-02", Category: "integrity", Severity: sMed,
			Title:      "File integrity checks run on a schedule",
			Rationale:  "An integrity database is useless unless it is compared regularly and the results are reviewed.",
			References: []string{"CIS 1.3.2 Ensure filesystem integrity is regularly checked"},
			Run: func(e *E) R {
				var d []string
				for _, t := range []string{"aidecheck.timer", "dailyaidecheck.timer", "aide-check.timer"} {
					if e.UnitEnabled(t) || e.UnitActive(t) {
						d = append(d, t+" enabled")
					}
				}
				for _, f := range append(e.Glob("/etc/cron.daily/*aide*"), e.Glob("/etc/cron.weekly/*aide*")...) {
					d = append(d, f)
				}
				d = append(d, grepFiles(e, regexpMust(`aide\s+(--check|-C)`), "/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/root", "/var/spool/cron/crontabs/root")...)
				for _, x := range fimTools(e) {
					if strings.HasPrefix(x, "Wazuh") || strings.HasPrefix(x, "OSSEC") {
						d = append(d, x+" (continuous)")
					}
				}
				if len(d) > 0 {
					return pass(d...)
				}
				if len(fimTools(e)) == 0 {
					return fail("no FIM tool installed (see INT-01)")
				}
				return fail("AIDE is installed but no scheduled check was found").WithFix("echo '0 5 * * * root /usr/bin/aide --check' > /etc/cron.d/aide   # RHEL path: /usr/sbin/aide")
			},
		},
		{
			ID: "INT-03", Category: "integrity", Severity: sHigh,
			Title:      "Brute-force protection (fail2ban / CrowdSec / sshguard) is active",
			Rationale:  "Automatically bans IPs that repeatedly fail authentication, stopping the constant SSH/HTTP password spraying every Internet-facing host receives.",
			References: []string{"NIST 800-53 AC-7", "CIS Controls v8 13.x"},
			Run: func(e *E) R {
				if e.ServiceRunning("fail2ban", "fail2ban-server") {
					d := []string{"fail2ban is running"}
					if e.IsRoot && e.HasCmd("fail2ban-client") {
						r := e.RunT(15*time.Second, "fail2ban-client", "status")
						for _, l := range strings.Split(r.Out, "\n") {
							if strings.Contains(l, "Jail list") {
								d = append(d, strings.TrimSpace(strings.TrimLeft(l, "`|- ")))
								if !strings.Contains(l, "ssh") && sshInstalled(e) {
									return warn(append(d, "no sshd jail enabled")...).WithFix("printf '[sshd]\\nenabled = true\\nport = " + strings.Join(sshPorts(e), ",") + "\\nmaxretry = 5\\nbantime = 1h\\n' > /etc/fail2ban/jail.d/sshd.local && systemctl restart fail2ban")
								}
							}
						}
					}
					return pass(d...)
				}
				for _, s := range []struct{ unit, proc, name string }{{"crowdsec", "crowdsec", "CrowdSec"}, {"sshguard", "sshguard", "sshguard"}} {
					if e.ServiceRunning(s.unit, s.proc) {
						return pass(s.name + " is running")
					}
				}
				return fail("no fail2ban, CrowdSec or sshguard running").WithFix(e.Install("fail2ban", "fail2ban") + "   # RHEL: from EPEL\nprintf '[sshd]\\nenabled = true\\nport = " + strings.Join(sshPorts(e), ",") + "\\nmaxretry = 5\\nbantime = 1h\\n' > /etc/fail2ban/jail.d/sshd.local\nsystemctl enable --now fail2ban")
			},
		},
		{
			ID: "INT-04", Category: "integrity", Severity: sMed,
			Title:      "An endpoint security (EDR/AV/HIDS) agent is running",
			Rationale:  "Large organisations run EDR or HIDS on every server for malware detection, threat hunting and incident response.",
			References: []string{"CIS Controls v8 10.1", "PCI-DSS 5.2", "NIST 800-53 SI-3/SI-4"},
			Run: func(e *E) R {
				var d []string
				for _, a := range edrAgents {
					if e.UnitActive(a.unit) || e.ProcessRunning(a.proc) {
						d = append(d, a.name)
					}
				}
				if len(d) > 0 {
					return pass("running: " + strings.Join(dedup(d), ", "))
				}
				return warn("no EDR / antivirus / HIDS agent detected").WithFix("# deploy your organisation's EDR (CrowdStrike, Defender for Endpoint, SentinelOne, Wazuh, Elastic Defend, ...)\n# open-source minimum: " + e.Install("clamav clamav-daemon", "clamav clamd") + " (or Wazuh agent)")
			},
		},
		{
			ID: "INT-05", Category: "integrity", Severity: sLow,
			Title:      "A rootkit scanner is available (rkhunter / chkrootkit)",
			Rationale:  "Provides a second, independent check for known rootkits and suspicious system changes.",
			References: []string{"Lynis HRDN", "CIS Controls v8 10.x"},
			Run: func(e *E) R {
				var d []string
				for _, t := range []string{"rkhunter", "chkrootkit"} {
					if e.HasCmd(t) {
						d = append(d, t)
					}
				}
				if len(d) > 0 {
					return pass("installed: " + strings.Join(d, ", "))
				}
				return warn("no rootkit scanner installed").WithFix(e.Install("rkhunter", "rkhunter") + "\nrkhunter --propupd && rkhunter --check --sk")
			},
		},
	}
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
