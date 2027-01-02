//go:build !windows

package checks

import (
	"fmt"
	"path/filepath"
	"strings"
)

func cronChecks() []C {
	return []C{
		{
			ID: "CRON-01", Category: "cron", Severity: sMed,
			Title:      "cron configuration files and directories are root-only",
			Rationale:  "Writable cron files let a user schedule commands that run as root (persistence and privilege escalation).",
			References: []string{"CIS 5.1.2-5.1.7 Ensure permissions on /etc/crontab and cron directories"},
			Run: func(e *E) R {
				if !e.Exists("/etc/crontab") && !e.IsDir("/etc/cron.d") {
					return skip("cron is not installed")
				}
				specs := []permSpec{{Path: "/etc/crontab", MaxMode: 0600, Optional: true}}
				for _, d := range []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.d"} {
					specs = append(specs, permSpec{Path: d, MaxMode: 0700, Optional: true})
				}
				return permResult(e, specs)
			},
		},
		{
			ID: "CRON-02", Category: "cron", Severity: sLow,
			Title:      "cron and at are restricted to authorised users",
			Rationale:  "An allow-list (cron.allow / at.allow) stops ordinary and service accounts from creating scheduled jobs.",
			References: []string{"CIS 5.1.8-5.1.9 Ensure cron/at is restricted to authorized users"},
			Run: func(e *E) R {
				var bad, good []string
				if e.Exists("/etc/crontab") || e.HasCmd("crontab") {
					if e.Exists("/etc/cron.allow") {
						good = append(good, "/etc/cron.allow exists")
					} else {
						bad = append(bad, "/etc/cron.allow does not exist")
					}
				}
				if e.HasCmd("at") {
					if e.Exists("/etc/at.allow") {
						good = append(good, "/etc/at.allow exists")
					} else {
						bad = append(bad, "/etc/at.allow does not exist")
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix("touch /etc/cron.allow /etc/at.allow && chown root:root /etc/cron.allow /etc/at.allow && chmod 0640 /etc/cron.allow /etc/at.allow\n# add authorised users (one per line); root is always allowed")
				}
				if len(good) == 0 {
					return skip("cron/at not installed")
				}
				return pass(good...)
			},
		},
		{
			ID: "CRON-03", Category: "cron", Severity: sInfo,
			Title:      "Inventory: scheduled jobs (cron, systemd timers)",
			Rationale:  "Scheduled tasks are a favourite persistence mechanism. Review unknown jobs.",
			References: []string{"MITRE ATT&CK T1053"},
			Run: func(e *E) R {
				var d []string
				for _, f := range e.Glob("/etc/cron.d/*") {
					n := 0
					for _, l := range e.ConfigLines(f) {
						if !strings.Contains(strings.Fields(l)[0], "=") {
							n++
						}
					}
					d = append(d, fmt.Sprintf("%s (%d job(s))", f, n))
				}
				var users []string
				for _, g := range []string{"/var/spool/cron/crontabs/*", "/var/spool/cron/*"} {
					for _, f := range e.Glob(g) {
						if !e.IsDir(f) {
							users = append(users, filepath.Base(f))
						}
					}
				}
				if len(users) > 0 {
					d = append(d, "user crontabs: "+strings.Join(dedup(users), ", "))
				} else if !e.IsRoot {
					d = append(d, "user crontabs: run as root to list")
				}
				if e.Systemd() {
					r := e.Run("systemctl", "list-timers", "--all", "--no-legend", "--no-pager")
					n := 0
					for _, l := range strings.Split(strings.TrimSpace(r.Out), "\n") {
						if strings.TrimSpace(l) != "" {
							n++
						}
					}
					d = append(d, fmt.Sprintf("systemd timers: %d", n))
				}
				return info(d...)
			},
		},
	}
}
