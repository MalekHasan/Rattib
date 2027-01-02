//go:build !windows

package checks

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"serverguard/internal/core"
)

type pendingUpdates struct {
	Security  int
	Total     int
	Supported bool
	Packages  []string
	Note      string
	Err       string
}

func countPending(e *E) pendingUpdates {
	return e.Cached("pending", func() any {
		p := pendingUpdates{}
		switch {
		case e.HasCmd("apt-get"):
			p.Supported = true
			r := e.RunT(90*time.Second, "apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade")
			if !r.Ran() {
				p.Err = "apt-get simulation failed: " + errText(r)
				break
			}
			for _, l := range core.SplitLines(r.Out) {
				if !strings.HasPrefix(l, "Inst ") {
					continue
				}
				p.Total++
				if strings.Contains(l, "-security") || strings.Contains(l, "Debian-Security") || strings.Contains(l, "esm-") {
					p.Security++
					if f := strings.Fields(l); len(f) > 1 {
						p.Packages = append(p.Packages, f[1])
					}
				}
			}
			if age, ok := aptCacheAge(e); ok && age > 7*24*time.Hour {
				p.Note = fmt.Sprintf("package lists are %d days old — run 'apt-get update' for an accurate count", int(age.Hours()/24))
			}
		case e.HasCmd("dnf") || e.HasCmd("yum"):
			p.Supported = true
			tool := "dnf"
			if !e.HasCmd("dnf") {
				tool = "yum"
			}
			args := []string{"-q", "updateinfo", "list", "--security", "--available"}
			if tool == "yum" {
				args = []string{"-q", "updateinfo", "list", "security"}
			}
			r := e.RunT(120*time.Second, tool, args...)
			if r.Ran() && r.Code == 0 {
				seen := map[string]bool{}
				for _, l := range core.SplitLines(r.Out) {
					f := strings.Fields(l)
					if len(f) >= 3 && (strings.Contains(f[1], "Sec") || strings.Contains(f[1], "/")) {
						p.Security++
						if !seen[f[2]] {
							seen[f[2]] = true
							p.Packages = append(p.Packages, f[2])
						}
					}
				}
			}
			r2 := e.RunT(120*time.Second, tool, "-q", "check-update")
			if r2.Ran() && r2.Code == 100 {
				for _, l := range core.SplitLines(r2.Out) {
					if f := strings.Fields(l); len(f) == 3 && strings.Contains(f[0], ".") {
						p.Total++
					}
				}
			} else if !r2.Ran() || (r2.Code != 0 && r2.Code != 100) {
				p.Err = tool + " check-update failed (no network/repo access?): " + strings.TrimSpace(firstLine(r2.Stderr))
			}
			if p.Security == 0 && p.Total > 0 && !strings.Contains(strings.ToLower(e.OS.Name), "red hat") {
				p.Note = "this distribution's repositories may not publish security advisories; treat all updates as potentially security-relevant"
			}
		case e.HasCmd("zypper"):
			p.Supported = true
			r := e.RunT(120*time.Second, "zypper", "--non-interactive", "--no-refresh", "list-patches", "--category", "security")
			for _, l := range core.SplitLines(r.Out) {
				if strings.Contains(l, "| security") && strings.Contains(l, "needed") {
					p.Security++
				}
			}
			p.Total = p.Security
		case e.HasCmd("apk"):
			p.Supported = true
			r := e.Run("apk", "version", "-l", "<")
			for _, l := range core.SplitLines(r.Out) {
				if strings.Contains(l, "<") {
					p.Total++
				}
			}
			p.Security = p.Total
			p.Note = "Alpine does not tag security updates; all pending updates are counted"
		case e.HasCmd("checkupdates"):
			p.Supported = true
			r := e.RunT(90*time.Second, "checkupdates")
			p.Total = len(core.SplitLines(strings.TrimSpace(r.Out)))
			p.Security = p.Total
			p.Note = "Arch does not tag security updates; all pending updates are counted"
		}
		return p
	}).(pendingUpdates)
}

func aptCacheAge(e *E) (time.Duration, bool) {
	var newest time.Time
	for _, f := range []string{"/var/lib/apt/periodic/update-success-stamp", "/var/cache/apt/pkgcache.bin"} {
		if fi, err := e.Stat(f); err == nil && fi.ModTime.After(newest) {
			newest = fi.ModTime
		}
	}
	for _, f := range e.Glob("/var/lib/apt/lists/*Release") {
		if fi, err := e.Stat(f); err == nil && fi.ModTime.After(newest) {
			newest = fi.ModTime
		}
	}
	if newest.IsZero() {
		return 0, false
	}
	return time.Since(newest), true
}

func errText(r core.CmdResult) string {
	if r.Err != nil {
		return r.Err.Error()
	}
	return firstLine(r.Stderr)
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return l
}

func upgradeCmd(e *E) string {
	switch e.OS.Family {
	case "debian":
		return "apt-get update && apt-get -y upgrade   # or: unattended-upgrade -v (security only)"
	case "rhel":
		return "dnf -y upgrade --security   # RHEL; on clones use: dnf -y upgrade"
	case "suse":
		return "zypper patch --category security"
	case "alpine":
		return "apk upgrade"
	case "arch":
		return "pacman -Syu"
	}
	return "apply all pending OS updates"
}

// versionLess compares dotted/dashed version strings numerically.
func versionLess(a, b string) bool {
	re := regexp.MustCompile(`\d+|[A-Za-z]+`)
	pa, pb := re.FindAllString(a, -1), re.FindAllString(b, -1)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, ea := atoiOK(pa[i])
		nb, eb := atoiOK(pb[i])
		if ea && eb {
			return na < nb
		}
		return pa[i] < pb[i]
	}
	return len(pa) < len(pb)
}

func atoiOK(s string) (int, bool) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// eolDates holds the end of standard (free) security support per release.
var eolDates = map[string]map[string]string{
	"ubuntu": {"14.04": "2019-04-30", "16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31",
		"22.04": "2027-04-30", "24.04": "2029-04-30", "26.04": "2031-04-30",
		"23.04": "2024-01-25", "23.10": "2024-07-11", "24.10": "2025-07-10", "25.04": "2026-01-15", "25.10": "2026-07-09"},
	"debian":       {"8": "2020-06-30", "9": "2022-06-30", "10": "2024-06-30", "11": "2026-08-31", "12": "2028-06-30", "13": "2030-06-30"},
	"rhel":         {"6": "2020-11-30", "7": "2024-06-30", "8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
	"rocky":        {"8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
	"almalinux":    {"8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
	"ol":           {"6": "2021-03-31", "7": "2024-12-31", "8": "2029-07-31", "9": "2032-06-30"},
	"centos":       {"6": "2020-11-30", "7": "2024-06-30", "8": "2021-12-31"},
	"centosstream": {"8": "2024-05-31", "9": "2027-05-31", "10": "2030-01-01"},
	"amzn":         {"2018.03": "2023-12-31", "2": "2026-06-30", "2023": "2029-06-30"},
	"sles":         {"11": "2019-03-31", "12": "2024-10-31"},
}

// EOLFor returns the support end date for an OS (empty if unknown).
func EOLFor(o core.OSInfo) (string, string) {
	id := o.ID
	if id == "centos" && strings.Contains(o.Name, "Stream") {
		id = "centosstream"
	}
	tbl, ok := eolDates[id]
	if !ok {
		return "", ""
	}
	v := o.VersionID
	if d, ok := tbl[v]; ok {
		return d, v
	}
	major, _, _ := strings.Cut(v, ".")
	if d, ok := tbl[major]; ok {
		return d, major
	}
	return "", ""
}

func updateChecks() []C {
	return []C{
		{
			ID: "UPD-01", Category: "updates", Severity: sCrit,
			Title:      "No pending security updates",
			Rationale:  "Unpatched known vulnerabilities are the most common way servers are compromised. Enterprises patch critical CVEs within days (often 7–14 days SLA).",
			References: []string{"CIS 1.9 Ensure updates, patches, and additional security software are installed", "PCI-DSS 6.3.3", "NIST 800-53 SI-2"},
			Run: func(e *E) R {
				p := countPending(e)
				if !p.Supported {
					return skip("no supported package manager found")
				}
				if e.NoExec {
					return skip("command execution disabled (offline audit)")
				}
				var d []string
				if p.Err != "" {
					d = append(d, p.Err)
				}
				if p.Note != "" {
					d = append(d, p.Note)
				}
				d = append(d, fmt.Sprintf("%d security update(s), %d update(s) in total", p.Security, p.Total))
				if len(p.Packages) > 0 {
					d = append(d, "security: "+strings.Join(core.Truncate(p.Packages, 15), ", "))
				}
				switch {
				case p.Security > 0:
					return fail(d...).WithFix(upgradeCmd(e))
				case p.Total > 0 || p.Err != "" || p.Note != "":
					return warn(d...).WithFix(upgradeCmd(e))
				}
				return pass(d...)
			},
		},
		{
			ID: "UPD-02", Category: "updates", Severity: sMed,
			Title:      "Security updates are applied automatically or by a patch-management agent",
			Rationale:  "Manual patching does not scale; enterprises use unattended-upgrades/dnf-automatic or central tools (Satellite, Landscape, SUSE Manager, AWS SSM, Azure Update Manager).",
			References: []string{"CIS 1.2.x", "NIST 800-53 SI-2(2)"},
			Run: func(e *E) R {
				var d []string
				ok := false
				if e.HasCmd("unattended-upgrade") || e.Exists("/usr/bin/unattended-upgrade") {
					conf, _ := readConfDir(e, "", "/etc/apt/apt.conf.d/*")
					if regexp.MustCompile(`(?m)^\s*APT::Periodic::Unattended-Upgrade\s+"1"`).MatchString(conf) {
						ok = true
						d = append(d, `unattended-upgrades enabled (APT::Periodic::Unattended-Upgrade "1")`)
					} else {
						d = append(d, "unattended-upgrades installed but not enabled")
					}
				}
				for _, t := range []string{"dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"} {
					if e.UnitEnabled(t) || e.UnitActive(t) {
						kv := core.ParseKV(strings.Join(e.ReadLines("/etc/dnf/automatic.conf"), "\n"))
						if t == "dnf-automatic-install.timer" || strings.EqualFold(kv["apply_updates"], "yes") {
							ok = true
							d = append(d, t+" enabled, updates applied automatically")
						} else {
							d = append(d, t+" enabled but apply_updates = no (download/notify only)")
						}
					}
				}
				if e.UnitEnabled("yum-cron") {
					ok = true
					d = append(d, "yum-cron enabled")
				}
				for _, a := range []struct{ unit, name string }{
					{"amazon-ssm-agent", "AWS Systems Manager agent"}, {"snap.amazon-ssm-agent.amazon-ssm-agent", "AWS Systems Manager agent"},
					{"landscape-client", "Canonical Landscape"}, {"salt-minion", "SaltStack / SUSE Manager"},
					{"rhsmcertd", "Red Hat Subscription Manager"}, {"goferd", "Satellite/katello agent"},
					{"osconfig", "Azure OSConfig"}, {"google-osconfig-agent", "GCP OS Config"},
				} {
					if e.UnitActive(a.unit) {
						d = append(d, a.name+" is running (verify a patch baseline is assigned)")
						if a.unit != "rhsmcertd" {
							ok = true
						}
					}
				}
				if ok {
					return pass(d...)
				}
				if len(d) == 0 {
					d = []string{"no automatic update mechanism or patch-management agent detected"}
				}
				fix := e.Install("unattended-upgrades", "dnf-automatic")
				if e.OS.Family == "debian" {
					fix += "\ndpkg-reconfigure -plow unattended-upgrades"
				} else if e.OS.Family == "rhel" {
					fix += "\nsed -i 's/^upgrade_type.*/upgrade_type = security/; s/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf\nsystemctl enable --now dnf-automatic.timer"
				}
				return warn(d...).WithFix(fix)
			},
		},
		{
			ID: "UPD-03", Category: "updates", Severity: sMed,
			Title:      "The system is running the latest installed kernel (no reboot pending)",
			Rationale:  "Kernel and glibc fixes are only effective after a reboot; a pending reboot means known vulnerabilities are still live.",
			References: []string{"NIST 800-53 SI-2"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				var d []string
				pending := false
				if e.Exists("/var/run/reboot-required") || e.Exists("/run/reboot-required") {
					pending = true
					pk := strings.Fields(strings.Join(e.ReadLines("/run/reboot-required.pkgs"), " "))
					d = append(d, "/run/reboot-required exists"+ifNotEmpty(" ("+strings.Join(core.Truncate(pk, 8), ", ")+")", len(pk) > 0))
				}
				if e.HasCmd("needs-restarting") && e.IsRoot {
					if r := e.RunT(60*time.Second, "needs-restarting", "-r"); r.Ran() && r.Code == 1 {
						pending = true
						d = append(d, "needs-restarting -r: reboot is required")
					}
				}
				var kernels []string
				for _, f := range e.Glob("/boot/vmlinuz-*") {
					v := strings.TrimPrefix(f, "/boot/vmlinuz-")
					if !strings.Contains(v, "rescue") {
						kernels = append(kernels, v)
					}
				}
				if len(kernels) > 0 && e.Kernel != "" {
					sort.Slice(kernels, func(i, j int) bool { return versionLess(kernels[i], kernels[j]) })
					newest := kernels[len(kernels)-1]
					d = append(d, "running "+e.Kernel+", newest installed "+newest)
					if newest != e.Kernel && versionLess(e.Kernel, newest) {
						pending = true
					}
				}
				if pending {
					return fail(d...).WithFix("# schedule a maintenance window and reboot:\nsystemctl reboot\n# (or use live patching: Canonical Livepatch / kpatch / KernelCare)")
				}
				if len(d) == 0 {
					d = []string{"no pending reboot detected"}
				}
				return pass(d...)
			},
		},
		{
			ID: "UPD-04", Category: "updates", Severity: sHigh,
			Title:      "Package signature verification is enforced",
			Rationale:  "Disabled GPG checks or 'trusted=yes' repositories let a network attacker or a compromised mirror install malicious packages.",
			References: []string{"CIS 1.2.x Ensure gpgcheck is globally activated / Ensure GPG keys are configured"},
			Run: func(e *E) R {
				var bad []string
				switch {
				case e.HasCmd("dnf") || e.HasCmd("yum"):
					for _, f := range []string{"/etc/dnf/dnf.conf", "/etc/yum.conf"} {
						if !e.Exists(f) {
							continue
						}
						kv := core.ParseKV(strings.Join(e.ReadLines(f), "\n"))
						if v, ok := kv["gpgcheck"]; ok && v != "1" && !strings.EqualFold(v, "true") {
							bad = append(bad, f+": gpgcheck="+v)
						}
					}
					bad = append(bad, grepFiles(e, regexp.MustCompile(`^\s*gpgcheck\s*=\s*(0|false|no)\b`), "/etc/yum.repos.d/*.repo")...)
				case e.HasCmd("apt-get"):
					bad = append(bad, grepFiles(e, regexp.MustCompile(`trusted=yes|allow-insecure=yes|allow-weak=yes|(?i)^Trusted:\s*yes`),
						"/etc/apt/sources.list", "/etc/apt/sources.list.d/*.list", "/etc/apt/sources.list.d/*.sources")...)
					bad = append(bad, grepFiles(e, regexp.MustCompile(`(?i)AllowUnauthenticated\s+"?(true|1)|AllowInsecureRepositories\s+"?(true|1)`), "/etc/apt/apt.conf", "/etc/apt/apt.conf.d/*")...)
				default:
					return skip("package manager not supported for this check")
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("# set gpgcheck=1 (dnf/yum) or remove [trusted=yes] / AllowUnauthenticated (apt) and import the vendor signing key")
				}
				return pass("package signatures are verified for all configured repositories")
			},
		},
		{
			ID: "UPD-05", Category: "updates", Severity: sHigh,
			Title:      "The operating system release is still supported by its vendor",
			Rationale:  "End-of-life releases no longer receive security fixes; every new CVE stays open forever.",
			References: []string{"PCI-DSS 6.3.3", "NIST 800-53 SA-22 Unsupported System Components"},
			Run: func(e *E) R {
				date, ver := EOLFor(e.OS)
				if date == "" {
					return skip(fmt.Sprintf("%s is not in the built-in end-of-life table — check the vendor lifecycle page", e.OS.PrettyName))
				}
				eol, _ := time.Parse("2006-01-02", date)
				left := time.Until(eol)
				d := fmt.Sprintf("%s %s: standard security support ends %s", e.OS.ID, ver, date)
				switch {
				case left < 0:
					d = fmt.Sprintf("%s %s: standard security support ENDED on %s", e.OS.ID, ver, date)
					if e.OS.ID == "ubuntu" && e.HasCmd("pro") {
						if r := e.RunT(20*time.Second, "pro", "status"); regexp.MustCompile(`(?m)^esm-infra\s+\S+\s+enabled`).MatchString(r.Out) {
							return warn(d, "Ubuntu Pro ESM is enabled — security fixes still delivered; plan the upgrade").WithFix("do-release-upgrade   # plan migration to a current LTS")
						}
					}
					return fail(d, "extended paid support (Ubuntu Pro ESM, RHEL ELS, Debian ELTS) is required to keep receiving fixes").
						WithFix("# plan an upgrade to a supported release (e.g. Ubuntu: do-release-upgrade; RHEL: leapp upgrade)")
				case left < 180*24*time.Hour:
					return warn(d, fmt.Sprintf("only %d days left — plan the upgrade now", int(left.Hours()/24))).WithFix("# schedule the OS upgrade before the end-of-life date")
				}
				return pass(d)
			},
		},
	}
}

func ifNotEmpty(s string, cond bool) string {
	if cond {
		return s
	}
	return ""
}
