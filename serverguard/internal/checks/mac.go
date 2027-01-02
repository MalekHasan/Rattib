//go:build !windows

package checks

import (
	"fmt"
	"os"
	"strings"

	"serverguard/internal/core"
)

type macState struct {
	SELinux      bool
	Enforcing    bool
	AppArmor     bool
	Enforce      int
	Complain     int
	ComplainList []string
	ProfilesRead bool
}

func mac(e *E) macState {
	return e.Cached("mac", func() any {
		var s macState
		if e.Exists("/sys/fs/selinux/enforce") {
			s.SELinux = true
			v, _ := e.ReadFile("/sys/fs/selinux/enforce")
			s.Enforcing = strings.TrimSpace(v) == "1"
		}
		if v, err := e.ReadFile("/sys/module/apparmor/parameters/enabled"); err == nil && strings.TrimSpace(v) == "Y" {
			s.AppArmor = true
			if prof, err := e.ReadFile("/sys/kernel/security/apparmor/profiles"); err == nil {
				s.ProfilesRead = true
				for _, l := range core.SplitLines(prof) {
					switch {
					case strings.HasSuffix(l, "(enforce)"):
						s.Enforce++
					case strings.HasSuffix(l, "(complain)"):
						s.Complain++
						s.ComplainList = append(s.ComplainList, strings.TrimSuffix(l, " (complain)"))
					}
				}
			}
		}
		return s
	}).(macState)
}

func macChecks() []C {
	return []C{
		{
			ID: "MAC-01", Category: "mac", Severity: sHigh,
			Title:      "A mandatory access control system (SELinux/AppArmor) is enforcing",
			Rationale:  "MAC confines services so that a compromised web server or database cannot read the rest of the system — a standard control in RHEL/Ubuntu enterprise baselines.",
			References: []string{"CIS 1.6.x Mandatory Access Control", "NIST 800-53 AC-3(3)"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container: MAC is enforced by the host")
				}
				s := mac(e)
				switch {
				case s.SELinux && s.Enforcing:
					return pass("SELinux is enforcing")
				case s.SELinux:
					return warn("SELinux is in PERMISSIVE mode (logs but does not block)").WithFix("setenforce 1\nsed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config")
				case s.AppArmor && !s.ProfilesRead:
					if !e.IsRoot {
						return pass("AppArmor is enabled (run as root to count enforced profiles)")
					}
					return pass("AppArmor is enabled")
				case s.AppArmor && s.Enforce > 0:
					return pass(fmt.Sprintf("AppArmor is enabled: %d profiles enforcing, %d complain", s.Enforce, s.Complain))
				case s.AppArmor:
					return warn(fmt.Sprintf("AppArmor enabled but no profile is in enforce mode (%d complain)", s.Complain)).WithFix(e.Install("apparmor-utils apparmor-profiles", "") + "\naa-enforce /etc/apparmor.d/*")
				}
				if e.OS.Family == "rhel" {
					return fail("SELinux is disabled").WithFix("sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config\ngrubby --update-kernel ALL --remove-args 'selinux=0 enforcing=0'\ntouch /.autorelabel && reboot   # full relabel on next boot")
				}
				return fail("neither SELinux nor AppArmor is active").WithFix(e.Install("apparmor apparmor-utils", "") + "\nsystemctl enable --now apparmor")
			},
		},
		{
			ID: "MAC-02", Category: "mac", Severity: sMed,
			Title:      "MAC is enabled persistently and not disabled on the kernel command line",
			Rationale:  "A runtime-only setting is lost at reboot; selinux=0 / apparmor=0 boot options silently switch protection off.",
			References: []string{"CIS 1.6.1.x Ensure SELinux/AppArmor is not disabled in bootloader configuration"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				cl := e.KernelCmdline()
				var bad []string
				for _, o := range []string{"selinux=0", "enforcing=0", "apparmor=0", "security=none"} {
					for _, f := range strings.Fields(cl) {
						if f == o {
							bad = append(bad, "kernel command line contains "+o)
						}
					}
				}
				s := mac(e)
				d := []string{}
				if e.Exists("/etc/selinux/config") {
					kv := core.ParseKV(strings.Join(e.ReadLines("/etc/selinux/config"), "\n"))
					d = append(d, "SELINUX="+orDash(kv["selinux"])+" SELINUXTYPE="+orDash(kv["selinuxtype"]))
					if s.SELinux || !s.AppArmor {
						if !strings.EqualFold(kv["selinux"], "enforcing") {
							bad = append(bad, "/etc/selinux/config SELINUX="+orDash(kv["selinux"]))
						}
					}
				}
				if s.AppArmor && e.Systemd() && !e.UnitEnabled("apparmor") && e.UnitExists("apparmor") {
					bad = append(bad, "apparmor.service is not enabled at boot")
				}
				if len(bad) > 0 {
					return fail(append(bad, d...)...).WithFix("sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config   # SELinux systems\nsystemctl enable apparmor   # AppArmor systems\n# remove selinux=0 / enforcing=0 / apparmor=0 from GRUB_CMDLINE_LINUX in /etc/default/grub and regenerate grub.cfg")
				}
				if !s.SELinux && !s.AppArmor {
					return fail("no MAC system active (see MAC-01)")
				}
				return pass(append(d, "no MAC-disabling boot parameters")...)
			},
		},
		{
			ID: "MAC-03", Category: "mac", Severity: sLow,
			Title:      "No services run unconfined / in complain mode",
			Rationale:  "Profiles in complain mode (AppArmor) or unconfined_service_t processes (SELinux) get no protection.",
			References: []string{"CIS 1.6.1.x Ensure no unconfined services exist / all AppArmor profiles are enforcing"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				s := mac(e)
				switch {
				case s.SELinux:
					if e.Root != "/" {
						return skip("live process list required")
					}
					var unc []string
					for _, p := range e.Processes() {
						b, err := os.ReadFile(fmt.Sprintf("/proc/%d/attr/current", p.PID))
						if err == nil && strings.Contains(string(b), "unconfined_service_t") {
							unc = append(unc, fmt.Sprintf("%s (pid %d)", p.Comm, p.PID))
						}
					}
					if len(unc) > 0 {
						return warn(core.Truncate(unc, 15)...).WithFix("# write/install an SELinux policy module for these services (sepolicy generate / audit2allow)")
					}
					return pass("no unconfined_service_t processes")
				case s.AppArmor:
					if !s.ProfilesRead {
						return core.NeedRoot("/sys/kernel/security/apparmor/profiles")
					}
					if s.Complain > 0 {
						return warn(append([]string{fmt.Sprintf("%d profile(s) in complain mode:", s.Complain)}, core.Truncate(s.ComplainList, 15)...)...).WithFix("aa-enforce <profile>   # after confirming no denials in the logs")
					}
					return pass("all loaded AppArmor profiles are enforcing")
				}
				return skip("no MAC system active")
			},
		},
	}
}
