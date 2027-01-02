//go:build !windows

package checks

import (
	"strings"
)

func grubConfigs(e *E) []string {
	var out []string
	for _, p := range []string{"/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"} {
		if e.Exists(p) {
			out = append(out, p)
		}
	}
	out = append(out, e.Glob("/boot/efi/EFI/*/grub.cfg")...)
	return out
}

func bootChecks() []C {
	return []C{
		{
			ID: "BOOT-01", Category: "boot", Severity: sMed,
			Title:      "Bootloader (GRUB) is password protected",
			Rationale:  "Without a GRUB password anyone with console access (physical, iLO/iDRAC, hypervisor console) can edit boot parameters and get a root shell (init=/bin/bash).",
			References: []string{"CIS 1.4.1 Ensure bootloader password is set"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				cfgs := grubConfigs(e)
				if len(cfgs) == 0 {
					return skip("GRUB configuration not found (other bootloader or direct kernel boot)")
				}
				if e.Exists("/boot/grub2/user.cfg") {
					if s, err := e.ReadFile("/boot/grub2/user.cfg"); err == nil && strings.Contains(s, "GRUB2_PASSWORD=") {
						return pass("GRUB2_PASSWORD set in /boot/grub2/user.cfg")
					} else if err != nil {
						return skipRoot()
					}
				}
				readable := false
				for _, c := range cfgs {
					s, err := e.ReadFile(c)
					if err != nil {
						continue
					}
					readable = true
					if strings.Contains(s, "set superusers") && strings.Contains(s, "password_pbkdf2") {
						return pass("superuser and PBKDF2 password defined in " + c)
					}
				}
				if !readable {
					return skipRoot()
				}
				fix := "grub-mkpasswd-pbkdf2   # copy the hash, then:\ncat > /etc/grub.d/01_password <<'EOF'\n#!/bin/sh\ncat <<'EOT'\nset superusers=\"grubadmin\"\npassword_pbkdf2 grubadmin <HASH>\nEOT\nEOF\nchmod 0755 /etc/grub.d/01_password && update-grub"
				if e.OS.Family == "rhel" {
					fix = "grub2-setpassword   # writes /boot/grub2/user.cfg"
				}
				return fail("no GRUB superuser/password configured").WithFix(fix)
			},
		},
		{
			ID: "BOOT-02", Category: "boot", Severity: sMed,
			Title:      "Bootloader configuration is readable by root only",
			Rationale:  "grub.cfg may contain the password hash and kernel security parameters; it must not be readable or writable by users.",
			References: []string{"CIS 1.4.2 Ensure permissions on bootloader config are configured"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				var specs []permSpec
				for _, c := range grubConfigs(e) {
					if strings.HasPrefix(c, "/boot/efi/") {
						continue // vfat: permissions come from mount options
					}
					specs = append(specs, permSpec{Path: c, MaxMode: 0600})
				}
				for _, f := range []string{"/boot/grub2/user.cfg", "/boot/grub2/grubenv"} {
					specs = append(specs, permSpec{Path: f, MaxMode: 0600, Optional: true})
				}
				if len(specs) == 0 {
					return skip("GRUB configuration not found")
				}
				return permResult(e, specs)
			},
		},
		{
			ID: "BOOT-03", Category: "boot", Severity: sLow,
			Title:      "Single-user / rescue mode requires the root password",
			Rationale:  "Rescue or emergency targets without sulogin give a root shell to anyone at the console.",
			References: []string{"CIS 1.4.3 Ensure authentication required for single user mode"},
			Run: func(e *E) R {
				if !e.Systemd() {
					return skip("systemd not in use")
				}
				var bad, good []string
				for _, u := range []string{"rescue.service", "emergency.service"} {
					content := ""
					for _, d := range []string{"/etc/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/"} {
						if s, err := e.ReadFile(d + u); err == nil {
							content = s
							break
						}
					}
					drop, _ := readConfDir(e, "", "/etc/systemd/system/"+u+".d/*.conf")
					content += drop
					if content == "" {
						continue
					}
					var exec string
					for _, l := range strings.Split(content, "\n") {
						if strings.HasPrefix(strings.TrimSpace(l), "ExecStart=") && strings.TrimSpace(l) != "ExecStart=" {
							exec = strings.TrimSpace(l)
						}
					}
					if strings.Contains(exec, "sulogin") {
						good = append(good, u+": "+exec)
					} else if exec != "" {
						bad = append(bad, u+": "+exec)
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("# ensure ExecStart uses systemd-sulogin-shell / sulogin:\nsystemctl revert rescue.service emergency.service")
				}
				if len(good) == 0 {
					return skip("rescue/emergency units not found")
				}
				return pass(good...)
			},
		},
		{
			ID: "BOOT-04", Category: "boot", Severity: sLow,
			Title:      "UEFI Secure Boot is enabled",
			Rationale:  "Secure Boot ensures only signed bootloaders and kernels run, blocking bootkits and unsigned kernel modules.",
			References: []string{"NIST SP 800-147/800-193", "CIS Controls v8 2.x"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				if !e.IsDir("/sys/firmware/efi") {
					return warn("system booted in legacy BIOS mode — Secure Boot not available").WithFix("# use UEFI boot with Secure Boot for new builds / VM templates (e.g. AWS/Azure/GCP 'Trusted Launch' / 'Shielded VM')")
				}
				for _, f := range e.Glob("/sys/firmware/efi/efivars/SecureBoot-*") {
					b, err := e.ReadFile(f)
					if err == nil && len(b) > 0 {
						if b[len(b)-1] == 1 {
							return pass("Secure Boot is enabled")
						}
						return warn("UEFI boot, but Secure Boot is disabled").WithFix("# enable Secure Boot in firmware / hypervisor settings (requires signed kernel modules)")
					}
				}
				if e.HasCmd("mokutil") {
					r := e.Run("mokutil", "--sb-state")
					if strings.Contains(r.Out, "enabled") {
						return pass("Secure Boot is enabled")
					}
					if strings.Contains(r.Out, "disabled") {
						return warn("Secure Boot is disabled").WithFix("# enable Secure Boot in firmware / hypervisor settings")
					}
				}
				return skip("Secure Boot state could not be determined")
			},
		},
	}
}

func skipRoot() R {
	return skip("Run as root to evaluate this control (bootloader config is root-only).")
}
