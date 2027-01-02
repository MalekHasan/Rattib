//go:build !windows

package checks

import (
	"fmt"
	"strings"

	"serverguard/internal/core"
)

func mountOptsResult(e *E, point string, want []string, required bool) R {
	if e.InContainer {
		return skip("running inside a container: mounts are managed by the container runtime")
	}
	m, ok := e.FindMount(point)
	if !ok {
		if required {
			return fail(point + " is not a separate mount").WithFix(mountFix(point, want))
		}
		return skip(point + " is not a separate mount")
	}
	var missing []string
	for _, o := range want {
		if !m.Has(o) {
			missing = append(missing, o)
		}
	}
	d := fmt.Sprintf("%s mounted (%s) with %s", point, m.FSType, strings.Join(m.Options, ","))
	if len(missing) == 0 {
		return pass(d)
	}
	return fail(d, "missing options: "+strings.Join(missing, ",")).WithFix(
		fmt.Sprintf("# add %s to the %s entry in /etc/fstab, then:\nmount -o remount,%s %s", strings.Join(missing, ","), point, strings.Join(want, ","), point))
}

func mountFix(point string, opts []string) string {
	o := strings.Join(opts, ",")
	if point == "/tmp" {
		return "systemctl unmask tmp.mount && systemctl enable --now tmp.mount   # tmpfs /tmp\n# or add to /etc/fstab: tmpfs /tmp tmpfs defaults,rw," + o + ",size=2G 0 0"
	}
	if point == "/var/tmp" {
		return "# add a dedicated partition/LV for /var/tmp in /etc/fstab with: defaults," + o + "\n# (or bind-mount: /tmp /var/tmp none rw," + o + ",bind 0 0)"
	}
	return "# create a dedicated partition/LV for " + point + " and mount it with: defaults," + o
}

func filesystemChecks() []C {
	return []C{
		{
			ID: "FS-01", Category: "filesystem", Severity: sMed,
			Title:      "/tmp is a separate filesystem",
			Rationale:  "A separate /tmp prevents users filling the root filesystem and allows nosuid/noexec restrictions.",
			References: []string{"CIS 1.1.2.1 Ensure /tmp is a separate partition"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				if m, ok := e.FindMount("/tmp"); ok {
					return pass("/tmp is mounted from " + m.Device + " (" + m.FSType + ")")
				}
				return fail("/tmp is part of the root filesystem").WithFix(mountFix("/tmp", []string{"nodev", "nosuid", "noexec"}))
			},
		},
		{
			ID: "FS-02", Category: "filesystem", Severity: sMed,
			Title:      "/tmp is mounted nodev,nosuid,noexec",
			Rationale:  "Attackers commonly drop and execute payloads in /tmp; noexec/nosuid stop many of them.",
			References: []string{"CIS 1.1.2.2-1.1.2.4 Ensure nodev/nosuid/noexec on /tmp"},
			Run:        func(e *E) R { return mountOptsResult(e, "/tmp", []string{"nodev", "nosuid", "noexec"}, false) },
		},
		{
			ID: "FS-03", Category: "filesystem", Severity: sMed,
			Title:      "/dev/shm is mounted nodev,nosuid,noexec",
			Rationale:  "/dev/shm is world-writable shared memory; fileless malware uses it to run payloads.",
			References: []string{"CIS 1.1.2.x Ensure nodev/nosuid/noexec on /dev/shm"},
			Run:        func(e *E) R { return mountOptsResult(e, "/dev/shm", []string{"nodev", "nosuid", "noexec"}, false) },
		},
		{
			ID: "FS-04", Category: "filesystem", Severity: sLow,
			Title:      "/var/tmp is separate and mounted nodev,nosuid,noexec",
			Rationale:  "/var/tmp is world-writable and survives reboots, making it a popular persistence location.",
			References: []string{"CIS 1.1.5.x Ensure separate partition / options for /var/tmp"},
			Run:        func(e *E) R { return mountOptsResult(e, "/var/tmp", []string{"nodev", "nosuid", "noexec"}, true) },
		},
		{
			ID: "FS-05", Category: "filesystem", Severity: sLow,
			Title:      "/home is mounted nodev (and nosuid)",
			Rationale:  "Users must not be able to create device files or SUID binaries in their home directories.",
			References: []string{"CIS 1.1.7.x Ensure nodev/nosuid option set on /home"},
			Run: func(e *E) R {
				r := mountOptsResult(e, "/home", []string{"nodev", "nosuid"}, false)
				if r.Status == core.StatusSkip && !e.InContainer {
					return warn("/home is not a separate partition (CIS L2)").WithFix(mountFix("/home", []string{"nodev", "nosuid"}))
				}
				return r
			},
		},
		{
			ID: "FS-06", Category: "filesystem", Severity: sLow,
			Title:      "/var, /var/log and /var/log/audit are separate filesystems",
			Rationale:  "Keeps runaway logs or attackers flooding logs from filling the root filesystem and stopping auditing.",
			References: []string{"CIS 1.1.3/1.1.6/1.1.7 (L2) Ensure separate partitions for /var, /var/log, /var/log/audit"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				var have, miss []string
				for _, p := range []string{"/var", "/var/log", "/var/log/audit"} {
					if _, ok := e.FindMount(p); ok {
						have = append(have, p)
					} else {
						miss = append(miss, p)
					}
				}
				if len(miss) == 0 {
					return pass("separate: " + strings.Join(have, ", "))
				}
				return warn("not separate: " + strings.Join(miss, ", ")).WithFix("# plan dedicated LVM volumes for these paths at the next rebuild / in your golden image")
			},
		},
		{
			ID: "FS-07", Category: "filesystem", Severity: sLow,
			Title:      "Automounting of removable media (autofs) is disabled",
			Rationale:  "Automount lets anyone with physical access mount USB media.",
			References: []string{"CIS 1.1.x Disable Automounting"},
			Run: func(e *E) R {
				if e.UnitActive("autofs") || e.UnitEnabled("autofs") {
					return fail("autofs is enabled").WithFix("systemctl disable --now autofs   # unless NFS home directories require it")
				}
				return pass("autofs is not enabled")
			},
		},
		{
			ID: "FS-08", Category: "filesystem", Severity: sLow,
			Title:      "Data at rest is encrypted (LUKS/dm-crypt)",
			Rationale:  "Disk encryption protects data on decommissioned disks, stolen hardware and snapshots. In clouds, provider-managed volume encryption (EBS/Azure Disk/GCE CMEK) is an accepted alternative.",
			References: []string{"PCI-DSS 3.5", "ISO 27001 A.8.24", "NIST 800-53 SC-28"},
			Run: func(e *E) R {
				if e.InContainer {
					return skip("running inside a container")
				}
				var d []string
				if e.HasCmd("lsblk") {
					r := e.Run("lsblk", "-rno", "NAME,TYPE,MOUNTPOINT")
					for _, l := range core.SplitLines(r.Out) {
						f := strings.Fields(l)
						if len(f) >= 2 && f[1] == "crypt" {
							mp := ""
							if len(f) >= 3 {
								mp = " → " + f[2]
							}
							d = append(d, "encrypted device "+f[0]+mp)
						}
					}
				}
				for _, l := range e.ConfigLines("/etc/crypttab") {
					d = append(d, "crypttab: "+l)
				}
				if len(d) > 0 {
					return pass(core.Truncate(d, 10)...)
				}
				return warn("no LUKS/dm-crypt volumes found — confirm encryption is provided by the hypervisor/cloud volume service").
					WithFix("# encrypt data volumes with LUKS2: cryptsetup luksFormat --type luks2 /dev/<disk>\n# or enable provider-side volume encryption (AWS EBS, Azure SSE, GCP CMEK)")
			},
		},
	}
}
