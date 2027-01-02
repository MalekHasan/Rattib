//go:build !windows

package checks

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"serverguard/internal/core"
)

type fsScan struct {
	WWFiles   []string
	WWDirs    []string // world-writable dirs without sticky bit
	Unowned   []string
	SUID      []string
	Scanned   int
	Complete  bool
	Disabled  bool
	Elapsed   time.Duration
	Exclusion []string
}

var pseudoFS = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "cgroup": true, "cgroup2": true,
	"securityfs": true, "debugfs": true, "tracefs": true, "pstore": true, "bpf": true, "configfs": true,
	"fusectl": true, "mqueue": true, "hugetlbfs": true, "autofs": true, "binfmt_misc": true, "efivarfs": true,
	"rpc_pipefs": true, "nsfs": true, "ramfs": true, "selinuxfs": true, "nfs": true, "nfs4": true, "cifs": true,
	"smb3": true, "smbfs": true, "overlay": true, "squashfs": true, "iso9660": true, "9p": true, "ceph": true,
	"glusterfs": true, "lustre": true, "fuse": true, "zonefs": true,
}

var skipDirs = []string{"/proc", "/sys", "/dev", "/run", "/var/lib/docker", "/var/lib/containers", "/var/lib/kubelet/pods",
	"/var/lib/containerd", "/snap", "/var/lib/lxcfs", "/var/lib/lxd/storage-pools", "/var/snap"}

func scanFS(e *E) *fsScan {
	return e.Cached("fsscan", func() any {
		res := &fsScan{}
		if e.SkipFSScan {
			res.Disabled = true
			return res
		}
		skip := map[string]bool{}
		for _, d := range skipDirs {
			skip[d] = true
		}
		if e.Root == "/" {
			for _, m := range e.Mounts() {
				if m.Point == "/" {
					continue
				}
				t := m.FSType
				if pseudoFS[t] || strings.HasPrefix(t, "fuse.") || (t == "tmpfs" && m.Point != "/tmp" && m.Point != "/var/tmp") {
					skip[m.Point] = true
				}
			}
		}
		for k := range skip {
			res.Exclusion = append(res.Exclusion, k)
		}
		uids, gids := map[uint32]bool{}, map[uint32]bool{}
		for _, u := range e.Users() {
			uids[uint32(u.UID)] = true
		}
		for _, g := range e.Groups() {
			gids[uint32(g.GID)] = true
		}
		start := time.Now()
		deadline := start.Add(e.FSScanBudget)
		res.Complete = true
		rootP := e.P("/")
		_ = filepath.WalkDir(rootP, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			hp := p
			if e.Root != "/" {
				hp = "/" + strings.TrimPrefix(strings.TrimPrefix(p, e.Root), "/")
			}
			if d.IsDir() && skip[hp] {
				return filepath.SkipDir
			}
			res.Scanned++
			if res.Scanned%2000 == 0 && time.Now().After(deadline) {
				res.Complete = false
				return filepath.SkipAll
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				return nil
			}
			mode := uint32(st.Mode) & 07777
			if !uids[st.Uid] || !gids[st.Gid] {
				res.Unowned = append(res.Unowned, fmt.Sprintf("%s (uid %d gid %d)", hp, st.Uid, st.Gid))
			}
			switch {
			case d.IsDir():
				if mode&0002 != 0 && mode&01000 == 0 {
					res.WWDirs = append(res.WWDirs, hp+" "+core.Octal(mode))
				}
			case fi.Mode().IsRegular():
				if mode&0002 != 0 {
					res.WWFiles = append(res.WWFiles, hp+" "+core.Octal(mode))
				}
				if mode&(04000|02000) != 0 {
					res.SUID = append(res.SUID, hp)
				}
			}
			return nil
		})
		res.Elapsed = time.Since(start)
		return res
	}).(*fsScan)
}

func scanNote(s *fsScan) string {
	n := fmt.Sprintf("scanned %d entries in %s", s.Scanned, s.Elapsed.Round(time.Millisecond))
	if !s.Complete {
		n += " — INCOMPLETE (time budget reached; increase with -scan-timeout)"
	}
	return n
}

var knownSUID = map[string]bool{
	"sudo": true, "sudoedit": true, "su": true, "passwd": true, "chsh": true, "chfn": true, "newgrp": true, "gpasswd": true,
	"mount": true, "umount": true, "pkexec": true, "crontab": true, "at": true, "ssh-agent": true, "ssh-keysign": true,
	"wall": true, "write": true, "bsd-write": true, "write.ul": true, "expiry": true, "chage": true, "unix_chkpwd": true,
	"unix2_chkpwd": true, "pam_extrausers_chkpwd": true, "fusermount": true, "fusermount3": true, "ping": true, "ping6": true,
	"traceroute6.iputils": true, "Xorg.wrap": true, "Xorg": true, "dbus-daemon-launch-helper": true,
	"polkit-agent-helper-1": true, "snap-confine": true, "newuidmap": true, "newgidmap": true, "pppd": true,
	"mount.nfs": true, "mount.cifs": true, "mount.ecryptfs_private": true, "staprun": true, "usernetctl": true,
	"userhelper": true, "pam_timestamp_check": true, "dotlockfile": true, "mlocate": true, "plocate": true,
	"locate": true, "screen": true, "utempter": true, "chrome-sandbox": true, "dmcrypt-get-device": true,
	"lxc-user-nic": true, "ksu": true, "postdrop": true, "postqueue": true, "netreport": true, "krb5_child": true,
	"ldap_child": true, "selinux_child": true, "proxy_child": true, "cockpit-session": true, "mail-lock": true,
	"mail-unlock": true, "mail-touchlock": true, "lockfile": true, "qemu-bridge-helper": true, "vmware-user-suid-wrapper": true,
	"exim4": true, "sendmail": true, "sg": true, "gnome-pty-helper": true, "pt_chown": true, "nvidia-modprobe": true,
	"ssh-keysign-wrapper": true, "chkpwd": true, "uuidd": true, "fping": true, "mtr-packet": true, "arping": true,
}

var gtfoSUID = []string{"bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "python", "python2", "python3", "perl", "ruby", "php",
	"node", "lua", "find", "vim", "vi", "nano", "less", "more", "cp", "mv", "tar", "zip", "env", "awk", "gawk", "nmap",
	"tee", "dd", "chmod", "chown", "docker", "systemctl", "busybox", "nice", "strace", "gdb", "git", "rsync", "socat", "nc", "wget", "curl"}

func isGTFO(path string) bool {
	b := filepath.Base(path)
	for _, g := range gtfoSUID {
		if b == g || (strings.HasPrefix(b, g) && strings.Trim(strings.TrimPrefix(b, g), "0123456789.") == "") {
			return true
		}
	}
	return false
}

func fileChecks() []C {
	return []C{
		{
			ID: "FILE-01", Category: "files", Severity: sHigh,
			Title:      "/etc/passwd and /etc/group have correct permissions",
			Rationale:  "Writable account databases allow creating UID 0 users.",
			References: []string{"CIS 6.1.x Ensure permissions on /etc/passwd, /etc/group are configured"},
			Run: func(e *E) R {
				return permResult(e, []permSpec{
					{Path: "/etc/passwd", MaxMode: 0644}, {Path: "/etc/group", MaxMode: 0644},
					{Path: "/etc/passwd-", MaxMode: 0644, Optional: true}, {Path: "/etc/group-", MaxMode: 0644, Optional: true},
				})
			},
		},
		{
			ID: "FILE-02", Category: "files", Severity: sCrit,
			Title:      "/etc/shadow and /etc/gshadow are not readable by users",
			Rationale:  "Readable password hashes can be cracked offline.",
			References: []string{"CIS 6.1.x Ensure permissions on /etc/shadow, /etc/gshadow are configured"},
			Run: func(e *E) R {
				g := []string{"root", "shadow"}
				return permResult(e, []permSpec{
					{Path: "/etc/shadow", MaxMode: 0640, Groups: g}, {Path: "/etc/gshadow", MaxMode: 0640, Groups: g, Optional: true},
					{Path: "/etc/shadow-", MaxMode: 0640, Groups: g, Optional: true}, {Path: "/etc/gshadow-", MaxMode: 0640, Groups: g, Optional: true},
					{Path: "/etc/security/opasswd", MaxMode: 0600, Optional: true},
				})
			},
		},
		{
			ID: "FILE-03", Category: "files", Severity: sHigh,
			Title:      "sudoers files are protected",
			Rationale:  "Anyone who can edit sudoers can grant themselves root.",
			References: []string{"CIS 5.3.x", "sudoers(5)"},
			Run: func(e *E) R {
				if !e.Exists("/etc/sudoers") {
					return skip("sudo not installed")
				}
				specs := []permSpec{{Path: "/etc/sudoers", MaxMode: 0440}, {Path: "/etc/sudoers.d", MaxMode: 0755}}
				for _, f := range e.Glob("/etc/sudoers.d/*") {
					specs = append(specs, permSpec{Path: f, MaxMode: 0440})
				}
				return permResult(e, specs)
			},
		},
		{
			ID: "FILE-04", Category: "files", Severity: sHigh,
			Title:      "No world-writable files",
			Rationale:  "Any user can modify world-writable files — a classic path to privilege escalation (e.g. writable scripts run by root).",
			References: []string{"CIS 6.1.x Ensure no world writable files exist"},
			Run: func(e *E) R {
				s := scanFS(e)
				if s.Disabled {
					return skip("filesystem scan disabled (-no-fs-scan)")
				}
				if len(s.WWFiles) > 0 {
					return fail(append(core.Truncate(s.WWFiles, 20), scanNote(s))...).WithFix("chmod o-w <file>   # for each file listed")
				}
				if !s.Complete {
					return warn(scanNote(s))
				}
				return pass(scanNote(s))
			},
		},
		{
			ID: "FILE-05", Category: "files", Severity: sMed,
			Title:      "World-writable directories have the sticky bit",
			Rationale:  "Without the sticky bit users can delete or replace other users' files in shared directories.",
			References: []string{"CIS 1.1.x / 6.1.x Ensure sticky bit is set on all world-writable directories"},
			Run: func(e *E) R {
				s := scanFS(e)
				if s.Disabled {
					return skip("filesystem scan disabled (-no-fs-scan)")
				}
				if len(s.WWDirs) > 0 {
					return fail(append(core.Truncate(s.WWDirs, 20), scanNote(s))...).WithFix("chmod +t <dir>   # or remove o+w: chmod o-w <dir>")
				}
				if !s.Complete {
					return warn(scanNote(s))
				}
				return pass(scanNote(s))
			},
		},
		{
			ID: "FILE-06", Category: "files", Severity: sMed,
			Title:      "No unowned files or directories",
			Rationale:  "Files without a valid owner are left behind by deleted accounts and would be inherited by a future user with the same UID.",
			References: []string{"CIS 6.1.x Ensure no unowned or ungrouped files or directories exist"},
			Run: func(e *E) R {
				s := scanFS(e)
				if s.Disabled {
					return skip("filesystem scan disabled (-no-fs-scan)")
				}
				if len(s.Unowned) > 0 {
					d := append(core.Truncate(s.Unowned, 20), scanNote(s), "note: users from LDAP/AD (sssd) appear unowned if not listed in /etc/passwd")
					return fail(d...).WithFix("chown root:root <file>   # or assign to the correct current owner")
				}
				if !s.Complete {
					return warn(scanNote(s))
				}
				return pass(scanNote(s))
			},
		},
		{
			ID: "FILE-07", Category: "files", Severity: sHigh,
			Title:      "No unexpected SUID/SGID executables",
			Rationale:  "SUID binaries run as their owner (usually root). Shells, interpreters or editors with SUID are instant root backdoors (GTFOBins).",
			References: []string{"CIS 6.1.x Audit SUID/SGID executables", "GTFOBins"},
			Run: func(e *E) R {
				s := scanFS(e)
				if s.Disabled {
					return skip("filesystem scan disabled (-no-fs-scan)")
				}
				var danger, unknown []string
				for _, p := range s.SUID {
					switch {
					case isGTFO(p):
						danger = append(danger, p)
					case !knownSUID[filepath.Base(p)]:
						unknown = append(unknown, p)
					}
				}
				d := []string{fmt.Sprintf("%d SUID/SGID files found", len(s.SUID)), scanNote(s)}
				if len(danger) > 0 {
					return fail(append(append([]string{"DANGEROUS SUID/SGID (root backdoor): " + strings.Join(danger, ", ")}, d...), core.Truncate(unknown, 15)...)...).
						WithFix("chmod u-s,g-s " + strings.Join(core.ShellQuoteAll(danger), " ") + "\n# then investigate how the bit was set (possible compromise)")
				}
				if len(unknown) > 0 {
					return warn(append(append([]string{"review these non-standard SUID/SGID files:"}, core.Truncate(unknown, 20)...), d...)...).
						WithFix("chmod u-s,g-s <file>   # for any file that does not need elevated privileges")
				}
				return pass(d...)
			},
		},
	}
}
