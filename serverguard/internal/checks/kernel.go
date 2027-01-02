//go:build !windows

package checks

import (
	"regexp"
	"strings"

	"serverguard/internal/core"
)

func sysctlCheck(id, title, rationale string, sev core.Severity, refs []string, specs ...sysctlSpec) C {
	return C{ID: id, Category: "kernel", Title: title, Severity: sev, Rationale: rationale, References: refs,
		Run: func(e *E) R { return sysctlResult(e, specs) }}
}

func kernelChecks() []C {
	return []C{
		sysctlCheck("KRN-01", "Full address-space layout randomisation (ASLR) is enabled",
			"ASLR makes memory-corruption exploits unreliable; value 2 also randomises the heap.", sHigh,
			[]string{"CIS 1.5.x Ensure address space layout randomization is enabled"},
			sysctlSpec{"kernel.randomize_va_space", []string{"2"}}),
		{
			ID: "KRN-02", Category: "kernel", Severity: sMed,
			Title:      "Core dumps are restricted",
			Rationale:  "Core dumps of privileged processes can contain password hashes, keys and session tokens.",
			References: []string{"CIS 1.5.x Ensure core dumps are restricted"},
			Run: func(e *E) R {
				var bad, good []string
				if v, ok := e.Sysctl("fs.suid_dumpable"); ok {
					if v == "0" {
						good = append(good, "fs.suid_dumpable = 0")
					} else {
						bad = append(bad, "fs.suid_dumpable = "+v+" (expected 0)")
					}
				}
				limits := grepFiles(e, regexp.MustCompile(`^\*\s+hard\s+core\s+0\b`), "/etc/security/limits.conf", "/etc/security/limits.d/*.conf")
				cd, _ := readConfDir(e, "/etc/systemd/coredump.conf", "/etc/systemd/coredump.conf.d/*.conf")
				cdkv := core.ParseKV(cd)
				coredumpOff := strings.EqualFold(cdkv["storage"], "none") && cdkv["processsizemax"] == "0"
				switch {
				case len(limits) > 0:
					good = append(good, limits[0])
				case coredumpOff:
					good = append(good, "systemd-coredump Storage=none, ProcessSizeMax=0")
				default:
					bad = append(bad, "no '* hard core 0' limit and systemd-coredump storage not disabled")
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix("echo '* hard core 0' > /etc/security/limits.d/99-coredump.conf\necho 'fs.suid_dumpable = 0' > /etc/sysctl.d/60-coredump.conf && sysctl --system\nmkdir -p /etc/systemd/coredump.conf.d && printf '[Coredump]\\nStorage=none\\nProcessSizeMax=0\\n' > /etc/systemd/coredump.conf.d/99-disable.conf")
				}
				return pass(good...)
			},
		},
		sysctlCheck("KRN-03", "Kernel pointers and kernel log are hidden from unprivileged users",
			"Leaked kernel addresses (kptr_restrict) and dmesg output help attackers defeat KASLR and craft kernel exploits.", sMed,
			[]string{"KSPP recommended settings", "CIS L2"},
			sysctlSpec{"kernel.kptr_restrict", []string{"1", "2"}}, sysctlSpec{"kernel.dmesg_restrict", []string{"1"}}),
		sysctlCheck("KRN-04", "ptrace is restricted (Yama ptrace_scope ≥ 1)",
			"Prevents a compromised process from attaching to other processes of the same user to steal secrets (e.g. ssh-agent, browsers).", sMed,
			[]string{"CIS 1.5.x Ensure ptrace_scope is restricted"},
			sysctlSpec{"kernel.yama.ptrace_scope", []string{"1", "2", "3"}}),
		sysctlCheck("KRN-05", "Hard-link and symlink protections are enabled",
			"Blocks classic /tmp race-condition attacks that trick root into following attacker links.", sMed,
			[]string{"KSPP", "CIS L1"},
			sysctlSpec{"fs.protected_hardlinks", []string{"1"}}, sysctlSpec{"fs.protected_symlinks", []string{"1"}}),
		sysctlCheck("KRN-06", "Unprivileged eBPF is disabled and the BPF JIT is hardened",
			"Unprivileged eBPF has been the source of many local privilege-escalation CVEs.", sMed,
			[]string{"KSPP", "CIS Ubuntu 22.04 L2"},
			sysctlSpec{"kernel.unprivileged_bpf_disabled", []string{"1", "2"}}, sysctlSpec{"net.core.bpf_jit_harden", []string{"2"}}),
		sysctlCheck("KRN-07", "Magic SysRq key is disabled",
			"SysRq lets anyone with console/serial access reboot the machine or dump memory without authentication.", sLow,
			[]string{"KSPP"},
			sysctlSpec{"kernel.sysrq", []string{"0"}}),
		sysctlCheck("KRN-08", "Performance events are restricted (perf_event_paranoid ≥ 2)",
			"perf_event access by unprivileged users exposes kernel side channels.", sLow,
			[]string{"KSPP"},
			sysctlSpec{"kernel.perf_event_paranoid", []string{"2", "3", "4"}}),
		{
			ID: "KRN-09", Category: "kernel", Severity: sLow,
			Title:      "Uncommon filesystem kernel modules are disabled",
			Rationale:  "Reducing loadable filesystem drivers shrinks the kernel attack surface (malicious USB/disk images).",
			References: []string{"CIS 1.1.1.x Ensure mounting of cramfs/freevxfs/hfs/hfsplus/jffs2/udf is disabled"},
			Run: func(e *E) R {
				return modulesResult(e, []string{"cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf"})
			},
		},
		{
			ID: "KRN-10", Category: "kernel", Severity: sLow,
			Title:      "Uncommon network protocol modules are disabled",
			Rationale:  "DCCP, SCTP, RDS and TIPC are rarely used and have had remotely exploitable kernel bugs.",
			References: []string{"CIS 3.2.x Ensure dccp/sctp/rds/tipc is disabled"},
			Run:        func(e *E) R { return modulesResult(e, []string{"dccp", "sctp", "rds", "tipc"}) },
		},
		{
			ID: "KRN-11", Category: "kernel", Severity: sMed,
			Title:      "USB mass-storage is disabled",
			Rationale:  "Prevents data exfiltration and malware introduction via USB drives in the data centre.",
			References: []string{"CIS 1.1.x Disable USB Storage"},
			Run:        func(e *E) R { return modulesResult(e, []string{"usb-storage"}) },
		},
	}
}
