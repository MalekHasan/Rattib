//go:build !windows

// Package checks contains all security controls evaluated by ServerGuard.
// Controls are aligned with CIS Benchmarks (Distribution Independent Linux,
// Ubuntu, RHEL), DISA STIG and common enterprise hardening baselines.
package checks

import (
	"fmt"
	"regexp"
	"strings"

	"serverguard/internal/core"
)

type (
	C = core.Check
	R = core.Result
	E = core.Env
)

var (
	pass = core.Pass
	fail = core.Fail
	warn = core.Warn
	info = core.Info
	skip = core.Skip
)

const (
	sInfo = core.SevInfo
	sLow  = core.SevLow
	sMed  = core.SevMedium
	sHigh = core.SevHigh
	sCrit = core.SevCritical
)

// All returns every check in display order.
func All() []core.Check {
	var all []core.Check
	for _, group := range [][]core.Check{
		firewallChecks(), sshChecks(), accountChecks(), fileChecks(), kernelChecks(),
		networkChecks(), filesystemChecks(), updateChecks(), loggingChecks(), macChecks(),
		serviceChecks(), integrityChecks(), bootChecks(), cronChecks(), containerChecks(),
		miscChecks(),
	} {
		all = append(all, group...)
	}
	return all
}

// ------------------------------------------------------------ permissions

type permSpec struct {
	Path     string
	MaxMode  uint32
	Owners   []string // allowed owners (default root)
	Groups   []string // allowed groups (default root)
	Optional bool     // a missing file is acceptable
}

// checkPerms evaluates file ownership/mode against specs.
func checkPerms(e *E, specs []permSpec) (bad, good, fixes []string) {
	for _, s := range specs {
		owners, groups := s.Owners, s.Groups
		if len(owners) == 0 {
			owners = []string{"root"}
		}
		if len(groups) == 0 {
			groups = []string{"root"}
		}
		fi, err := e.Stat(s.Path)
		if err != nil {
			if !s.Optional {
				bad = append(bad, s.Path+": missing or unreadable")
			}
			continue
		}
		own, grp := e.UserName(fi.UID), e.GroupName(fi.GID)
		modeOK := fi.Mode&^s.MaxMode == 0
		ownOK := contains(owners, own)
		grpOK := contains(groups, grp)
		desc := fmt.Sprintf("%s: %s %s:%s", s.Path, core.Octal(fi.Mode), own, grp)
		if modeOK && ownOK && grpOK {
			good = append(good, desc)
			continue
		}
		bad = append(bad, fmt.Sprintf("%s (expected ≤%s %s:%s)", desc, core.Octal(s.MaxMode), owners[0], strings.Join(groups, "|")))
		if !ownOK || !grpOK {
			g := grp
			if !grpOK {
				g = groups[0]
			}
			fixes = append(fixes, fmt.Sprintf("chown %s:%s %s", owners[0], g, core.ShellQuote(s.Path)))
		}
		if !modeOK {
			fixes = append(fixes, fmt.Sprintf("chmod %s %s", core.Octal(fi.Mode&s.MaxMode), core.ShellQuote(s.Path)))
		}
	}
	return
}

func permResult(e *E, specs []permSpec) R {
	bad, good, fixes := checkPerms(e, specs)
	if len(bad) > 0 {
		return fail(bad...).WithFix(strings.Join(fixes, "\n"))
	}
	if len(good) == 0 {
		return skip("none of the files exist")
	}
	return pass(good...)
}

// ------------------------------------------------------------------ misc

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// readConfDir concatenates a config file and its drop-in directory.
func readConfDir(e *E, main string, dropGlobs ...string) (string, []string) {
	var b strings.Builder
	var files []string
	if s, err := e.ReadFile(main); err == nil {
		b.WriteString(s + "\n")
		files = append(files, main)
	}
	for _, g := range dropGlobs {
		for _, f := range e.Glob(g) {
			if s, err := e.ReadFile(f); err == nil {
				b.WriteString(s + "\n")
				files = append(files, f)
			}
		}
	}
	return b.String(), files
}

// grepFiles returns "file: line" for non-comment lines matching re.
func grepFiles(e *E, re *regexp.Regexp, globs ...string) []string {
	var out []string
	for _, g := range globs {
		for _, f := range e.Glob(g) {
			for _, l := range e.ConfigLines(f) {
				if re.MatchString(l) {
					out = append(out, f+": "+l)
				}
			}
		}
	}
	return out
}

// sysctlSpec is a kernel parameter with acceptable values.
type sysctlSpec struct {
	Key  string
	Want []string // acceptable values
}

// sysctlResult evaluates a group of kernel parameters.
func sysctlResult(e *E, specs []sysctlSpec) R {
	var bad, good, fixes []string
	missing := 0
	for _, s := range specs {
		v, ok := e.Sysctl(s.Key)
		if !ok {
			missing++
			continue
		}
		if contains(s.Want, v) {
			good = append(good, fmt.Sprintf("%s = %s", s.Key, v))
		} else {
			bad = append(bad, fmt.Sprintf("%s = %s (expected %s)", s.Key, v, strings.Join(s.Want, " or ")))
			fixes = append(fixes, fmt.Sprintf("%s = %s", s.Key, s.Want[0]))
		}
	}
	if len(bad) == 0 && len(good) == 0 {
		return skip("parameters not present on this kernel")
	}
	if len(bad) > 0 {
		fix := "cat >> /etc/sysctl.d/60-hardening.conf <<'EOF'\n" + strings.Join(fixes, "\n") + "\nEOF\nsysctl --system"
		return fail(append(bad, good...)...).WithFix(fix)
	}
	return pass(good...)
}

// modprobeDisabled reports whether a kernel module is blocked from loading
// (install <mod> /bin/false|/bin/true, or blacklist) and whether it is loaded.
type modStatus struct {
	Blocked     bool
	Blacklisted bool
	Loaded      bool
	Available   bool
}

func moduleStatus(e *E, mod string) modStatus {
	conf := e.Cached("modprobe.d", func() any {
		s, _ := readConfDir(e, "/etc/modprobe.conf", "/etc/modprobe.d/*.conf", "/lib/modprobe.d/*.conf", "/usr/lib/modprobe.d/*.conf", "/run/modprobe.d/*.conf")
		return s
	}).(string)
	loaded := e.Cached("proc.modules", func() any {
		m := map[string]bool{}
		for _, l := range e.ReadLines("/proc/modules") {
			if f := strings.Fields(l); len(f) > 0 {
				m[f[0]] = true
			}
		}
		return m
	}).(map[string]bool)
	var st modStatus
	alt := strings.ReplaceAll(mod, "-", "_")
	for _, l := range core.SplitLines(conf) {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "install" && (f[1] == mod || f[1] == alt) {
			if strings.HasSuffix(f[2], "/false") || strings.HasSuffix(f[2], "/true") {
				st.Blocked = true
			}
		}
		if len(f) >= 2 && f[0] == "blacklist" && (f[1] == mod || f[1] == alt) {
			st.Blacklisted = true
		}
	}
	st.Loaded = loaded[alt] || loaded[mod]
	st.Available = true
	if e.Kernel != "" {
		found := false
		// modules.dep lists every module shipped with the kernel; built-ins are in modules.builtin.
		dep, err1 := e.ReadFile("/lib/modules/" + e.Kernel + "/modules.dep")
		bi, _ := e.ReadFile("/lib/modules/" + e.Kernel + "/modules.builtin")
		switch {
		case err1 == nil:
			for _, n := range []string{"/" + mod + ".ko", "/" + alt + ".ko"} {
				if strings.Contains(dep, n) || strings.Contains(bi, n) {
					found = true
				}
			}
			st.Available = found
		case !e.IsDir("/lib/modules/"+e.Kernel) && !e.IsDir("/usr/lib/modules/"+e.Kernel):
			// no module tree for the running kernel: nothing can be loaded
			st.Available = false
		}
	}
	return st
}

// modulesResult checks that a list of modules cannot be loaded.
func modulesResult(e *E, mods []string) R {
	if e.InContainer {
		return skip("running inside a container: kernel modules are controlled by the host")
	}
	var bad, good []string
	var fixes []string
	for _, m := range mods {
		st := moduleStatus(e, m)
		switch {
		case st.Loaded:
			bad = append(bad, m+": currently LOADED")
			fixes = append(fixes, fmt.Sprintf("printf 'install %s /bin/false\\nblacklist %s\\n' > /etc/modprobe.d/%s.conf && modprobe -r %s", m, m, m, m))
		case !st.Available:
			good = append(good, m+": not available in this kernel")
		case st.Blocked:
			good = append(good, m+": disabled (install → /bin/false)")
		default:
			bad = append(bad, m+": loadable (not disabled)")
			fixes = append(fixes, fmt.Sprintf("printf 'install %s /bin/false\\nblacklist %s\\n' > /etc/modprobe.d/%s.conf", m, m, m))
		}
	}
	if len(bad) > 0 {
		return fail(append(bad, good...)...).WithFix(strings.Join(fixes, "\n"))
	}
	return pass(good...)
}

func regexpMust(s string) *regexp.Regexp { return regexp.MustCompile(s) }
