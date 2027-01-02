//go:build !windows

// ServerGuard — read-only Linux server security baseline auditor.
//
// It checks a server against enterprise hardening baselines (CIS Benchmarks,
// DISA STIG, NIST 800-53, PCI-DSS) and tells the technician exactly which
// controls are missing and how to fix them. It never changes the system.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"serverguard/internal/checks"
	"serverguard/internal/core"
	"serverguard/internal/report"
	"serverguard/internal/wincheck"
)

func main() { os.Exit(run()) }

func usage() {
	fmt.Fprintf(os.Stderr, `ServerGuard %s — Linux server security baseline audit (read-only)

Usage:
  sudo serverguard [options]

Output:
  -html FILE          write a self-contained HTML report
  -json FILE          write a JSON report ("-" for stdout)
  -fix-script FILE    write a bash remediation plan (all commands commented out)
  -verbose            show details for passing checks too
  -quiet              print only the summary and action plan
  -no-color           disable ANSI colours (also honours NO_COLOR)

Selection:
  -only LIST          only these categories (comma separated), e.g. firewall,ssh
  -checks LIST        only these check IDs, e.g. FW-01,SSH-02
  -skip LIST          skip these check IDs or categories
  -min-severity SEV   ignore checks below SEV (info|low|medium|high|critical)
  -list               list all checks and exit

Behaviour:
  -no-fs-scan         skip the filesystem walk (world-writable/SUID/unowned files)
  -scan-timeout DUR   time budget for the filesystem walk (default 2m)
  -cmd-timeout DUR    timeout per system command (default 30s)
  -root DIR           audit a mounted image offline (command-based checks are skipped)
  -windows-snapshot F evaluate a Windows Server snapshot saved with
                      serverguard.exe -save-snapshot (central/offline analysis)

CI / automation:
  -fail-under N       exit 1 if the score is below N
  -fail-on SEV        exit 1 if any check of severity >= SEV fails
  -progress           report progress on stderr for the calling program: SGPROGRESS <done> <total> <next>
  -stop-with-stdin    stop as soon as standard input closes (for running over SSH)
  -ssh-port N         the port you are connected through: suggested firewall rules keep it open
                      (without sudo it is known from SSH_CONNECTION)

Categories: %s

`, core.Version, categoryKeys())
}

func categoryKeys() string {
	var k []string
	for _, c := range core.Categories {
		k = append(k, c.Key)
	}
	return strings.Join(k, ", ")
}

func splitList(s string) map[string]bool {
	m := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			m[strings.ToLower(p)] = true
		}
	}
	return m
}

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func run() int {
	fs := flag.NewFlagSet("serverguard", flag.ContinueOnError)
	fs.Usage = usage
	var (
		htmlOut   = fs.String("html", "", "")
		jsonOut   = fs.String("json", "", "")
		fixOut    = fs.String("fix-script", "", "")
		verbose   = fs.Bool("verbose", false, "")
		quiet     = fs.Bool("quiet", false, "")
		noColor   = fs.Bool("no-color", false, "")
		only      = fs.String("only", "", "")
		ids       = fs.String("checks", "", "")
		skipL     = fs.String("skip", "", "")
		minSev    = fs.String("min-severity", "info", "")
		list      = fs.Bool("list", false, "")
		noScan    = fs.Bool("no-fs-scan", false, "")
		scanTO    = fs.Duration("scan-timeout", 2*time.Minute, "")
		cmdTO     = fs.Duration("cmd-timeout", 30*time.Second, "")
		root      = fs.String("root", "/", "")
		failUnder = fs.Float64("fail-under", -1, "")
		failOn    = fs.String("fail-on", "", "")
		version   = fs.Bool("version", false, "")
		winSnap   = fs.String("windows-snapshot", "", "")
		lines     = fs.Bool("progress", false, "")
		stopStdin = fs.Bool("stop-with-stdin", false, "")
		sshPort   = fs.Int("ssh-port", 0, "")
	)
	fs.BoolVar(verbose, "v", false, "")
	fs.BoolVar(quiet, "q", false, "")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *version {
		fmt.Println("serverguard", core.Version)
		return 0
	}
	if *stopStdin {
		stopWithStdin()
	}
	pal := report.Palette{On: !*noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && isTTY(os.Stdout)}
	if *winSnap != "" {
		return runWindowsSnapshot(*winSnap, pal, *verbose, *quiet, *htmlOut, *jsonOut, *fixOut)
	}

	all := checks.All()
	if *list {
		var items []report.ListItem
		for _, c := range all {
			items = append(items, report.ListItem{ID: c.ID, Category: c.Category, CategoryName: core.CategoryName(c.Category), Title: c.Title, Severity: c.Severity})
		}
		report.List(os.Stdout, items, pal)
		return 0
	}
	ms, err := core.ParseSeverity(*minSev)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	var failSev core.Severity = -1
	if *failOn != "" {
		if failSev, err = core.ParseSeverity(*failOn); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	onlyM, idM, skipM := splitList(*only), splitList(*ids), splitList(*skipL)
	for k := range onlyM {
		if core.CategoryIndex(k) == len(core.Categories) {
			fmt.Fprintf(os.Stderr, "error: unknown category %q (valid: %s)\n", k, categoryKeys())
			return 2
		}
	}
	var selected []core.Check
	for _, c := range all {
		id, cat := strings.ToLower(c.ID), c.Category
		if len(onlyM) > 0 && !onlyM[cat] {
			continue
		}
		if len(idM) > 0 && !idM[id] {
			continue
		}
		if skipM[id] || skipM[cat] || c.Severity < ms {
			continue
		}
		selected = append(selected, c)
	}
	if len(selected) == 0 {
		fmt.Fprintln(os.Stderr, "error: no checks selected")
		return 2
	}

	if _, err := os.Stat(*root); err != nil {
		fmt.Fprintln(os.Stderr, "error: root directory:", err)
		return 2
	}
	env := core.NewEnv(*root)
	env.SSHPort = *sshPort
	env.SkipFSScan = *noScan
	env.FSScanBudget = *scanTO
	env.CmdTimeout = *cmdTO

	if !env.IsRoot && !*quiet && isTTY(os.Stderr) {
		fmt.Fprintln(os.Stderr, pal.Yellow("! Not running as root: many controls cannot be verified. Re-run with: sudo "+os.Args[0]))
	}

	var progress core.Progress
	if *lines {
		progress = func(done, total int, c core.Check) { progressLine(done, total, c.Title) }
	} else if isTTY(os.Stderr) {
		progress = func(done, total int, c core.Check) {
			if done == total {
				fmt.Fprint(os.Stderr, "\r\x1b[2K")
				return
			}
			fmt.Fprintf(os.Stderr, "\r\x1b[2K  [%3d/%d] %-8s %s", done+1, total, c.ID, truncate(c.Title, 60))
		}
	}
	rep := core.Run(env, selected, progress)

	if *jsonOut != "-" {
		report.Console(os.Stdout, rep, pal, report.ConsoleOptions{Verbose: *verbose, Quiet: *quiet, Width: termWidth()})
	}
	write := func(path, what string, fn func(io.Writer) error) {
		if path == "" {
			return
		}
		if path == "-" {
			_ = fn(os.Stdout)
			return
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return
		}
		defer f.Close()
		if err := fn(f); err != nil {
			fmt.Fprintln(os.Stderr, "error writing", what+":", err)
			return
		}
		fmt.Fprintf(os.Stderr, " %s written to %s\n", what, path)
	}
	write(*jsonOut, "JSON report", func(w io.Writer) error { return report.JSON(w, rep) })
	write(*htmlOut, "HTML report", func(w io.Writer) error { return report.HTML(w, rep) })
	write(*fixOut, "Remediation script", func(w io.Writer) error { report.Script(w, rep); return nil })

	code := 0
	if *failUnder >= 0 && rep.Summary.Score < *failUnder {
		code = 1
	}
	if failSev >= 0 {
		for _, f := range rep.Findings {
			if f.Status == core.StatusFail && f.Severity >= failSev {
				code = 1
			}
		}
	}
	return code
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func termWidth() int {
	if c := core.Atoi(os.Getenv("COLUMNS"), 0); c >= 60 {
		if c > 140 {
			return 140
		}
		return c
	}
	return 100
}

// runWindowsSnapshot evaluates a snapshot collected on Windows.
func runWindowsSnapshot(path string, pal report.Palette, verbose, quiet bool, htmlOut, jsonOut, fixOut string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	snap := wincheck.NewSnapshot()
	if err := json.Unmarshal(b, snap); err != nil {
		fmt.Fprintln(os.Stderr, "error: invalid snapshot:", err)
		return 2
	}
	rep := wincheck.Run(snap, wincheck.All(), nil)
	if jsonOut != "-" {
		report.Console(os.Stdout, rep, pal, report.ConsoleOptions{Verbose: verbose, Quiet: quiet, Width: termWidth()})
	}
	for _, o := range []struct {
		path, what string
		fn         func(io.Writer) error
	}{
		{jsonOut, "JSON report", func(w io.Writer) error { return report.JSON(w, rep) }},
		{htmlOut, "HTML report", func(w io.Writer) error { return report.HTML(w, rep) }},
		{fixOut, "PowerShell remediation script", func(w io.Writer) error { report.Script(w, rep); return nil }},
	} {
		if o.path == "" {
			continue
		}
		if o.path == "-" {
			_ = o.fn(os.Stdout)
			continue
		}
		f, err := os.OpenFile(o.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			continue
		}
		_ = o.fn(f)
		f.Close()
		fmt.Fprintf(os.Stderr, " %s written to %s\n", o.what, o.path)
	}
	return 0
}
