//go:build windows

// ServerGuard for Windows Server — read-only security baseline audit for
// Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"serverguard/internal/core"
	"serverguard/internal/report"
	"serverguard/internal/wincheck"
	"serverguard/internal/wincollect"
)

var (
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode        = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode        = kernel32.NewProc("SetConsoleMode")
	procGetConsoleProcessList = kernel32.NewProc("GetConsoleProcessList")
	procGetConsoleSBI         = kernel32.NewProc("GetConsoleScreenBufferInfo")
)

type coord struct{ X, Y int16 }
type smallRect struct{ Left, Top, Right, Bottom int16 }
type consoleSBI struct {
	Size              coord
	CursorPosition    coord
	Attributes        uint16
	Window            smallRect
	MaximumWindowSize coord
}

// consoleWidth returns the visible console width (Server 2012 defaults to 80).
func consoleWidth() int {
	var info consoleSBI
	r, _, _ := procGetConsoleSBI.Call(uintptr(syscall.Stdout), uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return 100
	}
	w := int(info.Window.Right-info.Window.Left) + 1 - 1 // stay one column short of auto-wrap
	if w < 60 {
		w = 60
	}
	if w > 140 {
		w = 140
	}
	return w
}

func main() { os.Exit(run()) }

// enableVT turns on ANSI colour support (Windows 10 / Server 2016+).
func enableVT() bool {
	h := uintptr(syscall.Stdout)
	var mode uint32
	if r, _, _ := procGetConsoleMode.Call(h, uintptr(unsafe.Pointer(&mode))); r == 0 {
		return false
	}
	r, _, _ := procSetConsoleMode.Call(h, uintptr(mode|0x0004))
	return r != 0
}

// startedByDoubleClick reports whether the console belongs only to us
// (the user double-clicked the exe in Explorer).
func startedByDoubleClick() bool {
	ids := make([]uint32, 4)
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids)))
	return n == 1
}

func isConsole(f *os.File) bool {
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	return r != 0
}

func usage() {
	fmt.Fprintf(os.Stderr, `ServerGuard %s - Windows Server security baseline audit (read-only)
Supports Windows Server 2012, 2012 R2, 2016, 2019, 2022 and 2025.

Usage (from an elevated prompt: Run as administrator):
  serverguard.exe [options]

Output:
  -html FILE            write a self-contained HTML report
  -json FILE            write a JSON report ("-" for stdout)
  -fix-script FILE      write a PowerShell remediation plan (.ps1, all commands commented out)
  -verbose              show details for passing checks too
  -quiet                print only the summary and action plan
  -no-color             disable colours

Selection:
  -only LIST            only these categories, e.g. firewall,accounts
  -checks LIST          only these check IDs, e.g. WFW-01,NET-01
  -skip LIST            skip these check IDs or categories
  -min-severity SEV     ignore checks below SEV (info|low|medium|high|critical)
  -list                 list all checks and exit

Data collection:
  -no-wu                do not search Windows Update / WSUS for missing updates (faster, offline)
  -wu-timeout DUR       time limit for the Windows Update search (default 5m)
  -save-snapshot FILE   save the collected raw data (JSON) for offline analysis
  -from-snapshot FILE   evaluate a previously saved snapshot instead of this machine

CI / automation:
  -fail-under N         exit 1 if the score is below N
  -fail-on SEV          exit 1 if any check of severity >= SEV fails
  -progress             report progress on stderr for the calling program: SGPROGRESS <done> <total> <next>
  -stop-with-stdin      stop as soon as standard input closes (for running over SSH)

Categories: %s

`, core.Version, winCategoryKeys())
}

func winCategoryKeys() string {
	var k []string
	for _, c := range wincheck.Categories {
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

func run() int {
	dbl := startedByDoubleClick()
	if dbl {
		defer func() {
			fmt.Print("\nPress Enter to close this window...")
			var b [1]byte
			os.Stdin.Read(b[:])
		}()
	}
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
		noWU      = fs.Bool("no-wu", false, "")
		wuTO      = fs.Duration("wu-timeout", 5*time.Minute, "")
		saveSnap  = fs.String("save-snapshot", "", "")
		fromSnap  = fs.String("from-snapshot", "", "")
		failUnder = fs.Float64("fail-under", -1, "")
		failOn    = fs.String("fail-on", "", "")
		version   = fs.Bool("version", false, "")
		lines     = fs.Bool("progress", false, "")
		stopStdin = fs.Bool("stop-with-stdin", false, "")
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
		fmt.Println("serverguard", core.Version, "(windows)")
		return 0
	}
	if *stopStdin {
		stopWithStdin()
	}
	color := !*noColor && os.Getenv("NO_COLOR") == "" && isConsole(os.Stdout) && enableVT()
	pal := report.Palette{On: color, ASCII: true}

	all := wincheck.All()
	if *list {
		var items []report.ListItem
		for _, c := range all {
			items = append(items, report.ListItem{ID: c.ID, Category: c.Category, CategoryName: wincheck.CategoryName(c.Category), Title: c.Title, Severity: c.Severity})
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
		if !wincheck.ValidCategory(k) {
			fmt.Fprintf(os.Stderr, "error: unknown category %q (valid: %s)\n", k, winCategoryKeys())
			return 2
		}
	}
	var selected []wincheck.Check
	for _, c := range all {
		id := strings.ToLower(c.ID)
		if (len(onlyM) > 0 && !onlyM[c.Category]) || (len(idM) > 0 && !idM[id]) || skipM[id] || skipM[c.Category] || c.Severity < ms {
			continue
		}
		selected = append(selected, c)
	}
	if len(selected) == 0 {
		fmt.Fprintln(os.Stderr, "error: no checks selected")
		return 2
	}

	var snap *wincheck.Snapshot
	if *fromSnap != "" {
		b, err := os.ReadFile(*fromSnap)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		snap = wincheck.NewSnapshot()
		if err := json.Unmarshal(b, snap); err != nil {
			fmt.Fprintln(os.Stderr, "error: invalid snapshot:", err)
			return 2
		}
	} else {
		tty := isConsole(os.Stderr)
		if !wincollectElevated() && !*quiet {
			fmt.Fprintln(os.Stderr, pal.Yellow("! Not running elevated: many controls cannot be verified. Right-click > Run as administrator."))
		}
		start := time.Now()
		snap = wincollect.Collect(wincollect.Options{SkipWU: *noWU, WUTimeout: *wuTO, Progress: func(done, total int, m string) {
			switch {
			case *lines:
				progressLine(done, total, m)
			case tty && !*quiet:
				fmt.Fprintf(os.Stderr, "\r  collecting: %-60s", m)
			}
		}})
		if tty && !*quiet {
			fmt.Fprintf(os.Stderr, "\r  collected in %.0fs%-60s\n", time.Since(start).Seconds(), "")
		}
	}
	if *saveSnap != "" {
		b, _ := json.MarshalIndent(snap, "", " ")
		if err := os.WriteFile(*saveSnap, b, 0600); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
		} else {
			fmt.Fprintf(os.Stderr, " Snapshot written to %s (contains configuration details - handle as confidential)\n", *saveSnap)
		}
	}

	rep := wincheck.Run(snap, selected, nil)

	if *jsonOut != "-" {
		report.Console(os.Stdout, rep, pal, report.ConsoleOptions{Verbose: *verbose, Quiet: *quiet, Width: consoleWidth()})
	}
	if dbl && *htmlOut == "" {
		dir := "."
		if exe, err := os.Executable(); err == nil {
			dir = filepath.Dir(exe)
		}
		*htmlOut = filepath.Join(dir, fmt.Sprintf("serverguard-%s-%s.html", rep.Host.Hostname, time.Now().Format("20060102-1504")))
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

func wincollectElevated() bool { return wincollect.IsElevated() }
