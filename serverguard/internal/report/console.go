// Package report renders audit results for terminals, JSON, HTML and as a
// commented remediation script.
package report

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"serverguard/internal/core"
)

// Palette applies ANSI colours when enabled. ASCII replaces box-drawing and
// symbol glyphs (for legacy Windows consoles without Unicode fonts).
type Palette struct {
	On    bool
	ASCII bool
}

func (p Palette) g(uni, ascii string) string {
	if p.ASCII {
		return ascii
	}
	return uni
}

func (p Palette) c(code, s string) string {
	if !p.On {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func (p Palette) Bold(s string) string   { return p.c("1", s) }
func (p Palette) Dim(s string) string    { return p.c("2", s) }
func (p Palette) Red(s string) string    { return p.c("31", s) }
func (p Palette) Green(s string) string  { return p.c("32", s) }
func (p Palette) Yellow(s string) string { return p.c("33", s) }
func (p Palette) Blue(s string) string   { return p.c("34", s) }
func (p Palette) Cyan(s string) string   { return p.c("36", s) }
func (p Palette) Mag(s string) string    { return p.c("35", s) }
func (p Palette) BgRed(s string) string  { return p.c("1;97;41", s) }

func (p Palette) status(s core.Status) string {
	t := "[" + s.String() + "]"
	switch s {
	case core.StatusPass:
		return p.Green(t)
	case core.StatusFail:
		return p.c("1;31", t)
	case core.StatusWarn:
		return p.Yellow(t)
	case core.StatusInfo:
		return p.Cyan(t)
	case core.StatusError:
		return p.Mag(t)
	}
	return p.Dim(t)
}

func (p Palette) sev(s core.Severity) string {
	t := fmt.Sprintf("%-8s", s.String())
	switch s {
	case core.SevCritical:
		return p.c("1;31", t)
	case core.SevHigh:
		return p.Red(t)
	case core.SevMedium:
		return p.Yellow(t)
	case core.SevLow:
		return p.Blue(t)
	}
	return p.Dim(t)
}

// ConsoleOptions tune the terminal output.
type ConsoleOptions struct {
	Verbose bool // show details for passing checks too
	Quiet   bool // only summary and action plan
	Width   int
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

func pad(s string, n int) string {
	if l := runeLen(s); l < n {
		return s + strings.Repeat(" ", n-l)
	}
	return s
}

func (p Palette) cut(s string, n int) string {
	s = p.ascii(s)
	if runeLen(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + p.g("…", "~")
}

var asciiRepl = strings.NewReplacer("—", "-", "–", "-", "…", "...", "≤", "<=", "≥", ">=", "→", "->", "←", "<-", "·", "|", "✔", "OK", "✘", "X", "↳", "->", "’", "'", "“", "\"", "”", "\"", "×", "x")

// ascii replaces common typographic characters when the console cannot show them.
func (p Palette) ascii(s string) string {
	if !p.ASCII {
		return s
	}
	return asciiRepl.Replace(s)
}

func rule(p Palette, w int, title string) string {
	h := p.g("─", "-")
	if title == "" {
		return p.Dim(strings.Repeat(h, w))
	}
	t := h + h + " " + title + " "
	return p.Bold(p.Cyan(t)) + p.Dim(strings.Repeat(h, maxInt(3, w-runeLen(t))))
}

// Console writes the full human-readable report.
func Console(w io.Writer, rep core.Report, p Palette, o ConsoleOptions) {
	if o.Width < 60 {
		o.Width = 100
	}
	W := o.Width
	h := rep.Host
	fmt.Fprintln(w)
	win := h.Platform == "windows"
	dot := p.g("·", "|")
	fmt.Fprintln(w, p.Bold(" ServerGuard "+rep.Version)+p.Dim("  "+dot+"  "+map[bool]string{true: "Windows Server", false: "Linux"}[win]+" security baseline audit (CIS / STIG aligned, read-only)"))
	fmt.Fprintln(w, rule(p, W, ""))
	fmt.Fprintf(w, " Host     %s\n", p.Bold(h.Hostname))
	if win {
		fmt.Fprintf(w, " OS       %s  %s  build %s\n", h.OS.PrettyName, dot, h.Kernel)
		adm := p.Green("yes (elevated)")
		if !h.RunAsRoot {
			adm = p.Yellow("NO - many checks are skipped; re-run from an elevated prompt (Run as administrator)")
		}
		fmt.Fprintf(w, " Admin    %s\n", adm)
	} else {
		fmt.Fprintf(w, " OS       %s (%s family)  %s  kernel %s\n", h.OS.PrettyName, h.OS.Family, dot, h.Kernel)
		root := p.Green("yes")
		if !h.RunAsRoot {
			root = p.Yellow("NO — many checks are skipped; re-run with sudo for a complete audit")
		}
		fmt.Fprintf(w, " Root     %s\n", root)
	}
	if h.InContainer {
		fmt.Fprintf(w, " Note     %s\n", p.Yellow("running inside a container — host-level checks are skipped"))
	}
	fmt.Fprintf(w, " Started  %s  %s  duration %.1fs\n", rep.StartedAt.Format("2006-01-02 15:04:05 MST"), dot, float64(rep.DurationMS)/1000)

	if !o.Quiet {
		cur := ""
		for _, f := range rep.Findings {
			if f.Category != cur {
				cur = f.Category
				fmt.Fprintln(w)
				fmt.Fprintln(w, rule(p, W, f.CategoryName))
			}
			title := p.cut(f.Title, W-30)
			fmt.Fprintf(w, " %s %s %s %s\n", pad(p.status(f.Status), 6), p.Dim(pad(f.ID, 8)), pad(title, W-30), p.sev(f.Severity))
			if o.Verbose || f.Status != core.StatusPass {
				for _, d := range f.Details {
					for _, line := range strings.Split(d, "\n") {
						fmt.Fprintf(w, "        %s %s\n", p.Dim(p.g("↳", "->")), p.Dim(p.cut(line, W-10)))
					}
				}
			}
		}
	}

	s := rep.Summary
	fmt.Fprintln(w)
	fmt.Fprintln(w, rule(p, W, "Summary"))
	barW := 40
	filled := int(s.Score / 100 * float64(barW))
	bar := strings.Repeat(p.g("█", "#"), filled) + strings.Repeat(p.g("░", "."), barW-filled)
	col := p.Green
	switch {
	case s.Score < 60:
		col = p.Red
	case s.Score < 80:
		col = p.Yellow
	}
	fmt.Fprintf(w, " Security score  %s  %s  grade %s\n", col(bar), p.Bold(col(fmt.Sprintf("%5.1f/100", s.Score))), p.Bold(col(s.Grade)))
	fmt.Fprintf(w, " Checks          %d total %s %s %s %s %s %s %s %s skipped %s %s info\n", s.Total, dot,
		p.Green(fmt.Sprintf("%d passed", s.Passed)), dot, p.Red(fmt.Sprintf("%d failed", s.Failed)), dot,
		p.Yellow(fmt.Sprintf("%d warnings", s.Warnings)), dot, fmt.Sprint(s.Skipped), dot, fmt.Sprint(s.Info))
	var bySev []string
	for _, sv := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"} {
		if n := s.FailedBySeverity[sv]; n > 0 {
			bySev = append(bySev, fmt.Sprintf("%s %d", sv, n))
		}
	}
	if len(bySev) > 0 {
		fmt.Fprintf(w, " Failed by sev.  %s\n", p.Red(strings.Join(bySev, " "+dot+" ")))
	}
	if s.BaselineMet {
		fmt.Fprintf(w, " Verdict         %s  (%s)\n", p.Bold(p.Green(p.g("✔", "[OK]")+" MEETS ENTERPRISE BASELINE")), p.ascii(s.BaselineReason))
	} else {
		fmt.Fprintf(w, " Verdict         %s  (%s)\n", p.BgRed(" "+p.g("✘", "[X]")+" DOES NOT MEET ENTERPRISE BASELINE "), p.ascii(s.BaselineReason))
	}
	if s.Errors > 0 {
		fmt.Fprintf(w, " %s\n", p.Mag(fmt.Sprintf("%d check(s) crashed — please report", s.Errors)))
	}

	plan := core.ActionPlan(rep.Findings)
	if len(plan) == 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, p.Green(" Nothing to fix — all evaluated controls are in place."))
		fmt.Fprintln(w)
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, rule(p, W, fmt.Sprintf("Action plan %s %d missing/weak controls, highest priority first", p.g("—", "-"), len(plan))))
	for i, f := range plan {
		fmt.Fprintln(w)
		fmt.Fprintf(w, " %s %s %s %s  %s\n", p.Bold(fmt.Sprintf("%2d.", i+1)), p.sev(f.Severity), p.status(f.Status), p.Bold(f.ID), p.Bold(p.ascii(f.Title)))
		if f.Rationale != "" {
			for j, l := range wrap(p.ascii(f.Rationale), W-12) {
				lbl := "    "
				if j == 0 {
					lbl = "why "
				}
				fmt.Fprintf(w, "     %s %s\n", p.Dim(lbl), l)
			}
		}
		if f.Remediation != "" {
			first := true
			for _, l := range strings.Split(f.Remediation, "\n") {
				lbl := "    "
				if first {
					lbl = "fix "
					first = false
				}
				l = p.ascii(l)
				line := p.Cyan(l)
				if strings.HasPrefix(strings.TrimSpace(l), "#") {
					line = p.Dim(l)
				}
				fmt.Fprintf(w, "     %s %s\n", p.Dim(lbl), line)
			}
		}
	}
	fmt.Fprintln(w)
	if win {
		fmt.Fprintln(w, p.Dim(" Review every command before running it. Test firewall/RDP/NTLM changes on one server (or a GPO test OU) first,"))
		fmt.Fprintln(w, p.Dim(" keep console/iLO access, and prefer Group Policy for domain-joined servers so settings are not overwritten."))
	} else {
		fmt.Fprintln(w, p.Dim(" Review every command before running it. Test SSH/firewall changes from a second session to avoid locking yourself out."))
	}
	fmt.Fprintln(w)
}

func wrap(s string, n int) []string {
	var out []string
	line := ""
	for _, word := range strings.Fields(s) {
		if line != "" && runeLen(line)+1+runeLen(word) > n {
			out = append(out, line)
			line = word
			continue
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

// ListItem describes a check for -list output.
type ListItem struct {
	ID, Category, CategoryName, Title string
	Severity                          core.Severity
}

// List prints the catalogue of checks.
func List(w io.Writer, items []ListItem, p Palette) {
	cur := ""
	for _, c := range items {
		if c.Category != cur {
			cur = c.Category
			fmt.Fprintln(w)
			fmt.Fprintln(w, p.Bold(p.Cyan(c.CategoryName))+p.Dim("  ("+cur+")"))
		}
		fmt.Fprintf(w, "  %s %s %s\n", pad(c.ID, 8), p.sev(c.Severity), p.ascii(c.Title))
	}
	fmt.Fprintf(w, "\n%d checks\n", len(items))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
