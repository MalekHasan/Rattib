//go:build !windows

package core

import (
	"fmt"
	"runtime/debug"
	"time"
)

// Check describes one security control.
type Check struct {
	ID          string
	Category    string
	Title       string
	Severity    Severity
	Rationale   string   // why the control matters
	Remediation string   // default fix (may be overridden by the result)
	References  []string // CIS / STIG / NIST references
	Run         func(e *Env) Result
}

// Progress is called before each check runs.
type Progress func(done, total int, c Check)

// Run executes checks sequentially, recovering from panics.
func Run(e *Env, checks []Check, progress Progress) Report {
	start := time.Now()
	rep := Report{
		Tool: "ServerGuard", Version: Version, StartedAt: start,
		Host: HostInfo{
			Hostname: e.Hostname, OS: e.OS, Kernel: e.Kernel, RunAsRoot: e.IsRoot,
			InContainer: e.InContainer, Root: e.Root, Platform: "linux",
		},
	}
	for i, c := range checks {
		if progress != nil {
			progress(i, len(checks), c)
		}
		t0 := time.Now()
		r := safeRun(e, c)
		d := time.Since(t0)
		fix := c.Remediation
		if r.Remediation != "" {
			fix = r.Remediation
		}
		rep.Findings = append(rep.Findings, Finding{
			ID: c.ID, Category: c.Category, CategoryName: CategoryName(c.Category), Title: c.Title,
			Severity: c.Severity, Status: r.Status, Details: r.Details, Rationale: c.Rationale,
			Remediation: fix, References: c.References, Duration: d, DurationMS: d.Milliseconds(),
		})
	}
	if progress != nil {
		progress(len(checks), len(checks), Check{})
	}
	rep.DurationMS = time.Since(start).Milliseconds()
	rep.Summary = Summarize(rep.Findings)
	return rep
}

func safeRun(e *Env, c Check) (r Result) {
	defer func() {
		if p := recover(); p != nil {
			st := string(debug.Stack())
			if len(st) > 300 {
				st = st[:300]
			}
			r = Result{Status: StatusError, Details: []string{fmt.Sprintf("internal error: %v", p), st}}
		}
	}()
	if c.Run == nil {
		return Skip("not implemented")
	}
	return c.Run(e)
}
