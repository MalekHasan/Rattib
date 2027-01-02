// Package core contains the audit engine: check/result types, the host
// environment abstraction and the runner that scores the results.
package core

import (
	"fmt"
	"strings"
	"time"
)

// Severity expresses how much a failed control weakens the server.
type Severity int

const (
	SevInfo Severity = iota
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevCritical:
		return "CRITICAL"
	case SevHigh:
		return "HIGH"
	case SevMedium:
		return "MEDIUM"
	case SevLow:
		return "LOW"
	default:
		return "INFO"
	}
}

// Weight is used for the weighted security score.
func (s Severity) Weight() float64 {
	switch s {
	case SevCritical:
		return 10
	case SevHigh:
		return 5
	case SevMedium:
		return 3
	case SevLow:
		return 1
	default:
		return 0
	}
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ParseSeverity converts "low", "medium", ... into a Severity.
func ParseSeverity(v string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "info", "":
		return SevInfo, nil
	case "low":
		return SevLow, nil
	case "medium", "med":
		return SevMedium, nil
	case "high":
		return SevHigh, nil
	case "critical", "crit":
		return SevCritical, nil
	}
	return SevInfo, fmt.Errorf("unknown severity %q (use info|low|medium|high|critical)", v)
}

// Status is the outcome of a single check.
type Status int

const (
	StatusPass  Status = iota // control is in place
	StatusFail                // control is missing / misconfigured
	StatusWarn                // partially in place or needs manual review
	StatusSkip                // not applicable or could not be evaluated
	StatusInfo                // informational inventory, not scored
	StatusError               // the check itself crashed
)

func (s Status) String() string {
	switch s {
	case StatusPass:
		return "PASS"
	case StatusFail:
		return "FAIL"
	case StatusWarn:
		return "WARN"
	case StatusSkip:
		return "SKIP"
	case StatusInfo:
		return "INFO"
	default:
		return "ERROR"
	}
}

func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Scored reports whether a status counts towards the score.
func (s Status) Scored() bool { return s == StatusPass || s == StatusFail || s == StatusWarn }

// Result is what a check returns.
type Result struct {
	Status      Status
	Details     []string
	Remediation string // optional, overrides Check.Remediation
}

func Pass(d ...string) Result { return Result{Status: StatusPass, Details: d} }
func Fail(d ...string) Result { return Result{Status: StatusFail, Details: d} }
func Warn(d ...string) Result { return Result{Status: StatusWarn, Details: d} }
func Info(d ...string) Result { return Result{Status: StatusInfo, Details: d} }
func Skip(d ...string) Result { return Result{Status: StatusSkip, Details: d} }

// WithFix returns a copy of r with a specific remediation.
func (r Result) WithFix(fix string) Result { r.Remediation = fix; return r }

// NeedRoot is the standard result for checks that cannot run unprivileged.
func NeedRoot(what string) Result {
	return Skip("Run as root to evaluate this control (" + what + ").")
}

// Finding is a check together with its result, ready for reporting.
type Finding struct {
	ID           string        `json:"id"`
	Category     string        `json:"category"`
	CategoryName string        `json:"category_name"`
	Title        string        `json:"title"`
	Severity     Severity      `json:"severity"`
	Status       Status        `json:"status"`
	Details      []string      `json:"details,omitempty"`
	Rationale    string        `json:"rationale,omitempty"`
	Remediation  string        `json:"remediation,omitempty"`
	References   []string      `json:"references,omitempty"`
	Duration     time.Duration `json:"-"`
	DurationMS   int64         `json:"duration_ms"`
}

// Category metadata (display order matters).
type Category struct {
	Key  string
	Name string
}

var Categories = []Category{
	{"firewall", "Firewall"},
	{"ssh", "SSH Server"},
	{"accounts", "Accounts & Authentication"},
	{"files", "File Permissions"},
	{"kernel", "Kernel Hardening"},
	{"network", "Network Stack & Exposure"},
	{"filesystem", "Filesystems & Partitions"},
	{"updates", "Patch Management"},
	{"logging", "Logging, Auditing & Time"},
	{"mac", "Mandatory Access Control"},
	{"services", "Services"},
	{"integrity", "Intrusion Detection & Integrity"},
	{"boot", "Boot Security"},
	{"cron", "Scheduled Jobs"},
	{"containers", "Containers"},
	{"misc", "Crypto, Banners & Misc"},
}

// CategoryName returns the display name for a category key.
func CategoryName(key string) string {
	for _, c := range Categories {
		if c.Key == key {
			return c.Name
		}
	}
	return key
}

// CategoryIndex returns the display order of a category.
func CategoryIndex(key string) int {
	for i, c := range Categories {
		if c.Key == key {
			return i
		}
	}
	return len(Categories)
}
