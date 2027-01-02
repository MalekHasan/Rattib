package core

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"
)

// Version of the tool.
const Version = "1.1.0"

// OSInfo is parsed from /etc/os-release.
type OSInfo struct {
	ID         string `json:"id"`
	IDLike     string `json:"id_like,omitempty"`
	Name       string `json:"name"`
	PrettyName string `json:"pretty_name"`
	VersionID  string `json:"version_id"`
	Codename   string `json:"codename,omitempty"`
	Family     string `json:"family"` // debian | rhel | suse | arch | alpine | unknown
}

// HostInfo describes the audited machine.
type HostInfo struct {
	Hostname    string `json:"hostname"`
	OS          OSInfo `json:"os"`
	Kernel      string `json:"kernel"`
	RunAsRoot   bool   `json:"run_as_root"`
	InContainer bool   `json:"in_container"`
	Root        string `json:"audit_root"`
	Platform    string `json:"platform"` // linux | windows
}

// Summary aggregates the findings.
type Summary struct {
	Total            int            `json:"total"`
	Passed           int            `json:"passed"`
	Failed           int            `json:"failed"`
	Warnings         int            `json:"warnings"`
	Skipped          int            `json:"skipped"`
	Info             int            `json:"info"`
	Errors           int            `json:"errors"`
	Score            float64        `json:"score"`
	Grade            string         `json:"grade"`
	FailedBySeverity map[string]int `json:"failed_by_severity"`
	BaselineMet      bool           `json:"enterprise_baseline_met"`
	BaselineReason   string         `json:"enterprise_baseline_reason"`
}

// Report is the full audit output.
type Report struct {
	Tool       string    `json:"tool"`
	Version    string    `json:"version"`
	Host       HostInfo  `json:"host"`
	StartedAt  time.Time `json:"started_at"`
	DurationMS int64     `json:"duration_ms"`
	Summary    Summary   `json:"summary"`
	Findings   []Finding `json:"findings"`
}

// Summarize computes counts, the weighted score and the baseline verdict.
//
// Score = Σ(weight × credit) / Σ(weight) over scored checks, where
// PASS = 1, WARN = 0.5, FAIL = 0 and weights are CRITICAL 10, HIGH 5,
// MEDIUM 3, LOW 1.
func Summarize(fs []Finding) Summary {
	s := Summary{FailedBySeverity: map[string]int{}}
	var got, max float64
	for _, f := range fs {
		s.Total++
		switch f.Status {
		case StatusPass:
			s.Passed++
		case StatusFail:
			s.Failed++
			s.FailedBySeverity[f.Severity.String()]++
		case StatusWarn:
			s.Warnings++
		case StatusSkip:
			s.Skipped++
		case StatusInfo:
			s.Info++
		case StatusError:
			s.Errors++
		}
		if f.Status.Scored() {
			w := f.Severity.Weight()
			max += w
			switch f.Status {
			case StatusPass:
				got += w
			case StatusWarn:
				got += w / 2
			}
		}
	}
	if max > 0 {
		s.Score = math.Round(got/max*1000) / 10
	}
	switch {
	case s.Score >= 90:
		s.Grade = "A"
	case s.Score >= 80:
		s.Grade = "B"
	case s.Score >= 70:
		s.Grade = "C"
	case s.Score >= 60:
		s.Grade = "D"
	default:
		s.Grade = "F"
	}
	crit, high := s.FailedBySeverity["CRITICAL"], s.FailedBySeverity["HIGH"]
	switch {
	case crit > 0:
		s.BaselineReason = fmt.Sprintf("%d critical control(s) failing", crit)
	case high > 0:
		s.BaselineReason = fmt.Sprintf("%d high-severity control(s) failing", high)
	case s.Score < 85:
		s.BaselineReason = fmt.Sprintf("score %.1f is below 85", s.Score)
	default:
		s.BaselineMet = true
		s.BaselineReason = "no critical/high failures and score ≥ 85"
	}
	return s
}

// ActionPlan returns failed and warning findings ordered by priority.
func ActionPlan(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Status == StatusFail || f.Status == StatusWarn {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Status != b.Status {
			return a.Status == StatusFail
		}
		return a.ID < b.ID
	})
	return out
}

// Truncate keeps at most n items and appends a "+N more" marker.
func Truncate(items []string, n int) []string {
	if len(items) <= n {
		return items
	}
	out := append([]string{}, items[:n]...)
	return append(out, "… and "+strconv.Itoa(len(items)-n)+" more")
}
