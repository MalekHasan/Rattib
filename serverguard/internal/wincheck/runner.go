package wincheck

import (
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"serverguard/internal/core"
)

// Check is a Windows security control.
type Check struct {
	ID          string
	Category    string
	Title       string
	Severity    core.Severity
	Rationale   string
	Remediation string
	References  []string
	Run         func(s *Snapshot) core.Result
}

// Category metadata for Windows.
var Categories = []core.Category{
	{Key: "updates", Name: "Patch Management & Lifecycle"},
	{Key: "firewall", Name: "Windows Firewall"},
	{Key: "accounts", Name: "Accounts & Password Policy"},
	{Key: "rights", Name: "User Rights Assignment"},
	{Key: "credentials", Name: "Credential Protection & UAC"},
	{Key: "network", Name: "SMB & Network Protocols"},
	{Key: "remote", Name: "Remote Access (RDP / WinRM)"},
	{Key: "crypto", Name: "TLS & Cryptography"},
	{Key: "audit", Name: "Audit Policy & Event Logs"},
	{Key: "defense", Name: "Antivirus / EDR"},
	{Key: "services", Name: "Services & Features"},
	{Key: "system", Name: "System Hardening"},
	{Key: "dc", Name: "Domain Controller"},
}

// CategoryName returns the display name of a Windows category.
func CategoryName(key string) string {
	for _, c := range Categories {
		if c.Key == key {
			return c.Name
		}
	}
	return key
}

// ValidCategory reports whether key is a Windows category.
func ValidCategory(key string) bool {
	for _, c := range Categories {
		if c.Key == key {
			return true
		}
	}
	return false
}

// All returns every Windows check in display order.
func All() []Check {
	var all []Check
	for _, g := range [][]Check{
		updateChecks(), firewallChecks(), accountChecks(), rightsChecks(), credentialChecks(),
		networkChecks(), remoteChecks(), cryptoChecks(), auditChecks(), defenseChecks(),
		serviceChecks(), systemChecks(), dcChecks(),
	} {
		all = append(all, g...)
	}
	return all
}

// Run evaluates checks against a snapshot.
func Run(s *Snapshot, checks []Check, progress func(done, total int, c Check)) core.Report {
	start := time.Now()
	build := fmt.Sprintf("%d", s.Build())
	if u := s.UBR(); u > 0 {
		build = fmt.Sprintf("%d.%d", s.Build(), u)
	}
	rep := core.Report{
		Tool: "ServerGuard", Version: core.Version, StartedAt: s.CollectedAt,
		Host: core.HostInfo{
			Hostname: s.Hostname, Kernel: build, RunAsRoot: s.IsAdmin, Platform: "windows", Root: "",
			OS: core.OSInfo{ID: "windows", Name: "Windows", PrettyName: s.PrettyName(), VersionID: strconv.Itoa(s.Build()), Family: "windows"},
		},
	}
	if rep.StartedAt.IsZero() {
		rep.StartedAt = start
	}
	for i, c := range checks {
		if progress != nil {
			progress(i, len(checks), c)
		}
		t0 := time.Now()
		r := safeRun(s, c)
		d := time.Since(t0)
		fix := c.Remediation
		if r.Remediation != "" {
			fix = r.Remediation
		}
		rep.Findings = append(rep.Findings, core.Finding{
			ID: c.ID, Category: c.Category, CategoryName: CategoryName(c.Category), Title: c.Title,
			Severity: c.Severity, Status: r.Status, Details: r.Details, Rationale: c.Rationale,
			Remediation: fix, References: c.References, Duration: d, DurationMS: d.Milliseconds(),
		})
	}
	if progress != nil {
		progress(len(checks), len(checks), Check{})
	}
	rep.DurationMS = time.Since(start).Milliseconds()
	rep.Summary = core.Summarize(rep.Findings)
	return rep
}

func safeRun(s *Snapshot, c Check) (r core.Result) {
	defer func() {
		if p := recover(); p != nil {
			st := string(debug.Stack())
			if len(st) > 300 {
				st = st[:300]
			}
			r = core.Result{Status: core.StatusError, Details: []string{fmt.Sprintf("internal error: %v", p), st}}
		}
	}()
	if c.Run == nil {
		return core.Skip("not implemented")
	}
	return c.Run(s)
}

// ----------------------------------------------------------------- helpers

type (
	R = core.Result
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

func needAdmin(what string) R {
	return skip("Run from an elevated prompt (Run as administrator) to evaluate this control (" + what + ").")
}

// secpolOrSkip returns a SKIP result when the security policy export failed.
func secpolOrSkip(s *Snapshot) (R, bool) {
	if s.HasSecPol() {
		return R{}, false
	}
	if e, ok := s.Errors["secedit"]; ok {
		if !s.IsAdmin {
			return needAdmin("secedit export"), true
		}
		return skip("security policy export failed: " + e), true
	}
	return skip("security policy was not collected"), true
}

func psErr(err error) R {
	msg := err.Error()
	if strings.Contains(strings.ToLower(msg), "access") || strings.Contains(msg, "0x80070005") {
		return needAdmin(msg)
	}
	return skip("could not read data: " + firstLine(msg))
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	if len(l) > 200 {
		l = l[:200] + "..."
	}
	return l
}

func boolStr(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

// regFix produces a reg.exe command (a GPO path note is added by callers).
func regDword(key, name string, val uint64) string {
	return fmt.Sprintf(`reg add "%s" /v %s /t REG_DWORD /d %d /f`, key, name, val)
}

func dw(s *Snapshot, key, name string) string {
	if v, ok := s.RegNum(key, name); ok {
		return fmt.Sprintf("%s = %d", name, v)
	}
	return name + " not set"
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func truncate(items []string, n int) []string { return core.Truncate(items, n) }

func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.0000000Z07:00", "2006-01-02T15:04:05.0000000", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func daysSince(t time.Time, now time.Time) int { return int(now.Sub(t).Hours() / 24) }

func (s *Snapshot) now() time.Time {
	if s.CollectedAt.IsZero() {
		return time.Now()
	}
	return s.CollectedAt
}

// Well-known SIDs (language independent).
var sidNames = map[string]string{
	"S-1-1-0": "Everyone", "S-1-5-7": "ANONYMOUS LOGON", "S-1-5-11": "Authenticated Users", "S-1-5-32-544": "Administrators",
	"S-1-5-32-545": "Users", "S-1-5-32-546": "Guests", "S-1-5-32-547": "Power Users", "S-1-5-32-551": "Backup Operators",
	"S-1-5-32-555": "Remote Desktop Users", "S-1-5-113": "Local account", "S-1-5-114": "Local account and member of Administrators group",
	"S-1-5-4": "INTERACTIVE", "S-1-5-2": "NETWORK", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE", "S-1-5-18": "SYSTEM",
	"S-1-5-6": "SERVICE", "S-1-5-9": "Enterprise Domain Controllers", "S-1-5-32-549": "Server Operators", "S-1-5-32-548": "Account Operators",
	"S-1-5-32-550": "Print Operators", "S-1-5-32-559": "Performance Log Users", "S-1-5-32-568": "IIS_IUSRS", "S-1-5-90-0": "Window Manager Group",
	"S-1-5-83-0": "NT VIRTUAL MACHINE\\Virtual Machines",
}

// principal normalises a secedit principal ("*S-1-5-32-544" or a name).
func principal(p string) string { return strings.TrimPrefix(strings.TrimSpace(p), "*") }

func describePrincipal(p string) string {
	sid := principal(p)
	if n, ok := sidNames[strings.ToUpper(sid)]; ok {
		return n
	}
	if strings.HasPrefix(sid, "S-1-5-21-") {
		switch {
		case strings.HasSuffix(sid, "-513"):
			return "Domain Users (" + sid + ")"
		case strings.HasSuffix(sid, "-515"):
			return "Domain Computers (" + sid + ")"
		case strings.HasSuffix(sid, "-512"):
			return "Domain Admins (" + sid + ")"
		case strings.HasSuffix(sid, "-519"):
			return "Enterprise Admins (" + sid + ")"
		}
	}
	return sid
}

func describeAll(ps []string) string {
	if len(ps) == 0 {
		return "(no one)"
	}
	var out []string
	for _, p := range ps {
		out = append(out, describePrincipal(p))
	}
	return strings.Join(out, ", ")
}

// broadPrincipal is true for SIDs that represent (almost) every user.
func broadPrincipal(sid string) bool {
	sid = strings.ToUpper(principal(sid))
	switch sid {
	case "S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-546", "S-1-5-4", "S-1-5-2":
		return true
	}
	return strings.HasPrefix(sid, "S-1-5-21-") && (strings.HasSuffix(sid, "-513") || strings.HasSuffix(sid, "-514") || strings.HasSuffix(sid, "-515"))
}
