//go:build windows

package wincollect

import "testing"

// What the checks look at is really read from a real Windows. Everything asked
// for here has a value on each of them, so an empty one was not read, and
// would be reported as "nobody" or "not set".
func TestCollectFromThisComputer(t *testing.T) {
	if !isElevated() {
		t.Skip("needs administrator rights")
	}
	for _, how := range [][]string{nil, {"/mergedpolicy"}} {
		sp, err := secedit(how...)
		n := map[string]int{}
		for sec, kv := range sp {
			n[sec] = len(kv)
		}
		t.Logf("secedit %v: %v %v", how, n, err)
	}
	s := Collect(Options{SkipWU: true})
	for what, err := range s.Errors {
		t.Errorf("%s: %s", what, err)
	}
	for _, r := range []string{"SeNetworkLogonRight", "SeInteractiveLogonRight", "SeDebugPrivilege", "SeBackupPrivilege"} {
		if got := s.Rights(r); len(got) == 0 {
			t.Errorf("nobody has %s", r)
		} else {
			t.Logf("%s: %v", r, got)
		}
	}
	for _, k := range []string{"MinimumPasswordLength", "LockoutBadCount", "NewAdministratorName"} {
		if v, ok := s.Policy("System Access", k); !ok {
			t.Errorf("no %s", k)
		} else {
			t.Logf("%s: %s", k, v)
		}
	}
	if len(s.Audit) < 20 {
		t.Errorf("only %d audit settings", len(s.Audit))
	}
	if v, _ := s.RegStr(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "ProductName"); v == "" {
		t.Error("no name of this Windows")
	}
}
