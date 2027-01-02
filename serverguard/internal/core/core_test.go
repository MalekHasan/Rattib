//go:build !windows

package core

import "testing"

func TestParseOSRelease(t *testing.T) {
	cases := map[string]string{
		"ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"":              "debian",
		"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.4": "rhel",
		"ID=amzn\nVERSION_ID=2":                                        "rhel",
		"ID=opensuse-leap\nID_LIKE=\"suse opensuse\"":                  "suse",
		"ID=alpine": "alpine",
	}
	for in, want := range cases {
		if got := ParseOSRelease(in).Family; got != want {
			t.Errorf("%q: got %s want %s", in, got, want)
		}
	}
}

func TestParseMounts(t *testing.T) {
	m := ParseMounts("tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\n/dev/sda1 /mnt/my\\040disk ext4 rw 0 0\n")
	if len(m) != 2 || !m[0].Has("noexec") || m[1].Point != "/mnt/my disk" {
		t.Fatalf("%+v", m)
	}
}

func TestParseKV(t *testing.T) {
	kv := ParseKV("# c\nminlen = 14 # inline\nDeny=5\nENCRYPT_METHOD SHA512\n[section]\n")
	if kv["minlen"] != "14" || kv["deny"] != "5" || kv["encrypt_method"] != "SHA512" {
		t.Fatalf("%v", kv)
	}
}

func TestSummarize(t *testing.T) {
	fs := []Finding{
		{Severity: SevCritical, Status: StatusPass},
		{Severity: SevHigh, Status: StatusFail},
		{Severity: SevMedium, Status: StatusWarn},
		{Severity: SevLow, Status: StatusSkip},
		{Severity: SevInfo, Status: StatusInfo},
	}
	s := Summarize(fs)
	// (10 + 0 + 1.5) / (10 + 5 + 3) = 63.9
	if s.Score != 63.9 || s.Grade != "D" || s.BaselineMet || s.FailedBySeverity["HIGH"] != 1 {
		t.Fatalf("%+v", s)
	}
	plan := ActionPlan(fs)
	if len(plan) != 2 || plan[0].Severity != SevHigh {
		t.Fatalf("plan order: %+v", plan)
	}
}
