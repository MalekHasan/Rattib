//go:build !windows

package main

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"serverguard/internal/checks"
	"serverguard/internal/core"
	"serverguard/internal/wincheck"
)

// readPO reads a gettext catalogue whose strings are on one line each.
func readPO(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	id, have := "", false
	for n, l := range strings.Split(string(b), "\n") {
		kind, rest, ok := strings.Cut(l, " ")
		if !ok || (kind != "msgid" && kind != "msgstr") {
			continue
		}
		s, err := strconv.Unquote(strings.TrimSpace(rest))
		if err != nil {
			t.Fatalf("%s:%d: %v", path, n+1, err)
		}
		switch {
		case kind == "msgid":
			id, have = s, true
		case have && id != "":
			if _, twice := out[id]; twice {
				t.Errorf("%s:%d: %q is there twice", path, n+1, id)
			}
			out[id], have = s, false
		}
	}
	return out
}

// Rattib shows the checks in Arabic: a new or reworded one needs its translation.
func TestArabicIsComplete(t *testing.T) {
	po := readPO(t, "lang/ar.po")
	need := func(what, s string) {
		if s != "" && po[s] == "" {
			t.Errorf("lang/ar.po: no Arabic for %s: %q", what, s)
		}
	}
	for _, c := range core.Categories {
		need("the area "+c.Key, c.Name)
	}
	for _, c := range checks.All() {
		need(c.ID+" (title)", c.Title)
		need(c.ID+" (why)", c.Rationale)
	}
	for _, c := range wincheck.Categories {
		need("the Windows area "+c.Key, c.Name)
	}
	for _, c := range wincheck.All() {
		need("Windows "+c.ID+" (title)", c.Title)
		need("Windows "+c.ID+" (why)", c.Rationale)
	}
	for id, s := range po {
		// (one sentence says less in Arabic than in English, on purpose)
		if a, b := strings.Count(id, "{}"), strings.Count(s, "{}"); a != b && !(a == 1 && b == 0) {
			t.Errorf("lang/ar.po: %q has %d gaps, its Arabic has %d", id, a, b)
		}
	}
}
