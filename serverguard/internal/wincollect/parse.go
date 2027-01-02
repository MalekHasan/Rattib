package wincollect

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// DecodeText converts UTF-16LE (with or without BOM) or UTF-8 bytes to a string.
func DecodeText(b []byte) string {
	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		return utf16le(b[2:])
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		return string(b[3:])
	case len(b) >= 4 && b[1] == 0 && b[3] == 0 && b[0] != 0:
		return utf16le(b) // UTF-16LE without BOM (ASCII-range text)
	}
	return string(b)
}

func utf16le(b []byte) string {
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// ParseSecEdit parses a secedit /export INF file into section -> key -> value
// (sections and keys lower-cased).
func ParseSecEdit(text string) map[string]map[string]string {
	out := map[string]map[string]string{}
	cur := ""
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, ";") {
			continue
		}
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			cur = strings.ToLower(strings.TrimSpace(l[1 : len(l)-1]))
			if out[cur] == nil {
				out[cur] = map[string]string{}
			}
			continue
		}
		if cur == "" {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		out[cur][strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return out
}

// MergeSecPol puts what Group Policy sets (merged) over the computer's own
// settings. A right that a policy gives to nobody is there, with no value.
func MergeSecPol(own, merged map[string]map[string]string) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, from := range []map[string]map[string]string{own, merged} {
		for sec, kv := range from {
			if out[sec] == nil {
				out[sec] = map[string]string{}
			}
			for k, v := range kv {
				out[sec][k] = v
			}
		}
	}
	return out
}

var guidRe = regexp.MustCompile(`^\{?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\}?$`)

// ParseAuditCSV parses `auditpol /backup` CSV into GUID -> setting value.
func ParseAuditCSV(text string) (map[string]int, error) {
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\uFEFF")))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	recs, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, rec := range recs {
		guid := ""
		for _, f := range rec {
			if m := guidRe.FindStringSubmatch(strings.TrimSpace(f)); m != nil {
				guid = strings.ToUpper(m[1])
				break
			}
		}
		if guid == "" || len(rec) == 0 {
			continue
		}
		v, err := strconv.Atoi(strings.TrimSpace(rec[len(rec)-1]))
		if err != nil {
			continue
		}
		out[guid] = v
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no audit subcategories found in auditpol output")
	}
	return out, nil
}

// ExtractPSJSON finds the JSON payload in PowerShell output.
func ExtractPSJSON(stdout []byte) ([]byte, error) {
	for _, line := range bytes.Split(stdout, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if bytes.HasPrefix(line, []byte("SGJSON:")) {
			return line[len("SGJSON:"):], nil
		}
		if bytes.HasPrefix(line, []byte("SGERR:")) {
			return nil, fmt.Errorf("%s", strings.TrimSpace(string(line[len("SGERR:"):])))
		}
	}
	return nil, fmt.Errorf("no output from PowerShell")
}

// Redact hides secrets that may appear in registry values.
func Redact(key, name string, v *RegValueRef) {
	ln := strings.ToLower(name)
	if strings.Contains(ln, "password") || strings.Contains(ln, "passwd") {
		if v.T == "sz" || v.T == "expand_sz" || v.T == "multi_sz" || v.T == "binary" {
			n := len(v.S)
			if v.T == "multi_sz" {
				n = len(strings.Join(v.M, ""))
			}
			v.S, v.M = fmt.Sprintf("<redacted:%d>", n), nil
		}
	}
}

// RegValueRef is a mutable registry value used during collection.
type RegValueRef struct {
	T string
	N uint64
	S string
	M []string
}

// RedactName hides custom SNMP community names (value names are secrets).
func RedactName(key, name string, idx int) string {
	if strings.HasSuffix(strings.ToLower(key), `\snmp\parameters\validcommunities`) {
		if n := strings.ToLower(name); n != "public" && n != "private" {
			return fmt.Sprintf("<custom-community-%d>", idx+1)
		}
	}
	return name
}
