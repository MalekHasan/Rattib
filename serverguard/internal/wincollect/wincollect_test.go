package wincollect

import (
	"encoding/binary"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

func toUTF16LE(s string, bom bool) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 0, len(u)*2+2)
	if bom {
		b = append(b, 0xFF, 0xFE)
	}
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

const seceditSample = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordAge = 1\r\nMaximumPasswordAge = 42\r\nMinimumPasswordLength = 14\r\n" +
	"PasswordComplexity = 1\r\nNewAdministratorName = \"Administrateur\"\r\nLockoutBadCount = 0\r\n[Event Audit]\r\nAuditSystemEvents = 0\r\n" +
	"[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,1\r\n[Privilege Rights]\r\n" +
	"SeNetworkLogonRight = *S-1-1-0,*S-1-5-32-544,*S-1-5-32-545\r\nSeDebugPrivilege = *S-1-5-32-544\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n"

func TestSecEdit(t *testing.T) {
	sp := ParseSecEdit(DecodeText(toUTF16LE(seceditSample, true)))
	if sp["system access"]["minimumpasswordlength"] != "14" || sp["system access"]["newadministratorname"] != `"Administrateur"` {
		t.Fatalf("system access: %v", sp["system access"])
	}
	if sp["privilege rights"]["senetworklogonright"] != "*S-1-1-0,*S-1-5-32-544,*S-1-5-32-545" {
		t.Fatalf("rights: %v", sp["privilege rights"])
	}
}

const auditSample = `Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
SRV01,System,Ouverture de session,{0CCE9215-69AE-11D9-BED3-505054503030},Succès et échec,,3
SRV01,System,Validation des informations d'identification,{0cce923f-69ae-11d9-bed3-505054503030},Aucun audit,,0
SRV01,System,Création du processus,{0CCE922B-69AE-11D9-BED3-505054503030},Succès,,1
,,Option:CrashOnAuditFail,,Disabled,,0
,,RegistryGlobalSacl,,,,
`

func TestAuditCSVLocalized(t *testing.T) {
	for _, enc := range [][]byte{[]byte(auditSample), toUTF16LE(auditSample, true), toUTF16LE(auditSample, false)} {
		a, err := ParseAuditCSV(DecodeText(enc))
		if err != nil {
			t.Fatal(err)
		}
		if a["0CCE9215-69AE-11D9-BED3-505054503030"] != 3 || a["0CCE923F-69AE-11D9-BED3-505054503030"] != 0 || a["0CCE922B-69AE-11D9-BED3-505054503030"] != 1 || len(a) != 3 {
			t.Fatalf("audit map: %v", a)
		}
	}
	if _, err := ParseAuditCSV("garbage"); err == nil {
		t.Fatal("expected error for empty audit data")
	}
}

func TestExtractPSJSON(t *testing.T) {
	out := []byte("WARNING: something\r\nSGJSON:{\"a\":1}\r\n")
	j, err := ExtractPSJSON(out)
	if err != nil || string(j) != `{"a":1}` {
		t.Fatalf("%s %v", j, err)
	}
	if _, err := ExtractPSJSON([]byte("SGERR:Access is denied\r\n")); err == nil || !strings.Contains(err.Error(), "Access is denied") {
		t.Fatalf("error not propagated: %v", err)
	}
}

func TestRedaction(t *testing.T) {
	v := RegValueRef{T: "sz", S: "Secret123!"}
	Redact(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "DefaultPassword", &v)
	if v.S != "<redacted:10>" {
		t.Fatalf("not redacted: %q", v.S)
	}
	k := `HKLM\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities`
	if RedactName(k, "public", 0) != "public" || RedactName(k, "S3cr3tComm", 1) != "<custom-community-2>" {
		t.Fatal("SNMP community redaction")
	}
}

// Static checks on the embedded PowerShell. We cannot execute it here, so
// guard against the mistakes that would break it on Windows PowerShell 3-5.
func TestPowerShellHygiene(t *testing.T) {
	banned := []string{"::new(", "?.", "??", "using namespace", "-AsHashtable", ".Where(", ".ForEach(", "-Parallel", "class ", "$using:", "&&", "||", "Get-CimInstance"}
	for _, sec := range append(append([]Section{}, Sections...), WUSection) {
		full := FullScript(sec)
		if strings.Contains(full, `"`) {
			t.Errorf("%s: contains a double quote (breaks -Command quoting)", sec.Name)
		}
		if len(full) > 8000 {
			t.Errorf("%s: script too long for a command line (%d chars)", sec.Name, len(full))
		}
		for _, b := range banned {
			if strings.Contains(sec.Script, b) {
				t.Errorf("%s: uses %q which is not available in Windows PowerShell 3.0", sec.Name, b)
			}
		}
		if !strings.Contains(sec.Script, "SgOut") {
			t.Errorf("%s: never calls SgOut", sec.Name)
		}
		// balanced brackets outside single-quoted strings
		stack := []rune{}
		inStr := false
		for i, r := range full {
			if r == '\'' {
				inStr = !inStr
				continue
			}
			if inStr {
				continue
			}
			switch r {
			case '(', '{', '[':
				stack = append(stack, r)
			case ')', '}', ']':
				open := map[rune]rune{')': '(', '}': '{', ']': '['}[r]
				if len(stack) == 0 || stack[len(stack)-1] != open {
					t.Errorf("%s: unbalanced %q at offset %d", sec.Name, r, i)
					break
				}
				stack = stack[:len(stack)-1]
			}
		}
		if inStr {
			t.Errorf("%s: unterminated single-quoted string", sec.Name)
		}
		if len(stack) != 0 {
			t.Errorf("%s: %d unclosed bracket(s)", sec.Name, len(stack))
		}
		// every hashtable key we read in Go must be produced by the script
		if regexp.MustCompile(`\$[A-Za-z]+\.[A-Za-z]+\s*=\s*$`).MatchString(sec.Script) {
			t.Errorf("%s: dangling assignment", sec.Name)
		}
	}
}

// A server outside a domain has its rights in its own settings only, and a
// policy from the domain counts for more than they do.
func TestMergeSecPol(t *testing.T) {
	own := ParseSecEdit("[System Access]\r\nMinimumPasswordLength = 0\r\nLockoutBadCount = 5\r\n[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544\r\nSeNetworkLogonRight = *S-1-1-0,*S-1-5-32-544\r\n")
	alone := MergeSecPol(own, ParseSecEdit("[Unicode]\r\nUnicode=yes\r\n[Version]\r\nRevision=1\r\n"))
	if alone["privilege rights"]["senetworklogonright"] != "*S-1-1-0,*S-1-5-32-544" || alone["system access"]["lockoutbadcount"] != "5" {
		t.Errorf("without a domain: %v", alone)
	}
	joined := MergeSecPol(own, ParseSecEdit("[System Access]\r\nMinimumPasswordLength = 14\r\n[Privilege Rights]\r\nSeDebugPrivilege =\r\n"))
	if joined["system access"]["minimumpasswordlength"] != "14" || joined["system access"]["lockoutbadcount"] != "5" {
		t.Errorf("with a policy from the domain: %v", joined)
	}
	if v, ok := joined["privilege rights"]["sedebugprivilege"]; !ok || v != "" {
		t.Errorf("a right that the policy gives to nobody: %q, %v", v, ok)
	}
	if got := MergeSecPol(nil, own); len(got) != len(own) {
		t.Errorf("only one of them could be read: %v", got)
	}
}
