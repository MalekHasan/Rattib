//go:build windows

package wincollect

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"serverguard/internal/core"
	"serverguard/internal/wincheck"
)

var (
	modAdvapi32      = syscall.NewLazyDLL("advapi32.dll")
	procRegEnumValue = modAdvapi32.NewProc("RegEnumValueW")
)

const (
	keyWow64_64Key   = 0x0100
	createNoWindow   = 0x08000000
	errorNoMoreItems = 259
	tokenElevation   = 20
)

// Options control collection.
type Options struct {
	SkipWU    bool
	WUTimeout time.Duration
	Progress  func(done, total int, msg string)
}

func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" {
		return r
	}
	return `C:\Windows`
}

// Collect gathers a snapshot of the local system. It never changes settings.
func Collect(opt Options) *wincheck.Snapshot {
	s := wincheck.NewSnapshot()
	s.Version = core.Version
	s.CollectedAt = time.Now()
	s.Hostname, _ = os.Hostname()
	s.IsAdmin = isElevated()
	// the registry, secedit, auditpol, and then one step for every PowerShell query
	step, steps := 0, 3+len(Sections)
	if !opt.SkipWU {
		steps++
	}
	say := func(m string) {
		if opt.Progress != nil {
			opt.Progress(step, steps, m)
		}
	}

	say("reading registry")
	for _, k := range wincheck.RegistryKeys() {
		vals, _, ok := readKey(k, false)
		if ok {
			s.Reg[wincheck.NormKey(k)] = vals
		}
	}
	for _, k := range wincheck.SubKeyLists() {
		if _, subs, ok := readKey(k, true); ok {
			s.SubKeys[wincheck.NormKey(k)] = subs
		}
	}

	step++
	say("exporting security policy (secedit)")
	if sp, err := exportSecPol(); err != nil {
		s.Errors["secedit"] = err.Error()
	} else {
		s.SecPol = sp
	}

	step++
	say("reading audit policy (auditpol)")
	if a, err := exportAudit(); err != nil {
		s.Errors["auditpol"] = err.Error()
	} else {
		s.Audit = a
	}

	isDC := strings.EqualFold(regString(s, `HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions`, "producttype"), "LanmanNT")
	var secs []Section
	for _, sec := range Sections {
		if sec.NotOnDC && isDC {
			steps--
			s.Skipped["ps:"+sec.Name] = "not collected on domain controllers"
			continue
		}
		secs = append(secs, sec)
	}
	if opt.SkipWU {
		s.Skipped["ps:wu"] = "disabled by -no-wu"
	} else {
		w := WUSection
		if opt.WUTimeout > 0 {
			w.Timeout = opt.WUTimeout
		}
		secs = append([]Section{w}, secs...) // start the slow one first
	}

	step++
	say(fmt.Sprintf("PowerShell queries 0/%d", len(secs)))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	done := 0
	for _, sec := range secs {
		wg.Add(1)
		go func(sec Section) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			raw, err := runPS(sec)
			mu.Lock()
			defer mu.Unlock()
			done++
			step++
			if err != nil {
				s.Errors["ps:"+sec.Name] = err.Error()
			} else {
				s.PS[sec.Name] = json.RawMessage(raw)
			}
			say(fmt.Sprintf("PowerShell queries %d/%d", done, len(secs)))
		}(sec)
	}
	wg.Wait()
	return s
}

func regString(s *wincheck.Snapshot, key, name string) string {
	v, _ := s.RegStr(key, name)
	return v
}

// ------------------------------------------------------------- PowerShell

func runPS(sec Section) ([]byte, error) {
	exe := filepath.Join(systemRoot(), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	ctx, cancel := context.WithTimeout(context.Background(), sec.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", FullScript(sec))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := core.Started.Run(cmd)
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("timed out after %s", sec.Timeout)
	}
	out, perr := ExtractPSJSON(so.Bytes())
	if perr == nil {
		if !json.Valid(out) {
			return nil, fmt.Errorf("invalid JSON from PowerShell")
		}
		return out, nil
	}
	if err != nil && strings.TrimSpace(se.String()) != "" {
		return nil, fmt.Errorf("%v: %s", perr, firstLine(DecodeText(se.Bytes())))
	}
	return nil, perr
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(l)
}

// ------------------------------------------------------- secedit / auditpol

func tempPath(ext string) string {
	dir := os.TempDir()
	if strings.Contains(dir, " ") {
		dir = filepath.Join(systemRoot(), "Temp")
	}
	return filepath.Join(dir, fmt.Sprintf("serverguard-%d-%d%s", os.Getpid(), time.Now().UnixNano(), ext))
}

func runQuiet(timeout time.Duration, exe string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := core.Started.Run(cmd)
	return DecodeText(out.Bytes()), err
}

// exportSecPol reads the security policy. It takes two exports to get all of
// it: the merged one has what Group Policy sets, and next to nothing on a
// server that no policy reaches. No user rights in it does not mean that nobody
// has any: the computer's own settings are in the plain one.
func exportSecPol() (map[string]map[string]string, error) {
	own, err := secedit()
	merged, merr := secedit("/mergedpolicy")
	if err != nil && merr != nil {
		return nil, err
	}
	return MergeSecPol(own, merged), nil
}

func secedit(how ...string) (map[string]map[string]string, error) {
	cfg, logf := tempPath(".inf"), tempPath(".log")
	defer os.Remove(cfg)
	defer os.Remove(logf)
	exe := filepath.Join(systemRoot(), `System32\secedit.exe`)
	args := append(append([]string{"/export"}, how...), "/cfg", cfg, "/areas", "SECURITYPOLICY", "USER_RIGHTS", "/log", logf, "/quiet")
	out, err := runQuiet(90*time.Second, exe, args...)
	b, rerr := os.ReadFile(cfg)
	if rerr != nil {
		if err != nil {
			return nil, fmt.Errorf("secedit failed: %v %s", err, firstLine(out))
		}
		return nil, fmt.Errorf("secedit produced no output: %s", firstLine(out))
	}
	sp := ParseSecEdit(DecodeText(b))
	if len(sp) == 0 {
		return nil, fmt.Errorf("secedit export was empty")
	}
	return sp, nil
}

func exportAudit() (map[string]int, error) {
	f := tempPath(".csv")
	defer os.Remove(f)
	exe := filepath.Join(systemRoot(), `System32\auditpol.exe`)
	out, err := runQuiet(60*time.Second, exe, "/backup", "/file:"+f)
	b, rerr := os.ReadFile(f)
	if rerr != nil {
		if err != nil {
			return nil, fmt.Errorf("auditpol failed: %v %s", err, firstLine(out))
		}
		return nil, fmt.Errorf("auditpol produced no output")
	}
	return ParseAuditCSV(DecodeText(b))
}

// --------------------------------------------------------------- registry

func splitRoot(path string) (syscall.Handle, string) {
	p := strings.TrimSpace(path)
	switch {
	case strings.HasPrefix(strings.ToUpper(p), `HKLM\`):
		return syscall.HKEY_LOCAL_MACHINE, p[5:]
	case strings.HasPrefix(strings.ToUpper(p), `HKEY_LOCAL_MACHINE\`):
		return syscall.HKEY_LOCAL_MACHINE, p[19:]
	}
	return syscall.HKEY_LOCAL_MACHINE, p
}

// readKey reads all values (and optionally subkey names) of a registry key.
func readKey(path string, wantSubs bool) (map[string]wincheck.RegValue, []string, bool) {
	root, sub := splitRoot(path)
	p, err := syscall.UTF16PtrFromString(sub)
	if err != nil {
		return nil, nil, false
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(root, p, 0, syscall.KEY_READ|keyWow64_64Key, &h); err != nil {
		return nil, nil, false
	}
	defer syscall.RegCloseKey(h)

	var nSub, maxSub, nVal, maxValName, maxValLen uint32
	if err := syscall.RegQueryInfoKey(h, nil, nil, nil, &nSub, &maxSub, nil, &nVal, &maxValName, &maxValLen, nil, nil); err != nil {
		return nil, nil, false
	}
	vals := map[string]wincheck.RegValue{}
	nameBuf := make([]uint16, maxValName+2)
	dataBuf := make([]byte, maxValLen+4)
	for i := uint32(0); i < nVal; i++ {
		nameLen := uint32(len(nameBuf))
		dataLen := uint32(len(dataBuf))
		var typ uint32
		r, _, _ := procRegEnumValue.Call(uintptr(h), uintptr(i),
			uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)), 0,
			uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&dataBuf[0])), uintptr(unsafe.Pointer(&dataLen)))
		if r == errorNoMoreItems {
			break
		}
		if r != 0 {
			continue
		}
		name := syscall.UTF16ToString(nameBuf[:nameLen])
		name = RedactName(path, name, int(i))
		v := decodeReg(typ, dataBuf[:dataLen])
		ref := RegValueRef{T: v.T, N: v.N, S: v.S, M: v.M}
		Redact(path, name, &ref)
		vals[strings.ToLower(name)] = wincheck.RegValue{T: ref.T, N: ref.N, S: ref.S, M: ref.M}
	}
	var subs []string
	if wantSubs {
		buf := make([]uint16, maxSub+2)
		for i := uint32(0); i < nSub; i++ {
			l := uint32(len(buf))
			if err := syscall.RegEnumKeyEx(h, i, &buf[0], &l, nil, nil, nil, nil); err == nil {
				subs = append(subs, syscall.UTF16ToString(buf[:l]))
			}
		}
	}
	return vals, subs, true
}

func decodeReg(typ uint32, b []byte) wincheck.RegValue {
	switch typ {
	case syscall.REG_SZ, syscall.REG_EXPAND_SZ:
		t := "sz"
		if typ == syscall.REG_EXPAND_SZ {
			t = "expand_sz"
		}
		return wincheck.RegValue{T: t, S: strings.TrimRight(utf16le(b), "\x00")}
	case syscall.REG_DWORD:
		if len(b) >= 4 {
			return wincheck.RegValue{T: "dword", N: uint64(binary.LittleEndian.Uint32(b))}
		}
	case syscall.REG_QWORD:
		if len(b) >= 8 {
			return wincheck.RegValue{T: "qword", N: binary.LittleEndian.Uint64(b)}
		}
	case syscall.REG_MULTI_SZ:
		var parts []string
		for _, p := range strings.Split(utf16le(b), "\x00") {
			if p != "" {
				parts = append(parts, p)
			}
		}
		return wincheck.RegValue{T: "multi_sz", M: parts}
	case syscall.REG_BINARY:
		if len(b) > 64 {
			b = b[:64]
		}
		return wincheck.RegValue{T: "binary", S: hex.EncodeToString(b)}
	}
	return wincheck.RegValue{T: "other"}
}

// --------------------------------------------------------------- privileges

func isElevated() bool {
	p, err := syscall.GetCurrentProcess()
	if err != nil {
		return false
	}
	var tok syscall.Token
	if err := syscall.OpenProcessToken(p, syscall.TOKEN_QUERY, &tok); err != nil {
		return false
	}
	defer tok.Close()
	var elevated uint32
	var n uint32
	if err := syscall.GetTokenInformation(tok, tokenElevation, (*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &n); err != nil {
		return false
	}
	return elevated != 0
}

// IsElevated reports whether the process runs with an elevated (admin) token.
func IsElevated() bool { return isElevated() }
