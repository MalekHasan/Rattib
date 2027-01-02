// Package wincheck evaluates Windows Server security controls against a
// Snapshot of the system. The snapshot is collected on Windows by package
// wincollect; evaluation is pure Go so it can be unit-tested anywhere and
// re-run offline from a saved snapshot (-from-snapshot).
package wincheck

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RegValue is a registry value. T is one of sz, expand_sz, multi_sz, dword,
// qword, binary, other.
type RegValue struct {
	T string   `json:"t"`
	N uint64   `json:"n,omitempty"`
	S string   `json:"s,omitempty"`
	M []string `json:"m,omitempty"`
}

// Snapshot is everything the checks need, collected read-only.
type Snapshot struct {
	Tool        string                         `json:"tool"`
	Version     string                         `json:"version"`
	CollectedAt time.Time                      `json:"collected_at"`
	Hostname    string                         `json:"hostname"`
	IsAdmin     bool                           `json:"is_admin"`
	Reg         map[string]map[string]RegValue `json:"registry"` // lower(key) -> lower(value name) -> value
	SubKeys     map[string][]string            `json:"subkeys"`  // lower(key) -> subkey names
	SecPol      map[string]map[string]string   `json:"secpol"`   // lower(section) -> lower(key) -> value (secedit)
	Audit       map[string]int                 `json:"audit"`    // subcategory GUID (upper, no braces) -> 0 none,1 S,2 F,3 S+F
	PS          map[string]json.RawMessage     `json:"powershell"`
	Errors      map[string]string              `json:"errors"` // source -> error text
	Skipped     map[string]string              `json:"skipped,omitempty"`

	mu    sync.Mutex
	cache map[string]any
}

// NewSnapshot returns an empty snapshot.
func NewSnapshot() *Snapshot {
	return &Snapshot{
		Tool: "ServerGuard", Reg: map[string]map[string]RegValue{}, SubKeys: map[string][]string{},
		SecPol: map[string]map[string]string{}, Audit: map[string]int{}, PS: map[string]json.RawMessage{},
		Errors: map[string]string{}, Skipped: map[string]string{},
	}
}

func normKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	k = strings.TrimPrefix(k, "hkey_local_machine\\")
	k = strings.TrimPrefix(k, "hklm\\")
	return "hklm\\" + strings.Trim(k, "\\")
}

// NormKey is exported for the collector.
func NormKey(k string) string { return normKey(k) }

// RegKeyExists reports whether a registry key was found.
func (s *Snapshot) RegKeyExists(key string) bool {
	_, ok := s.Reg[normKey(key)]
	return ok
}

// RegGet returns a raw registry value.
func (s *Snapshot) RegGet(key, name string) (RegValue, bool) {
	k, ok := s.Reg[normKey(key)]
	if !ok {
		return RegValue{}, false
	}
	v, ok := k[strings.ToLower(name)]
	return v, ok
}

// RegNum returns a DWORD/QWORD (or a numeric string) value.
func (s *Snapshot) RegNum(key, name string) (uint64, bool) {
	v, ok := s.RegGet(key, name)
	if !ok {
		return 0, false
	}
	switch v.T {
	case "dword", "qword":
		return v.N, true
	case "sz", "expand_sz":
		n, err := strconv.ParseUint(strings.TrimSpace(v.S), 0, 64)
		return n, err == nil
	}
	return 0, false
}

// RegStr returns a string value (numbers are formatted).
func (s *Snapshot) RegStr(key, name string) (string, bool) {
	v, ok := s.RegGet(key, name)
	if !ok {
		return "", false
	}
	switch v.T {
	case "dword", "qword":
		return strconv.FormatUint(v.N, 10), true
	case "multi_sz":
		return strings.Join(v.M, ","), true
	}
	return v.S, true
}

// RegValues returns all values of a key.
func (s *Snapshot) RegValues(key string) map[string]RegValue { return s.Reg[normKey(key)] }

// HasSubKey reports whether key has a subkey called sub (case-insensitive).
func (s *Snapshot) HasSubKey(key, sub string) bool {
	for _, k := range s.SubKeys[normKey(key)] {
		if strings.EqualFold(k, sub) {
			return true
		}
	}
	return false
}

// Policy returns a secedit value from a section (e.g. "System Access").
func (s *Snapshot) Policy(section, key string) (string, bool) {
	sec, ok := s.SecPol[strings.ToLower(section)]
	if !ok {
		return "", false
	}
	v, ok := sec[strings.ToLower(key)]
	return v, ok
}

// PolicyNum returns a numeric secedit value.
func (s *Snapshot) PolicyNum(section, key string) (int64, bool) {
	v, ok := s.Policy(section, key)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	return n, err == nil
}

// Rights returns the principals (SIDs as "*S-1-..." or names) holding a user right.
func (s *Snapshot) Rights(privilege string) []string {
	v, ok := s.Policy("Privilege Rights", privilege)
	if !ok || strings.TrimSpace(v) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// HasSecPol reports whether the security policy export succeeded.
func (s *Snapshot) HasSecPol() bool { return len(s.SecPol) > 0 }

// ------------------------------------------------------------ PowerShell data

func (s *Snapshot) cached(key string, fn func() any) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil {
		s.cache = map[string]any{}
	}
	if v, ok := s.cache[key]; ok {
		return v
	}
	v := fn()
	s.cache[key] = v
	return v
}

// psDecode unmarshals a PowerShell section. PowerShell 3/4 sometimes emits a
// single object instead of a one-element array, so list targets accept both.
func psDecode[T any](s *Snapshot, section string) (T, error) {
	var zero T
	raw, ok := s.PS[section]
	if !ok {
		if e, ok := s.Errors["ps:"+section]; ok {
			return zero, fmt.Errorf("%s", e)
		}
		if e, ok := s.Skipped["ps:"+section]; ok {
			return zero, fmt.Errorf("skipped: %s", e)
		}
		return zero, fmt.Errorf("data not collected")
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return zero, err
	}
	return v, nil
}

func psList[T any](s *Snapshot, section string) ([]T, error) {
	raw, ok := s.PS[section]
	if !ok {
		_, err := psDecode[[]T](s, section)
		return nil, err
	}
	var list []T
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	var one T
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, err
	}
	return []T{one}, nil
}

// Computer is Win32_ComputerSystem + Win32_OperatingSystem data.
type Computer struct {
	PartOfDomain bool
	Domain       string
	DomainRole   int
	Manufacturer string
	Model        string
	Caption      string
	Version      string
	BuildNumber  string
	LastBoot     string
	DEP          int
	PSVersion    string
}

// FWProfile is one Windows Firewall profile (effective/active store).
type FWProfile struct {
	Name                    string
	Enabled                 string
	DefaultInboundAction    string
	DefaultOutboundAction   string
	LogBlocked              string
	LogAllowed              string
	LogMaxSizeKilobytes     int64
	LogFileName             string
	AllowLocalFirewallRules string
}

// FWRule is an enabled inbound allow rule.
type FWRule struct {
	Name          string
	DisplayName   string
	Group         string
	Profile       string
	Protocol      string
	LocalPort     []string
	RemoteAddress []string
}

// Listener is a listening TCP/UDP endpoint.
type Listener struct {
	Proto   string
	Address string
	Port    int
	PID     int
	Process string
}

// Defender is Get-MpComputerStatus / Get-MpPreference data.
type Defender struct {
	Present                   bool
	Error                     string
	AMServiceEnabled          *bool
	AntivirusEnabled          *bool
	RealTimeProtectionEnabled *bool
	SignatureAgeDays          *int
	ProductVersion            string
	IsTamperProtected         *bool
	RunningMode               string
	MAPSReporting             *int
	PUAProtection             *int
	DisableRealtimeMonitoring *bool
	ExclusionPath             []string
	ExclusionProcess          []string
	ASRRules                  int
	ASRBlock                  int
	PrefError                 string
}

// Service is a Win32_Service.
type Service struct {
	Name        string
	DisplayName string
	State       string
	StartMode   string
	PathName    string
	StartName   string
}

// Features lists installed Windows features (Get-WindowsFeature).
type Features struct {
	Available bool
	Installed []string
}

// SMBInfo is SMB server/client configuration and shares.
type SMBInfo struct {
	Server      *SMBServer
	ServerError string
	Client      *SMBClient
	ClientError string
	Shares      []Share
	ShareError  string
}

type SMBServer struct {
	EnableSMB1Protocol       bool
	EnableSMB2Protocol       bool
	RequireSecuritySignature bool
	EnableSecuritySignature  bool
	EncryptData              bool
	RejectUnencryptedAccess  bool
}

type SMBClient struct {
	RequireSecuritySignature  bool
	EnableSecuritySignature   bool
	EnableInsecureGuestLogons *bool
}

type Share struct {
	Name    string
	Path    string
	Special bool
	Access  []ShareAccess
}

type ShareAccess struct {
	Account string
	SID     string
	Type    string
	Right   string
}

// Admins is the membership of the local Administrators group.
type Admins struct {
	Group   string
	Members []Member
}

type Member struct {
	Name  string
	Path  string
	Class string
	SID   string
}

// LocalUser is a local account (ADSI WinNT provider).
type LocalUser struct {
	Name            string
	SID             string
	Flags           int
	PasswordAgeDays int
	LastLogon       string
}

const (
	ufAccountDisable  = 0x0002
	ufLockout         = 0x0010
	ufPasswdNotReqd   = 0x0020
	ufDontExpirePassw = 0x10000
)

func (u LocalUser) Disabled() bool         { return u.Flags&ufAccountDisable != 0 }
func (u LocalUser) PasswordNotReq() bool   { return u.Flags&ufPasswdNotReqd != 0 }
func (u LocalUser) PasswordNoExpire() bool { return u.Flags&ufDontExpirePassw != 0 }
func (u LocalUser) RID() string            { return u.SID[strings.LastIndex(u.SID, "-")+1:] }
func (u LocalUser) IsBuiltinAdmin() bool   { return strings.HasSuffix(u.SID, "-500") }
func (u LocalUser) IsBuiltinGuest() bool   { return strings.HasSuffix(u.SID, "-501") }
func (u LocalUser) IsSystemManaged() bool { // DefaultAccount, WDAGUtilityAccount, krbtgt
	return strings.HasSuffix(u.SID, "-503") || strings.HasSuffix(u.SID, "-504") || strings.HasSuffix(u.SID, "-502")
}

// DeviceGuard is Win32_DeviceGuard data (2016+).
type DeviceGuard struct {
	VBS        int
	Running    []int
	Configured []int
}

// Volume is a BitLocker encryptable volume.
type Volume struct {
	Drive      string
	Protection int
	Type       int
}

// UpdateInfo is update history.
type UpdateInfo struct {
	HotfixCount   int
	LastHotfix    string
	LastHotfixId  string
	LastWUInstall string
	HotfixError   string
	HistoryError  string
}

// WUSearch is the result of an online Windows Update / WSUS search.
type WUSearch struct {
	Updates         []WUUpdate
	ServerSelection string
}

type WUUpdate struct {
	Title      string
	Severity   string
	Categories []string
	KB         []string
}

// WSMan is WinRM service configuration.
type WSMan struct {
	Running          bool
	AllowUnencrypted string
	Basic            string
	Listeners        []string
	Error            string
}

// EventLog is a Windows event log's configuration.
type EventLog struct {
	Name     string
	MaxBytes int64
	Enabled  bool
	Mode     string
	Records  int64
}

// Adapter is a network adapter's NetBIOS configuration.
type Adapter struct {
	Description string
	Netbios     int
	IP          []string
}

// ------------------------------------------------------------- accessors

func (s *Snapshot) Computer() (Computer, error) {
	type r struct {
		v Computer
		e error
	}
	x := s.cached("computer", func() any { v, e := psDecode[Computer](s, "computer"); return r{v, e} }).(r)
	return x.v, x.e
}

func (s *Snapshot) Services() ([]Service, error) {
	type r struct {
		v []Service
		e error
	}
	x := s.cached("services", func() any { v, e := psList[Service](s, "services"); return r{v, e} }).(r)
	return x.v, x.e
}

// Service finds a service by name (case-insensitive).
func (s *Snapshot) Service(name string) (Service, bool) {
	svcs, _ := s.Services()
	for _, v := range svcs {
		if strings.EqualFold(v.Name, name) {
			return v, true
		}
	}
	return Service{}, false
}

// ServiceRunning reports whether any of the services is running.
func (s *Snapshot) ServiceRunning(names ...string) (Service, bool) {
	for _, n := range names {
		if v, ok := s.Service(n); ok && strings.EqualFold(v.State, "Running") {
			return v, true
		}
	}
	return Service{}, false
}

// FeatureInstalled reports whether a Windows feature is installed.
// known is false when the feature list could not be read.
func (s *Snapshot) FeatureInstalled(name string) (installed, known bool) {
	f, err := psDecode[Features](s, "features")
	if err != nil || !f.Available {
		return false, false
	}
	for _, n := range f.Installed {
		if strings.EqualFold(n, name) {
			return true, true
		}
	}
	return false, true
}

func (s *Snapshot) Listeners() ([]Listener, error) { return psList[Listener](s, "listeners") }

// --------------------------------------------------------------- OS facts

const (
	keyCurrentVersion = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	keyProductOptions = `HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions`
)

// Build returns the OS build number.
func (s *Snapshot) Build() int {
	for _, n := range []string{"CurrentBuildNumber", "CurrentBuild"} {
		if v, ok := s.RegStr(keyCurrentVersion, n); ok {
			if b, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return b
			}
		}
	}
	if c, err := s.Computer(); err == nil {
		if b, err := strconv.Atoi(c.BuildNumber); err == nil {
			return b
		}
	}
	return 0
}

// UBR returns the update build revision (patch level).
func (s *Snapshot) UBR() int {
	v, _ := s.RegNum(keyCurrentVersion, "UBR")
	return int(v)
}

// ProductType is WinNT (workstation), ServerNT (server) or LanmanNT (domain controller).
func (s *Snapshot) ProductType() string {
	v, _ := s.RegStr(keyProductOptions, "ProductType")
	return v
}

// IsDC reports whether the host is a domain controller.
func (s *Snapshot) IsDC() bool {
	if strings.EqualFold(s.ProductType(), "LanmanNT") {
		return true
	}
	c, err := s.Computer()
	return err == nil && c.DomainRole >= 4
}

// DomainJoined reports domain membership (known=false if undeterminable).
func (s *Snapshot) DomainJoined() (joined, known bool) {
	if s.IsDC() {
		return true, true
	}
	if c, err := s.Computer(); err == nil {
		return c.PartOfDomain, true
	}
	return false, false
}

// IsServerCore reports a Server Core installation.
func (s *Snapshot) IsServerCore() bool {
	v, _ := s.RegStr(keyCurrentVersion, "InstallationType")
	return strings.EqualFold(v, "Server Core")
}

type winVersion struct {
	Build   int
	Name    string
	EOL     string // end of extended support
	ESU     string // end of paid Extended Security Updates (if any)
	SAC     bool
	Release string
}

var winVersions = []winVersion{
	{9200, "Windows Server 2012", "2023-10-10", "2026-10-13", false, "2012"},
	{9600, "Windows Server 2012 R2", "2023-10-10", "2026-10-13", false, "2012 R2"},
	{14393, "Windows Server 2016", "2027-01-12", "", false, "2016"},
	{16299, "Windows Server, version 1709", "2019-04-09", "", true, "1709"},
	{17134, "Windows Server, version 1803", "2019-11-12", "", true, "1803"},
	{17763, "Windows Server 2019", "2029-01-09", "", false, "2019"},
	{18362, "Windows Server, version 1903", "2020-12-08", "", true, "1903"},
	{18363, "Windows Server, version 1909", "2021-05-11", "", true, "1909"},
	{19041, "Windows Server, version 2004", "2021-12-14", "", true, "2004"},
	{19042, "Windows Server, version 20H2", "2022-08-09", "", true, "20H2"},
	{20348, "Windows Server 2022", "2031-10-14", "", false, "2022"},
	{25398, "Windows Server, version 23H2", "2025-10-24", "", true, "23H2"},
	{26100, "Windows Server 2025", "2034-11-14", "", false, "2025"},
}

// Version returns lifecycle information for the running build.
func (s *Snapshot) Lifecycle() (winVersion, bool) {
	b := s.Build()
	pn, _ := s.RegStr(keyCurrentVersion, "ProductName")
	for _, v := range winVersions {
		if v.Build == b {
			if b == 17763 && !strings.Contains(pn, "2019") && strings.Contains(pn, "Server") {
				return winVersion{17763, "Windows Server, version 1809", "2020-11-10", "", true, "1809"}, true
			}
			return v, true
		}
	}
	return winVersion{Build: b}, false
}

// AtLeast reports whether the OS build is at least the given build.
func (s *Snapshot) AtLeast(build int) bool { return s.Build() >= build }

const (
	build2012R2 = 9600
	build2016   = 14393
	build2019   = 17763
	build2022   = 20348
	build2025   = 26100
)

// PrettyName is a human-readable OS name.
func (s *Snapshot) PrettyName() string {
	pn, _ := s.RegStr(keyCurrentVersion, "ProductName")
	if v, ok := s.Lifecycle(); ok && !strings.Contains(pn, v.Release) {
		ed, _ := s.RegStr(keyCurrentVersion, "EditionID")
		pn = v.Name + " " + strings.TrimPrefix(strings.TrimPrefix(ed, "Server"), "Eval")
	}
	if pn == "" {
		pn = "Windows (unknown version)"
	}
	if s.IsServerCore() {
		pn += " (Server Core)"
	}
	if s.IsDC() {
		pn += " - Domain Controller"
	}
	return strings.TrimSpace(pn)
}
