//go:build !windows

package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrNoExec is returned by Run when command execution is disabled
// (offline audit of a mounted image, or unit tests).
var ErrNoExec = errors.New("command execution disabled")

// Env gives checks read-only access to the audited host.
type Env struct {
	Root         string // filesystem root ("/" for the live host)
	IsRoot       bool
	NoExec       bool
	OS           OSInfo
	Hostname     string
	Kernel       string
	InContainer  bool
	CmdTimeout   time.Duration
	SkipFSScan   bool
	FSScanBudget time.Duration
	// SSHPort is the port the administrator is connected through (0: not told).
	// sudo drops SSH_CONNECTION, which would say it.
	SSHPort int

	mu    sync.Mutex
	cache map[string]*cacheEntry
}

type cacheEntry struct {
	once sync.Once
	v    any
}

// NewEnv inspects the host rooted at root.
func NewEnv(root string) *Env {
	if root == "" {
		root = "/"
	}
	root = filepath.Clean(root)
	e := &Env{
		Root:         root,
		IsRoot:       os.Geteuid() == 0,
		NoExec:       root != "/",
		CmdTimeout:   30 * time.Second,
		FSScanBudget: 120 * time.Second,
		cache:        map[string]*cacheEntry{},
	}
	e.OS = e.parseOSRelease()
	if root == "/" {
		e.Hostname, _ = os.Hostname()
	} else {
		h, _ := e.ReadFile("/etc/hostname")
		e.Hostname = strings.TrimSpace(h)
	}
	if k, err := e.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		e.Kernel = strings.TrimSpace(k)
	}
	e.InContainer = e.detectContainer()
	return e
}

// NewTestEnv returns an Env rooted at dir with command execution disabled.
func NewTestEnv(dir string) *Env {
	e := NewEnv(dir)
	e.NoExec = true
	e.IsRoot = true
	return e
}

// Cached memoises expensive lookups (command output, parsed files).
func (e *Env) Cached(key string, fn func() any) any {
	e.mu.Lock()
	ent, ok := e.cache[key]
	if !ok {
		ent = &cacheEntry{}
		e.cache[key] = ent
	}
	e.mu.Unlock()
	ent.once.Do(func() { ent.v = fn() })
	return ent.v
}

// ---------------------------------------------------------------- files

// P maps a host path into the audited root.
func (e *Env) P(path string) string {
	if e.Root == "/" {
		return path
	}
	return filepath.Join(e.Root, path)
}

func (e *Env) ReadFile(path string) (string, error) {
	b, err := os.ReadFile(e.P(path))
	return string(b), err
}

// ReadLines returns the raw lines of a file (nil if unreadable).
func (e *Env) ReadLines(path string) []string {
	s, err := e.ReadFile(path)
	if err != nil {
		return nil
	}
	return SplitLines(s)
}

// ConfigLines returns trimmed lines without blank lines and # comments.
func (e *Env) ConfigLines(path string) []string {
	var out []string
	for _, l := range e.ReadLines(path) {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, l)
	}
	return out
}

func (e *Env) Exists(path string) bool {
	_, err := os.Lstat(e.P(path))
	return err == nil
}

func (e *Env) IsDir(path string) bool {
	fi, err := os.Stat(e.P(path))
	return err == nil && fi.IsDir()
}

// Readable reports whether the current user can open the file.
func (e *Env) Readable(path string) bool {
	f, err := os.Open(e.P(path))
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// Glob returns matching host paths (sorted, root-relative).
func (e *Env) Glob(pattern string) []string {
	m, _ := filepath.Glob(e.P(pattern))
	out := make([]string, 0, len(m))
	for _, p := range m {
		if e.Root != "/" {
			p = "/" + strings.TrimPrefix(strings.TrimPrefix(p, e.Root), "/")
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// FileInfo is a compact stat result.
type FileInfo struct {
	Mode    uint32 // permission + setuid/setgid/sticky bits (07777)
	UID     uint32
	GID     uint32
	IsDir   bool
	Size    int64
	ModTime time.Time
}

// Stat follows symlinks.
func (e *Env) Stat(path string) (FileInfo, error) {
	fi, err := os.Stat(e.P(path))
	if err != nil {
		return FileInfo{}, err
	}
	return toFileInfo(fi), nil
}

func toFileInfo(fi os.FileInfo) FileInfo {
	out := FileInfo{IsDir: fi.IsDir(), Size: fi.Size(), ModTime: fi.ModTime()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		out.Mode = uint32(st.Mode) & 07777
		out.UID = st.Uid
		out.GID = st.Gid
	} else {
		out.Mode = uint32(fi.Mode().Perm())
	}
	return out
}

// --------------------------------------------------------------- commands

var binDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"}

// LookPath finds an executable in the standard system directories.
func (e *Env) LookPath(name string) (string, bool) {
	if strings.Contains(name, "/") {
		fi, err := os.Stat(e.P(name))
		return name, err == nil && !fi.IsDir() && fi.Mode()&0111 != 0
	}
	for _, d := range binDirs {
		p := d + "/" + name
		fi, err := os.Stat(e.P(p))
		if err == nil && !fi.IsDir() && fi.Mode()&0111 != 0 {
			return p, true
		}
	}
	return "", false
}

func (e *Env) HasCmd(name string) bool { _, ok := e.LookPath(name); return ok }

// CmdResult is the outcome of a command.
type CmdResult struct {
	Out      string
	Stderr   string
	Code     int
	Err      error // spawn failure / timeout / not found (not a non-zero exit)
	TimedOut bool
}

// OK means the command ran and exited 0.
func (r CmdResult) OK() bool { return r.Err == nil && r.Code == 0 }

// Ran means the command was executed (any exit status).
func (r CmdResult) Ran() bool { return r.Err == nil }

// Run executes a command with the default timeout.
func (e *Env) Run(name string, args ...string) CmdResult {
	return e.RunT(e.CmdTimeout, name, args...)
}

// RunT executes a command with the C locale and a hard timeout. Commands
// are only ever used to read state; the tool never changes the system.
func (e *Env) RunT(timeout time.Duration, name string, args ...string) CmdResult {
	if e.NoExec {
		return CmdResult{Code: -1, Err: ErrNoExec}
	}
	path, ok := e.LookPath(name)
	if !ok {
		return CmdResult{Code: 127, Err: exec.ErrNotFound}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{
		"LC_ALL=C", "LANG=C", "PAGER=cat", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root", "TERM=dumb",
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	cmd.Stdin = nil
	err := Started.Run(cmd)
	res := CmdResult{Out: so.String(), Stderr: se.String()}
	if ctx.Err() == context.DeadlineExceeded {
		res.Err, res.TimedOut, res.Code = ctx.Err(), true, -1
		return res
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.Code = ee.ExitCode()
		} else {
			res.Err, res.Code = err, -1
		}
	}
	return res
}

// ----------------------------------------------------------------- sysctl

// Sysctl reads a kernel parameter from /proc/sys.
func (e *Env) Sysctl(key string) (string, bool) {
	s, err := e.ReadFile("/proc/sys/" + strings.ReplaceAll(key, ".", "/"))
	if err != nil {
		return "", false
	}
	return strings.Join(strings.Fields(s), " "), true
}

// KernelCmdline returns /proc/cmdline.
func (e *Env) KernelCmdline() string {
	s, _ := e.ReadFile("/proc/cmdline")
	return strings.TrimSpace(s)
}

// IPv6Enabled reports whether IPv6 is active on the host.
func (e *Env) IPv6Enabled() bool {
	if v, ok := e.Sysctl("net.ipv6.conf.all.disable_ipv6"); ok && v == "1" {
		return false
	}
	s, err := e.ReadFile("/proc/net/if_inet6")
	return err == nil && strings.TrimSpace(s) != ""
}

func (e *Env) detectContainer() bool {
	if e.Exists("/.dockerenv") || e.Exists("/run/.containerenv") {
		return true
	}
	if b, err := os.ReadFile(e.P("/proc/1/environ")); err == nil {
		for _, kv := range bytes.Split(b, []byte{0}) {
			if bytes.HasPrefix(kv, []byte("container=")) {
				return true
			}
		}
	}
	cg, _ := e.ReadFile("/proc/1/cgroup")
	for _, k := range []string{"docker", "kubepods", "lxc", "containerd"} {
		if strings.Contains(cg, k) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- systemd

// Systemd reports whether systemd is the running init system.
func (e *Env) Systemd() bool {
	return e.Cached("systemd", func() any {
		return !e.NoExec && e.Exists("/run/systemd/system") && e.HasCmd("systemctl")
	}).(bool)
}

type unitState struct{ Load, Active, Sub string }

func (e *Env) units() map[string]unitState {
	return e.Cached("units", func() any {
		m := map[string]unitState{}
		if !e.Systemd() {
			return m
		}
		r := e.Run("systemctl", "list-units", "--all", "--no-legend", "--no-pager", "--plain")
		for _, l := range SplitLines(r.Out) {
			f := strings.Fields(l)
			if len(f) > 0 && (f[0] == "●" || f[0] == "*") {
				f = f[1:]
			}
			if len(f) >= 4 {
				m[f[0]] = unitState{f[1], f[2], f[3]}
			}
		}
		return m
	}).(map[string]unitState)
}

func (e *Env) unitFiles() map[string]string {
	return e.Cached("unitfiles", func() any {
		m := map[string]string{}
		if !e.Systemd() {
			return m
		}
		r := e.Run("systemctl", "list-unit-files", "--no-legend", "--no-pager")
		for _, l := range SplitLines(r.Out) {
			f := strings.Fields(l)
			if len(f) >= 2 {
				m[f[0]] = f[1]
			}
		}
		return m
	}).(map[string]string)
}

func normUnit(n string) string {
	if !strings.Contains(n, ".") {
		return n + ".service"
	}
	return n
}

// UnitActive reports whether a systemd unit is active (running/listening).
func (e *Env) UnitActive(name string) bool {
	u, ok := e.units()[normUnit(name)]
	return ok && u.Active == "active"
}

// UnitEnabled reports whether a unit is enabled to start at boot.
func (e *Env) UnitEnabled(name string) bool {
	switch e.unitFiles()[normUnit(name)] {
	case "enabled", "enabled-runtime", "alias":
		return true
	}
	return false
}

// UnitExists reports whether systemd knows the unit.
func (e *Env) UnitExists(name string) bool {
	n := normUnit(name)
	if _, ok := e.unitFiles()[n]; ok {
		return true
	}
	u, ok := e.units()[n]
	return ok && u.Load != "not-found"
}

// UnitMasked reports whether a unit is masked.
func (e *Env) UnitMasked(name string) bool {
	n := normUnit(name)
	if e.unitFiles()[n] == "masked" {
		return true
	}
	return e.units()[n].Load == "masked"
}

// ServiceRunning checks the systemd unit first, then the process table.
func (e *Env) ServiceRunning(unit string, procs ...string) bool {
	if unit != "" && e.UnitActive(unit) {
		return true
	}
	return len(procs) > 0 && e.ProcessRunning(procs...)
}

// FirstRunning returns the first of the given units that is active.
func (e *Env) FirstRunning(units ...string) (string, bool) {
	for _, u := range units {
		if e.UnitActive(u) {
			return u, true
		}
	}
	return "", false
}

// -------------------------------------------------------------- processes

// Process is a minimal view of a running process.
type Process struct {
	PID     int
	Comm    string
	Argv0   string
	Cmdline string
}

// Processes lists running processes from /proc.
func (e *Env) Processes() []Process {
	return e.Cached("procs", func() any {
		var out []Process
		if e.Root != "/" {
			return out
		}
		ents, _ := os.ReadDir("/proc")
		for _, d := range ents {
			pid, err := strconv.Atoi(d.Name())
			if err != nil {
				continue
			}
			comm, _ := os.ReadFile("/proc/" + d.Name() + "/comm")
			cl, _ := os.ReadFile("/proc/" + d.Name() + "/cmdline")
			parts := bytes.Split(bytes.TrimRight(cl, "\x00"), []byte{0})
			argv0 := ""
			if len(parts) > 0 {
				argv0 = filepath.Base(string(parts[0]))
			}
			out = append(out, Process{
				PID: pid, Comm: strings.TrimSpace(string(comm)), Argv0: argv0,
				Cmdline: string(bytes.ReplaceAll(bytes.TrimRight(cl, "\x00"), []byte{0}, []byte(" "))),
			})
		}
		return out
	}).([]Process)
}

// ProcessRunning reports whether any process has one of the given names.
func (e *Env) ProcessRunning(names ...string) bool {
	_, ok := e.FindProcess(names...)
	return ok
}

// FindProcess returns the first matching process.
func (e *Env) FindProcess(names ...string) (Process, bool) {
	for _, p := range e.Processes() {
		for _, n := range names {
			short := n
			if len(short) > 15 {
				short = short[:15]
			}
			if p.Comm == short || p.Argv0 == n {
				return p, true
			}
		}
	}
	return Process{}, false
}

// ----------------------------------------------------------------- mounts

// Mount is one entry of the mount table.
type Mount struct {
	Device  string
	Point   string
	FSType  string
	Options []string
}

func (m Mount) Has(opt string) bool {
	for _, o := range m.Options {
		if o == opt {
			return true
		}
	}
	return false
}

// Mounts parses /proc/self/mounts (or /etc/fstab for offline audits).
func (e *Env) Mounts() []Mount {
	return e.Cached("mounts", func() any {
		src := "/proc/self/mounts"
		if e.Root != "/" {
			src = "/etc/fstab"
		}
		return ParseMounts(strings.Join(e.ReadLines(src), "\n"))
	}).([]Mount)
}

// ParseMounts parses fstab/mtab formatted text.
func ParseMounts(s string) []Mount {
	var out []Mount
	for _, l := range SplitLines(s) {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		out = append(out, Mount{
			Device: unescapeMount(f[0]), Point: unescapeMount(f[1]), FSType: f[2],
			Options: strings.Split(f[3], ","),
		})
	}
	return out
}

func unescapeMount(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

// FindMount returns the effective (last) mount for a mount point.
func (e *Env) FindMount(point string) (Mount, bool) {
	var found Mount
	ok := false
	for _, m := range e.Mounts() {
		if m.Point == point {
			found, ok = m, true
		}
	}
	return found, ok
}

// ------------------------------------------------------- users and groups

// User is an /etc/passwd entry.
type User struct {
	Name, Passwd string
	UID, GID     int
	Gecos, Home  string
	Shell        string
}

// Group is an /etc/group entry.
type Group struct {
	Name    string
	GID     int
	Members []string
}

func (e *Env) Users() []User {
	return e.Cached("users", func() any { return ParsePasswd(strings.Join(e.ReadLines("/etc/passwd"), "\n")) }).([]User)
}

// ParsePasswd parses passwd(5) content.
func ParsePasswd(s string) []User {
	var out []User
	for _, l := range SplitLines(s) {
		f := strings.Split(l, ":")
		if len(f) < 7 || strings.HasPrefix(l, "#") {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			uid, gid = -1, -1
		}
		out = append(out, User{f[0], f[1], uid, gid, f[4], f[5], f[6]})
	}
	return out
}

func (e *Env) Groups() []Group {
	return e.Cached("groups", func() any {
		var out []Group
		for _, l := range e.ReadLines("/etc/group") {
			f := strings.Split(l, ":")
			if len(f) < 4 {
				continue
			}
			gid, err := strconv.Atoi(f[2])
			if err != nil {
				gid = -1
			}
			var mem []string
			for _, m := range strings.Split(f[3], ",") {
				if m = strings.TrimSpace(m); m != "" {
					mem = append(mem, m)
				}
			}
			out = append(out, Group{f[0], gid, mem})
		}
		return out
	}).([]Group)
}

// UserName resolves a UID (or returns the number).
func (e *Env) UserName(uid uint32) string {
	for _, u := range e.Users() {
		if u.UID == int(uid) {
			return u.Name
		}
	}
	return strconv.Itoa(int(uid))
}

// GroupName resolves a GID (or returns the number).
func (e *Env) GroupName(gid uint32) string {
	for _, g := range e.Groups() {
		if g.GID == int(gid) {
			return g.Name
		}
	}
	return strconv.Itoa(int(gid))
}

// GroupByName finds a group.
func (e *Env) GroupByName(name string) (Group, bool) {
	for _, g := range e.Groups() {
		if g.Name == name {
			return g, true
		}
	}
	return Group{}, false
}

// LoginDefs parses /etc/login.defs.
func (e *Env) LoginDefs() map[string]string {
	return e.Cached("logindefs", func() any {
		m := map[string]string{}
		for _, l := range e.ConfigLines("/etc/login.defs") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				m[f[0]] = f[1]
			}
		}
		return m
	}).(map[string]string)
}

// UIDMin is the first regular-user UID.
func (e *Env) UIDMin() int {
	if v, err := strconv.Atoi(e.LoginDefs()["UID_MIN"]); err == nil {
		return v
	}
	return 1000
}

// ------------------------------------------------------------------ OS

func (e *Env) parseOSRelease() OSInfo {
	s, err := e.ReadFile("/etc/os-release")
	if err != nil {
		s, _ = e.ReadFile("/usr/lib/os-release")
	}
	return ParseOSRelease(s)
}

// ParseOSRelease parses os-release(5) content.
func ParseOSRelease(s string) OSInfo {
	kv := map[string]string{}
	for _, l := range SplitLines(s) {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		kv[k] = strings.Trim(v, `"'`)
	}
	o := OSInfo{
		ID: strings.ToLower(kv["ID"]), IDLike: strings.ToLower(kv["ID_LIKE"]), Name: kv["NAME"],
		PrettyName: kv["PRETTY_NAME"], VersionID: kv["VERSION_ID"], Codename: kv["VERSION_CODENAME"],
	}
	if o.PrettyName == "" {
		o.PrettyName = strings.TrimSpace(o.Name + " " + o.VersionID)
	}
	all := " " + o.ID + " " + o.IDLike + " "
	switch {
	case strings.Contains(all, "debian") || strings.Contains(all, "ubuntu"):
		o.Family = "debian"
	case strings.Contains(all, "rhel") || strings.Contains(all, "fedora") || strings.Contains(all, "centos") || o.ID == "amzn":
		o.Family = "rhel"
	case strings.Contains(all, "suse"):
		o.Family = "suse"
	case strings.Contains(all, "arch"):
		o.Family = "arch"
	case o.ID == "alpine":
		o.Family = "alpine"
	default:
		o.Family = "unknown"
	}
	return o
}

// Install returns the distro-specific install command for a package.
func (e *Env) Install(deb, rpm string) string {
	if rpm == "" {
		rpm = deb
	}
	switch e.OS.Family {
	case "debian":
		return "apt-get install -y " + deb
	case "rhel":
		return "dnf install -y " + rpm
	case "suse":
		return "zypper install -y " + rpm
	case "arch":
		return "pacman -S --needed " + deb
	case "alpine":
		return "apk add " + deb
	}
	return "install package: " + deb + " (Debian/Ubuntu) / " + rpm + " (RHEL family)"
}

// Remove returns the distro-specific package removal command.
func (e *Env) Remove(pkgs string) string {
	switch e.OS.Family {
	case "debian":
		return "apt-get purge -y " + pkgs
	case "rhel":
		return "dnf remove -y " + pkgs
	case "suse":
		return "zypper remove -y " + pkgs
	case "arch":
		return "pacman -Rns " + pkgs
	case "alpine":
		return "apk del " + pkgs
	}
	return "remove package(s): " + pkgs
}

// ---------------------------------------------------------------- helpers

// SplitLines splits text into lines without trailing \r.
func SplitLines(s string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		out = append(out, strings.TrimRight(sc.Text(), "\r"))
	}
	return out
}

// ParseKV parses "key = value" / "key value" / "key=value" config text.
// Comments (#) are removed, keys are lower-cased, the last value wins.
func ParseKV(s string) map[string]string {
	m := map[string]string{}
	for _, l := range SplitLines(s) {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "[") {
			continue
		}
		var k, v string
		if i := strings.Index(l, "="); i >= 0 {
			k, v = l[:i], l[i+1:]
		} else {
			f := strings.Fields(l)
			k = f[0]
			v = strings.Join(f[1:], " ")
		}
		k = strings.ToLower(strings.TrimSpace(k))
		m[k] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return m
}

// Atoi parses an int, returning def on error.
func Atoi(s string, def int) int {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return v
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// ShellQuote makes s one literal word for a POSIX shell. Suggested commands are
// pasted into a root shell, and any user can create a file called "$(command)".
func ShellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ShellQuoteAll quotes every item.
func ShellQuoteAll(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = ShellQuote(s)
	}
	return out
}

// Octal formats a mode as 4-digit octal.
func Octal(m uint32) string { return fmt.Sprintf("%04o", m) }
