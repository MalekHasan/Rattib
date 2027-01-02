package wincheck

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	catSecurityUpdates = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
	catCriticalUpdates = "e6cf1350-c01b-414d-a61f-263d14d133b4"
)

func isSecurityUpdate(u WUUpdate) bool {
	for _, c := range u.Categories {
		if strings.EqualFold(c, catSecurityUpdates) || strings.EqualFold(c, catCriticalUpdates) {
			return true
		}
	}
	return strings.EqualFold(u.Severity, "Critical") || strings.EqualFold(u.Severity, "Important")
}

func wsusServer(s *Snapshot) string {
	if v, _ := s.RegNum(kWUAUPol, "UseWUServer"); v == 1 {
		srv, _ := s.RegStr(kWUPol, "WUServer")
		return srv
	}
	return ""
}

func updateChecks() []Check {
	return []Check{
		{
			ID: "UPD-01", Category: "updates", Severity: sCrit,
			Title:      "No missing security updates (Windows Update / WSUS)",
			Rationale:  "Missing security updates are the most exploited weakness on Windows servers (EternalBlue, PrintNightmare, Zerologon, ProxyShell). Enterprises patch critical updates within days.",
			References: []string{"CIS Controls v8 7.3/7.4", "PCI-DSS 6.3.3", "NIST 800-53 SI-2"},
			Run: func(s *Snapshot) R {
				wu, err := psDecode[WUSearch](s, "wu")
				src := "Microsoft Update"
				if w := wsusServer(s); w != "" {
					src = "WSUS " + w + " (only updates approved on WSUS are visible)"
				}
				if err != nil {
					if _, sk := s.Skipped["ps:wu"]; sk {
						return skip("Windows Update search disabled (-no-wu)")
					}
					return warn("could not query "+src+": "+firstLine(err.Error()), "patch status could not be verified").
						WithFix("# check connectivity to Windows Update / WSUS, then trigger a scan:\nUsoClient StartScan          # 2016+\nwuauclt /detectnow           # 2012 / 2012 R2")
				}
				var sec, other []string
				for _, u := range wu.Updates {
					t := u.Title
					if u.Severity != "" {
						t += " [" + u.Severity + "]"
					}
					if isSecurityUpdate(u) {
						sec = append(sec, t)
					} else {
						other = append(other, t)
					}
				}
				d := []string{fmt.Sprintf("source: %s", src), fmt.Sprintf("%d security/critical and %d other update(s) missing", len(sec), len(other))}
				fix := "# install via your patch tool (WSUS/SCCM/Azure Update Manager), or:\n# Settings > Windows Update (2016+) / sconfig option 6 (Server Core)\nUsoClient StartInstall      # 2016+"
				switch {
				case len(sec) > 0:
					return fail(append(d, truncate(sec, 12)...)...).WithFix(fix)
				case len(other) > 0:
					return warn(append(d, truncate(other, 8)...)...).WithFix(fix)
				}
				return pass(d...)
			},
		},
		{
			ID: "UPD-02", Category: "updates", Severity: sHigh,
			Title:      "Updates were installed within the last 35 days",
			Rationale:  "Microsoft releases security updates monthly (Patch Tuesday). A server that has not installed anything for more than a month is missing at least one security release.",
			References: []string{"CIS Controls v8 7.3", "PCI-DSS 6.3.3"},
			Run: func(s *Snapshot) R {
				u, err := psDecode[UpdateInfo](s, "updates")
				if err != nil {
					return psErr(err)
				}
				now := s.now()
				var last time.Time
				var src string
				if t, ok := parseTime(u.LastWUInstall); ok && t.Before(now.Add(24*time.Hour)) {
					last, src = t, "Windows Update history"
				}
				if t, ok := parseTime(u.LastHotfix); ok && t.After(last) && t.Before(now.Add(24*time.Hour)) {
					last, src = t, "Get-HotFix "+u.LastHotfixId
				}
				if last.IsZero() {
					return warn("no update installation date could be determined").WithFix("# review Windows Update history / your patch management console")
				}
				days := daysSince(last, now)
				d := []string{fmt.Sprintf("last update installed %s (%d days ago, from %s)", last.Format("2006-01-02"), days, src)}
				if ubr := s.UBR(); ubr > 0 {
					d = append(d, fmt.Sprintf("current OS build %d.%d", s.Build(), ubr))
				}
				fix := "# install the latest cumulative / monthly rollup update and schedule monthly patching"
				switch {
				case days <= 35:
					return pass(d...)
				case days <= 60:
					return warn(d...).WithFix(fix)
				}
				return fail(d...).WithFix(fix)
			},
		},
		{
			ID: "UPD-03", Category: "updates", Severity: sMed,
			Title:      "Updates are managed automatically (WSUS / SCCM / Azure Update Manager / auto-install)",
			Rationale:  "Patching must be automated and centrally reported; manual patching is the main reason servers fall behind.",
			References: []string{"CIS 18.10.93.x Windows Update", "NIST 800-53 SI-2(2)"},
			Run: func(s *Snapshot) R {
				var d []string
				ok := false
				noAU, _ := s.RegNum(kWUAUPol, "NoAutoUpdate")
				au, hasAU := s.RegNum(kWUAUPol, "AUOptions")
				if w := wsusServer(s); w != "" {
					d = append(d, "WSUS server: "+w)
					ok = noAU != 1
				}
				if hasAU {
					d = append(d, fmt.Sprintf("AUOptions = %d (2 notify, 3 download, 4 auto-install, 7 notify+install)", au))
					if au == 4 && noAU != 1 {
						ok = true
					}
				}
				for _, a := range []struct{ svc, name string }{{"CcmExec", "Configuration Manager (SCCM/MECM) client"}, {"himds", "Azure Arc agent (Azure Update Manager)"}, {"AmazonSSMAgent", "AWS Systems Manager agent"}} {
					if _, run := s.ServiceRunning(a.svc); run {
						d = append(d, a.name+" running")
						ok = true
					}
				}
				if noAU == 1 {
					d = append(d, "NoAutoUpdate = 1 (automatic updates disabled by policy)")
				}
				if ok {
					return pass(d...)
				}
				fix := "# GPO: Computer Configuration > Administrative Templates > Windows Components > Windows Update\n#   'Configure Automatic Updates' = 4 (auto download and schedule install) or point to WSUS\n" +
					regDword(kWUAUPol, "NoAutoUpdate", 0) + "\n" + regDword(kWUAUPol, "AUOptions", 4)
				if noAU == 1 {
					return fail(d...).WithFix(fix)
				}
				if len(d) == 0 {
					d = []string{"no update policy, WSUS or patch-management agent detected (OS default may only download/notify)"}
				}
				return warn(d...).WithFix(fix)
			},
		},
		{
			ID: "UPD-04", Category: "updates", Severity: sMed,
			Title:      "No reboot is pending to complete updates",
			Rationale:  "Many updates (kernel, LSASS, SMB) only take effect after a restart; until then the server remains vulnerable.",
			References: []string{"NIST 800-53 SI-2"},
			Run: func(s *Snapshot) R {
				var d []string
				if s.HasSubKey(kCBS, "RebootPending") {
					d = append(d, "Component Based Servicing: RebootPending")
				}
				if s.HasSubKey(kWUAuto, "RebootRequired") {
					d = append(d, "Windows Update: RebootRequired")
				}
				if len(d) > 0 {
					return fail(d...).WithFix("# schedule a maintenance window and restart:\nRestart-Computer")
				}
				if len(s.SubKeys) == 0 {
					return skip("registry subkeys not collected")
				}
				return pass("no pending reboot")
			},
		},
		{
			ID: "UPD-05", Category: "updates", Severity: sHigh,
			Title:      "The Windows Server version is still supported by Microsoft",
			Rationale:  "After the end of extended support (and ESU) Microsoft publishes no more security fixes; every new vulnerability stays open forever.",
			References: []string{"Microsoft Lifecycle Policy", "PCI-DSS 6.3.3", "NIST 800-53 SA-22"},
			Run: func(s *Snapshot) R {
				v, ok := s.Lifecycle()
				if !ok {
					if strings.EqualFold(s.ProductType(), "WinNT") {
						return skip("client edition of Windows: check the Windows client lifecycle")
					}
					return skip(fmt.Sprintf("build %d is not in the built-in lifecycle table", v.Build))
				}
				now := s.now()
				eol, _ := time.Parse("2006-01-02", v.EOL)
				d := fmt.Sprintf("%s: extended support ends %s", v.Name, v.EOL)
				fix := "# plan an in-place upgrade or migration to Windows Server 2025 (or 2022)"
				if v.SAC {
					return fail(fmt.Sprintf("%s is a Semi-Annual Channel release; support ended %s", v.Name, v.EOL)).WithFix(fix)
				}
				if now.After(eol) {
					if v.ESU != "" {
						esu, _ := time.Parse("2006-01-02", v.ESU)
						if now.After(esu) {
							return fail(fmt.Sprintf("%s: extended support ended %s and the paid ESU program ended %s — NO more security updates", v.Name, v.EOL, v.ESU)).WithFix(fix)
						}
						return fail(fmt.Sprintf("%s: extended support ended %s; security fixes only with paid ESU (until %s)", v.Name, v.EOL, v.ESU)).WithFix(fix)
					}
					return fail(fmt.Sprintf("%s: extended support ENDED %s (security fixes only with paid Extended Security Updates)", v.Name, v.EOL)).WithFix(fix)
				}
				left := int(eol.Sub(now).Hours() / 24)
				if left < 180 {
					return warn(d, strconv.Itoa(left)+" days left — upgrade now or buy Extended Security Updates").WithFix(fix)
				}
				return pass(d)
			},
		},
	}
}

// --------------------------------------------------------------- firewall

func fwProfiles(s *Snapshot) ([]FWProfile, string, error) {
	if p, err := psList[FWProfile](s, "firewall"); err == nil && len(p) > 0 {
		return p, "Get-NetFirewallProfile (effective)", nil
	}
	// registry fallback: policy overrides local settings
	var out []FWProfile
	for _, f := range fwProfileKeys {
		pol, loc := kFWPol+`\`+f[1], kFWLocal+`\`+f[2]
		get := func(sub, name string) (uint64, bool) {
			if v, ok := s.RegNum(pol+sub, name); ok {
				return v, true
			}
			return s.RegNum(loc+sub, name)
		}
		if !s.RegKeyExists(loc) && !s.RegKeyExists(pol) {
			continue
		}
		p := FWProfile{Name: f[0], Enabled: "True", DefaultInboundAction: "Block", DefaultOutboundAction: "Allow", LogBlocked: "False"}
		if v, ok := get("", "EnableFirewall"); ok && v == 0 {
			p.Enabled = "False"
		}
		if v, ok := get("", "DefaultInboundAction"); ok && v == 0 {
			p.DefaultInboundAction = "Allow"
		}
		if v, ok := get("", "DefaultOutboundAction"); ok && v == 1 {
			p.DefaultOutboundAction = "Block"
		}
		if v, ok := get(`\Logging`, "LogDroppedPackets"); ok && v == 1 {
			p.LogBlocked = "True"
		}
		if v, ok := get(`\Logging`, "LogFileSize"); ok {
			p.LogMaxSizeKilobytes = int64(v)
		} else {
			p.LogMaxSizeKilobytes = 4096
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		_, err := psList[FWProfile](s, "firewall")
		if err == nil {
			err = fmt.Errorf("no firewall profile data")
		}
		return nil, "", err
	}
	return out, "registry (policy + local)", nil
}

func gpoTrue(v string) bool { return strings.EqualFold(v, "True") || v == "1" }

const fwGPO = "# GPO: Computer Configuration > Policies > Windows Settings > Security Settings > Windows Defender Firewall with Advanced Security"

func portMatches(spec string, port int) bool {
	spec = strings.TrimSpace(spec)
	if strings.EqualFold(spec, "Any") || spec == "*" {
		return true
	}
	if a, b, ok := strings.Cut(spec, "-"); ok {
		lo, e1 := strconv.Atoi(strings.TrimSpace(a))
		hi, e2 := strconv.Atoi(strings.TrimSpace(b))
		return e1 == nil && e2 == nil && port >= lo && port <= hi
	}
	n, err := strconv.Atoi(spec)
	return err == nil && n == port
}

func anyRemote(addrs []string) bool {
	if len(addrs) == 0 {
		return true
	}
	for _, a := range addrs {
		if strings.EqualFold(a, "Any") || a == "*" || a == "0.0.0.0/0" || a == "::/0" {
			return true
		}
	}
	return false
}

func appliesToPublic(profile string) bool {
	p := strings.ToLower(profile)
	return p == "" || strings.Contains(p, "public") || strings.Contains(p, "any") || p == "0" || strings.Contains(p, "all")
}

var adminPorts = []struct {
	port int
	name string
}{{3389, "RDP"}, {5985, "WinRM HTTP"}, {5986, "WinRM HTTPS"}, {445, "SMB"}, {135, "RPC endpoint mapper"}, {22, "SSH"},
	{1433, "SQL Server"}, {3306, "MySQL"}, {5432, "PostgreSQL"}, {5900, "VNC"}, {23, "Telnet"}, {21, "FTP"}}

func firewallChecks() []Check {
	return []Check{
		{
			ID: "WFW-01", Category: "firewall", Severity: sCrit,
			Title:      "Windows Firewall is enabled on all profiles (Domain, Private, Public)",
			Rationale:  "The host firewall is the last line of defence against lateral movement and exposed services, even behind perimeter firewalls.",
			References: []string{"CIS 9.1.1/9.2.1/9.3.1 Firewall state = On", "NIST 800-53 SC-7"},
			Run: func(s *Snapshot) R {
				ps, src, err := fwProfiles(s)
				if err != nil {
					return psErr(err)
				}
				var off, on []string
				for _, p := range ps {
					if strings.EqualFold(p.Enabled, "False") {
						off = append(off, p.Name)
					} else {
						on = append(on, p.Name)
					}
				}
				d := []string{"source: " + src, "enabled: " + strings.Join(on, ", ")}
				if len(off) > 0 {
					return fail(append([]string{"DISABLED on: " + strings.Join(off, ", ")}, d...)...).
						WithFix(fwGPO + " > Firewall state = On (all profiles)\nSet-NetFirewallProfile -Profile Domain,Private,Public -Enabled True")
				}
				return pass(d...)
			},
		},
		{
			ID: "WFW-02", Category: "firewall", Severity: sHigh,
			Title:      "Default inbound action is Block on all profiles",
			Rationale:  "Default-deny ensures only explicitly allowed services are reachable.",
			References: []string{"CIS 9.x.2 Inbound connections = Block (default)"},
			Run: func(s *Snapshot) R {
				ps, _, err := fwProfiles(s)
				if err != nil {
					return psErr(err)
				}
				var bad, good []string
				for _, p := range ps {
					if strings.EqualFold(p.DefaultInboundAction, "Allow") {
						bad = append(bad, p.Name+": Allow")
					} else {
						good = append(good, p.Name+": "+p.DefaultInboundAction)
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(fwGPO + " > Inbound connections = Block\nSet-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block")
				}
				return pass(good...)
			},
		},
		{
			ID: "WFW-03", Category: "firewall", Severity: sMed,
			Title:      "Firewall logs dropped packets (log size >= 16 MB)",
			Rationale:  "Dropped-packet logs show scanning and blocked lateral-movement attempts during an investigation.",
			References: []string{"CIS 9.x.5-9.x.8 Logging: size limit 16,384 KB, log dropped packets = Yes"},
			Run: func(s *Snapshot) R {
				ps, _, err := fwProfiles(s)
				if err != nil {
					return psErr(err)
				}
				var bad, good []string
				for _, p := range ps {
					d := fmt.Sprintf("%s: log dropped=%s, size=%d KB", p.Name, p.LogBlocked, p.LogMaxSizeKilobytes)
					if gpoTrue(p.LogBlocked) && p.LogMaxSizeKilobytes >= 16384 {
						good = append(good, d)
					} else {
						bad = append(bad, d)
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(fwGPO + " > Customize logging\nSet-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogMaxSizeKilobytes 16384 -LogFileName '%SystemRoot%\\System32\\LogFiles\\Firewall\\pfirewall.log'")
				}
				return pass(good...)
			},
		},
		{
			ID: "WFW-04", Category: "firewall", Severity: sHigh,
			Title:      "Remote-administration and database ports are not open to any address",
			Rationale:  "RDP, SMB, WinRM, RPC and SQL open to 'Any' remote address are the main entry points for ransomware and brute force. Restrict them to jump hosts, VPN or admin subnets.",
			References: []string{"CIS Controls v8 4.4/12.x", "NIST 800-53 SC-7(5)"},
			Run: func(s *Snapshot) R {
				rules, err := psList[FWRule](s, "fwrules")
				if err != nil {
					return psErr(err)
				}
				var critical, public, internal []string
				for _, r := range rules {
					proto := strings.ToUpper(r.Protocol)
					if proto != "" && proto != "TCP" && proto != "ANY" && proto != "6" {
						continue
					}
					if !anyRemote(r.RemoteAddress) {
						continue
					}
					name := r.DisplayName
					if name == "" {
						name = r.Name
					}
					allPorts := len(r.LocalPort) == 0
					for _, lp := range r.LocalPort {
						if strings.EqualFold(lp, "Any") {
							allPorts = true
						}
					}
					if allPorts && (proto == "ANY" || proto == "") {
						critical = append(critical, fmt.Sprintf("%q allows ALL ports/protocols from any address (profile %s)", name, r.Profile))
						continue
					}
					for _, ap := range adminPorts {
						hit := false
						for _, lp := range r.LocalPort {
							if !strings.EqualFold(lp, "Any") && portMatches(lp, ap.port) {
								hit = true
							}
						}
						if !hit {
							continue
						}
						desc := fmt.Sprintf("%s %d open to any address: %q (profile %s)", ap.name, ap.port, name, r.Profile)
						if appliesToPublic(r.Profile) {
							public = append(public, desc)
						} else {
							internal = append(internal, desc)
						}
					}
				}
				fix := fwGPO + "\n# restrict the rule to admin/jump-host subnets, e.g.:\nSet-NetFirewallRule -Name '<rule name>' -RemoteAddress 10.10.0.0/24,192.168.50.10\n# or disable rules you do not need: Disable-NetFirewallRule -Name '<rule name>'"
				switch {
				case len(critical) > 0 || len(public) > 0:
					return fail(append(append(critical, public...), internal...)...).WithFix(fix)
				case len(internal) > 0:
					return warn(append(internal, "applies to Domain/Private profiles only - still restrict to admin subnets")...).WithFix(fix)
				}
				return pass(fmt.Sprintf("%d enabled inbound allow rules checked; none expose admin/DB ports to any address", len(rules)))
			},
		},
	}
}
