//go:build !windows

package checks

import (
	"fmt"
	"regexp"
	"strings"

	"serverguard/internal/core"
)

// fwState describes one firewall front-end/back-end found on the host.
type fwState struct {
	Tool        string
	Active      bool
	DefaultDeny bool
	DenyDetail  string
	IPv6        bool
	IPv6Detail  string
	Persistent  bool
	EgressDeny  bool
	Rules       []string
}

func firewalls(e *E) []fwState {
	return e.Cached("firewalls", func() any {
		var out []fwState
		if s, ok := detectUFW(e); ok {
			out = append(out, s)
		}
		if s, ok := detectFirewalld(e); ok {
			out = append(out, s)
		}
		managed := false
		for _, s := range out {
			if s.Active {
				managed = true
			}
		}
		// Raw nftables / iptables are only reported when no front-end manages them.
		if !managed {
			if s, ok := detectNft(e); ok {
				out = append(out, s)
			} else if s, ok := detectIptables(e); ok {
				out = append(out, s)
			}
		}
		return out
	}).([]fwState)
}

func activeFirewall(e *E) (fwState, bool) {
	for _, s := range firewalls(e) {
		if s.Active {
			return s, true
		}
	}
	return fwState{}, false
}

func detectUFW(e *E) (fwState, bool) {
	if !e.HasCmd("ufw") && !e.Exists("/etc/ufw/ufw.conf") {
		return fwState{}, false
	}
	s := fwState{Tool: "ufw"}
	conf := core.ParseKV(strings.Join(e.ReadLines("/etc/ufw/ufw.conf"), "\n"))
	def := core.ParseKV(strings.Join(e.ReadLines("/etc/default/ufw"), "\n"))
	s.Persistent = strings.EqualFold(conf["enabled"], "yes")
	s.IPv6 = strings.EqualFold(def["ipv6"], "yes")
	s.IPv6Detail = "IPV6=" + def["ipv6"] + " in /etc/default/ufw"
	if e.IsRoot && e.HasCmd("ufw") {
		r := e.Run("ufw", "status", "verbose")
		out := r.Out
		s.Active = strings.Contains(out, "Status: active")
		if m := regexp.MustCompile(`Default:\s*([a-z]+) \(incoming\),\s*([a-z]+) \(outgoing\)`).FindStringSubmatch(out); m != nil {
			s.DefaultDeny = m[1] == "deny" || m[1] == "reject"
			s.EgressDeny = m[2] == "deny" || m[2] == "reject"
			s.DenyDetail = "ufw default: " + m[1] + " (incoming), " + m[2] + " (outgoing)"
		}
		for _, l := range core.SplitLines(out) {
			if strings.Contains(l, "ALLOW") || strings.Contains(l, "LIMIT") {
				s.Rules = append(s.Rules, strings.Join(strings.Fields(l), " "))
			}
		}
	} else {
		s.Active = s.Persistent && (e.UnitActive("ufw") || !e.Systemd())
		in := strings.ToUpper(def["default_input_policy"])
		s.DefaultDeny = in == "DROP" || in == "REJECT"
		s.EgressDeny = strings.ToUpper(def["default_output_policy"]) != "ACCEPT"
		s.DenyDetail = "DEFAULT_INPUT_POLICY=" + in + " (from /etc/default/ufw; run as root for live state)"
	}
	return s, true
}

func detectFirewalld(e *E) (fwState, bool) {
	if !e.HasCmd("firewall-cmd") && !e.UnitExists("firewalld") {
		return fwState{}, false
	}
	s := fwState{Tool: "firewalld", IPv6: true, IPv6Detail: "firewalld filters IPv4 and IPv6"}
	s.Persistent = e.UnitEnabled("firewalld")
	s.Active = e.UnitActive("firewalld")
	if !s.Active && e.HasCmd("firewall-cmd") {
		s.Active = strings.TrimSpace(e.Run("firewall-cmd", "--state").Out) == "running"
	}
	if s.Active && e.HasCmd("firewall-cmd") {
		zone := strings.TrimSpace(e.Run("firewall-cmd", "--get-default-zone").Out)
		target := strings.TrimSpace(e.Run("firewall-cmd", "--permanent", "--zone="+zone, "--get-target").Out)
		s.DefaultDeny = zone != "trusted" && target != "ACCEPT"
		s.DenyDetail = fmt.Sprintf("default zone %q, target %q", zone, target)
		for _, l := range core.SplitLines(e.Run("firewall-cmd", "--zone="+zone, "--list-all").Out) {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "services:") || strings.HasPrefix(l, "ports:") || strings.HasPrefix(l, "rich rules:") {
				s.Rules = append(s.Rules, l)
			}
		}
	}
	return s, true
}

var nftCatchAll = regexp.MustCompile(`^(counter( packets \d+ bytes \d+)?\s+)?(log[^;]*?\s+)?(drop|reject.*)$`)

// ParseNftInput analyses `nft list ruleset` output for input base chains.
// hasInput is true only when an input base chain filters something (it has
// rules or a drop policy) — an empty accept chain (e.g. created by Docker's
// iptables-nft) is not a firewall.
func ParseNftInput(ruleset string) (hasInput, deny, ipv6 bool, detail string) {
	rules := 0
	defer func() { hasInput = hasInput && (deny || rules > 0) }()
	var table, chain string
	inInput := false
	var last string
	for _, raw := range core.SplitLines(ruleset) {
		l := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(l, "table "):
			table = strings.TrimSuffix(strings.TrimPrefix(l, "table "), " {")
		case strings.HasPrefix(l, "chain "):
			chain = strings.TrimSuffix(strings.TrimPrefix(l, "chain "), " {")
			inInput, last = false, ""
		case strings.Contains(l, "hook input"):
			inInput = true
			hasInput = true
			fam := strings.Fields(table)
			if len(fam) > 0 && (fam[0] == "inet" || fam[0] == "ip6") {
				ipv6 = true
			}
			if strings.Contains(l, "policy drop") {
				deny = true
				detail = fmt.Sprintf("table %s chain %s: policy drop", table, chain)
			}
		case l == "}":
			if inInput && !deny && nftCatchAll.MatchString(last) {
				deny = true
				detail = fmt.Sprintf("table %s chain %s ends with %q", table, chain, last)
			}
			inInput, last = false, ""
		case l != "" && inInput:
			last = l
			rules++
		}
	}
	return
}

func detectNft(e *E) (fwState, bool) {
	if !e.HasCmd("nft") || !e.IsRoot {
		return fwState{}, false
	}
	r := e.Run("nft", "list", "ruleset")
	if !r.Ran() {
		return fwState{}, false
	}
	hasInput, deny, v6, detail := ParseNftInput(r.Out)
	if !hasInput {
		return fwState{}, false
	}
	s := fwState{Tool: "nftables", Active: true, DefaultDeny: deny, IPv6: v6}
	s.DenyDetail = detail
	if !deny {
		s.DenyDetail = "no input chain with 'policy drop' or a final drop/reject rule"
	}
	s.IPv6Detail = "IPv6 covered by an inet/ip6 table"
	if !v6 {
		s.IPv6Detail = "only 'ip' family tables filter input (IPv6 unfiltered)"
	}
	s.Persistent = e.UnitEnabled("nftables") || e.UnitEnabled("netfilter-persistent")
	return s, true
}

// ParseIptablesInput analyses `iptables -S INPUT` output.
func ParseIptablesInput(out string) (rules int, deny bool, detail string) {
	lastRule := ""
	for _, l := range core.SplitLines(out) {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "-P INPUT"):
			pol := strings.TrimSpace(strings.TrimPrefix(l, "-P INPUT"))
			detail = "INPUT policy " + pol
			if pol == "DROP" || pol == "REJECT" {
				deny = true
			}
		case strings.HasPrefix(l, "-A INPUT"):
			rules++
			lastRule = l
		}
	}
	if !deny && (lastRule == "-A INPUT -j DROP" || strings.HasPrefix(lastRule, "-A INPUT -j REJECT")) {
		deny = true
		detail += "; final rule: " + lastRule
	}
	return
}

func detectIptables(e *E) (fwState, bool) {
	if !e.HasCmd("iptables") || !e.IsRoot {
		return fwState{}, false
	}
	r := e.Run("iptables", "-S", "INPUT")
	if !r.OK() {
		return fwState{}, false
	}
	n, deny, detail := ParseIptablesInput(r.Out)
	s := fwState{Tool: "iptables", Active: n > 0 || deny, DefaultDeny: deny, DenyDetail: detail}
	if e.HasCmd("ip6tables") {
		r6 := e.Run("ip6tables", "-S", "INPUT")
		_, deny6, d6 := ParseIptablesInput(r6.Out)
		s.IPv6, s.IPv6Detail = deny6, "ip6tables "+d6
	}
	s.Persistent = e.UnitEnabled("netfilter-persistent") || e.UnitEnabled("iptables") ||
		e.Exists("/etc/iptables/rules.v4") || e.Exists("/etc/sysconfig/iptables")
	return s, true
}

// sshAllow returns one line per SSH port: format gets the port ("22").
func sshAllow(e *E, format string) string {
	var b strings.Builder
	for _, p := range sshPorts(e) {
		fmt.Fprintf(&b, format+"\n", p)
	}
	return b.String()
}

func fwEnableFix(e *E) string {
	if e.OS.Family == "rhel" || e.OS.Family == "suse" {
		// (--offline: in the rules before the firewall starts filtering)
		return e.Install("firewalld", "firewalld") + "\n" +
			sshAllow(e, "firewall-offline-cmd --add-port=%s/tcp   # SSH: keep remote access BEFORE enabling!") +
			"systemctl enable --now firewalld"
	}
	return e.Install("ufw", "ufw") + "\n" +
		"ufw default deny incoming\n" +
		"ufw default allow outgoing\n" +
		sshAllow(e, "ufw allow %s/tcp   # SSH: keep remote access BEFORE enabling!") +
		"ufw enable"
}

func fwNeedsRoot(e *E) (R, bool) {
	if len(firewalls(e)) == 0 && !e.IsRoot {
		return core.NeedRoot("nftables/iptables rules can only be read by root"), true
	}
	return R{}, false
}

func firewallChecks() []C {
	return []C{
		{
			ID: "FW-01", Category: "firewall", Severity: sCrit,
			Title:      "A host-based firewall is active",
			Rationale:  "Without a host firewall every listening service is reachable from the network. Defence-in-depth requires host filtering even behind perimeter/cloud firewalls.",
			References: []string{"CIS 3.4/4.x Configure Host Based Firewall", "NIST 800-53 SC-7"},
			Run: func(e *E) R {
				if r, ok := fwNeedsRoot(e); ok {
					return r
				}
				if s, ok := activeFirewall(e); ok {
					return pass(s.Tool + " is active")
				}
				var found []string
				for _, s := range firewalls(e) {
					found = append(found, s.Tool+" installed but NOT active")
				}
				if len(found) == 0 {
					found = []string{"no firewall (ufw, firewalld, nftables, iptables) is filtering inbound traffic"}
				}
				return fail(found...).WithFix(fwEnableFix(e))
			},
		},
		{
			ID: "FW-02", Category: "firewall", Severity: sHigh,
			Title:      "Firewall default inbound policy is deny/drop",
			Rationale:  "A default-deny policy ensures only explicitly allowed services are reachable (allow-list model).",
			References: []string{"CIS 3.5.x Ensure default deny firewall policy"},
			Run: func(e *E) R {
				if r, ok := fwNeedsRoot(e); ok {
					return r
				}
				s, ok := activeFirewall(e)
				if !ok {
					return fail("no active firewall (see FW-01)").WithFix(fwEnableFix(e))
				}
				d := append([]string{s.DenyDetail}, core.Truncate(s.Rules, 12)...)
				if s.DefaultDeny {
					return pass(d...)
				}
				fix := map[string]string{
					"ufw": sshAllow(e, "ufw allow %s/tcp   # SSH: keep remote access!") + "ufw default deny incoming && ufw reload",
					"firewalld": sshAllow(e, "firewall-cmd --permanent --zone=public --add-port=%s/tcp   # SSH: keep remote access!") +
						"firewall-cmd --permanent --zone=public --set-target=DROP   # or default (REJECT)\nfirewall-cmd --reload\nfirewall-cmd --set-default-zone=public",
					"nftables": "# in /etc/nftables.conf set the input chain to:\n#   type filter hook input priority 0; policy drop;\n# and allow established, lo and ssh first:\n#   ct state established,related accept; iif lo accept; tcp dport { " + strings.Join(sshPorts(e), ", ") + " } accept\nnft -f /etc/nftables.conf",
					"iptables": "iptables -A INPUT -i lo -j ACCEPT\niptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n" + sshAllow(e, "iptables -A INPUT -p tcp --dport %s -j ACCEPT   # SSH") + "iptables -P INPUT DROP",
				}[s.Tool]
				return fail(d...).WithFix(fix)
			},
		},
		{
			ID: "FW-03", Category: "firewall", Severity: sHigh,
			Title:      "IPv6 traffic is filtered as well",
			Rationale:  "Hosts often have IPv6 addresses enabled by default; an IPv4-only firewall leaves every service open over IPv6.",
			References: []string{"CIS 3.5.x Configure IPv6 firewall rules"},
			Run: func(e *E) R {
				if !e.IPv6Enabled() {
					return pass("IPv6 is disabled on this host")
				}
				if r, ok := fwNeedsRoot(e); ok {
					return r
				}
				s, ok := activeFirewall(e)
				if !ok {
					return fail("no active firewall (see FW-01)")
				}
				if s.IPv6 {
					return pass(s.IPv6Detail)
				}
				fix := map[string]string{
					"ufw":      "sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw && ufw reload",
					"nftables": "# use 'table inet filter' instead of 'table ip filter' in /etc/nftables.conf",
					"iptables": "ip6tables -A INPUT -i lo -j ACCEPT\nip6tables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n" + sshAllow(e, "ip6tables -A INPUT -p tcp --dport %s -j ACCEPT   # SSH") + "ip6tables -A INPUT -p ipv6-icmp -j ACCEPT\nip6tables -P INPUT DROP",
				}[s.Tool]
				return fail(s.IPv6Detail).WithFix(fix)
			},
		},
		{
			ID: "FW-04", Category: "firewall", Severity: sMed,
			Title:      "Firewall rules persist across reboots",
			Rationale:  "Rules that are not loaded at boot silently disappear after the next reboot or kernel update.",
			References: []string{"CIS 3.5.x Ensure firewall service is enabled"},
			Run: func(e *E) R {
				if r, ok := fwNeedsRoot(e); ok {
					return r
				}
				s, ok := activeFirewall(e)
				if !ok {
					return fail("no active firewall (see FW-01)")
				}
				if s.Persistent {
					return pass(s.Tool + " is enabled at boot")
				}
				fix := map[string]string{
					"ufw":       "ufw enable",
					"firewalld": "systemctl enable firewalld",
					"nftables":  "nft list ruleset > /etc/nftables.conf && systemctl enable nftables",
					"iptables":  e.Install("iptables-persistent", "iptables-services") + "\nnetfilter-persistent save   # Debian/Ubuntu\n# RHEL: service iptables save && systemctl enable iptables",
				}[s.Tool]
				return fail(s.Tool + " is running but not enabled at boot").WithFix(fix)
			},
		},
		{
			ID: "FW-05", Category: "firewall", Severity: sLow,
			Title:      "Only one firewall manager is in use",
			Rationale:  "Running ufw and firewalld (or firewalld and a hand-made nftables config) together produces conflicting, unpredictable rule sets.",
			References: []string{"CIS 3.5.1.x Ensure a single firewall configuration utility is in use"},
			Run: func(e *E) R {
				var act []string
				for _, s := range firewalls(e) {
					if s.Active {
						act = append(act, s.Tool)
					}
				}
				if (e.UnitActive("nftables") || e.UnitEnabled("nftables")) && contains(act, "firewalld") {
					act = append(act, "nftables.service")
				}
				if len(act) > 1 {
					return fail("multiple managers active: " + strings.Join(act, ", ")).
						WithFix("Keep one manager. e.g. on RHEL: systemctl disable --now nftables ufw\non Ubuntu: systemctl disable --now firewalld nftables")
				}
				if len(act) == 0 {
					return skip("no active firewall")
				}
				return pass("single manager: " + act[0])
			},
		},
		{
			ID: "FW-06", Category: "firewall", Severity: sLow,
			Title:      "Outbound (egress) traffic is restricted",
			Rationale:  "Large organisations restrict egress so a compromised host cannot freely reach command-and-control servers or exfiltrate data. Usually enforced at the perimeter; verify one layer does it.",
			References: []string{"NIST 800-53 SC-7(5)", "CIS L2"},
			Run: func(e *E) R {
				s, ok := activeFirewall(e)
				if !ok {
					return skip("no active firewall")
				}
				if s.EgressDeny {
					return pass("default outgoing policy denies traffic")
				}
				return warn("host allows all outbound traffic — make sure egress is filtered by a perimeter/cloud firewall or proxy").
					WithFix("ufw example:\nufw default deny outgoing\nufw allow out 53,123/udp\nufw allow out 80,443/tcp\n# plus your log/monitoring/repo destinations")
			},
		},
	}
}
