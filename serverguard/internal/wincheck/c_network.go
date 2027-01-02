package wincheck

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

func smbInfo(s *Snapshot) (SMBInfo, error) { return psDecode[SMBInfo](s, "smb") }

func fwDefaultBlock(s *Snapshot) bool {
	ps, _, err := fwProfiles(s)
	if err != nil || len(ps) == 0 {
		return false
	}
	for _, p := range ps {
		if strings.EqualFold(p.Enabled, "False") || strings.EqualFold(p.DefaultInboundAction, "Allow") {
			return false
		}
	}
	return true
}

var sensitiveWinPorts = map[int]string{
	1433: "SQL Server", 1434: "SQL Browser", 3306: "MySQL/MariaDB", 5432: "PostgreSQL", 1521: "Oracle DB",
	6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 9300: "Elasticsearch transport", 11211: "Memcached",
	2375: "Docker API without TLS", 5984: "CouchDB", 8086: "InfluxDB", 9042: "Cassandra", 5601: "Kibana",
	15672: "RabbitMQ management", 2379: "etcd", 5900: "VNC", 23: "Telnet", 21: "FTP",
}

func wildcard(addr string) bool {
	ip := net.ParseIP(addr)
	return addr == "0.0.0.0" || addr == "::" || (ip != nil && ip.IsUnspecified())
}

func loopback(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

func networkChecks() []Check {
	return []Check{
		{
			ID: "NET-01", Category: "network", Severity: sCrit,
			Title:      "SMBv1 is disabled",
			Rationale:  "SMBv1 has no modern security and was the vector of WannaCry and NotPetya (EternalBlue). Microsoft no longer installs it by default.",
			References: []string{"CIS 18.4.x Configure SMB v1 server/client = Disabled", "Microsoft: Stop using SMB1"},
			Run: func(s *Snapshot) R {
				var srvOn, cliOn bool
				var d []string
				known := false
				if smb, err := smbInfo(s); err == nil && smb.Server != nil {
					known, srvOn = true, smb.Server.EnableSMB1Protocol
					d = append(d, "SMB1 server protocol: "+boolStr(srvOn))
				} else if v, ok := s.RegNum(kLanmanServer, "SMB1"); ok {
					known, srvOn = true, v != 0
					d = append(d, fmt.Sprintf("LanmanServer SMB1 = %d", v))
				}
				if inst, k := s.FeatureInstalled("FS-SMB1"); k {
					d = append(d, "feature FS-SMB1 installed: "+fmt.Sprint(inst))
					if !known {
						known, srvOn = true, inst
					}
				}
				if s.RegKeyExists(kMrxSmb10) {
					st, _ := s.RegNum(kMrxSmb10, "Start")
					cliOn = st != 4
					d = append(d, fmt.Sprintf("SMB1 client driver mrxsmb10 Start = %d (4 = disabled)", st))
				}
				if !known {
					if s.AtLeast(build2019) {
						return pass(append(d, "SMB1 is not installed by default on 2019 and later")...)
					}
					return warn(append(d, "SMB1 server state could not be determined")...)
				}
				fix := "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\n# 2012 R2+: Uninstall-WindowsFeature FS-SMB1 (reboot)\n# disable the SMB1 client driver:\nsc.exe config lanmanworkstation depend= bowser/mrxsmb20/nsi\nsc.exe config mrxsmb10 start= disabled"
				switch {
				case srvOn:
					return fail(d...).WithFix(fix)
				case cliOn:
					return warn(append(d, "SMB1 client is still enabled")...).WithFix(fix)
				}
				return pass(d...)
			},
		},
		{
			ID: "NET-02", Category: "network", Severity: sHigh,
			Title:      "SMB server signing is required",
			Rationale:  "Without mandatory signing, NTLM relay attacks (e.g. ntlmrelayx) can take over SMB sessions to this server.",
			References: []string{"CIS 2.3.9.2 Microsoft network server: Digitally sign communications (always)"},
			Run: func(s *Snapshot) R {
				on, src := false, ""
				if smb, err := smbInfo(s); err == nil && smb.Server != nil {
					on, src = smb.Server.RequireSecuritySignature, "Get-SmbServerConfiguration"
				} else if v, ok := s.RegNum(kLanmanServer, "RequireSecuritySignature"); ok {
					on, src = v == 1, "registry"
				} else {
					on, src = s.IsDC() || s.AtLeast(build2025), "OS default"
				}
				d := fmt.Sprintf("server signing required: %v (%s)", on, src)
				if on {
					return pass(d)
				}
				return fail(d).WithFix(secOptGPO + " > Microsoft network server: Digitally sign communications (always) = Enabled\nSet-SmbServerConfiguration -RequireSecuritySignature $true -Force")
			},
		},
		{
			ID: "NET-03", Category: "network", Severity: sMed,
			Title:      "SMB client signing is required",
			Rationale:  "Client-side signing protects this server's own SMB connections (e.g. to SYSVOL or file shares) from tampering and relay.",
			References: []string{"CIS 2.3.8.1 Microsoft network client: Digitally sign communications (always)"},
			Run: func(s *Snapshot) R {
				on := false
				if smb, err := smbInfo(s); err == nil && smb.Client != nil {
					on = smb.Client.RequireSecuritySignature
				} else if v, ok := s.RegNum(kLanmanWks, "RequireSecuritySignature"); ok {
					on = v == 1
				} else {
					on = s.AtLeast(build2025)
				}
				if on {
					return pass("client signing required")
				}
				return fail("client signing not required").WithFix(secOptGPO + " > Microsoft network client: Digitally sign communications (always) = Enabled\n" + regDword(kLanmanWks, "RequireSecuritySignature", 1))
			},
		},
		{
			ID: "NET-04", Category: "network", Severity: sMed,
			Title:      "Anonymous enumeration and null sessions are restricted",
			Rationale:  "Anonymous access to SAM accounts, shares and named pipes lets attackers enumerate users and groups without credentials.",
			References: []string{"CIS 2.3.10.2-2.3.10.12 Network access: anonymous restrictions"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				chk := func(key, name string, want, def uint64) {
					v, ok := s.RegNum(key, name)
					if !ok {
						v = def
					}
					l := fmt.Sprintf("%s = %d", name, v)
					if v == want {
						good = append(good, l)
					} else {
						bad = append(bad, l+fmt.Sprintf(" (expected %d)", want))
					}
				}
				chk(kLsa, "RestrictAnonymousSAM", 1, 1)
				chk(kLsa, "RestrictAnonymous", 1, 0)
				chk(kLsa, "EveryoneIncludesAnonymous", 0, 0)
				chk(kLanmanServer, "RestrictNullSessAccess", 1, 1)
				if v, ok := s.RegGet(kLanmanServer, "NullSessionShares"); ok && len(nonEmpty(v.M)) > 0 {
					bad = append(bad, "NullSessionShares: "+strings.Join(nonEmpty(v.M), ", "))
				}
				if !s.IsDC() {
					if v, ok := s.RegGet(kLanmanServer, "NullSessionPipes"); ok && len(nonEmpty(v.M)) > 0 {
						bad = append(bad, "NullSessionPipes: "+strings.Join(nonEmpty(v.M), ", ")+" (member servers: should be empty)")
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(secOptGPO + " > Network access: Do not allow anonymous enumeration of SAM accounts and shares = Enabled\n" + regDword(kLsa, "RestrictAnonymous", 1) + "\n" + regDword(kLsa, "RestrictAnonymousSAM", 1) + "\n" + regDword(kLsa, "EveryoneIncludesAnonymous", 0) + "\n" + regDword(kLanmanServer, "RestrictNullSessAccess", 1))
				}
				return pass(good...)
			},
		},
		{
			ID: "NET-05", Category: "network", Severity: sMed,
			Title:      "LLMNR, NetBIOS and mDNS name-resolution poisoning protections",
			Rationale:  "LLMNR/NBT-NS/mDNS broadcasts let anyone on the subnet answer name queries and capture NTLM hashes (Responder).",
			References: []string{"CIS 18.6.4.x Turn off multicast name resolution", "MITRE ATT&CK T1557.001"},
			Run: func(s *Snapshot) R {
				var d []string
				llmnrOff := false
				if v, ok := s.RegNum(kDNSClientPol, "EnableMulticast"); ok && v == 0 {
					llmnrOff = true
				}
				d = append(d, "LLMNR disabled by policy: "+fmt.Sprint(llmnrOff))
				nbOn := []string{}
				if nt, _ := s.RegNum(kNetBT, "NodeType"); nt == 2 {
					d = append(d, "NetBT NodeType = 2 (P-node, no broadcasts)")
				} else if ads, err := psList[Adapter](s, "netbios"); err == nil {
					for _, a := range ads {
						if a.Netbios != 2 {
							nbOn = append(nbOn, a.Description)
						}
					}
					if len(nbOn) > 0 {
						d = append(d, "NetBIOS over TCP/IP enabled on: "+strings.Join(nbOn, "; "))
					} else {
						d = append(d, "NetBIOS over TCP/IP disabled on all adapters")
					}
				}
				if s.AtLeast(build2022) {
					if v, ok := s.RegNum(kDnscache, "EnableMDNS"); ok && v == 0 {
						d = append(d, "mDNS disabled")
					} else {
						d = append(d, "mDNS enabled (EnableMDNS not 0)")
					}
				}
				fix := "# GPO: Computer Configuration > Administrative Templates > Network > DNS Client > Turn off multicast name resolution = Enabled\n" + regDword(kDNSClientPol, "EnableMulticast", 0) +
					"\n# NetBIOS: disable per adapter (or DHCP option 001), or set P-node:\n" + regDword(kNetBT, "NodeType", 2) +
					"\nGet-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object { $_.SetTcpipNetbios(2) }"
				if s.AtLeast(build2022) {
					fix += "\n" + regDword(kDnscache, "EnableMDNS", 0)
				}
				switch {
				case !llmnrOff:
					return fail(d...).WithFix(fix)
				case len(nbOn) > 0 || hasAny(d, "mDNS enabled"):
					return warn(d...).WithFix(fix)
				}
				return pass(d...)
			},
		},
		{
			ID: "NET-06", Category: "network", Severity: sMed,
			Title:      "File shares do not grant write access to Everyone / Users",
			Rationale:  "World-writable shares are used to spread ransomware and plant malicious files.",
			References: []string{"CIS Controls v8 3.3"},
			Run: func(s *Snapshot) R {
				smb, err := smbInfo(s)
				if err != nil {
					return psErr(err)
				}
				if smb.ShareError != "" && len(smb.Shares) == 0 {
					return skip("could not list shares: " + firstLine(smb.ShareError))
				}
				var bad, rd []string
				n := 0
				for _, sh := range smb.Shares {
					if sh.Special {
						continue
					}
					n++
					for _, a := range sh.Access {
						if !strings.EqualFold(a.Type, "Allow") || !broadPrincipal(a.SID) {
							continue
						}
						l := fmt.Sprintf("\\\\%s\\%s (%s): %s = %s", s.Hostname, sh.Name, sh.Path, a.Account, a.Right)
						if strings.EqualFold(a.Right, "Full") || strings.EqualFold(a.Right, "Change") {
							bad = append(bad, l)
						} else {
							rd = append(rd, l)
						}
					}
				}
				fix := "Revoke-SmbShareAccess -Name '<share>' -AccountName 'Everyone' -Force\nGrant-SmbShareAccess -Name '<share>' -AccountName '<DOMAIN\\group>' -AccessRight Change -Force\n# and tighten NTFS permissions on the folder"
				switch {
				case len(bad) > 0:
					return fail(append(bad, rd...)...).WithFix(fix)
				case len(rd) > 0:
					return warn(append(rd, "read access for everyone: confirm the data is meant to be public")...).WithFix(fix)
				}
				return pass(fmt.Sprintf("%d non-administrative shares checked", n))
			},
		},
		{
			ID: "NET-07", Category: "network", Severity: sMed,
			Title:      "Insecure guest SMB logons are disabled",
			Rationale:  "Guest SMB access lets this server connect to rogue shares without authentication, enabling malware delivery.",
			References: []string{"CIS 18.6.8.1 Enable insecure guest logons = Disabled"},
			Run: func(s *Snapshot) R {
				if smb, err := smbInfo(s); err == nil && smb.Client != nil && smb.Client.EnableInsecureGuestLogons != nil {
					if *smb.Client.EnableInsecureGuestLogons {
						return fail("EnableInsecureGuestLogons = True").WithFix("Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force")
					}
					return pass("EnableInsecureGuestLogons = False")
				}
				if v, ok := s.RegNum(kLanmanWksPol, "AllowInsecureGuestAuth"); ok {
					if v == 0 {
						return pass("AllowInsecureGuestAuth = 0 (policy)")
					}
					return fail("AllowInsecureGuestAuth = 1 (policy)").WithFix(regDword(kLanmanWksPol, "AllowInsecureGuestAuth", 0))
				}
				if v, ok := s.RegNum(kLanmanWks, "AllowInsecureGuestAuth"); ok && v == 1 {
					return fail("AllowInsecureGuestAuth = 1").WithFix(regDword(kLanmanWksPol, "AllowInsecureGuestAuth", 0))
				}
				if !s.AtLeast(build2016) {
					return skip("setting not available before Windows Server 2016")
				}
				return warn("not explicitly disabled").WithFix("# GPO: Administrative Templates > Network > Lanman Workstation > Enable insecure guest logons = Disabled\n" + regDword(kLanmanWksPol, "AllowInsecureGuestAuth", 0))
			},
		},
		{
			ID: "NET-08", Category: "network", Severity: sMed,
			Title:      "Hardened UNC paths protect SYSVOL and NETLOGON",
			Rationale:  "Without mutual authentication and integrity, a man-in-the-middle can serve malicious Group Policy scripts (MS15-011).",
			References: []string{"CIS 18.6.14.1 Hardened UNC Paths", "MS15-011"},
			Run: func(s *Snapshot) R {
				joined, known := s.DomainJoined()
				if known && !joined {
					return skip("not domain-joined")
				}
				vals := s.RegValues(kHardenedPaths)
				var miss []string
				for _, p := range []string{`\\*\netlogon`, `\\*\sysvol`} {
					v, ok := vals[p]
					l := strings.ToLower(strings.ReplaceAll(v.S, " ", ""))
					if !ok || !strings.Contains(l, "requiremutualauthentication=1") || !strings.Contains(l, "requireintegrity=1") {
						miss = append(miss, p)
					}
				}
				if len(miss) == 0 {
					return pass("hardened UNC paths configured for NETLOGON and SYSVOL")
				}
				if len(vals) == 0 && s.AtLeast(build2016) {
					return pass("not configured by policy; Windows Server 2016+ hardens SYSVOL/NETLOGON by default")
				}
				return fail("missing hardening for: " + strings.Join(miss, ", ")).WithFix("# GPO: Administrative Templates > Network > Network Provider > Hardened UNC Paths:\n#   \\\\*\\NETLOGON = RequireMutualAuthentication=1, RequireIntegrity=1\n#   \\\\*\\SYSVOL   = RequireMutualAuthentication=1, RequireIntegrity=1")
			},
		},
		{
			ID: "NET-09", Category: "network", Severity: sLow,
			Title:      "TCP/IP stack hardening (source routing, ICMP redirects, IP forwarding)",
			Rationale:  "Source-routed packets and ICMP redirects allow traffic interception; IP forwarding turns the server into a router between networks.",
			References: []string{"CIS 18.5.x MSS settings"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				chk := func(key, name string, want uint64, ok func(uint64, bool) bool) {
					v, has := s.RegNum(key, name)
					l := fmt.Sprintf("%s = %d", name, v)
					if !has {
						l = name + " not set"
					}
					if ok(v, has) {
						good = append(good, l)
					} else {
						bad = append(bad, l+fmt.Sprintf(" (expected %d)", want))
					}
				}
				chk(kTcpip, "DisableIPSourceRouting", 2, func(v uint64, h bool) bool { return h && v == 2 })
				chk(kTcpip6, "DisableIPSourceRouting", 2, func(v uint64, h bool) bool { return h && v == 2 })
				chk(kTcpip, "EnableICMPRedirect", 0, func(v uint64, h bool) bool { return h && v == 0 })
				chk(kTcpip, "IPEnableRouter", 0, func(v uint64, h bool) bool { return !h || v == 0 })
				chk(kNetBT, "NoNameReleaseOnDemand", 1, func(v uint64, h bool) bool { return h && v == 1 })
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(regDword(kTcpip, "DisableIPSourceRouting", 2) + "\n" + regDword(kTcpip6, "DisableIPSourceRouting", 2) + "\n" + regDword(kTcpip, "EnableICMPRedirect", 0) + "\n" + regDword(kNetBT, "NoNameReleaseOnDemand", 1) + "\n# IPEnableRouter = 0 unless this server is intentionally a router (RRAS)")
				}
				return pass(good...)
			},
		},
		{
			ID: "NET-10", Category: "network", Severity: sHigh,
			Title:      "Databases, caches and admin consoles do not listen on all interfaces unprotected",
			Rationale:  "SQL Server, Redis, Elasticsearch, MongoDB, VNC etc. exposed on 0.0.0.0 without firewall restriction are a top cause of breaches and ransomware.",
			References: []string{"CIS Controls v8 4.4/12.2", "NIST 800-53 CM-7"},
			Run: func(s *Snapshot) R {
				ls, err := s.Listeners()
				if err != nil {
					return psErr(err)
				}
				var exp []string
				seen := map[string]bool{}
				for _, l := range ls {
					name, ok := sensitiveWinPorts[l.Port]
					if !ok || loopback(l.Address) || !strings.EqualFold(l.Proto, "tcp") {
						continue
					}
					k := fmt.Sprintf("%s:%d", l.Address, l.Port)
					if seen[k] {
						continue
					}
					seen[k] = true
					exp = append(exp, fmt.Sprintf("%s %s → %s (%s)", l.Proto, k, name, l.Process))
				}
				fix := "# bind the service to 127.0.0.1 / a management interface, and allow only trusted sources:\nNew-NetFirewallRule -DisplayName 'SQL from app servers' -Direction Inbound -Protocol TCP -LocalPort 1433 -RemoteAddress 10.0.20.0/24 -Action Allow"
				switch {
				case len(exp) > 0 && !fwDefaultBlock(s):
					return fail(append(exp, "Windows Firewall does not block inbound by default on every profile")...).WithFix(fix)
				case len(exp) > 0:
					return warn(append(exp, "firewall default-block is active: confirm these ports are allowed only from trusted sources (see WFW-04)")...).WithFix(fix)
				}
				return pass("no sensitive service listening on a non-loopback address")
			},
		},
		{
			ID: "NET-11", Category: "network", Severity: sInfo,
			Title:      "Inventory: listening network ports",
			Rationale:  "Every listening port is attack surface; review that each one is required.",
			References: []string{"CIS Controls v8 4.8"},
			Run: func(s *Snapshot) R {
				ls, err := s.Listeners()
				if err != nil {
					return psErr(err)
				}
				seen := map[string]bool{}
				var d []string
				for _, l := range ls {
					if loopback(l.Address) {
						continue
					}
					k := fmt.Sprintf("%-3s %5d  %s", l.Proto, l.Port, l.Process)
					if !seen[k] {
						seen[k] = true
						d = append(d, k)
					}
				}
				sort.Strings(d)
				if len(d) == 0 {
					return info("no ports listening on non-loopback addresses")
				}
				return info(truncate(d, 40)...)
			},
		},
		{
			ID: "NET-12", Category: "network", Severity: sMed,
			Title:      "SNMP does not use default community strings",
			Rationale:  "SNMP v1/v2c with 'public'/'private' communities leaks system information and may allow configuration changes.",
			References: []string{"CIS 2.2.x / Microsoft: SNMP service is deprecated"},
			Run: func(s *Snapshot) R {
				vals := s.RegValues(kSNMPComm)
				_, running := s.ServiceRunning("SNMP")
				var bad []string
				for name := range vals {
					if name == "public" || name == "private" {
						bad = append(bad, name)
					}
				}
				switch {
				case len(bad) > 0:
					return fail("default SNMP communities configured: " + strings.Join(bad, ", ")).WithFix("# remove the default communities (SNMP service > Security tab) or uninstall SNMP:\nUninstall-WindowsFeature SNMP-Service   # if not required\n# prefer SNMPv3 via your monitoring agent")
				case running:
					return warn("SNMP service is running (v1/v2c sends the community string in clear text)").WithFix("# restrict 'Accept SNMP packets from these hosts' to your monitoring servers, or replace with an agent using SNMPv3/WinRM")
				}
				return pass("SNMP service not running / no default communities")
			},
		},
	}
}

func nonEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

// ----------------------------------------------------------- remote access

// tsVal returns a Terminal Services setting: policy first, then RDP-Tcp listener.
func tsVal(s *Snapshot, name string) (uint64, bool, string) {
	if v, ok := s.RegNum(kTSPolicy, name); ok {
		return v, true, "policy"
	}
	if v, ok := s.RegNum(kRDPTcp, name); ok {
		return v, true, "RDP-Tcp"
	}
	return 0, false, ""
}

func rdpEnabled(s *Snapshot) bool {
	if v, ok := s.RegNum(kTSPolicy, "fDenyTSConnections"); ok {
		return v == 0
	}
	v, ok := s.RegNum(kTermServer, "fDenyTSConnections")
	return ok && v == 0
}

const rdpGPO = "# GPO: Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security"

func remoteChecks() []Check {
	return []Check{
		{
			ID: "REM-01", Category: "remote", Severity: sHigh,
			Title:      "RDP requires Network Level Authentication (NLA)",
			Rationale:  "NLA authenticates users before a session is created, blocking pre-authentication exploits (BlueKeep) and reducing brute-force load.",
			References: []string{"CIS 18.10.57.3.9.4 Require user authentication for remote connections by using NLA"},
			Run: func(s *Snapshot) R {
				if !rdpEnabled(s) {
					return pass("Remote Desktop is disabled")
				}
				v, ok, src := tsVal(s, "UserAuthentication")
				if ok && v == 1 {
					return pass("NLA required (" + src + ")")
				}
				return fail("NLA is not required").WithFix(rdpGPO + " > Require user authentication for remote connections by using NLA = Enabled\n" + regDword(kRDPTcp, "UserAuthentication", 1))
			},
		},
		{
			ID: "REM-02", Category: "remote", Severity: sMed,
			Title:      "RDP uses TLS and high encryption",
			Rationale:  "The legacy RDP security layer is vulnerable to man-in-the-middle attacks; TLS authenticates the server.",
			References: []string{"CIS 18.10.57.3.9.3/9.5 Security layer = SSL, Encryption level = High"},
			Run: func(s *Snapshot) R {
				if !rdpEnabled(s) {
					return pass("Remote Desktop is disabled")
				}
				var bad, good []string
				if v, ok, src := tsVal(s, "SecurityLayer"); ok && v == 2 {
					good = append(good, "SecurityLayer = 2 TLS ("+src+")")
				} else {
					bad = append(bad, fmt.Sprintf("SecurityLayer = %d (expected 2 = TLS)", v))
				}
				if v, ok, src := tsVal(s, "MinEncryptionLevel"); ok && v >= 3 {
					good = append(good, fmt.Sprintf("MinEncryptionLevel = %d (%s)", v, src))
				} else {
					bad = append(bad, fmt.Sprintf("MinEncryptionLevel = %d (expected 3 = High)", v))
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(rdpGPO + " > Require use of specific security layer = SSL; Set client connection encryption level = High\n" + regDword(kRDPTcp, "SecurityLayer", 2) + "\n" + regDword(kRDPTcp, "MinEncryptionLevel", 3) + "\n# also install a CA-issued RDP certificate instead of the self-signed one")
				}
				return pass(good...)
			},
		},
		{
			ID: "REM-03", Category: "remote", Severity: sLow,
			Title:      "RDP session hardening (timeouts, no saved passwords, no drive redirection)",
			Rationale:  "Idle and disconnected admin sessions keep privileged tokens in memory; drive redirection moves data and malware between client and server.",
			References: []string{"CIS 18.10.57.x Session Time Limits / Device and Resource Redirection"},
			Run: func(s *Snapshot) R {
				if !rdpEnabled(s) {
					return pass("Remote Desktop is disabled")
				}
				var bad, good []string
				get := func(n string) (uint64, bool) { v, ok := s.RegNum(kTSPolicy, n); return v, ok }
				if v, ok := get("MaxIdleTime"); ok && v > 0 && v <= 900000 {
					good = append(good, fmt.Sprintf("idle timeout %d min", v/60000))
				} else {
					bad = append(bad, "idle session limit not set to <= 15 min")
				}
				if v, ok := get("MaxDisconnectionTime"); ok && v > 0 && v <= 60000 {
					good = append(good, "disconnected sessions end after 1 min")
				} else {
					bad = append(bad, "disconnected session limit not set to 1 min")
				}
				if v, _ := get("fDisableCdm"); v == 1 {
					good = append(good, "drive redirection disabled")
				} else {
					bad = append(bad, "drive redirection allowed")
				}
				if v, _ := get("fPromptForPassword"); v == 1 {
					good = append(good, "always prompt for password")
				} else {
					bad = append(bad, "saved RDP credentials accepted (fPromptForPassword not 1)")
				}
				if len(bad) > 0 {
					return warn(append(bad, good...)...).WithFix(rdpGPO + "\n" + regDword(kTSPolicy, "MaxIdleTime", 900000) + "\n" + regDword(kTSPolicy, "MaxDisconnectionTime", 60000) + "\n" + regDword(kTSPolicy, "fDisableCdm", 1) + "\n" + regDword(kTSPolicy, "fPromptForPassword", 1))
				}
				return pass(good...)
			},
		},
		{
			ID: "REM-04", Category: "remote", Severity: sHigh,
			Title:      "WinRM does not allow Basic authentication or unencrypted traffic",
			Rationale:  "Basic auth over unencrypted WinRM sends administrator passwords in clear text.",
			References: []string{"CIS 18.10.89.x WinRM Client/Service: Allow Basic authentication / unencrypted traffic = Disabled"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				for _, k := range []struct{ key, name, label string }{
					{kWinRMSvcPol, "AllowBasic", "service Basic auth (policy)"}, {kWinRMSvcPol, "AllowUnencryptedTraffic", "service unencrypted (policy)"},
					{kWinRMCliPol, "AllowBasic", "client Basic auth (policy)"}, {kWinRMCliPol, "AllowUnencryptedTraffic", "client unencrypted (policy)"},
				} {
					if v, ok := s.RegNum(k.key, k.name); ok {
						if v == 1 {
							bad = append(bad, k.label+" = enabled")
						} else {
							good = append(good, k.label+" = disabled")
						}
					}
				}
				if w, err := psDecode[WSMan](s, "wsman"); err == nil {
					if !w.Running {
						good = append(good, "WinRM service not running")
					} else if w.Error == "" {
						if strings.EqualFold(w.AllowUnencrypted, "true") {
							bad = append(bad, "WSMan:\\localhost\\Service\\AllowUnencrypted = true")
						}
						if strings.EqualFold(w.Basic, "true") {
							bad = append(bad, "WSMan:\\localhost\\Service\\Auth\\Basic = true")
						}
						if len(bad) == 0 {
							good = append(good, "WinRM service: Basic="+w.Basic+", AllowUnencrypted="+w.AllowUnencrypted)
						}
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix("Set-Item WSMan:\\localhost\\Service\\AllowUnencrypted $false\nSet-Item WSMan:\\localhost\\Service\\Auth\\Basic $false\n" + regDword(kWinRMSvcPol, "AllowBasic", 0) + "\n" + regDword(kWinRMSvcPol, "AllowUnencryptedTraffic", 0) + "\n" + regDword(kWinRMCliPol, "AllowBasic", 0) + "\n" + regDword(kWinRMCliPol, "AllowUnencryptedTraffic", 0))
				}
				if len(good) == 0 {
					return pass("not configured: WinRM defaults disallow Basic and unencrypted traffic")
				}
				return pass(good...)
			},
		},
		{
			ID: "REM-05", Category: "remote", Severity: sLow,
			Title:      "WinRM uses an HTTPS listener",
			Rationale:  "Outside a domain (or across untrusted networks) WinRM over HTTP relies on NTLM; HTTPS with a trusted certificate authenticates the server.",
			References: []string{"Microsoft: Security considerations for PowerShell Remoting"},
			Run: func(s *Snapshot) R {
				w, err := psDecode[WSMan](s, "wsman")
				if err != nil {
					return psErr(err)
				}
				if !w.Running {
					return pass("WinRM service is not running")
				}
				if w.Error != "" {
					return skip("could not read WinRM listeners: " + firstLine(w.Error))
				}
				l := strings.Join(w.Listeners, ", ")
				if contains(w.Listeners, "HTTPS") {
					return pass("listeners: " + l)
				}
				joined, _ := s.DomainJoined()
				msg := "listeners: " + l + " (HTTP only)"
				if joined {
					msg += " - Kerberos encrypts the payload inside the domain; add HTTPS for cross-network management"
				}
				return warn(msg).WithFix("New-Item -Path WSMan:\\localhost\\Listener -Transport HTTPS -Address * -CertificateThumbPrint <thumbprint> -Force\n# then remove the HTTP listener if not needed")
			},
		},
		{
			ID: "REM-06", Category: "remote", Severity: sMed,
			Title:      "CredSSP 'Encryption Oracle Remediation' is not set to Vulnerable",
			Rationale:  "AllowEncryptionOracle=2 re-enables CVE-2018-0886 (remote code execution via CredSSP/RDP).",
			References: []string{"CIS 18.9.4.1 Encryption Oracle Remediation = Force Updated Clients", "CVE-2018-0886"},
			Run: func(s *Snapshot) R {
				v, ok := s.RegNum(kCredSSPPol, "AllowEncryptionOracle")
				switch {
				case ok && v == 2:
					return fail("AllowEncryptionOracle = 2 (Vulnerable)").WithFix(regDword(kCredSSPPol, "AllowEncryptionOracle", 0))
				case ok && v == 0:
					return pass("AllowEncryptionOracle = 0 (Force Updated Clients)")
				case ok:
					return warn(fmt.Sprintf("AllowEncryptionOracle = %d (Mitigated) - CIS recommends 0", v)).WithFix(regDword(kCredSSPPol, "AllowEncryptionOracle", 0))
				}
				return pass("not set (patched systems default to Mitigated)")
			},
		},
	}
}

// ------------------------------------------------------------------ crypto

// protoState reports whether an SCHANNEL protocol is enabled for a side.
func protoState(s *Snapshot, proto, side string) (enabled, explicit bool) {
	k := kSchannel + `\Protocols\` + proto + `\` + side
	if v, ok := s.RegNum(k, "Enabled"); ok {
		if v == 0 {
			return false, true
		}
		if d, ok := s.RegNum(k, "DisabledByDefault"); ok && d == 1 {
			return false, true
		}
		return true, true
	}
	if d, ok := s.RegNum(k, "DisabledByDefault"); ok && d == 1 {
		return false, true
	}
	return true, false
}

const schannelNote = "# reboot required. Test first: very old clients (e.g. SQL Server < 2016 without TLS 1.2 updates, old Java/.NET apps) may need TLS 1.2 updates"

func disableProto(proto string) string {
	k := kSchannel + `\Protocols\` + proto
	return fmt.Sprintf(`reg add "%s\Server" /v Enabled /t REG_DWORD /d 0 /f
reg add "%s\Server" /v DisabledByDefault /t REG_DWORD /d 1 /f
reg add "%s\Client" /v Enabled /t REG_DWORD /d 0 /f
reg add "%s\Client" /v DisabledByDefault /t REG_DWORD /d 1 /f`, k, k, k, k)
}

func cryptoChecks() []Check {
	return []Check{
		{
			ID: "CRY-01", Category: "crypto", Severity: sHigh,
			Title:      "SSL 2.0 and SSL 3.0 are disabled",
			Rationale:  "SSL 2.0/3.0 are broken (DROWN, POODLE) and prohibited by PCI-DSS and NIST.",
			References: []string{"NIST SP 800-52r2", "PCI-DSS 4.2.1"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				for _, p := range []string{"SSL 2.0", "SSL 3.0"} {
					on, explicit := protoState(s, p, "Server")
					switch {
					case !on:
						good = append(good, p+" disabled")
					case !explicit && s.AtLeast(build2016):
						good = append(good, p+" not configured (disabled by default on 2016+)")
					default:
						bad = append(bad, p+" enabled"+map[bool]string{true: "", false: " (OS default)"}[explicit])
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, good...)...).WithFix(disableProto("SSL 2.0") + "\n" + disableProto("SSL 3.0") + "\n" + schannelNote)
				}
				return pass(good...)
			},
		},
		{
			ID: "CRY-02", Category: "crypto", Severity: sHigh,
			Title:      "TLS 1.0 and TLS 1.1 are disabled (server side)",
			Rationale:  "TLS 1.0/1.1 are deprecated (RFC 8996) and fail PCI-DSS, ISO and most security scanners.",
			References: []string{"RFC 8996", "NIST SP 800-52r2", "PCI-DSS 4.2.1"},
			Run: func(s *Snapshot) R {
				var bad, good, soft []string
				for _, p := range []string{"TLS 1.0", "TLS 1.1"} {
					on, explicit := protoState(s, p, "Server")
					switch {
					case !on:
						good = append(good, p+" disabled")
					case !explicit && s.AtLeast(build2025):
						soft = append(soft, p+" not configured (verify: newer builds may disable it by default)")
					default:
						bad = append(bad, p+" enabled"+map[bool]string{true: "", false: " (OS default)"}[explicit])
					}
				}
				fix := disableProto("TLS 1.0") + "\n" + disableProto("TLS 1.1") + "\n" + schannelNote + "\n# Windows Server 2012/2012 R2: install the TLS 1.2 updates for RDP, SQL and .NET before disabling"
				switch {
				case len(bad) > 0:
					return fail(append(append(bad, soft...), good...)...).WithFix(fix)
				case len(soft) > 0:
					return warn(append(soft, good...)...).WithFix(fix)
				}
				return pass(good...)
			},
		},
		{
			ID: "CRY-03", Category: "crypto", Severity: sMed,
			Title:      "TLS 1.2 is enabled",
			Rationale:  "If TLS 1.2 is disabled while older protocols are removed, secure services stop working; if it is disabled with old protocols on, connections fall back to weak TLS.",
			References: []string{"NIST SP 800-52r2"},
			Run: func(s *Snapshot) R {
				for _, side := range []string{"Server", "Client"} {
					if on, explicit := protoState(s, "TLS 1.2", side); !on && explicit {
						k := kSchannel + `\Protocols\TLS 1.2\` + side
						return fail("TLS 1.2 is disabled (" + side + ")").WithFix(regDword(k, "Enabled", 1) + "\n" + regDword(k, "DisabledByDefault", 0))
					}
				}
				return pass("TLS 1.2 enabled")
			},
		},
		{
			ID: "CRY-04", Category: "crypto", Severity: sMed,
			Title:      "Weak ciphers (RC4, DES, 3DES, NULL) are disabled",
			Rationale:  "RC4 and 3DES (SWEET32) are broken; NULL ciphers provide no encryption.",
			References: []string{"NIST SP 800-52r2", "CVE-2016-2183 SWEET32"},
			Run: func(s *Snapshot) R {
				var bad, good []string
				for _, c := range schannelCiphers {
					k := kSchannel + `\Ciphers\` + c
					v, ok := s.RegNum(k, "Enabled")
					switch {
					case ok && v == 0:
						good = append(good, c+" disabled")
					case ok:
						bad = append(bad, c+" explicitly ENABLED")
					case c == "NULL" || strings.HasPrefix(c, "RC2"):
						// not negotiated by default on any supported version
					case strings.HasPrefix(c, "RC4") || strings.HasPrefix(c, "DES"):
						if !s.AtLeast(build2016) {
							bad = append(bad, c+" not disabled (enabled by default before 2016)")
						}
					case c == "Triple DES 168":
						bad = append(bad, c+" not disabled (OS default: enabled)")
					}
				}
				if len(bad) > 0 {
					var fix []string
					for _, c := range []string{"RC4 128/128", "RC4 64/128", "RC4 56/128", "RC4 40/128", "DES 56/56", "Triple DES 168", "NULL"} {
						fix = append(fix, fmt.Sprintf(`reg add "%s\Ciphers\%s" /v Enabled /t REG_DWORD /d 0 /f`, kSchannel, c))
					}
					return fail(append(bad, good...)...).WithFix(strings.Join(fix, "\n") + "\n# or on 2016+: Disable-TlsCipherSuite -Name <suite>  (IIS Crypto is a common GUI alternative)\n" + schannelNote)
				}
				return pass(append(good, "no weak cipher enabled")...)
			},
		},
		{
			ID: "CRY-05", Category: "crypto", Severity: sLow,
			Title:      ".NET Framework uses strong cryptography and OS TLS defaults",
			Rationale:  "Older .NET applications otherwise default to SSL3/TLS 1.0 and break when those are disabled.",
			References: []string{"Microsoft: Transport Layer Security best practices with .NET Framework"},
			Run: func(s *Snapshot) R {
				if !s.RegKeyExists(kNet4) {
					return skip(".NET Framework 4 not found")
				}
				var bad []string
				for _, k := range []string{kNet4, kNet4Wow} {
					if !s.RegKeyExists(k) {
						continue
					}
					for _, n := range []string{"SchUseStrongCrypto", "SystemDefaultTlsVersions"} {
						if v, _ := s.RegNum(k, n); v != 1 {
							bad = append(bad, k[strings.Index(k, `SOFTWARE`):]+` `+n+" not 1")
						}
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix(regDword(kNet4, "SchUseStrongCrypto", 1) + "\n" + regDword(kNet4, "SystemDefaultTlsVersions", 1) + "\n" + regDword(kNet4Wow, "SchUseStrongCrypto", 1) + "\n" + regDword(kNet4Wow, "SystemDefaultTlsVersions", 1))
				}
				return pass(".NET strong crypto and system default TLS enabled (64- and 32-bit)")
			},
		},
	}
}
