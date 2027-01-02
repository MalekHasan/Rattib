//go:build !windows

package checks

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"serverguard/internal/core"
)

// Listener is a listening TCP or UDP socket.
type Listener struct {
	Proto   string // tcp, tcp6, udp, udp6
	Addr    net.IP
	Port    int
	Inode   string
	Process string
}

func (l Listener) Loopback() bool { return l.Addr.IsLoopback() }
func (l Listener) Wildcard() bool { return l.Addr.IsUnspecified() }
func (l Listener) String() string {
	a := l.Addr.String()
	if strings.Contains(a, ":") {
		a = "[" + a + "]"
	}
	p := l.Process
	if p == "" {
		p = "?"
	}
	return fmt.Sprintf("%-4s %s:%d (%s)", strings.TrimSuffix(l.Proto, "6"), a, l.Port, p)
}

// ParseProcNet parses /proc/net/{tcp,tcp6,udp,udp6} content.
func ParseProcNet(proto, content string) []Listener {
	var out []Listener
	for i, l := range core.SplitLines(content) {
		if i == 0 {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 10 {
			continue
		}
		state := f[3]
		if strings.HasPrefix(proto, "tcp") && state != "0A" {
			continue
		}
		if strings.HasPrefix(proto, "udp") && state != "07" {
			continue
		}
		hostHex, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			continue
		}
		ip := decodeProcIP(hostHex)
		if ip == nil {
			continue
		}
		out = append(out, Listener{Proto: proto, Addr: ip, Port: int(port), Inode: f[9]})
	}
	return out
}

func decodeProcIP(h string) net.IP {
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return nil
	}
	// the kernel prints each 32-bit word in host (little-endian) order
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.IP(b)
}

func listeners(e *E) []Listener {
	return e.Cached("listeners", func() any {
		var out []Listener
		for _, p := range []string{"tcp", "tcp6", "udp", "udp6"} {
			s, err := e.ReadFile("/proc/net/" + p)
			if err == nil {
				out = append(out, ParseProcNet(p, s)...)
			}
		}
		// map socket inodes to process names
		if e.Root == "/" {
			owners := map[string]string{}
			for _, pr := range e.Processes() {
				dir := fmt.Sprintf("/proc/%d/fd", pr.PID)
				ents, err := os.ReadDir(dir)
				if err != nil {
					continue
				}
				for _, d := range ents {
					t, err := os.Readlink(dir + "/" + d.Name())
					if err == nil && strings.HasPrefix(t, "socket:[") {
						ino := strings.TrimSuffix(strings.TrimPrefix(t, "socket:["), "]")
						if _, ok := owners[ino]; !ok {
							owners[ino] = pr.Comm
						}
					}
				}
			}
			for i := range out {
				out[i].Process = owners[out[i].Inode]
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Port != out[j].Port {
				return out[i].Port < out[j].Port
			}
			return out[i].Proto < out[j].Proto
		})
		return out
	}).([]Listener)
}

func exposedListeners(e *E) []Listener {
	var out []Listener
	seen := map[string]bool{}
	for _, l := range listeners(e) {
		if l.Loopback() {
			continue
		}
		k := l.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, l)
		}
	}
	return out
}

type sensitivePort struct {
	name  string
	proto string // tcp|udp|""
	crit  bool   // dangerous even behind a firewall
}

var sensitivePorts = map[int]sensitivePort{
	111: {"rpcbind/portmapper", "", false}, 139: {"NetBIOS/SMB", "tcp", false}, 445: {"SMB", "tcp", false},
	161: {"SNMP", "udp", false}, 389: {"LDAP (clear-text)", "tcp", false}, 873: {"rsync daemon", "tcp", false},
	1433: {"MS SQL Server", "tcp", false}, 1521: {"Oracle DB", "tcp", false}, 2049: {"NFS", "", false},
	2375: {"Docker API without TLS (unauthenticated root!)", "tcp", true}, 4243: {"Docker API without TLS", "tcp", true},
	2379: {"etcd client API", "tcp", false}, 2380: {"etcd peer API", "tcp", false}, 3306: {"MySQL/MariaDB", "tcp", false},
	3389: {"RDP", "tcp", false}, 5432: {"PostgreSQL", "tcp", false}, 5601: {"Kibana", "tcp", false},
	5900: {"VNC", "tcp", false}, 5901: {"VNC", "tcp", false}, 5984: {"CouchDB", "tcp", false},
	6379: {"Redis", "tcp", false}, 8086: {"InfluxDB", "tcp", false}, 9042: {"Cassandra", "tcp", false},
	9200: {"Elasticsearch HTTP", "tcp", false}, 9300: {"Elasticsearch transport", "tcp", false},
	10250: {"Kubelet API", "tcp", false}, 11211: {"Memcached", "", false}, 15672: {"RabbitMQ management", "tcp", false},
	27017: {"MongoDB", "tcp", false}, 50070: {"Hadoop NameNode UI", "tcp", false}, 9090: {"Prometheus/Cockpit", "tcp", false},
	8500: {"Consul HTTP API", "tcp", false}, 2181: {"ZooKeeper", "tcp", false}, 9092: {"Kafka", "tcp", false},
}

func netSysctl(id, title, rationale string, sev core.Severity, refs []string, specs ...sysctlSpec) C {
	return C{ID: id, Category: "network", Title: title, Severity: sev, Rationale: rationale, References: refs,
		Run: func(e *E) R { return sysctlResult(e, specs) }}
}

func networkChecks() []C {
	return []C{
		{
			ID: "NET-01", Category: "network", Severity: sMed,
			Title:      "IP forwarding is disabled (host is not a router)",
			Rationale:  "A server that forwards packets can be used to bypass network segmentation.",
			References: []string{"CIS 3.1.x/3.3.x Ensure IP forwarding is disabled"},
			Run: func(e *E) R {
				r := sysctlResult(e, []sysctlSpec{{"net.ipv4.ip_forward", []string{"0"}}, {"net.ipv6.conf.all.forwarding", []string{"0"}}})
				if r.Status == core.StatusFail && (e.HasCmd("dockerd") || e.HasCmd("kubelet") || e.HasCmd("containerd") || e.HasCmd("podman") || e.HasCmd("libvirtd")) {
					r.Status = core.StatusWarn
					r.Details = append(r.Details, "container/virtualisation runtime detected: forwarding is required by it — make sure FORWARD chain policy is DROP")
				}
				return r
			},
		},
		netSysctl("NET-02", "ICMP redirects are not accepted",
			"Forged ICMP redirects let an attacker on the LAN reroute the server's traffic through themselves (MITM).", sMed,
			[]string{"CIS 3.2.x/3.3.x Ensure ICMP redirects are not accepted"},
			sysctlSpec{"net.ipv4.conf.all.accept_redirects", []string{"0"}}, sysctlSpec{"net.ipv4.conf.default.accept_redirects", []string{"0"}},
			sysctlSpec{"net.ipv4.conf.all.secure_redirects", []string{"0"}}, sysctlSpec{"net.ipv4.conf.default.secure_redirects", []string{"0"}},
			sysctlSpec{"net.ipv6.conf.all.accept_redirects", []string{"0"}}, sysctlSpec{"net.ipv6.conf.default.accept_redirects", []string{"0"}}),
		netSysctl("NET-03", "Sending ICMP redirects is disabled",
			"Only routers should send redirects; a compromised host could use them to redirect neighbours.", sMed,
			[]string{"CIS 3.1.x/3.3.x Ensure packet redirect sending is disabled"},
			sysctlSpec{"net.ipv4.conf.all.send_redirects", []string{"0"}}, sysctlSpec{"net.ipv4.conf.default.send_redirects", []string{"0"}}),
		netSysctl("NET-04", "Source-routed packets are rejected",
			"Source routing lets an attacker specify the return path, bypassing filtering.", sMed,
			[]string{"CIS 3.2.x/3.3.x Ensure source routed packets are not accepted"},
			sysctlSpec{"net.ipv4.conf.all.accept_source_route", []string{"0"}}, sysctlSpec{"net.ipv4.conf.default.accept_source_route", []string{"0"}},
			sysctlSpec{"net.ipv6.conf.all.accept_source_route", []string{"0"}}, sysctlSpec{"net.ipv6.conf.default.accept_source_route", []string{"0"}}),
		{
			ID: "NET-05", Category: "network", Severity: sMed,
			Title:      "Reverse-path filtering (anti-spoofing) is enabled",
			Rationale:  "rp_filter drops packets with spoofed source addresses.",
			References: []string{"CIS 3.2.x/3.3.x Ensure Reverse Path Filtering is enabled"},
			Run: func(e *E) R {
				r := sysctlResult(e, []sysctlSpec{{"net.ipv4.conf.all.rp_filter", []string{"1", "2"}}, {"net.ipv4.conf.default.rp_filter", []string{"1", "2"}}})
				if r.Status == core.StatusPass {
					for _, d := range r.Details {
						if strings.HasSuffix(d, "= 2") {
							return warn(append(r.Details, "loose mode (2); CIS recommends strict mode (1) unless asymmetric routing is used")...).
								WithFix("printf 'net.ipv4.conf.all.rp_filter = 1\\nnet.ipv4.conf.default.rp_filter = 1\\n' >> /etc/sysctl.d/60-hardening.conf && sysctl --system")
						}
					}
				}
				return r
			},
		},
		netSysctl("NET-06", "TCP SYN cookies are enabled",
			"Keeps the server reachable during SYN-flood denial-of-service attacks.", sHigh,
			[]string{"CIS 3.2.x/3.3.x Ensure TCP SYN Cookies is enabled"},
			sysctlSpec{"net.ipv4.tcp_syncookies", []string{"1"}}),
		netSysctl("NET-07", "Suspicious (martian) packets are logged",
			"Logging impossible source addresses helps detect spoofing and misrouting.", sLow,
			[]string{"CIS 3.2.x/3.3.x Ensure suspicious packets are logged"},
			sysctlSpec{"net.ipv4.conf.all.log_martians", []string{"1"}}, sysctlSpec{"net.ipv4.conf.default.log_martians", []string{"1"}}),
		netSysctl("NET-08", "Broadcast ICMP and bogus ICMP errors are ignored",
			"Prevents Smurf amplification attacks and log flooding.", sLow,
			[]string{"CIS 3.2.x/3.3.x"},
			sysctlSpec{"net.ipv4.icmp_echo_ignore_broadcasts", []string{"1"}}, sysctlSpec{"net.ipv4.icmp_ignore_bogus_error_responses", []string{"1"}}),
		{
			ID: "NET-09", Category: "network", Severity: sLow,
			Title:      "IPv6 router advertisements are not accepted",
			Rationale:  "Rogue RAs on the LAN can hijack the server's default route over IPv6.",
			References: []string{"CIS 3.3.x Ensure IPv6 router advertisements are not accepted"},
			Run: func(e *E) R {
				if !e.IPv6Enabled() {
					return pass("IPv6 disabled")
				}
				r := sysctlResult(e, []sysctlSpec{{"net.ipv6.conf.all.accept_ra", []string{"0"}}, {"net.ipv6.conf.default.accept_ra", []string{"0"}}})
				if r.Status == core.StatusFail {
					r.Status = core.StatusWarn
					r.Details = append(r.Details, "if this host gets its IPv6 address by SLAAC (common in clouds) keep RAs on and filter them at the switch")
				}
				return r
			},
		},
		{
			ID: "NET-10", Category: "network", Severity: sInfo,
			Title:      "Inventory: services listening on network interfaces",
			Rationale:  "Every listening port is attack surface. Review that each one is required and restricted by the firewall.",
			References: []string{"CIS 2.x Ensure only approved services are listening on a network interface"},
			Run: func(e *E) R {
				ex := exposedListeners(e)
				if len(ex) == 0 {
					return info("no services listen on non-loopback addresses")
				}
				var d []string
				for _, l := range ex {
					d = append(d, l.String())
				}
				if !e.IsRoot {
					d = append(d, "note: run as root to see the owning process of every socket")
				}
				return info(core.Truncate(d, 40)...)
			},
		},
		{
			ID: "NET-11", Category: "network", Severity: sHigh,
			Title:      "Databases, caches and admin APIs are not exposed on all interfaces",
			Rationale:  "Redis, MongoDB, Elasticsearch, Docker API, etcd, etc. listening on 0.0.0.0 are the #1 cause of mass data breaches and ransomware on Linux servers. Bind them to localhost or a private interface.",
			References: []string{"CIS Controls v8 4.4/12.2", "NIST 800-53 CM-7"},
			Run: func(e *E) R {
				fw, fwOK := activeFirewall(e)
				protected := fwOK && fw.DefaultDeny
				var crit, exposed []string
				for _, l := range exposedListeners(e) {
					sp, ok := sensitivePorts[l.Port]
					if !ok || (sp.proto != "" && !strings.HasPrefix(l.Proto, sp.proto)) {
						continue
					}
					desc := fmt.Sprintf("%s → %s", l.String(), sp.name)
					if sp.crit {
						crit = append(crit, desc)
					} else {
						exposed = append(exposed, desc)
					}
				}
				fix := "# bind the service to 127.0.0.1 or a private IP (e.g. redis: bind 127.0.0.1; mysql: bind-address = 127.0.0.1;\n# postgres: listen_addresses = 'localhost'; mongod: net.bindIp: 127.0.0.1)\n# and allow only trusted sources in the firewall, e.g.: ufw allow from 10.0.0.0/8 to any port 5432 proto tcp"
				switch {
				case len(crit) > 0:
					return fail(append(crit, exposed...)...).WithFix("# remove '-H tcp://0.0.0.0:2375' from dockerd; use the unix socket or TLS (2376) with client certs\n" + fix)
				case len(exposed) > 0 && !protected:
					return fail(append(exposed, "no default-deny firewall protects these ports")...).WithFix(fix)
				case len(exposed) > 0:
					return warn(append(exposed, "a default-deny firewall is active — confirm these ports are only allowed from trusted sources")...).WithFix(fix)
				}
				return pass("no sensitive service listens on a public/wildcard address")
			},
		},
		{
			ID: "NET-12", Category: "network", Severity: sLow,
			Title:      "No wireless interfaces are active",
			Rationale:  "Servers should not have Wi-Fi; an active wireless NIC can bridge the server to an uncontrolled network.",
			References: []string{"CIS 3.1.x Ensure wireless interfaces are disabled"},
			Run: func(e *E) R {
				var w []string
				for _, p := range e.Glob("/sys/class/net/*/wireless") {
					w = append(w, strings.Split(strings.TrimPrefix(p, "/sys/class/net/"), "/")[0])
				}
				if len(w) > 0 {
					return fail("wireless interfaces: " + strings.Join(w, ", ")).WithFix("nmcli radio all off   # or blacklist the wireless driver module")
				}
				return pass("no wireless interfaces")
			},
		},
	}
}
