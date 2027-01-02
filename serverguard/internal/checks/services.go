//go:build !windows

package checks

import (
	"fmt"
	"strings"
)

type svcDef struct {
	name  string
	units []string
	procs []string
	ports []int
	pkg   string // package name to remove
}

func svcActive(e *E, s svcDef) (string, bool) {
	for _, u := range s.units {
		if e.UnitActive(u) || e.UnitEnabled(u) {
			st := "enabled"
			if e.UnitActive(u) {
				st = "active"
			}
			return fmt.Sprintf("%s: unit %s is %s", s.name, u, st), true
		}
	}
	if p, ok := e.FindProcess(s.procs...); ok {
		return fmt.Sprintf("%s: process %s (pid %d) running", s.name, p.Comm, p.PID), true
	}
	for _, l := range exposedListeners(e) {
		for _, port := range s.ports {
			if l.Port == port {
				return fmt.Sprintf("%s: listening on %s", s.name, l.String()), true
			}
		}
	}
	return "", false
}

var legacyServices = []svcDef{
	{"Telnet server", []string{"telnet.socket", "telnetd", "inetutils-telnetd"}, []string{"in.telnetd", "telnetd"}, []int{23}, "telnetd inetutils-telnetd telnet-server"},
	{"rsh/rlogin/rexec", []string{"rsh.socket", "rlogin.socket", "rexec.socket"}, []string{"in.rshd", "in.rlogind", "in.rexecd"}, []int{512, 513, 514}, "rsh-server rsh-redone-server"},
	{"TFTP server", []string{"tftp.socket", "tftp", "tftpd-hpa", "atftpd"}, []string{"in.tftpd", "atftpd"}, []int{69}, "tftpd-hpa tftp-server atftpd"},
	{"xinetd/inetd super-server", []string{"xinetd", "inetd", "openbsd-inetd", "inetutils-inetd"}, []string{"xinetd", "inetd"}, nil, "xinetd openbsd-inetd inetutils-inetd"},
	{"NIS server/client", []string{"ypserv", "ypbind", "nis"}, []string{"ypserv", "ypbind"}, nil, "nis ypserv ypbind"},
	{"talk server", []string{"talk.socket", "ntalk.socket"}, []string{"in.talkd", "in.ntalkd"}, nil, "talkd talk-server"},
}

var optionalServices = []svcDef{
	{"Avahi (mDNS/zeroconf)", []string{"avahi-daemon", "avahi-daemon.socket"}, []string{"avahi-daemon"}, nil, "avahi-daemon"},
	{"CUPS print server", []string{"cups", "cups.socket"}, []string{"cupsd"}, nil, "cups"},
	{"DHCP server", []string{"isc-dhcp-server", "isc-dhcp-server6", "dhcpd", "kea-dhcp4-server", "kea-dhcp4"}, []string{"dhcpd", "kea-dhcp4"}, nil, "isc-dhcp-server dhcp-server kea"},
	{"LDAP server", []string{"slapd"}, []string{"slapd"}, nil, "slapd openldap-servers"},
	{"NFS server", []string{"nfs-server", "nfs-kernel-server"}, []string{"nfsd"}, nil, "nfs-kernel-server nfs-utils"},
	{"rpcbind", []string{"rpcbind", "rpcbind.socket"}, []string{"rpcbind"}, nil, "rpcbind"},
	{"DNS server", []string{"named", "bind9"}, []string{"named"}, nil, "bind9 bind"},
	{"FTP server (clear-text)", []string{"vsftpd", "proftpd", "pure-ftpd"}, []string{"vsftpd", "proftpd", "pure-ftpd"}, []int{21}, "vsftpd proftpd-basic pure-ftpd"},
	{"IMAP/POP3 server", []string{"dovecot"}, []string{"dovecot"}, nil, "dovecot-core dovecot"},
	{"Samba", []string{"smbd", "smb", "nmbd", "nmb"}, []string{"smbd", "nmbd"}, nil, "samba"},
	{"HTTP proxy", []string{"squid"}, []string{"squid"}, nil, "squid"},
	{"SNMP agent", []string{"snmpd"}, []string{"snmpd"}, nil, "snmpd net-snmp"},
	{"rsync daemon", []string{"rsync", "rsyncd"}, nil, []int{873}, "rsync (disable the service only)"},
	{"Bluetooth", []string{"bluetooth"}, []string{"bluetoothd"}, nil, "bluez"},
	{"ModemManager", []string{"ModemManager"}, []string{"ModemManager"}, nil, "modemmanager ModemManager"},
}

func serviceChecks() []C {
	return []C{
		{
			ID: "SRV-01", Category: "services", Severity: sHigh,
			Title:      "Legacy clear-text services are not running (telnet, rsh, tftp, NIS, xinetd)",
			Rationale:  "These protocols send credentials in clear text and have no modern authentication; they are banned by every enterprise baseline.",
			References: []string{"CIS 2.1.x/2.2.x Ensure telnet/rsh/tftp/NIS/xinetd server is not installed"},
			Run: func(e *E) R {
				var bad, pkgs []string
				for _, s := range legacyServices {
					if d, ok := svcActive(e, s); ok {
						bad = append(bad, d)
						pkgs = append(pkgs, s.pkg)
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("# stop, disable and remove (names vary by distro):\n" + e.Remove(strings.Join(pkgs, " ")))
				}
				return pass("no telnet, rsh/rlogin, tftp, NIS, talk or inetd services")
			},
		},
		{
			ID: "SRV-02", Category: "services", Severity: sMed,
			Title:      "Unneeded network services are disabled",
			Rationale:  "Every running daemon increases attack surface. Disable everything the server's role does not require (least functionality).",
			References: []string{"CIS 2.2.x Ensure special purpose services are not in use", "NIST 800-53 CM-7"},
			Run: func(e *E) R {
				var found, units []string
				for _, s := range optionalServices {
					if d, ok := svcActive(e, s); ok {
						found = append(found, d)
						units = append(units, s.units[0])
					}
				}
				if len(found) > 0 {
					return warn(append(found, "disable any of these that this server does not need")...).
						WithFix("systemctl disable --now " + strings.Join(units, " ") + "\n# or remove: " + e.Remove("<package>"))
				}
				return pass("no common optional services (avahi, cups, nfs, samba, snmp, ftp, …) running")
			},
		},
		{
			ID: "SRV-03", Category: "services", Severity: sLow,
			Title:      "Insecure client tools are not installed (telnet, rsh, talk, tftp)",
			Rationale:  "Clear-text clients encourage insecure habits and are used by attackers for lateral movement.",
			References: []string{"CIS 2.3.x Ensure telnet/rsh/talk/ldap/ftp client is not installed"},
			Run: func(e *E) R {
				var found []string
				for _, b := range []string{"telnet", "rsh", "rlogin", "rcp", "talk", "tftp"} {
					if p, ok := e.LookPath(b); ok {
						found = append(found, p)
					}
				}
				if len(found) > 0 {
					return fail("installed: " + strings.Join(found, ", ")).WithFix(e.Remove("telnet rsh-client talk tftp"))
				}
				return pass("no clear-text client tools found")
			},
		},
		{
			ID: "SRV-04", Category: "services", Severity: sMed,
			Title:      "Mail transfer agent accepts connections from localhost only",
			Rationale:  "An MTA listening on the network can be abused as an open relay or exploited remotely; servers only need local delivery/relay.",
			References: []string{"CIS 2.2.x Ensure mail transfer agent is configured for local-only mode"},
			Run: func(e *E) R {
				var bad []string
				for _, l := range exposedListeners(e) {
					if l.Port == 25 || l.Port == 465 || l.Port == 587 {
						bad = append(bad, l.String())
					}
				}
				if len(bad) > 0 {
					return fail(append(bad, "ignore if this host IS a mail server")...).WithFix("# Postfix:\npostconf -e 'inet_interfaces = loopback-only' && systemctl restart postfix\n# Exim (Debian): dc_local_interfaces='127.0.0.1 ; ::1' in /etc/exim4/update-exim4.conf.conf")
				}
				return pass("no MTA listening on non-loopback addresses")
			},
		},
		{
			ID: "SRV-05", Category: "services", Severity: sLow,
			Title:      "Ctrl-Alt-Del reboot is disabled",
			Rationale:  "Prevents accidental or malicious reboot from the physical/virtual console.",
			References: []string{"STIG V-238209", "CIS L2"},
			Run: func(e *E) R {
				if !e.Systemd() {
					return skip("systemd not in use")
				}
				if e.UnitMasked("ctrl-alt-del.target") {
					return pass("ctrl-alt-del.target is masked")
				}
				return fail("ctrl-alt-del.target is not masked").WithFix("systemctl mask ctrl-alt-del.target && systemctl daemon-reload")
			},
		},
		{
			ID: "SRV-06", Category: "services", Severity: sLow,
			Title:      "No graphical X server is installed",
			Rationale:  "Servers should not run a desktop stack; X11 adds a large attack surface.",
			References: []string{"CIS 2.2.x Ensure X Window System is not installed"},
			Run: func(e *E) R {
				for _, p := range []string{"/usr/bin/Xorg", "/usr/lib/xorg/Xorg", "/usr/libexec/Xorg", "/usr/bin/Xwayland"} {
					if e.Exists(p) {
						return fail(p + " is installed").WithFix(e.Remove("xserver-xorg* xwayland") + "   # RHEL: dnf remove xorg-x11-server-*")
					}
				}
				return pass("no X server binaries found")
			},
		},
		{
			ID: "SRV-07", Category: "services", Severity: sLow,
			Title:      "systemd debug shell is not enabled",
			Rationale:  "debug-shell.service opens an unauthenticated root shell on tty9.",
			References: []string{"STIG", "systemd-debug-generator(8)"},
			Run: func(e *E) R {
				if !e.Systemd() {
					return skip("systemd not in use")
				}
				if e.UnitEnabled("debug-shell") || e.UnitActive("debug-shell") || strings.Contains(e.KernelCmdline(), "systemd.debug_shell") {
					return fail("debug-shell is enabled").WithFix("systemctl disable --now debug-shell.service && systemctl mask debug-shell.service")
				}
				return pass("debug-shell is not enabled")
			},
		},
		{
			ID: "SRV-08", Category: "services", Severity: sLow,
			Title:      "Prelink and automatic crash reporting (apport/abrt) are disabled",
			Rationale:  "Prelink breaks AIDE integrity checks; crash reporters can collect and upload memory containing secrets.",
			References: []string{"CIS 1.5.x Ensure prelink is not installed / Automatic Error Reporting is not enabled"},
			Run: func(e *E) R {
				var bad []string
				if e.HasCmd("prelink") {
					bad = append(bad, "prelink is installed")
				}
				for _, u := range []string{"apport", "abrtd", "abrt-journal-core", "whoopsie"} {
					if e.UnitActive(u) || e.UnitEnabled(u) {
						bad = append(bad, u+" is enabled")
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("prelink -ua 2>/dev/null; " + e.Remove("prelink") + "\nsystemctl disable --now apport abrtd whoopsie 2>/dev/null")
				}
				return pass("prelink not installed; no crash reporter enabled")
			},
		},
	}
}
