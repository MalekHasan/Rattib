package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"serverguard/internal/core"
)

// JSON writes the machine-readable report (for SIEM / CMDB / CI pipelines).
func JSON(w io.Writer, rep core.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(rep)
}

// Script writes a remediation plan with every command COMMENTED OUT,
// ordered by priority, so a technician can review and enable fixes one at a
// time. Linux gets a bash script, Windows a PowerShell script.
func Script(w io.Writer, rep core.Report) {
	b := &strings.Builder{}
	win := rep.Host.Platform == "windows"
	if win {
		fmt.Fprintf(b, "# ServerGuard %s remediation plan for %s (%s)\r\n", rep.Version, rep.Host.Hostname, rep.Host.OS.PrettyName)
		fmt.Fprintf(b, "# Generated %s - score %.1f/100 (grade %s)\r\n", rep.StartedAt.Format(time.RFC1123), rep.Summary.Score, rep.Summary.Grade)
		b.WriteString(`#
# !!! EVERY COMMAND BELOW IS COMMENTED OUT ON PURPOSE !!!
# Read each block, adapt it to this server's role, then remove the leading
# "# " from the commands you want to run in an elevated PowerShell.
# On DOMAIN-JOINED servers prefer setting these through Group Policy (GPO);
# local changes can be overwritten at the next policy refresh.
# Test on one server first, keep console/iLO access, and take a snapshot.
#
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

`)
	} else {
		fmt.Fprintf(b, "#!/usr/bin/env bash\n")
		fmt.Fprintf(b, "# ServerGuard %s remediation plan for %s (%s)\n", rep.Version, rep.Host.Hostname, rep.Host.OS.PrettyName)
		fmt.Fprintf(b, "# Generated %s — score %.1f/100 (grade %s)\n", rep.StartedAt.Format(time.RFC1123), rep.Summary.Score, rep.Summary.Grade)
		b.WriteString(`#
# !!! EVERY COMMAND BELOW IS COMMENTED OUT ON PURPOSE !!!
# Read each block, adapt it to this server's role, then remove the leading
# "# " from the commands you want to run. Keep a second SSH session open while
# changing SSH, PAM or firewall settings so you cannot lock yourself out.
# Take a snapshot/backup before you start.
#
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }

`)
	}
	for i, f := range core.ActionPlan(rep.Findings) {
		fmt.Fprintf(b, "########################################################################\n")
		fmt.Fprintf(b, "# %d. [%s] %s %s - %s\n", i+1, f.Severity, f.Status, f.ID, f.Title)
		for _, d := range f.Details {
			for _, l := range strings.Split(d, "\n") {
				fmt.Fprintf(b, "#    found: %s\n", l)
			}
		}
		if f.Remediation == "" {
			b.WriteString("#    (no automatic fix: see report)\n\n")
			continue
		}
		heredoc := false
		for _, l := range strings.Split(f.Remediation, "\n") {
			t := strings.TrimSpace(l)
			switch {
			case heredoc:
				fmt.Fprintf(b, "# %s\n", l)
				if t == "EOF" {
					heredoc = false
				}
			case strings.HasPrefix(t, "#"):
				fmt.Fprintf(b, "#   %s\n", strings.TrimSpace(strings.TrimPrefix(t, "#")))
			default:
				fmt.Fprintf(b, "# %s\n", l)
				if strings.Contains(l, "<<'EOF'") {
					heredoc = true
				}
			}
		}
		b.WriteString("\n")
	}
	if win {
		b.WriteString("Write-Host 'Done. Run gpupdate /force if you changed policies, then re-run serverguard.exe to verify.'\n")
		out := strings.ReplaceAll(b.String(), "\r\n", "\n")
		// CRLF line endings and a UTF-8 BOM so Windows PowerShell 5.1 reads it correctly
		io.WriteString(w, "\ufeff"+strings.ReplaceAll(out, "\n", "\r\n"))
		return
	}
	b.WriteString("echo 'Done. Re-run serverguard to verify.'\n")
	io.WriteString(w, b.String())
}
