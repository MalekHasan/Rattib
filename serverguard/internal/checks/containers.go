//go:build !windows

package checks

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func dockerInstalled(e *E) bool {
	return e.HasCmd("dockerd") || e.Exists("/etc/docker") || e.UnitExists("docker")
}

func dockerDaemonJSON(e *E) map[string]any {
	m := map[string]any{}
	if s, err := e.ReadFile("/etc/docker/daemon.json"); err == nil {
		_ = json.Unmarshal([]byte(s), &m)
	}
	return m
}

func containerChecks() []C {
	return []C{
		{
			ID: "CTR-01", Category: "containers", Severity: sCrit,
			Title:      "Docker API is not exposed over TCP without TLS",
			Rationale:  "An unauthenticated Docker API is equivalent to giving root on the host to anyone who can reach the port; it is mass-scanned by crypto-mining botnets.",
			References: []string{"CIS Docker Benchmark 2.6 / 3.x", "OWASP Docker Top 10"},
			Run: func(e *E) R {
				if !dockerInstalled(e) {
					return skip("Docker is not installed")
				}
				var bad []string
				cfg := dockerDaemonJSON(e)
				tls := cfg["tlsverify"] == true
				if hosts, ok := cfg["hosts"].([]any); ok {
					for _, h := range hosts {
						if s, _ := h.(string); strings.HasPrefix(s, "tcp://") && !tls {
							bad = append(bad, "daemon.json hosts: "+s+" without tlsverify")
						}
					}
				}
				if p, ok := e.FindProcess("dockerd"); ok {
					if (strings.Contains(p.Cmdline, "tcp://") || strings.Contains(p.Cmdline, "-H tcp")) && !strings.Contains(p.Cmdline, "--tlsverify") && !tls {
						bad = append(bad, "dockerd started with: "+p.Cmdline)
					}
				}
				for _, l := range exposedListeners(e) {
					if l.Port == 2375 || l.Port == 4243 {
						bad = append(bad, "listening: "+l.String())
					}
				}
				if len(bad) > 0 {
					return fail(bad...).WithFix("# remove tcp:// from dockerd -H / daemon.json \"hosts\"; use the unix socket over SSH (DOCKER_HOST=ssh://user@host)\n# or require mutual TLS: \"tlsverify\": true with tlscacert/tlscert/tlskey on port 2376")
				}
				return pass("Docker API only on the local unix socket (or protected by TLS)")
			},
		},
		{
			ID: "CTR-02", Category: "containers", Severity: sHigh,
			Title:      "Docker socket is restricted (≤ 0660 root:docker)",
			Rationale:  "Write access to /var/run/docker.sock is root access to the host.",
			References: []string{"CIS Docker Benchmark 3.15-3.16"},
			Run: func(e *E) R {
				if !dockerInstalled(e) {
					return skip("Docker is not installed")
				}
				if !e.Exists("/var/run/docker.sock") && !e.Exists("/run/docker.sock") {
					return skip("docker.sock not present (daemon not running)")
				}
				p := "/var/run/docker.sock"
				if !e.Exists(p) {
					p = "/run/docker.sock"
				}
				return permResult(e, []permSpec{{Path: p, MaxMode: 0660, Groups: []string{"docker", "root"}}})
			},
		},
		{
			ID: "CTR-03", Category: "containers", Severity: sMed,
			Title:      "Membership of the docker group is limited",
			Rationale:  "Every member of the docker group is effectively root on the host without sudo logging; prefer rootless Docker/Podman or sudo.",
			References: []string{"CIS Docker Benchmark 1.1.2"},
			Run: func(e *E) R {
				if !dockerInstalled(e) {
					return skip("Docker is not installed")
				}
				g, ok := e.GroupByName("docker")
				if !ok || len(g.Members) == 0 {
					return pass("docker group has no members")
				}
				return warn("docker group members (root-equivalent): " + strings.Join(g.Members, ", ")).WithFix("gpasswd -d <user> docker   # for users who do not strictly need it")
			},
		},
		{
			ID: "CTR-04", Category: "containers", Severity: sHigh,
			Title:      "No containers run privileged, with host namespaces or the Docker socket",
			Rationale:  "--privileged, --pid=host, --network=host or a mounted docker.sock let a compromised container take over the host.",
			References: []string{"CIS Docker Benchmark 5.4, 5.9, 5.15, 5.31"},
			Run: func(e *E) R {
				if !dockerInstalled(e) {
					return skip("Docker is not installed")
				}
				if !e.IsRoot {
					return skipRootDocker()
				}
				if !e.UnitActive("docker") && !e.ProcessRunning("dockerd") {
					return skip("Docker daemon is not running")
				}
				ids := strings.Fields(e.RunT(20*time.Second, "docker", "ps", "-q").Out)
				if len(ids) == 0 {
					return pass("no running containers")
				}
				args := append([]string{"inspect", "--format",
					`{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{range .Mounts}}{{.Source}},{{end}}|{{.Config.User}}`}, ids...)
				r := e.RunT(30*time.Second, "docker", args...)
				var bad []string
				rootUser := 0
				for _, l := range strings.Split(strings.TrimSpace(r.Out), "\n") {
					f := strings.Split(l, "|")
					if len(f) < 6 {
						continue
					}
					name := strings.TrimPrefix(f[0], "/")
					var why []string
					if f[1] == "true" {
						why = append(why, "privileged")
					}
					if f[2] == "host" {
						why = append(why, "host network")
					}
					if f[3] == "host" {
						why = append(why, "host PID")
					}
					if strings.Contains(f[4], "docker.sock") {
						why = append(why, "docker.sock mounted")
					}
					if f[5] == "" || f[5] == "root" || f[5] == "0" {
						rootUser++
					}
					if len(why) > 0 {
						bad = append(bad, name+": "+strings.Join(why, ", "))
					}
				}
				d := []string{fmt.Sprintf("%d running container(s), %d run as root inside the container", len(ids), rootUser)}
				if len(bad) > 0 {
					return fail(append(bad, d...)...).WithFix("# recreate the containers without --privileged / --network host / --pid host / -v /var/run/docker.sock\n# grant only the specific --cap-add needed; set USER in the image")
				}
				return pass(d...)
			},
		},
		{
			ID: "CTR-05", Category: "containers", Severity: sLow,
			Title:      "Docker daemon hardening options are set",
			Rationale:  "no-new-privileges, disabled inter-container communication, user-namespace remapping and live-restore reduce the blast radius of a container compromise.",
			References: []string{"CIS Docker Benchmark 2.x"},
			Run: func(e *E) R {
				if !dockerInstalled(e) {
					return skip("Docker is not installed")
				}
				cfg := dockerDaemonJSON(e)
				var miss, have []string
				for _, k := range []struct {
					key  string
					want any
				}{{"no-new-privileges", true}, {"icc", false}, {"live-restore", true}, {"userland-proxy", false}} {
					if v, ok := cfg[k.key]; ok && v == k.want {
						have = append(have, fmt.Sprintf("%s: %v", k.key, v))
					} else {
						miss = append(miss, fmt.Sprintf("%q: %v", k.key, k.want))
					}
				}
				if v, ok := cfg["userns-remap"].(string); ok && v != "" {
					have = append(have, "userns-remap: "+v)
				} else {
					miss = append(miss, `"userns-remap": "default"`)
				}
				if _, ok := cfg["log-driver"]; ok {
					have = append(have, "log-driver configured")
				}
				if len(miss) == 0 {
					return pass(have...)
				}
				return warn(append([]string{"missing in /etc/docker/daemon.json: " + strings.Join(miss, ", ")}, have...)...).
					WithFix("# merge into /etc/docker/daemon.json (test first — userns-remap changes volume ownership):\n# { " + strings.Join(miss, ", ") + " }\nsystemctl restart docker")
			},
		},
	}
}

func skipRootDocker() R { return skip("Run as root to inspect running containers.") }
