package check

import (
	"context"
	"fmt"
	"strings"
)

func checkSockets(ctx context.Context, r Runner) Result {
	var arts []Artifact
	res := r.Run(ctx, "ss", "-tulpn")
	arts = append(arts, execArtifact("ss-tulpn.txt", "ss", []string{"-tulpn"}, res))
	if res.Failed() {
		alt := r.Run(ctx, "ss", "-tuln")
		arts = append(arts, execArtifact("ss-tuln.txt", "ss", []string{"-tuln"}, alt))
		if alt.Failed() {
			return skip("ss is not available on this host", arts...)
		}
		res = alt
	}

	listeners := 0
	wildcard := 0
	noProcess := 0
	var rows []string
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		if f[0] != "tcp" && f[0] != "udp" && f[0] != "tcp6" && f[0] != "udp6" {
			continue
		}
		if f[0][:3] == "tcp" && f[1] != "LISTEN" {
			continue
		}
		listeners++
		local := f[4]
		if strings.HasPrefix(local, "*:") || strings.HasPrefix(local, "0.0.0.0:") || strings.HasPrefix(local, "[::]:") || strings.HasPrefix(local, "::") {
			wildcard++
		}
		if !strings.Contains(line, "users:") {
			noProcess++
		}
		rows = append(rows, line)
	}
	findings := []string{
		fmt.Sprintf("%d listening sockets", listeners),
		fmt.Sprintf("%d of them listen on every address rather than one", wildcard),
	}
	if noProcess > 0 {
		findings = append(findings, fmt.Sprintf("%d sockets do not show their owning process, which is what happens when the process belongs to another user and you are not root", noProcess))
	}
	if listeners == 0 {
		findings = append(findings, "no listening sockets were found at all. If you expected a service to be up, this is the first thing to check")
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}

func checkFirewall(ctx context.Context, r Runner) Result {
	var arts []Artifact
	type attempt struct {
		name string
		args []string
	}
	attempts := []attempt{
		{"nft", []string{"list", "ruleset"}},
		{"iptables", []string{"-S"}},
		{"ufw", []string{"status"}},
	}
	answered := ""
	rules := 0
	for _, a := range attempts {
		res := r.Run(ctx, a.name, a.args...)
		arts = append(arts, execArtifact(a.name+".txt", a.name, a.args, res))
		if res.Failed() {
			continue
		}
		out := strings.TrimSpace(res.Output())
		if out == "" {
			continue
		}
		answered = a.name
		for _, line := range strings.Split(out, "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "Status:") || strings.HasPrefix(t, "Logging:") || strings.HasPrefix(t, "Default:") || strings.HasPrefix(t, "New profiles:") {
				continue
			}
			rules++
		}
		break
	}
	if answered == "" {
		return skip("no firewall tool answered. nft, iptables and ufw all need root or are not installed on this host", arts...)
	}
	findings := []string{
		fmt.Sprintf("%s answered with %d rule lines", answered, rules),
	}
	if rules == 0 {
		findings = append(findings, answered+" answered but listed no rules, so this host is filtering nothing")
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}

func checkUnits(ctx context.Context, r Runner) Result {
	var arts []Artifact
	running := r.Run(ctx, "systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend")
	arts = append(arts, execArtifact("running.txt", "systemctl", []string{"list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"}, running))
	enabled := r.Run(ctx, "systemctl", "list-unit-files", "--state=enabled", "--no-pager", "--no-legend")
	arts = append(arts, execArtifact("enabled.txt", "systemctl", []string{"list-unit-files", "--state=enabled", "--no-pager", "--no-legend"}, enabled))

	if running.Failed() || strings.Contains(running.Output(), "has not been booted with systemd") {
		return skip("systemd is not the init system on this host, so there are no units to list", arts...)
	}
	countLines := func(s string) int {
		n := 0
		for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		return n
	}
	findings := []string{
		fmt.Sprintf("%d services are running", countLines(running.Stdout)),
		fmt.Sprintf("%d unit files are enabled", countLines(enabled.Stdout)),
	}
	if enabled.Failed() {
		findings = append(findings, "the list of enabled units could not be read")
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}
