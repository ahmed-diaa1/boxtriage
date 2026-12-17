package check

import (
	"context"
	"fmt"
	"strings"
)

func checkIdentity(ctx context.Context, r Runner) Result {
	var arts []Artifact
	uname := r.Run(ctx, "uname", "-a")
	arts = append(arts, execArtifact("uname.txt", "uname", []string{"-a"}, uname))
	idr := r.Run(ctx, "id")
	arts = append(arts, execArtifact("id.txt", "id", nil, idr))
	up := r.Run(ctx, "uptime")
	arts = append(arts, execArtifact("uptime.txt", "uptime", nil, up))

	data, err := r.ReadFile("/etc/passwd")
	if err != nil {
		return skip("/etc/passwd is not readable: "+err.Error(), arts...)
	}
	arts = append(arts, readArtifact("passwd.txt", "/etc/passwd", data, nil))

	var uid0, shells []string
	for _, u := range parsePasswd(data) {
		if u.UID == "0" {
			uid0 = append(uid0, u.Name)
		}
		if u.UID != "0" && isLoginShell(u.Shell) {
			shells = append(shells, u.Name+" ("+u.Shell+")")
		}
	}
	findings := []string{
		fmt.Sprintf("%d accounts have uid 0: %s", len(uid0), strings.Join(uid0, " ")),
		fmt.Sprintf("%d non-root accounts have a login shell: %s", len(shells), strings.Join(shells, " ")),
	}
	if len(uid0) > 1 {
		findings = append(findings, "more than one account has uid 0, which means more than one account is root. Check each of them against who should exist")
		return Result{Status: Attention, Reason: fmt.Sprintf("%d accounts have uid 0", len(uid0)), Findings: findings, Artifacts: arts}
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}

// isLoginShell reports whether a shell from /etc/passwd is a real interactive
// shell rather than the placeholder accounts get.
func isLoginShell(shell string) bool {
	switch shell {
	case "", "/bin/sync", "/bin/false", "/usr/bin/false", "/sbin/nologin", "/usr/sbin/nologin",
		"/sbin/halt", "/sbin/shutdown", "/usr/sbin/halt", "/usr/sbin/shutdown":
		return false
	}
	return true
}

func checkSudoers(ctx context.Context, r Runner) Result {
	var arts []Artifact
	paths := []string{"/etc/sudoers"}
	if g, err := r.Glob("/etc/sudoers.d/*"); err == nil {
		paths = append(paths, g...)
	}
	read := 0
	var nopasswd []string
	for _, p := range paths {
		data, err := r.ReadFile(p)
		arts = append(arts, readArtifact(flatName("sudoers", p), p, data, err))
		if err != nil {
			continue
		}
		read++
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "@") {
				continue
			}
			if strings.Contains(t, "NOPASSWD") {
				nopasswd = append(nopasswd, p+": "+t)
			}
		}
	}
	if read == 0 {
		return skip("no sudoers file could be read without root", arts...)
	}
	findings := []string{fmt.Sprintf("%d of %d sudoers files read", read, len(paths))}
	if len(nopasswd) > 0 {
		findings = append(findings, nopasswd...)
		return Result{Status: Attention, Reason: fmt.Sprintf("%d sudo rules need no password", len(nopasswd)), Findings: findings, Artifacts: arts}
	}
	findings = append(findings, "no NOPASSWD rule found in the files that were read")
	return Result{Status: OK, Findings: findings, Artifacts: arts}
}

func checkPackages(ctx context.Context, r Runner) Result {
	var arts []Artifact
	var res ExecResult
	tool := ""
	if _, err := r.Stat("/usr/bin/dpkg"); err == nil {
		tool = "dpkg"
		res = r.Run(ctx, "dpkg", "-V")
		arts = append(arts, execArtifact("dpkg-V.txt", "dpkg", []string{"-V"}, res))
	} else if _, err := r.Stat("/usr/bin/rpm"); err == nil {
		tool = "rpm"
		res = r.Run(ctx, "rpm", "-Va")
		arts = append(arts, execArtifact("rpm-Va.txt", "rpm", []string{"-Va"}, res))
	} else {
		return skip("neither dpkg nor rpm is installed, so there is no package database to check against")
	}
	if res.Err != nil {
		return skip(tool+" could not be run: "+res.Err.Error(), arts...)
	}

	var missing, modified []string
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "missing") {
			missing = append(missing, line)
			continue
		}
		modified = append(modified, line)
	}
	findings := []string{
		fmt.Sprintf("%s reported %d files that no longer match the package database", tool, len(modified)),
		fmt.Sprintf("%s reported %d files that are gone from disk", tool, len(missing)),
	}
	if r.EUID() != 0 {
		findings = append(findings, "this ran without root so files it could not read are not in the list at all. The real number may be higher")
	}
	if len(modified) > 0 {
		findings = append(findings, modified...)
		return Result{Status: Attention, Reason: fmt.Sprintf("%d installed files changed since they were installed", len(modified)), Findings: findings, Artifacts: arts}
	}
	if len(missing) > 0 {
		findings = append(findings, "the files reported missing are listed in the raw output. Missing documentation files are normal on slim images")
		return Result{Status: Review, Findings: findings, Artifacts: arts}
	}
	return Result{Status: OK, Findings: findings, Artifacts: arts}
}

func checkModules(ctx context.Context, r Runner) Result {
	var arts []Artifact
	res := r.Run(ctx, "lsmod")
	arts = append(arts, execArtifact("lsmod.txt", "lsmod", nil, res))
	text := res.Stdout
	if res.Failed() || strings.TrimSpace(text) == "" {
		data, err := r.ReadFile("/proc/modules")
		arts = append(arts, readArtifact("proc-modules.txt", "/proc/modules", data, err))
		if err != nil {
			return skip("neither lsmod nor /proc/modules could be read", arts...)
		}
		text = string(data)
	}
	var names []string
	for i, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if i == 0 && strings.HasPrefix(line, "Module") {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		names = append(names, f[0])
	}
	return Result{Status: Review,
		Findings:  []string{fmt.Sprintf("%d kernel modules are loaded", len(names))},
		Artifacts: arts}
}
