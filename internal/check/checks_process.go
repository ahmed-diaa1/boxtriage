package check

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// findProblem turns a find run into a sentence a reader can use. find exits
// non-zero when it cannot read a directory, which without root is normal, so
// that case is described rather than treated as a broken check. The full list
// of directories it could not read is in the raw file either way.
func findProblem(res ExecResult) (string, bool) {
	if !res.Failed() {
		return "", false
	}
	var denied int
	for _, line := range strings.Split(res.Stderr, "\n") {
		if strings.Contains(line, "Permission denied") {
			denied++
		}
	}
	if denied > 0 && strings.TrimSpace(res.Stdout) == "" {
		return fmt.Sprintf("find could not read %d directories without root and found nothing in the ones it could read", denied), true
	}
	if denied > 0 {
		return "", false
	}
	first := strings.SplitN(strings.TrimSpace(res.Output()), "\n", 2)[0]
	return "find failed: " + first, true
}

// capList keeps a findings list short enough to read and says how many were
// left out. The full list is always in the raw file.
func capList(items []string, n int) []string {
	if len(items) <= n {
		return items
	}
	out := append([]string{}, items[:n]...)
	out = append(out, fmt.Sprintf("and %d more, all of them in the raw file for this check", len(items)-n))
	return out
}

func checkDeletedOpen(ctx context.Context, r Runner) Result {
	fds := r.ProcFDs()
	unreadable := 0
	var deleted []ProcFD
	for _, fd := range fds {
		if fd.Err != nil {
			unreadable++
			continue
		}
		if strings.HasSuffix(fd.Target, " (deleted)") {
			deleted = append(deleted, fd)
		}
	}

	var b strings.Builder
	b.WriteString("# open file descriptors whose target was deleted\n")
	executable := 0
	for _, fd := range deleted {
		flag := ""
		if fd.Mode.IsRegular() && fd.Mode.Perm()&0o111 != 0 {
			flag = " executable"
			executable++
		}
		fmt.Fprintf(&b, "pid %-7d fd %-4s %s%s\n", fd.PID, fd.FD, fd.Target, flag)
	}
	arts := []Artifact{{Name: "deleted-open.txt", Content: []byte(b.String())}}

	findings := []string{
		fmt.Sprintf("%d open handles point at a deleted file", len(deleted)),
		fmt.Sprintf("%d of those point at a deleted file that was executable", executable),
	}
	if unreadable > 0 {
		findings = append(findings, fmt.Sprintf("%d descriptors could not be read, which is what happens for other users' processes when you are not root", unreadable))
	}
	if executable > 0 {
		findings = append(findings, "a deleted executable still running is worth looking at first, because replacing a binary and deleting the old one is how a running process is swapped without a restart")
		return Result{Status: Attention, Reason: fmt.Sprintf("%d processes run a deleted executable", executable), Findings: findings, Artifacts: arts}
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}

func checkEnv(ctx context.Context, r Runner) Result {
	fds := r.ProcFDs()
	pids := map[int]bool{}
	for _, fd := range fds {
		pids[fd.PID] = true
	}
	var sorted []int
	for p := range pids {
		sorted = append(sorted, p)
	}
	sort.Ints(sorted)

	var b strings.Builder
	b.WriteString("# processes started with a loader variable set\n")
	unreadable := 0
	var hits []string
	scanned := 0
	for _, pid := range sorted {
		data, err := r.ProcEnv(pid)
		if err != nil {
			unreadable++
			continue
		}
		scanned++
		for _, kv := range strings.Split(string(data), "\x00") {
			if !strings.HasPrefix(kv, "LD_PRELOAD=") && !strings.HasPrefix(kv, "LD_AUDIT=") {
				continue
			}
			if strings.TrimSpace(strings.SplitN(kv, "=", 2)[1]) == "" {
				continue
			}
			hits = append(hits, fmt.Sprintf("pid %d: %s", pid, kv))
			fmt.Fprintf(&b, "pid %-7d %s\n", pid, kv)
		}
	}
	arts := []Artifact{{Name: "loader-env.txt", Content: []byte(b.String())}}

	findings := []string{
		fmt.Sprintf("%d processes had a readable environment", scanned),
		fmt.Sprintf("%d processes carry LD_PRELOAD or LD_AUDIT", len(hits)),
	}
	if unreadable > 0 {
		findings = append(findings, fmt.Sprintf("%d processes could not be read, which is what happens for other users' processes when you are not root", unreadable))
	}
	if len(hits) > 0 {
		findings = append(findings, hits...)
		return Result{Status: Attention, Reason: fmt.Sprintf("%d processes load code through the loader environment", len(hits)), Findings: findings, Artifacts: arts}
	}
	return Result{Status: OK, Findings: findings, Artifacts: arts}
}

func checkRecentBins(ctx context.Context, r Runner) Result {
	dirs := []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/tmp", "/dev/shm"}
	var existing []string
	for _, d := range dirs {
		if _, err := r.Stat(d); err == nil {
			existing = append(existing, d)
		}
	}
	if len(existing) == 0 {
		return skip("none of the executable directories this check looks at exist on this host")
	}
	args := append([]string{}, existing...)
	args = append(args, "-xdev", "-type", "f", "-mtime", "-7", "-printf", "%M %TY-%Tm-%Td %TH:%TM %p\n")
	res := r.Run(ctx, "find", args...)
	arts := []Artifact{execArtifact("recent.txt", "find", args, res)}
	if reason, fatal := findProblem(res); fatal {
		return skip(reason, arts...)
	}

	var lines []string
	var inTmpExec []string
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lines = append(lines, line)
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		mode, file := f[0], f[len(f)-1]
		if strings.Contains(file, "/.git/") {
			continue
		}
		if (strings.HasPrefix(file, "/tmp/") || strings.HasPrefix(file, "/dev/shm/")) && strings.Contains(mode, "x") {
			inTmpExec = append(inTmpExec, line)
		}
	}
	findings := []string{
		fmt.Sprintf("%d files changed in the last seven days under %s", len(lines), strings.Join(existing, " ")),
	}
	if len(inTmpExec) > 0 {
		findings = append(findings, "executable files under /tmp or /dev/shm are the ones to look at first:")
		findings = append(findings, capList(inTmpExec, 10)...)
		return Result{Status: Attention, Reason: fmt.Sprintf("%d executables in a world writable directory changed this week", len(inTmpExec)), Findings: findings, Artifacts: arts}
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}

// commonSUID is the set of setuid and setgid files a stock Debian or Ubuntu
// install ships. A file outside this list is not automatically wrong, it is
// the part of the list a reader should look at first.
var commonSUID = map[string]bool{
	"/usr/bin/chfn":        true,
	"/usr/bin/chsh":        true,
	"/usr/bin/gpasswd":     true,
	"/usr/bin/mount":       true,
	"/usr/bin/newgrp":      true,
	"/usr/bin/passwd":      true,
	"/usr/bin/su":          true,
	"/usr/bin/sudo":        true,
	"/usr/bin/umount":      true,
	"/usr/bin/pkexec":      true,
	"/usr/bin/fusermount":  true,
	"/usr/bin/fusermount3": true,
	"/usr/bin/at":          true,
	"/usr/bin/expiry":      true,
	"/usr/bin/chage":       true,
	"/usr/bin/crontab":     true,
	"/usr/bin/ssh-agent":   true,
	"/usr/bin/wall":        true,
	"/usr/bin/write":       true,
	"/usr/bin/sg":          true,
	"/usr/lib/dbus-1.0/dbus-daemon-launch-helper": true,
	"/usr/lib/openssh/ssh-keysign":                true,
	"/usr/lib/policykit-1/polkit-agent-helper-1":  true,
	"/usr/lib/xorg/Xorg.wrap":                     true,
	"/usr/lib/snapd/snap-confine":                 true,
	"/usr/lib/eject/dmcrypt-get-device":           true,
	"/usr/sbin/unix_chkpwd":                       true,
	"/usr/sbin/pam_extrausers_chkpwd":             true,
	"/usr/sbin/pppd":                              true,
	"/usr/sbin/mount.cifs":                        true,
	"/snap/bin/pkexec":                            true,
	"/usr/lib/x86_64-linux-gnu/utempter/utempter": true,
	"/usr/libexec/polkit-agent-helper-1":          true,
	"/opt/google/chrome/chrome-sandbox":           true,
	"/usr/share/code/chrome-sandbox":              true,
	"/usr/lib/chromium/chrome-sandbox":            true,
	"/usr/lib/chromium-browser/chrome-sandbox":    true,
}

func checkSUID(ctx context.Context, r Runner) Result {
	dirs := []string{"/usr", "/bin", "/sbin", "/opt", "/lib"}
	var existing []string
	for _, d := range dirs {
		if _, err := r.Stat(d); err == nil {
			existing = append(existing, d)
		}
	}
	if len(existing) == 0 {
		return skip("none of the directories this check searches exist on this host")
	}

	var arts []Artifact
	var unexpected []string
	total := 0
	for _, perm := range []string{"-4000", "-2000"} {
		args := append([]string{}, existing...)
		args = append(args, "-xdev", "-perm", perm, "-type", "f", "-print")
		res := r.Run(ctx, "find", args...)
		arts = append(arts, execArtifact("find"+strings.TrimPrefix(perm, "-")+".txt", "find", args, res))
		if res.Failed() {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			total++
			if !commonSUID[line] {
				unexpected = append(unexpected, line)
			}
		}
	}
	sort.Strings(unexpected)
	findings := []string{
		fmt.Sprintf("%d setuid or setgid files found", total),
		fmt.Sprintf("%d of them are not in the list of files a stock install ships", len(unexpected)),
	}
	if len(unexpected) > 0 {
		findings = append(findings, unexpected...)
		return Result{Status: Attention, Reason: fmt.Sprintf("%d setuid files outside the usual list", len(unexpected)), Findings: findings, Artifacts: arts}
	}
	return Result{Status: OK, Findings: findings, Artifacts: arts}
}

func checkUnowned(ctx context.Context, r Runner) Result {
	dirs := []string{"/etc", "/usr", "/var", "/tmp"}
	var existing []string
	for _, d := range dirs {
		if _, err := r.Stat(d); err == nil {
			existing = append(existing, d)
		}
	}
	if len(existing) == 0 {
		return skip("none of the directories this check searches exist on this host")
	}
	args := append([]string{}, existing...)
	args = append(args, "-xdev", "(", "-nouser", "-o", "-nogroup", ")", "-print")
	res := r.Run(ctx, "find", args...)
	arts := []Artifact{execArtifact("unowned.txt", "find", args, res)}
	if reason, fatal := findProblem(res); fatal {
		return skip(reason, arts...)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	findings := []string{fmt.Sprintf("%d files have an owner or group that does not exist", len(lines))}
	if r.EUID() != 0 {
		findings = append(findings, "this ran without root so directories it could not read were skipped, which means the real number can only be higher")
	}
	if len(lines) > 0 {
		findings = append(findings, "these are usually left behind by a deleted account. A file owned by nobody that was written recently is the one to look at")
		return Result{Status: Attention, Reason: fmt.Sprintf("%d files have no owner", len(lines)), Findings: findings, Artifacts: arts}
	}
	return Result{Status: OK, Findings: findings, Artifacts: arts}
}
