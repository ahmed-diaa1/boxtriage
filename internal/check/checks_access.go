package check

import (
	"context"
	"fmt"
	"strings"
)

func checkLogins(ctx context.Context, r Runner) Result {
	var arts []Artifact
	var findings []string

	last := r.Run(ctx, "last", "-n", "20")
	arts = append(arts, execArtifact("last.txt", "last", []string{"-n", "20"}, last))
	who := r.Run(ctx, "who")
	arts = append(arts, execArtifact("who.txt", "who", nil, who))
	lastb := r.Run(ctx, "lastb", "-n", "20")
	arts = append(arts, execArtifact("lastb.txt", "lastb", []string{"-n", "20"}, lastb))
	authlog, authErr := r.ReadFile("/var/log/auth.log")
	arts = append(arts, readArtifact("auth.log.txt", "/var/log/auth.log", authlog, authErr))

	count := func(s string) int {
		n := 0
		for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "wtmp") || strings.HasPrefix(t, "btmp") || strings.HasPrefix(t, "reboot") {
				continue
			}
			n++
		}
		return n
	}

	if last.Failed() {
		findings = append(findings, "last could not read the login records")
	} else {
		findings = append(findings, fmt.Sprintf("%d login records in the last 20 lines of wtmp", count(last.Stdout)))
	}
	if who.Failed() {
		findings = append(findings, "who could not report who is logged in now")
	} else {
		findings = append(findings, fmt.Sprintf("%d sessions logged in now", count(who.Stdout)))
	}
	if lastb.Failed() || strings.Contains(lastb.Output(), "Permission denied") {
		findings = append(findings, "failed logins were not readable. /var/log/btmp is root only, which is the normal case, so nothing here says whether anyone guessed passwords")
	} else {
		findings = append(findings, fmt.Sprintf("%d failed login records", count(lastb.Stdout)))
	}
	if authErr != nil {
		findings = append(findings, "/var/log/auth.log was not readable, so there is no authentication detail in this bundle")
	} else {
		findings = append(findings, "/var/log/auth.log was captured")
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}

func checkCron(ctx context.Context, r Runner) Result {
	var arts []Artifact
	var findings []string
	entries := 0
	var suspicious []string

	scan := func(src string, data []byte) {
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if strings.HasPrefix(t, "SHELL=") || strings.HasPrefix(t, "PATH=") || strings.HasPrefix(t, "MAILTO=") || strings.HasPrefix(t, "HOME=") {
				continue
			}
			entries++
			for _, bad := range []string{"/tmp/", "/dev/shm/", "/var/tmp/"} {
				if strings.Contains(t, bad) {
					suspicious = append(suspicious, src+": "+t)
					break
				}
			}
		}
	}

	user := r.Run(ctx, "crontab", "-l")
	arts = append(arts, execArtifact("crontab-l.txt", "crontab", []string{"-l"}, user))
	switch {
	case user.Err != nil:
		findings = append(findings, "crontab is not installed on this host")
	case strings.Contains(user.Output(), "no crontab for"):
		findings = append(findings, "the current user has no crontab")
	case user.Failed():
		findings = append(findings, "the current user's crontab could not be read")
	default:
		scan("crontab -l", []byte(user.Stdout))
	}

	for _, p := range []string{"/etc/crontab"} {
		data, err := r.ReadFile(p)
		if err != nil {
			continue
		}
		arts = append(arts, readArtifact(flatName("cron", p), p, data, nil))
		scan(p, data)
	}
	if g, err := r.Glob("/etc/cron.d/*"); err == nil {
		for _, p := range g {
			data, err := r.ReadFile(p)
			arts = append(arts, readArtifact(flatName("cron", p), p, data, err))
			if err == nil {
				scan(p, data)
			}
		}
	}
	if g, err := r.Glob("/var/spool/cron/crontabs/*"); err == nil {
		read := 0
		for _, p := range g {
			data, err := r.ReadFile(p)
			arts = append(arts, readArtifact(flatName("spool", p), p, data, err))
			if err == nil {
				read++
				scan(p, data)
			}
		}
		findings = append(findings, fmt.Sprintf("%d of %d per-user crontabs in the spool were readable", read, len(g)))
	}

	timers := r.Run(ctx, "systemctl", "list-timers", "--all", "--no-pager")
	arts = append(arts, execArtifact("timers.txt", "systemctl", []string{"list-timers", "--all", "--no-pager"}, timers))
	if timers.Failed() || strings.Contains(timers.Output(), "has not been booted with systemd") {
		findings = append(findings, "systemd timers were not listed because systemd is not running here")
	}

	findings = append([]string{fmt.Sprintf("%d scheduled job lines found", entries)}, findings...)
	if len(suspicious) > 0 {
		findings = append(findings, "these jobs run something from a world writable directory:")
		findings = append(findings, suspicious...)
		return Result{Status: Attention, Reason: fmt.Sprintf("%d jobs run from a world writable directory", len(suspicious)), Findings: findings, Artifacts: arts}
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}

func checkSSH(ctx context.Context, r Runner) Result {
	var arts []Artifact
	var findings []string

	configs := []string{"/etc/ssh/sshd_config"}
	if g, err := r.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		configs = append(configs, g...)
	}
	readConfig := 0
	rootLogin := ""
	passwordAuth := ""
	ports := map[string]bool{}
	for _, p := range configs {
		data, err := r.ReadFile(p)
		arts = append(arts, readArtifact(flatName("sshd", p), p, data, err))
		if err != nil {
			continue
		}
		readConfig++
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			f := strings.Fields(strings.ToLower(t))
			if len(f) < 2 {
				continue
			}
			switch f[0] {
			case "permitrootlogin":
				rootLogin = f[1]
			case "passwordauthentication":
				passwordAuth = f[1]
			case "port":
				ports[f[1]] = true
			}
		}
	}
	if readConfig == 0 {
		findings = append(findings, "no sshd_config could be read. Either this host does not run an ssh server or the file is root only")
	} else {
		findings = append(findings, fmt.Sprintf("%d of %d sshd config files read", readConfig, len(configs)))
		if rootLogin != "" {
			findings = append(findings, "PermitRootLogin is "+rootLogin)
		}
		if passwordAuth != "" {
			findings = append(findings, "PasswordAuthentication is "+passwordAuth)
		}
		if len(ports) > 0 {
			var ps []string
			for p := range ports {
				ps = append(ps, p)
			}
			findings = append(findings, "Port is set to "+strings.Join(ps, " "))
		}
	}

	data, err := r.ReadFile("/etc/passwd")
	if err == nil {
		keys := 0
		for _, u := range parsePasswd(data) {
			if u.Home == "" || u.Home == "/" {
				continue
			}
			for _, pattern := range []string{u.Home + "/.ssh/authorized_keys", u.Home + "/.ssh/authorized_keys2"} {
				g, err := r.Glob(pattern)
				if err != nil || len(g) == 0 {
					continue
				}
				for _, p := range g {
					content, err := r.ReadFile(p)
					arts = append(arts, readArtifact(flatName("keys", p), p, content, err))
					if err != nil {
						findings = append(findings, p+" exists but could not be read without root")
						continue
					}
					n := 0
					for _, line := range strings.Split(string(content), "\n") {
						t := strings.TrimSpace(line)
						if t == "" || strings.HasPrefix(t, "#") {
							continue
						}
						n++
					}
					keys += n
					fi, statErr := r.Stat(p)
					when := ""
					if statErr == nil {
						when = " last changed " + fi.ModTime().UTC().Format("2006-01-02 15:04")
					}
					findings = append(findings, fmt.Sprintf("%s holds %d keys for account %s%s", p, n, u.Name, when))
				}
			}
		}
		findings = append(findings, fmt.Sprintf("%d authorized keys in total", keys))
	}

	if rootLogin == "yes" {
		return Result{Status: Attention, Reason: "the ssh server allows root to log in", Findings: findings, Artifacts: arts}
	}
	if readConfig == 0 && len(findings) == 1 {
		return skip(findings[0], arts...)
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}

func checkHistory(ctx context.Context, r Runner) Result {
	var arts []Artifact
	var findings []string
	data, err := r.ReadFile("/etc/passwd")
	if err != nil {
		return skip("/etc/passwd is not readable: " + err.Error())
	}
	var b strings.Builder
	b.WriteString("# home directory history files\n")
	found := 0
	seen := map[string]bool{}
	for _, u := range parsePasswd(data) {
		if u.Home == "" || u.Home == "/" || seen[u.Home] {
			continue
		}
		seen[u.Home] = true
		for _, name := range []string{".bash_history", ".zsh_history", ".python_history", ".mysql_history", ".wget-hsts", ".lesshst"} {
			p := u.Home + "/" + name
			fi, err := r.Stat(p)
			if err != nil {
				continue
			}
			found++
			fmt.Fprintf(&b, "%s  %8d bytes  last changed %s\n", p, fi.Size(), fi.ModTime().UTC().Format("2006-01-02 15:04"))
			findings = append(findings, fmt.Sprintf("%s is %d bytes, last changed %s", p, fi.Size(), fi.ModTime().UTC().Format("2006-01-02 15:04")))
		}
	}
	arts = append(arts, Artifact{Name: "history-files.txt", Content: []byte(b.String())})
	if found == 0 {
		findings = append(findings, "no history file was found under any home directory that could be read")
	}
	if r.EUID() != 0 {
		findings = append(findings, "this ran without root so other users' home directories were not looked at")
	}
	return Result{Status: Review, Findings: findings, Artifacts: arts}
}
