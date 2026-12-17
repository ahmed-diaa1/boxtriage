// Package check holds the checks boxtriage runs and the contract each one
// has to keep: a command it runs, what the output proves, and what it does
// not prove. Every check is read-only.
package check

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Status is what a check concluded. The words are deliberately plain: a
// reader should not need a legend to know that "attention" means look here
// first.
type Status string

const (
	OK        Status = "ok"
	Attention Status = "attention"
	Review    Status = "review"
	Skipped   Status = "skipped"
	Error     Status = "error"
)

// ExecResult is one command run, with the streams kept apart so a check can
// tell real output from a warning.
type ExecResult struct {
	Stdout string
	Stderr string
	Exit   int
	Err    error
}

// Failed reports whether the command itself did not run or exited non-zero.
func (r ExecResult) Failed() bool { return r.Err != nil || r.Exit != 0 }

// Output is what a check should read: stdout, plus stderr when the command
// put its answer there.
func (r ExecResult) Output() string {
	out := r.Stdout
	if r.Stderr != "" {
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += r.Stderr
	}
	return out
}

// ProcFD is one open file descriptor found under /proc.
type ProcFD struct {
	PID    int
	FD     string
	Target string
	Mode   os.FileMode
	Err    error
}

// Runner is everything a check is allowed to do to the host. It is an
// interface so the tests can feed a check captured output instead of running
// it, and so the real runner is the only place that touches the machine.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ExecResult
	ReadFile(path string) ([]byte, error)
	Glob(pattern string) ([]string, error)
	Stat(path string) (os.FileInfo, error)
	ProcFDs() []ProcFD
	ProcEnv(pid int) ([]byte, error)
	EUID() int
	Hostname() string
	Now() time.Time
}

// Artifact is one file written into the bundle. Name is relative to the
// check's folder.
type Artifact struct {
	Name    string
	Content []byte
}

// Result is a check's conclusion plus the evidence behind it.
type Result struct {
	Status    Status
	Reason    string
	Findings  []string
	Artifacts []Artifact
}

// Check is one documented check.
type Check struct {
	ID           string
	Title        string
	Command      string
	Proves       string
	DoesNotProve string
	RequiresRoot bool
	Run          func(ctx context.Context, r Runner) Result
}

// All returns the checks in the order they run.
func All() []Check {
	return []Check{
		{ID: "identity", Title: "identity and uid 0 accounts",
			Command:      "uname -a; id; uptime; read /etc/passwd",
			Proves:       "who you are running as, what the kernel and uptime are, and which accounts have uid 0",
			DoesNotProve: "that a uid 0 account is legitimate, or that a name that looks normal belongs to a normal user",
			Run:          checkIdentity},
		{ID: "sudoers", Title: "sudo rules",
			Command:      "read /etc/sudoers and /etc/sudoers.d/*",
			Proves:       "which accounts may run what through sudo, and which of those rules need no password",
			DoesNotProve: "who has used sudo, or what they ran. That is in the auth log, not here",
			RequiresRoot: true,
			Run:          checkSudoers},
		{ID: "packages", Title: "package integrity",
			Command:      "dpkg -V, or rpm -Va",
			Proves:       "which installed files no longer match the checksum or size the package manager recorded",
			DoesNotProve: "that a changed file is malicious, or that an unchanged one is clean. A deleted documentation file is not an intrusion",
			Run:          checkPackages},
		{ID: "modules", Title: "loaded kernel modules",
			Command:      "lsmod, or read /proc/modules",
			Proves:       "which kernel modules are loaded right now",
			DoesNotProve: "which module loaded them, or whether a module is hiding something. Read the list, do not trust it",
			Run:          checkModules},
		{ID: "sockets", Title: "listening sockets",
			Command:      "ss -tulpn, falling back to ss -tuln",
			Proves:       "which ports are open on this host, on which address, and which process owns the socket when you have permission to see it",
			DoesNotProve: "whether a service on a port should be there. That is a question for the owner of the box",
			Run:          checkSockets},
		{ID: "firewall", Title: "firewall ruleset",
			Command:      "nft list ruleset; iptables -S; ufw status",
			Proves:       "the packet filter rules in force, when you are allowed to read them",
			DoesNotProve: "that the rules are correct, or that traffic is reaching the host",
			RequiresRoot: true,
			Run:          checkFirewall},
		{ID: "units", Title: "running services and enabled units",
			Command:      "systemctl list-units --type=service --state=running; systemctl list-unit-files --state=enabled",
			Proves:       "which services are running and which are set to start at boot",
			DoesNotProve: "what a service actually does, or whether its unit file was edited. Compare it against the package",
			Run:          checkUnits},
		{ID: "logins", Title: "logins",
			Command:      "last -n 20; lastb -n 20; who; read /var/log/auth.log",
			Proves:       "who logged in and when, and who is logged in now",
			DoesNotProve: "failed attempts when /var/log/btmp is not readable, which is the normal case without root",
			Run:          checkLogins},
		{ID: "cron", Title: "scheduled jobs",
			Command:      "crontab -l; read /etc/crontab and /etc/cron.d/*; systemctl list-timers",
			Proves:       "which jobs run on a schedule and what they run",
			DoesNotProve: "that a scheduled job has run, or what it did. That is in the journal",
			Run:          checkCron},
		{ID: "ssh", Title: "ssh server configuration and authorized keys",
			Command:      "read /etc/ssh/sshd_config, /etc/ssh/sshd_config.d/*, and every authorized_keys file under a home directory",
			Proves:       "whether root may log in, whether passwords are accepted, and which keys are allowed to log in to which account",
			DoesNotProve: "that a key belongs to the person the comment says. A comment is text the key owner typed",
			Run:          checkSSH},
		{ID: "deletedopen", Title: "open handles to deleted files",
			Command:      "readlink /proc/<pid>/fd/*",
			Proves:       "which running processes still hold a file open after the file was deleted",
			DoesNotProve: "why it was deleted. An upgrade leaves these behind constantly",
			Run:          checkDeletedOpen},
		{ID: "envleak", Title: "loader environment of running processes",
			Command:      "read /proc/<pid>/environ",
			Proves:       "which running processes were started with LD_PRELOAD or LD_AUDIT set, which loads code into them",
			DoesNotProve: "what that code does, or anything about processes owned by other users when you are not root",
			RequiresRoot: true,
			Run:          checkEnv},
		{ID: "recentbins", Title: "recently changed executables",
			Command:      "find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /tmp /dev/shm -xdev -type f -mtime -7",
			Proves:       "which files in executable directories changed in the last seven days",
			DoesNotProve: "that a change is bad. Package upgrades change these files every week",
			Run:          checkRecentBins},
		{ID: "suid", Title: "setuid and setgid files",
			Command:      "find /usr /bin /sbin /opt /lib -xdev -perm -4000 -type f; the same with -perm -2000",
			Proves:       "which files run with the permissions of their owner rather than the caller",
			DoesNotProve: "that a setuid file outside the usual list is wrong. Some software installs its own",
			Run:          checkSUID},
		{ID: "unowned", Title: "files with no owner",
			Command:      "find /etc /usr /var /tmp -xdev ( -nouser -o -nogroup )",
			Proves:       "files whose owning user or group no longer exists, which is what a deleted account leaves behind",
			DoesNotProve: "the reverse case, a file owned by an account that was created by an intruder. That account is in /etc/passwd and looks normal",
			Run:          checkUnowned},
		{ID: "history", Title: "shell history files",
			Command:      "stat every .bash_history, .zsh_history, .python_history and .mysql_history under a home directory",
			Proves:       "which history files exist, how big they are and when they last changed",
			DoesNotProve: "what is in them when they are not readable, and nothing at all if the shell was told not to write one",
			Run:          checkHistory},
	}
}

// ByID finds a check by its id.
func ByID(id string) (Check, bool) {
	for _, c := range All() {
		if c.ID == id {
			return c, true
		}
	}
	return Check{}, false
}

// execArtifact records one command run, with the command line in the file so
// a reader of the bundle never has to guess what produced it.
func execArtifact(file, name string, args []string, res ExecResult) Artifact {
	var b strings.Builder
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	fmt.Fprintf(&b, "# command: %s\n", line)
	if res.Err != nil {
		fmt.Fprintf(&b, "# error: %v\n", res.Err)
	} else {
		fmt.Fprintf(&b, "# exit: %d\n", res.Exit)
	}
	b.WriteString(res.Stdout)
	if res.Stderr != "" {
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteString("\n")
		}
		b.WriteString("[stderr]\n")
		b.WriteString(res.Stderr)
	}
	if !strings.HasSuffix(b.String(), "\n") {
		b.WriteString("\n")
	}
	return Artifact{Name: file, Content: []byte(b.String())}
}

// readArtifact records one file read, or the reason it could not be read.
func readArtifact(file, path string, data []byte, err error) Artifact {
	var b strings.Builder
	fmt.Fprintf(&b, "# file: %s\n", path)
	if err != nil {
		fmt.Fprintf(&b, "# error: %v\n", err)
		return Artifact{Name: file, Content: []byte(b.String())}
	}
	b.WriteString(string(data))
	if !strings.HasSuffix(b.String(), "\n") {
		b.WriteString("\n")
	}
	return Artifact{Name: file, Content: []byte(b.String())}
}

// flatName turns a path into a safe artifact name.
func flatName(prefix, path string) string {
	s := strings.TrimPrefix(path, "/")
	s = strings.ReplaceAll(s, "/", "-")
	s = strings.ReplaceAll(s, " ", "_")
	if prefix != "" {
		s = prefix + "-" + s
	}
	return filepath.Base(s) + ".txt"
}

// skip builds a skipped result that still carries whatever evidence was
// collected before the check gave up.
func skip(reason string, arts ...Artifact) Result {
	return Result{Status: Skipped, Reason: reason, Artifacts: arts}
}

// passwdEntry is one line of /etc/passwd.
type passwdEntry struct {
	Name  string
	UID   string
	GID   string
	Home  string
	Shell string
}

func parsePasswd(data []byte) []passwdEntry {
	var out []passwdEntry
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		out = append(out, passwdEntry{Name: f[0], UID: f[2], GID: f[3], Home: f[5], Shell: f[6]})
	}
	return out
}

func hasLine(text, want string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}
