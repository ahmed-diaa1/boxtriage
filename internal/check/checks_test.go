package check

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestEveryCheckIsDocumented is the contract this package promises: a check
// without a command, or without a statement of what its output does not
// prove, does not belong here.
func TestEveryCheckIsDocumented(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range All() {
		if c.ID == "" || c.Title == "" || c.Command == "" || c.Proves == "" || c.DoesNotProve == "" {
			t.Errorf("check %q is missing documentation: %+v", c.ID, c)
		}
		if seen[c.ID] {
			t.Errorf("check id %q is used twice", c.ID)
		}
		seen[c.ID] = true
		if c.Run == nil {
			t.Errorf("check %q has no Run function", c.ID)
		}
	}
	if len(All()) != 16 {
		t.Errorf("expected 16 checks, got %d", len(All()))
	}
}

// TestEveryCheckProducesEvidence runs every check against a host that answers
// nothing. Each check has to come back with either raw files or a reason it
// could not run. A check that returns neither is a check that hides its work.
func TestEveryCheckProducesEvidence(t *testing.T) {
	f := newFake()
	for _, c := range All() {
		res := c.Run(context.Background(), f)
		switch res.Status {
		case OK, Attention, Review, Skipped, Error:
		default:
			t.Errorf("%s returned status %q, which is not one of the five", c.ID, res.Status)
		}
		if len(res.Artifacts) == 0 && strings.TrimSpace(res.Reason) == "" {
			t.Errorf("%s returned no raw files and no reason", c.ID)
		}
		names := map[string]bool{}
		for _, a := range res.Artifacts {
			if a.Name == "" {
				t.Errorf("%s wrote an artifact with no name", c.ID)
			}
			if names[a.Name] {
				t.Errorf("%s wrote %s twice", c.ID, a.Name)
			}
			names[a.Name] = true
			if len(a.Content) == 0 {
				t.Errorf("%s wrote an empty artifact %s", c.ID, a.Name)
			}
		}
	}
}

func TestChecks(t *testing.T) {
	cases := []struct {
		name     string
		checkID  string
		setup    func(f *fake)
		want     Status
		contains string
	}{
		{
			name:    "identity from a real passwd file",
			checkID: "identity",
			setup: func(f *fake) {
				f.files["/etc/passwd"] = fixture(t, "identity/passwd.txt")
			},
			want:     Review,
			contains: "accounts have uid 0",
		},
		{
			name:    "identity with a second uid 0 account",
			checkID: "identity",
			setup: func(f *fake) {
				f.files["/etc/passwd"] = fixture(t, "synthetic/passwd-two-uid0.txt")
			},
			want:     Attention,
			contains: "backdoor",
		},
		{
			name:    "sudoers unreadable without root",
			checkID: "sudoers",
			setup:   func(f *fake) {},
			want:    Skipped,
		},
		{
			name:    "sudoers with a NOPASSWD rule",
			checkID: "sudoers",
			setup: func(f *fake) {
				f.files["/etc/sudoers"] = fixture(t, "synthetic/sudoers-nopasswd.txt")
			},
			want:     Attention,
			contains: "NOPASSWD",
		},
		{
			name:    "package check on a real dpkg -V",
			checkID: "packages",
			setup: func(f *fake) {
				f.stats["/usr/bin/dpkg"] = fakeInfo{name: "dpkg"}
				f.exec["dpkg -V"] = ExecResult{Stdout: string(fixture(t, "packages/dpkg-V.txt"))}
			},
			want:     Review,
			contains: "files that are gone from disk",
		},
		{
			name:    "package check with a changed file",
			checkID: "packages",
			setup: func(f *fake) {
				f.stats["/usr/bin/dpkg"] = fakeInfo{name: "dpkg"}
				f.exec["dpkg -V"] = ExecResult{Stdout: string(fixture(t, "synthetic/dpkg-modified.txt"))}
			},
			want:     Attention,
			contains: "/usr/bin/sudo",
		},
		{
			name:    "package check with no package manager",
			checkID: "packages",
			setup:   func(f *fake) {},
			want:    Skipped,
		},
		{
			name:    "modules when lsmod is missing",
			checkID: "modules",
			setup: func(f *fake) {
				f.exec["lsmod"] = ExecResult{Stderr: "lsmod: command not found", Exit: 127}
				f.files["/proc/modules"] = fixture(t, "synthetic/proc-modules.txt")
			},
			want:     Review,
			contains: "2 kernel modules are loaded",
		},
		{
			name:    "modules with nothing readable",
			checkID: "modules",
			setup:   func(f *fake) {},
			want:    Skipped,
		},
		{
			name:    "sockets from a real ss",
			checkID: "sockets",
			setup: func(f *fake) {
				f.exec["ss -tulpn"] = ExecResult{Stdout: string(fixture(t, "sockets/ss-tulpn.txt"))}
			},
			want:     Review,
			contains: "listening sockets",
		},
		{
			name:    "sockets with no ss",
			checkID: "sockets",
			setup:   func(f *fake) {},
			want:    Skipped,
		},
		{
			name:    "firewall with no tool available",
			checkID: "firewall",
			setup: func(f *fake) {
				f.exec["nft list ruleset"] = ExecResult{Err: os.ErrNotExist}
				f.exec["iptables -S"] = ExecResult{Err: os.ErrNotExist}
				f.exec["ufw status"] = ExecResult{Err: os.ErrNotExist}
			},
			want: Skipped,
		},
		{
			name:    "firewall answering from ufw",
			checkID: "firewall",
			setup: func(f *fake) {
				f.exec["ufw status"] = ExecResult{Stdout: string(fixture(t, "synthetic/ufw-status.txt"))}
			},
			want:     Review,
			contains: "ufw answered",
		},
		{
			name:    "units when systemd is not running",
			checkID: "units",
			setup: func(f *fake) {
				out := string(fixture(t, "units/systemctl-running.txt"))
				f.exec["systemctl list-units --type=service --state=running --no-pager --no-legend"] = ExecResult{Stdout: out, Exit: 1}
			},
			want: Skipped,
		},
		{
			name:    "units from a running systemd",
			checkID: "units",
			setup: func(f *fake) {
				f.exec["systemctl list-units --type=service --state=running --no-pager --no-legend"] = ExecResult{Stdout: string(fixture(t, "synthetic/systemctl-running.txt"))}
				f.exec["systemctl list-unit-files --state=enabled --no-pager --no-legend"] = ExecResult{Stdout: string(fixture(t, "synthetic/systemctl-enabled.txt"))}
			},
			want:     Review,
			contains: "3 services are running",
		},
		{
			name:    "logins with btmp unreadable",
			checkID: "logins",
			setup: func(f *fake) {
				f.exec["last -n 20"] = ExecResult{Stdout: string(fixture(t, "logins/last.txt"))}
				f.exec["lastb -n 20"] = ExecResult{Stderr: "lastb: cannot open /var/log/btmp: Permission denied"}
				f.exec["who"] = ExecResult{}
			},
			want:     Review,
			contains: "btmp is root only",
		},
		{
			name:    "cron from a real host with no crontab",
			checkID: "cron",
			setup: func(f *fake) {
				f.exec["crontab -l"] = ExecResult{Stderr: "crontab: command not found", Exit: 127}
			},
			want: Review,
		},
		{
			name:    "cron with a job running from /tmp",
			checkID: "cron",
			setup: func(f *fake) {
				f.exec["crontab -l"] = ExecResult{Stdout: string(fixture(t, "synthetic/crontab.txt"))}
			},
			want:     Attention,
			contains: "/tmp/.hidden/update.sh",
		},
		{
			name:    "ssh with no readable config",
			checkID: "ssh",
			setup:   func(f *fake) {},
			want:    Skipped,
		},
		{
			name:    "ssh with root login allowed",
			checkID: "ssh",
			setup: func(f *fake) {
				f.files["/etc/ssh/sshd_config"] = fixture(t, "synthetic/sshd_config.txt")
				f.files["/etc/passwd"] = fixture(t, "identity/passwd.txt")
			},
			want:     Attention,
			contains: "allows root to log in",
		},
		{
			name:    "deleted executable still open",
			checkID: "deletedopen",
			setup: func(f *fake) {
				f.fds = []ProcFD{{PID: 42, FD: "3", Target: "/tmp/.hidden/payload (deleted)", Mode: 0o755}}
			},
			want:     Attention,
			contains: "deleted executable",
		},
		{
			name:    "deleted data file still open",
			checkID: "deletedopen",
			setup: func(f *fake) {
				f.fds = []ProcFD{{PID: 42, FD: "3", Target: "/var/log/app.log (deleted)", Mode: 0o644}}
			},
			want: Review,
		},
		{
			name:    "loader environment with LD_PRELOAD",
			checkID: "envleak",
			setup: func(f *fake) {
				f.fds = []ProcFD{{PID: 7, FD: "0", Target: "/dev/null", Mode: 0o666}}
				f.env[7] = []byte("PATH=/usr/bin\x00LD_PRELOAD=/tmp/.hidden/lib.so\x00")
			},
			want:     Attention,
			contains: "LD_PRELOAD=/tmp/.hidden/lib.so",
		},
		{
			name:    "loader environment that is clean",
			checkID: "envleak",
			setup: func(f *fake) {
				f.fds = []ProcFD{{PID: 7, FD: "0", Target: "/dev/null", Mode: 0o666}}
				f.env[7] = []byte("PATH=/usr/bin\x00HOME=/root\x00")
			},
			want: OK,
		},
		{
			name:    "recent executables from a real find",
			checkID: "recentbins",
			setup: func(f *fake) {
				for _, d := range []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/tmp", "/dev/shm"} {
					f.stats[d] = fakeInfo{name: d, mode: os.ModeDir | 0o755}
				}
				f.exec["find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /tmp /dev/shm -xdev -type f -mtime -7 -printf %M %TY-%Tm-%Td %TH:%TM %p"] =
					ExecResult{Stdout: string(fixture(t, "recentbins/find-recent.txt"))}
			},
			want: Review,
		},
		{
			name:    "recent executable in /tmp",
			checkID: "recentbins",
			setup: func(f *fake) {
				f.stats["/tmp"] = fakeInfo{name: "/tmp", mode: os.ModeDir | 0o755}
				f.exec["find /tmp -xdev -type f -mtime -7 -printf %M %TY-%Tm-%Td %TH:%TM %p"] =
					ExecResult{Stdout: string(fixture(t, "synthetic/find-recent-tmp-exec.txt"))}
			},
			want:     Attention,
			contains: "/tmp/.hidden/update.sh",
		},
		{
			name:    "setuid files from a real host are all known",
			checkID: "suid",
			setup: func(f *fake) {
				for _, d := range []string{"/usr", "/bin", "/sbin", "/opt", "/lib"} {
					f.stats[d] = fakeInfo{name: d, mode: os.ModeDir | 0o755}
				}
				f.exec["find /usr /bin /sbin /opt /lib -xdev -perm -4000 -type f -print"] =
					ExecResult{Stdout: string(fixture(t, "suid/find-4000.txt"))}
				f.exec["find /usr /bin /sbin /opt /lib -xdev -perm -2000 -type f -print"] =
					ExecResult{Stdout: string(fixture(t, "suid/find-2000.txt"))}
			},
			want: OK,
		},
		{
			name:    "setuid file outside the known list",
			checkID: "suid",
			setup: func(f *fake) {
				f.stats["/usr"] = fakeInfo{name: "/usr", mode: os.ModeDir | 0o755}
				f.exec["find /usr -xdev -perm -4000 -type f -print"] =
					ExecResult{Stdout: string(fixture(t, "synthetic/find-4000-unexpected.txt"))}
			},
			want:     Attention,
			contains: "/tmp/.hidden/helper",
		},
		{
			name:    "unowned files from a real find that only printed permission errors",
			checkID: "unowned",
			setup: func(f *fake) {
				for _, d := range []string{"/etc", "/usr", "/var", "/tmp"} {
					f.stats[d] = fakeInfo{name: d, mode: os.ModeDir | 0o755}
				}
				f.exec["find /etc /usr /var /tmp -xdev ( -nouser -o -nogroup ) -print"] =
					ExecResult{Stderr: string(fixture(t, "unowned/find-unowned.txt"))}
			},
			want: OK,
		},
		{
			name:    "history files that exist",
			checkID: "history",
			setup: func(f *fake) {
				f.files["/etc/passwd"] = fixture(t, "identity/passwd.txt")
				f.stats["/home/sandbox/.bash_history"] = fakeInfo{
					name: "bash_history", size: 4096, mode: 0o600,
					mod: time.Date(2026, 12, 16, 22, 10, 0, 0, time.UTC),
				}
			},
			want:     Review,
			contains: "4096 bytes",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			tc.setup(f)
			c, ok := ByID(tc.checkID)
			if !ok {
				t.Fatalf("no check %q", tc.checkID)
			}
			res := c.Run(context.Background(), f)
			if res.Status != tc.want {
				t.Fatalf("%s: status %q, want %q (reason %q, findings %v)", tc.checkID, res.Status, tc.want, res.Reason, res.Findings)
			}
			if tc.contains != "" {
				all := strings.Join(append([]string{res.Reason}, res.Findings...), "\n")
				if !strings.Contains(all, tc.contains) {
					t.Fatalf("%s: findings do not mention %q:\n%s", tc.checkID, tc.contains, all)
				}
			}
		})
	}
}
