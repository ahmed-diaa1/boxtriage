# boxtriage

Someone hands you a Linux box and says something is wrong with it. The first
ten minutes decide whether you have evidence or a story. Run commands in the
wrong order and you change the thing you were trying to look at. Run them by
hand and the second person to look has no way to know what you actually saw.

boxtriage runs one fixed list of read-only checks, writes every raw output into
a bundle with a sha256 for each file, and prints a report. A second command
re-hashes the bundle, so a reviewer can tell whether what they were handed is
what was collected.

It never writes to the host it inspects. No package installs, no cleanup, no
"just restarting the service to see". The only thing it creates is the bundle
file you asked for, and the manifest says so.

```
$ boxtriage collect -o case-2026-12-17.tar.gz
$ boxtriage verify case-2026-12-17.tar.gz
```

Standard library only, one static binary, no agent to install.

## The run below is real

This is the output of `boxtriage collect` on the Ubuntu 22.04 machine it was
built on, as a normal user, with nothing trimmed. Every number in it is what
that machine answered.

```
boxtriage 0.1.0
host      modal  Ubuntu 22.04.5 LTS  kernel 7.3.4
user      sandbox  euid 1000
collected 2026-12-17 09:17:52 UTC in 13.886s

16 checks  2 attention  7 review  2 ok  5 skipped

attention
  packages     package integrity
                 reason: 3 installed files changed since they were installed
                 dpkg reported 3 files that no longer match the package database
                 dpkg reported 46884 files that are gone from disk
                 this ran without root so files it could not read are not in the list at all. The real number may be higher
                 ????????? c /etc/sudoers
                 ????????? c /etc/sudoers.d/README
                 ????????? c /etc/default/cacerts
  recentbins   recently changed executables
                 reason: 7 executables in a world writable directory changed this week
                 1926 files changed in the last seven days under /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /tmp /dev/shm
                 executable files under /tmp or /dev/shm are the ones to look at first:
                 -rwxr-xr-x 2026-12-16 15:57 /tmp/lab/check.sh
                 -rwxr-xr-x 2026-12-16 10:41 /tmp/lab/sig.sh
                 -rwxr-xr-x 2026-12-16 10:39 /tmp/lab/mybin/mytool
                 -rwxr-xr-x 2026-12-16 10:39 /tmp/lab/scripts/count.sh
                 -rwxr-xr-x 2026-12-17 11:17 /tmp/boxtriage/boxtriage
                 -rwxr-xr-x 2026-12-16 10:39 /tmp/labprobe/bin/mytool
                 -rwxr-xr-x 2026-12-16 10:39 /tmp/labprobe/scripts/count.sh

review
  identity     identity and uid 0 accounts
                 1 accounts have uid 0: root
                 1 non-root accounts have a login shell: sandbox (/bin/bash)
  sockets      listening sockets
                 1 listening sockets
                 1 of them listen on every address rather than one
  logins       logins
                 0 login records in the last 20 lines of wtmp
                 0 sessions logged in now
                 failed logins were not readable. /var/log/btmp is root only, which is the normal case, so nothing here says whether anyone guessed passwords
                 /var/log/auth.log was not readable, so there is no authentication detail in this bundle
  cron         scheduled jobs
                 4 scheduled job lines found
                 crontab is not installed on this host
                 0 of 0 per-user crontabs in the spool were readable
                 systemd timers were not listed because systemd is not running here
  ssh          ssh server configuration and authorized keys
                 no sshd_config could be read. Either this host does not run an ssh server or the file is root only
                 0 authorized keys in total
  deletedopen  open handles to deleted files
                 0 open handles point at a deleted file
                 0 of those point at a deleted file that was executable
                 61 descriptors could not be read, which is what happens for other users' processes when you are not root
  history      shell history files
                 no history file was found under any home directory that could be read
                 this ran without root so other users' home directories were not looked at

ok
  envleak      loader environment of running processes
  suid         setuid and setgid files

skipped
  sudoers      sudo rules
                 reason: no sudoers file could be read without root
  modules      loaded kernel modules
                 reason: neither lsmod nor /proc/modules could be read
  firewall     firewall ruleset
                 reason: no firewall tool answered. nft, iptables and ufw all need root or are not installed on this host
  units        running services and enabled units
                 reason: systemd is not the init system on this host, so there are no units to list
  unowned      files with no owner
                 reason: find could not read 14 directories without root and found nothing in the ones it could read

files     31 raw files under raw/<check id>/
```

The two `attention` rows are the honest answer for that machine, not a demo.
`dpkg -V` found three files whose checksum no longer matches the package
database, and seven executables under `/tmp` changed in the last week because
that is where the work happened. Both are in the bundle, so a reader can
disagree with the tool.

Five checks came back `skipped`, and each one says why. That is the part most
collectors leave out: on this host `systemd` is not running, `nft`, `iptables`
and `ufw` are not installed, and `sudoers`, `/proc/modules` and the directories
`find` needed are not readable without root. A report that quietly dropped
those five would look better and be wrong.

## Verifying the bundle

```
bundle    /tmp/case.tar.gz
tool      boxtriage 0.1.0
host      modal
collected 2026-12-17 09:17:52 UTC to 2026-12-17 09:18:06 UTC
manifest  sha256 e3f48d01946fc4765e39ba26d6583f1cd8b93e90a36da00c0fffc4cf6d527eb6  matches the hash recorded beside it
files     31 listed  31 verified  0 missing  0 added  0 changed

result    intact: every file matches the hash recorded when it was collected
```

The manifest carries a sha256 for every raw file, and the bundle also holds a
hash of the manifest itself. Edit one byte of one file, delete a file, add a
file, or rewrite the manifest to hide a file, and `verify` says which. All four
of those cases are covered by tests, so the claim is not just a promise in a
README.

```
$ boxtriage verify case.tar.gz; echo $?
```

exits non-zero when the bundle is not intact, so it drops into a script.

## What is in the bundle

```
raw/cron/cron-etc-cron.d-e2scrub_all.txt
raw/cron/cron-etc-cron.d-sysstat.txt
raw/cron/crontab-l.txt
raw/cron/timers.txt
raw/deletedopen/deleted-open.txt
raw/envleak/loader-env.txt
raw/firewall/iptables.txt
raw/firewall/nft.txt
raw/firewall/ufw.txt
raw/history/history-files.txt
raw/identity/id.txt
raw/identity/passwd.txt
raw/identity/uname.txt
raw/identity/uptime.txt
raw/logins/auth.log.txt
raw/logins/last.txt
raw/logins/lastb.txt
raw/logins/who.txt
raw/modules/lsmod.txt
raw/modules/proc-modules.txt
raw/packages/dpkg-V.txt
raw/recentbins/recent.txt
raw/sockets/ss-tulpn.txt
raw/ssh/sshd-etc-ssh-sshd_config.txt
raw/sudoers/sudoers-etc-sudoers.d-README.txt
raw/sudoers/sudoers-etc-sudoers.txt
raw/suid/find2000.txt
raw/suid/find4000.txt
raw/units/enabled.txt
raw/units/running.txt
raw/unowned/unowned.txt
manifest.json
manifest.sha256
```

Every raw file starts with the command line that produced it and its exit
code, so nothing in the bundle is an unattributed claim:

```
$ tar xzOf case-2026-12-17.tar.gz raw/sockets/ss-tulpn.txt | head -3
# command: ss -tulpn
# exit: 0
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
```

The manifest repeats that per check: the command, what its output proves, and
what it does not prove.

## Arabic report

```
$ boxtriage report case-2026-12-17.tar.gz -lang ar
```

renders the headings, the status words and the labels in Egyptian Arabic. The
evidence lines stay in the language the tool that produced them wrote in,
because translating captured output would be inventing it. A test enforces that
no Arabic label line opens on a Latin word, since that is what renders
backwards on a right to left page.

## The checks

There are 16 of them. `boxtriage checks` prints the list with the command each
one runs:

```
$ boxtriage checks
```

identity
  what it is      identity and uid 0 accounts
  runs            uname -a; id; uptime; read /etc/passwd
  proves          who you are running as, what the kernel and uptime are, and which accounts have uid 0
  does not prove  that a uid 0 account is legitimate, or that a name that looks normal belongs to a normal user
  needs root      no

sudoers
  what it is      sudo rules
  runs            read /etc/sudoers and /etc/sudoers.d/*
  proves          which accounts may run what through sudo, and which of those rules need no password
  does not prove  who has used sudo, or what they ran. That is in the auth log, not here
  needs root      yes, most of it is unreadable without root

packages
  what it is      package integrity
  runs            dpkg -V, or rpm -Va
  proves          which installed files no longer match the checksum or size the package manager recorded
  does not prove  that a changed file is malicious, or that an unchanged one is clean. A deleted documentation file is not an intrusion
  needs root      no

modules
  what it is      loaded kernel modules
  runs            lsmod, or read /proc/modules
  proves          which kernel modules are loaded right now
  does not prove  which module loaded them, or whether a module is hiding something. Read the list, do not trust it
  needs root      no

sockets
  what it is      listening sockets
  runs            ss -tulpn, falling back to ss -tuln
  proves          which ports are open on this host, on which address, and which process owns the socket when you have permission to see it
  does not prove  whether a service on a port should be there. That is a question for the owner of the box
  needs root      no

firewall
  what it is      firewall ruleset
  runs            nft list ruleset; iptables -S; ufw status
  proves          the packet filter rules in force, when you are allowed to read them
  does not prove  that the rules are correct, or that traffic is reaching the host
  needs root      yes, most of it is unreadable without root

units
  what it is      running services and enabled units
  runs            systemctl list-units --type=service --state=running; systemctl list-unit-files --state=enabled
  proves          which services are running and which are set to start at boot
  does not prove  what a service actually does, or whether its unit file was edited. Compare it against the package
  needs root      no

logins
  what it is      logins
  runs            last -n 20; lastb -n 20; who; read /var/log/auth.log
  proves          who logged in and when, and who is logged in now
  does not prove  failed attempts when /var/log/btmp is not readable, which is the normal case without root
  needs root      no

cron
  what it is      scheduled jobs
  runs            crontab -l; read /etc/crontab and /etc/cron.d/*; systemctl list-timers
  proves          which jobs run on a schedule and what they run
  does not prove  that a scheduled job has run, or what it did. That is in the journal
  needs root      no

ssh
  what it is      ssh server configuration and authorized keys
  runs            read /etc/ssh/sshd_config, /etc/ssh/sshd_config.d/*, and every authorized_keys file under a home directory
  proves          whether root may log in, whether passwords are accepted, and which keys are allowed to log in to which account
  does not prove  that a key belongs to the person the comment says. A comment is text the key owner typed
  needs root      no

deletedopen
  what it is      open handles to deleted files
  runs            readlink /proc/<pid>/fd/*
  proves          which running processes still hold a file open after the file was deleted
  does not prove  why it was deleted. An upgrade leaves these behind constantly
  needs root      no

envleak
  what it is      loader environment of running processes
  runs            read /proc/<pid>/environ
  proves          which running processes were started with LD_PRELOAD or LD_AUDIT set, which loads code into them
  does not prove  what that code does, or anything about processes owned by other users when you are not root
  needs root      yes, most of it is unreadable without root

recentbins
  what it is      recently changed executables
  runs            find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /tmp /dev/shm -xdev -type f -mtime -7
  proves          which files in executable directories changed in the last seven days
  does not prove  that a change is bad. Package upgrades change these files every week
  needs root      no

suid
  what it is      setuid and setgid files
  runs            find /usr /bin /sbin /opt /lib -xdev -perm -4000 -type f; the same with -perm -2000
  proves          which files run with the permissions of their owner rather than the caller
  does not prove  that a setuid file outside the usual list is wrong. Some software installs its own
  needs root      no

unowned
  what it is      files with no owner
  runs            find /etc /usr /var /tmp -xdev ( -nouser -o -nogroup )
  proves          files whose owning user or group no longer exists, which is what a deleted account leaves behind
  does not prove  the reverse case, a file owned by an account that was created by an intruder. That account is in /etc/passwd and looks normal
  needs root      no

history
  what it is      shell history files
  runs            stat every .bash_history, .zsh_history, .python_history and .mysql_history under a home directory
  proves          which history files exist, how big they are and when they last changed
  does not prove  what is in them when they are not readable, and nothing at all if the shell was told not to write one
  needs root      no

16 checks

## Building

```
go build -o boxtriage ./cmd/boxtriage
go test ./...
```

Nothing outside the standard library. Go 1.22 or newer.

## CI

The workflow is in `ci/ci.yml`: gofmt, `go vet`, `go test`, a build, then a
real `collect` and `verify` on the runner. It sits outside
`.github/workflows/` because the token that published this repository cannot
create workflow files, and GitHub rejects the whole push when one is included.
`ci/README.md` has the one command that moves it in.

## Tests

```
$ go test ./...
ok  	github.com/ahmed-diaa1/boxtriage/cmd/boxtriage
ok  	github.com/ahmed-diaa1/boxtriage/internal/bundle
ok  	github.com/ahmed-diaa1/boxtriage/internal/check
ok  	github.com/ahmed-diaa1/boxtriage/internal/report
```

The command line has its own tests: `checks` has to describe all sixteen
checks and end with the count, so `boxtriage checks` and `CHECKS.md` cannot
drift apart; `verify` has to accept a bundle that was just written and return
non-zero for one that is not there; and a command line that makes no sense
returns the usage exit code instead of a stack of output.

The fixtures under `testdata/` are captured output from a real machine, plus
the empty and broken cases: a `systemctl` that has no systemd behind it, a
`lastb` that cannot read `/var/log/btmp`, a `find` that only printed permission
errors, an `ss` that is not installed. A few fixtures are marked synthetic in
their first line: those exercise a parsing path this machine could not produce,
such as a working `ufw` or a `sshd_config` that allows root. They are labelled
so nobody mistakes them for captured output.

## Where it stops

boxtriage reads what the operating system tells it. A kernel rootkit can lie to
every one of these checks, and a report that says `ok` is a report that found
nothing in the places this tool looks. `THREAT-MODEL.md` lists what the tool
itself gets wrong, and `SECURITY.md` says what it does and does not touch.

## License

MIT
