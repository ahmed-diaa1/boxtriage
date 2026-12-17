# The checks

Every check states the command it runs, what the output proves, and what it does not prove. That last line is the one that keeps a report honest.

Generated with `boxtriage checks`.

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
```
