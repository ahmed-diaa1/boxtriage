# Security

## What this program touches

boxtriage reads. Every check is one of: run a read-only command (`ss`,
`systemctl`, `last`, `find`, `dpkg -V`), read a file (`/etc/passwd`,
`/etc/ssh/sshd_config`, `/proc/modules`), read a symbolic link under `/proc`,
or read a process environment under `/proc`. There is no code path that writes
to the host, installs anything, changes a service, or opens a network
connection.

The only file it creates is the bundle you name on the command line, plus a
temporary file next to it while the bundle is being written.

## Running it as root

Running as root collects more and is the intended way to collect from a host
you administer. It also means the binary runs with full privilege, so build it
yourself from this source rather than trusting a binary from somewhere else:

```
go build -o boxtriage ./cmd/boxtriage
```

## The bundle contains sensitive data

A bundle holds `/etc/passwd`, sshd configuration, authorized keys where they
were readable, process environments, login records and file listings. Treat it
as you would treat the host: it is evidence, and it is private. The tool does
not encrypt it and does not upload it anywhere.

## Reporting a problem

Open an issue at https://github.com/ahmed-diaa1/boxtriage/issues. If the
problem is that the tool writes to a host, or that `verify` accepts a bundle it
should reject, that is the kind of bug worth a fix before anything else.
