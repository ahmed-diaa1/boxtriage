# What this tool gets wrong

boxtriage is a read-only collector, not a detector. It runs the same commands a
careful person would run by hand and writes down what came back. Everything
below is a way the answer can be wrong while the tool behaves correctly.

## The host can lie to it

Every check reads the kernel's view of the machine: `/proc`, `ss`, `systemctl`,
`dpkg`. A kernel module that hides a process, a socket or a file hides it from
this tool too, and the check will say `ok`. A report that finds nothing means
nothing was found in the places listed in `CHECKS.md`, no more than that.

## Running it changes the machine slightly

It does not write to disk beyond the bundle, but reading changes access times
(`atime`) on the files it reads, and `/proc` lookups are visible to anything
watching. On a host where that matters, collect from a copy or accept the
change and say so in the case notes.

## Root changes the answer, not just the coverage

Without root, `sudoers`, other users' `/proc` entries, `/var/log/btmp`,
`/var/log/auth.log` and the firewall ruleset are unreadable. The tool says so
per check rather than skipping quietly, but the report of a non-root run is a
report about what one user could see. Read the `skipped` and `unreadable`
lines before reading the verdicts.

## Timestamps are not evidence on their own

`find -mtime`, `stat` and `last` all trust the system clock and the file system.
An attacker with root can set any timestamp they like. Treat a recent timestamp
as a reason to look, never as proof of when something happened.

## The heuristic lists are opinion, and they are written down

Three checks compare against a list: setuid files against the set a stock
install ships, recently changed executables under `/tmp` and `/dev/shm`, and
`dpkg -V` output. A file outside a list is a file to look at, not a finding.
The lists are in `internal/check/checks_process.go` where you can read them and
disagree.

## The bundle proves integrity, not truth

`verify` proves that the bundle is the bundle that was collected. It cannot
prove the collector was honest, that the host was clean, or that the person who
ran it had permission to. Those are process questions, not file hashes.

## What it does not do

No network traffic, no exploitation, no memory capture, no disk imaging, no
container or cloud metadata collection, and no remediation. If the box needs a
memory image, take it before running anything, including this.
