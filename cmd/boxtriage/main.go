// Command boxtriage collects the state of a Linux host into a bundle that a
// second person can verify.
//
// Someone hands you a box and says something is wrong with it. The first ten
// minutes decide whether you have evidence or a story. This command runs one
// fixed list of read-only checks, writes every raw output into a bundle with a
// sha256 for each file, and prints a report. A second command re-hashes the
// bundle, so a reviewer can tell whether what they were handed is what was
// collected.
//
// Nothing here writes to the host it inspects. The only file it creates is the
// bundle you asked for, and the manifest says so.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ahmed-diaa1/boxtriage/internal/bundle"
	"github.com/ahmed-diaa1/boxtriage/internal/check"
	"github.com/ahmed-diaa1/boxtriage/internal/report"
)

const version = "0.1.0"

const usage = `boxtriage ` + version + `

Read-only evidence collection for a Linux host.

  boxtriage collect [-o bundle.tar.gz] [-lang en|ar]
  boxtriage verify  bundle.tar.gz [-lang en|ar]
  boxtriage report  bundle.tar.gz [-lang en|ar]
  boxtriage checks
  boxtriage version

collect  runs every check, writes the raw output into a bundle with a sha256
         for each file, and prints the report
verify   re-hashes a bundle and says whether it is the one that was collected
report   prints the report from a bundle without running anything
checks   prints every check, the command it runs, what it proves and what it
         does not prove

Exit codes: 0 success, 1 a bundle is not intact or the command failed,
2 the command line did not make sense.
`

// Exit codes are part of the interface: a nightly verify that returns 0 is how
// a bundle stops being checked by hand.
const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}

	switch args[0] {
	case "collect":
		if err := collect(args[1:], out, errw); err != nil {
			if err == errUsage {
				return exitUsage
			}
			fmt.Fprintf(errw, "boxtriage: %v\n", err)
			return exitFailed
		}
		return exitOK
	case "verify":
		if err := verify(args[1:], out, errw); err != nil {
			if err == errUsage {
				return exitUsage
			}
			fmt.Fprintf(errw, "boxtriage: %v\n", err)
			return exitFailed
		}
		return exitOK
	case "report":
		if err := reportBundle(args[1:], out, errw); err != nil {
			if err == errUsage {
				return exitUsage
			}
			fmt.Fprintf(errw, "boxtriage: %v\n", err)
			return exitFailed
		}
		return exitOK
	case "checks":
		printChecks(out)
		return exitOK
	case "version", "-version", "--version":
		fmt.Fprintln(out, "boxtriage "+version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return exitOK
	default:
		fmt.Fprintf(errw, "boxtriage: unknown command %q\n\n", args[0])
		fmt.Fprint(errw, usage)
		return exitUsage
	}
}

// errUsage marks a command line that did not make sense, so the caller can
// return its own exit code instead of the generic failure one.
var errUsage = fmt.Errorf("usage")

// collect runs every check and writes the bundle.
func collect(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	fs.SetOutput(errw)
	dest := fs.String("o", "", "where to write the bundle")
	lang := fs.String("lang", "en", "report language: en or ar")
	if err := fs.Parse(reorder(args, map[string]bool{"-o": true, "--o": true, "-lang": true, "--lang": true})); err != nil {
		return errUsage
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("collect takes no arguments, and %q was given", fs.Arg(0))
	}

	host := check.NewHost()
	target := *dest
	if target == "" {
		target = defaultBundleName(host.Hostname(), time.Now().UTC())
	}

	m := &bundle.Manifest{
		Tool:    "boxtriage",
		Version: version,
		Started: time.Now().UTC(),
		Host:    hostFacts(host),
	}
	files := map[string][]byte{}

	for _, c := range check.All() {
		res := c.Run(context.Background(), host)
		entry := bundle.CheckEntry{
			ID:           c.ID,
			Title:        c.Title,
			Command:      c.Command,
			Proves:       c.Proves,
			DoesNotProve: c.DoesNotProve,
			Status:       string(res.Status),
			Reason:       res.Reason,
			Findings:     res.Findings,
		}
		for _, a := range res.Artifacts {
			p := "raw/" + c.ID + "/" + a.Name
			files[p] = a.Content
			entry.Files = append(entry.Files, p)
		}
		m.Checks = append(m.Checks, entry)
	}
	m.Finished = time.Now().UTC()

	if err := bundle.Write(target, m, files); err != nil {
		return err
	}
	fmt.Fprint(out, report.Render(m, *lang))
	return nil
}

// verify re-hashes a bundle and reports whether it is the one that was
// collected. A bundle that is not intact exits non-zero, so it drops into a
// script.
func verify(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(errw)
	lang := fs.String("lang", "en", "report language: en or ar")
	if err := fs.Parse(reorder(args, map[string]bool{"-lang": true, "--lang": true})); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("verify needs exactly one bundle")
	}

	v, err := bundle.Verify(fs.Arg(0))
	if err != nil {
		return err
	}
	fmt.Fprint(out, report.RenderVerify(v, *lang))
	if !v.OK {
		return fmt.Errorf("the bundle is not intact")
	}
	return nil
}

// reportBundle prints the report from a bundle without running anything on
// this host.
func reportBundle(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(errw)
	lang := fs.String("lang", "en", "report language: en or ar")
	if err := fs.Parse(reorder(args, map[string]bool{"-lang": true, "--lang": true})); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("report needs exactly one bundle")
	}

	m, _, err := bundle.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	fmt.Fprint(out, report.Render(m, *lang))
	return nil
}

// printChecks is the same text as CHECKS.md, so the file and the command
// cannot drift apart without someone noticing.
func printChecks(w io.Writer) {
	for _, c := range check.All() {
		fmt.Fprintf(w, "%s\n", c.ID)
		fmt.Fprintf(w, "  %-15s %s\n", "what it is", c.Title)
		fmt.Fprintf(w, "  %-15s %s\n", "runs", c.Command)
		fmt.Fprintf(w, "  %-15s %s\n", "proves", c.Proves)
		fmt.Fprintf(w, "  %-15s %s\n", "does not prove", c.DoesNotProve)
		fmt.Fprintf(w, "  %-15s %s\n", "needs root", rootNote(c.RequiresRoot))
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "%d checks\n", len(check.All()))
}

func rootNote(required bool) string {
	if required {
		return "yes, most of it is unreadable without root"
	}
	return "no"
}

// reorder moves flags to the front so they may follow the bundle argument,
// which is how the README writes them: report case.tar.gz -lang ar.
func reorder(args []string, withValue map[string]bool) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if withValue[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		rest = append(rest, a)
	}
	return append(flags, rest...)
}

// hostFacts is what the report says about where the bundle came from. None of
// it is trusted later: it is the collector's word, written down.
func hostFacts(h *check.Host) bundle.Host {
	return bundle.Host{
		Hostname: h.Hostname(),
		Kernel:   h.KernelRelease(),
		Distro:   distro(),
		User:     currentUser(),
		EUID:     h.EUID(),
	}
}

// distro reads the pretty name the distribution writes for itself.
func distro() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "unknown"
	}
	return parseOSRelease(string(data))
}

func parseOSRelease(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "PRETTY_NAME=") {
			continue
		}
		return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"'`)
	}
	return "unknown"
}

func currentUser() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	if u := os.Getenv("LOGNAME"); u != "" {
		return u
	}
	return "unknown"
}

// defaultBundleName keeps the hostname and the collection time in the file
// name, because a folder of case.tar.gz files is a folder nobody can read.
func defaultBundleName(hostname string, when time.Time) string {
	if hostname == "" {
		hostname = "unknown"
	}
	return fmt.Sprintf("boxtriage-%s-%s.tar.gz", hostname, when.Format("20060102T150405Z"))
}
