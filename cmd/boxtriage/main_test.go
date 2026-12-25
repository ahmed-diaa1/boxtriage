package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmed-diaa1/boxtriage/internal/bundle"
)

func TestParseOSRelease(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"quoted", `NAME="Ubuntu"
PRETTY_NAME="Ubuntu 22.04.5 LTS"
ID=ubuntu
`, "Ubuntu 22.04.5 LTS"},
		{"unquoted", "PRETTY_NAME=Debian GNU/Linux 12 (bookworm)\n", "Debian GNU/Linux 12 (bookworm)"},
		{"missing", "NAME=whatever\n", "unknown"},
		{"empty", "", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseOSRelease(tc.body); got != tc.want {
				t.Errorf("parseOSRelease = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDefaultBundleNameCarriesHostAndTime(t *testing.T) {
	got := defaultBundleName("box1", time.Date(2026, 12, 17, 9, 17, 52, 0, time.UTC))
	if want := "boxtriage-box1-20261217T091752Z.tar.gz"; got != want {
		t.Errorf("defaultBundleName = %q, want %q", got, want)
	}
	if got := defaultBundleName("", time.Unix(0, 0).UTC()); !strings.Contains(got, "unknown") {
		t.Errorf("a host with no name should still produce a usable file name: %q", got)
	}
}

// TestChecksListsEveryCheck keeps `boxtriage checks` and CHECKS.md honest: the
// command has to describe every check, including the ones that need root.
func TestChecksListsEveryCheck(t *testing.T) {
	var out bytes.Buffer
	printChecks(&out)
	text := out.String()

	for _, id := range []string{"identity", "sudoers", "packages", "modules", "sockets",
		"firewall", "units", "logins", "cron", "ssh", "deletedopen", "envleak",
		"recentbins", "suid", "unowned", "history"} {
		if !strings.Contains(text, id+"\n  what it is") {
			t.Errorf("the listing does not describe the %s check", id)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(text), "16 checks") {
		t.Errorf("the listing does not end with the count of checks:\n%s", text)
	}
	if !strings.Contains(text, "needs root      yes, most of it is unreadable without root") {
		t.Error("the listing does not say which checks need root")
	}
}

func TestUnknownCommandIsAUsageError(t *testing.T) {
	var out, errw bytes.Buffer
	if code := run([]string{"frobnicate"}, &out, &errw); code != exitUsage {
		t.Fatalf("exit %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errw.String(), "unknown command") {
		t.Errorf("stderr does not say what went wrong: %s", errw.String())
	}
}

func TestVerifyAcceptsAFreshlyWrittenBundle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "case.tar.gz")
	m := &bundle.Manifest{
		Tool:     "boxtriage",
		Version:  version,
		Started:  time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		Finished: time.Date(2026, 12, 17, 9, 0, 1, 0, time.UTC),
		Host:     bundle.Host{Hostname: "testhost", Distro: "Ubuntu 22.04", Kernel: "6.8.0", User: "sandbox", EUID: 1000},
		Checks: []bundle.CheckEntry{
			{ID: "identity", Title: "identity", Status: "review", Files: []string{"raw/identity/id.txt"}},
		},
	}
	if err := bundle.Write(path, m, map[string][]byte{"raw/identity/id.txt": []byte("uid=1000(sandbox)\n")}); err != nil {
		t.Fatal(err)
	}

	var out, errw bytes.Buffer
	if code := run([]string{"verify", path}, &out, &errw); code != exitOK {
		t.Fatalf("exit %d, want %d\n%s%s", code, exitOK, out.String(), errw.String())
	}
	if !strings.Contains(out.String(), "intact") {
		t.Errorf("the verify output does not say the bundle is intact:\n%s", out.String())
	}

	// report reads the same bundle without running anything.
	out.Reset()
	if code := run([]string{"report", path}, &out, &errw); code != exitOK {
		t.Fatalf("report exit %d, want %d\n%s", code, exitOK, errw.String())
	}
	if !strings.Contains(out.String(), "testhost") {
		t.Errorf("the report does not name the host:\n%s", out.String())
	}
}

func TestVerifyFailsOnABundleThatIsNotThere(t *testing.T) {
	var out, errw bytes.Buffer
	if code := run([]string{"verify", filepath.Join(t.TempDir(), "missing.tar.gz")}, &out, &errw); code != exitFailed {
		t.Fatalf("exit %d, want %d", code, exitFailed)
	}
	if errw.Len() == 0 {
		t.Error("a missing bundle produced no error message")
	}
}

func TestNoArgumentsPrintsUsage(t *testing.T) {
	var out, errw bytes.Buffer
	if code := run(nil, &out, &errw); code != exitUsage {
		t.Fatalf("exit %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errw.String(), "boxtriage collect") {
		t.Errorf("the usage text does not show the commands:\n%s", errw.String())
	}
}

func TestVersionNeedsNothingElse(t *testing.T) {
	var out, errw bytes.Buffer
	if code := run([]string{"version"}, &out, &errw); code != exitOK {
		t.Fatalf("exit %d, want %d", code, exitOK)
	}
	if strings.TrimSpace(out.String()) != "boxtriage "+version {
		t.Errorf("version printed %q", out.String())
	}
	_ = os.Getenv("USER")
}
