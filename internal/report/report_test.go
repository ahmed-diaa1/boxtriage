package report

import (
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ahmed-diaa1/boxtriage/internal/bundle"
)

func sampleManifest() *bundle.Manifest {
	return &bundle.Manifest{
		Tool:     "boxtriage",
		Version:  "0.1.0",
		Started:  time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		Finished: time.Date(2026, 12, 17, 9, 0, 2, 0, time.UTC),
		Host:     bundle.Host{Hostname: "testhost", Kernel: "6.1.0", Distro: "Ubuntu 22.04", User: "sandbox", EUID: 1000},
		Checks: []bundle.CheckEntry{
			{ID: "packages", Title: "package integrity", Status: "attention", Reason: "2 installed files changed", Findings: []string{"dpkg reported 2 files that no longer match the package database", "??5?????? c /usr/bin/sudo"}},
			{ID: "identity", Title: "identity and uid 0 accounts", Status: "review", Findings: []string{"1 accounts have uid 0: root"}},
			{ID: "envleak", Title: "loader environment", Status: "ok", Findings: []string{"0 processes carry LD_PRELOAD"}},
			{ID: "units", Title: "running services", Status: "skipped", Reason: "systemd is not the init system on this host"},
		},
		Files: []bundle.FileEntry{{Path: "raw/packages/dpkg-V.txt"}, {Path: "raw/identity/passwd.txt"}},
	}
}

func TestRenderEnglish(t *testing.T) {
	out := Render(sampleManifest(), "en")
	for _, want := range []string{
		"boxtriage 0.1.0",
		"host      testhost  Ubuntu 22.04  kernel 6.1.0",
		"4 checks  1 attention  1 review  1 ok  1 skipped",
		"reason: 2 installed files changed",
		"??5?????? c /usr/bin/sudo",
		"systemd is not the init system on this host",
		"files     2 raw files under raw/<check id>/",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("English report is missing %q\n%s", want, out)
		}
	}
}

func TestRenderArabic(t *testing.T) {
	out := Render(sampleManifest(), "ar")
	for _, want := range []string{
		"تقرير boxtriage",
		"الجهاز: testhost",
		"محتاج نظر",
		"للمراجعة",
		"متخطى",
		"الفحص: packages",
		"عدد الفحوصات: 4",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Arabic report is missing %q\n%s", want, out)
		}
	}
}

// TestArabicLabelLinesStartWithArabic enforces the rule that a line opening on
// a Latin word renders backwards for a right to left reader. Every label line
// has to open on an Arabic word. Evidence lines are indented and are the
// output of a tool, so they stay exactly as captured.
func TestArabicLabelLinesStartWithArabic(t *testing.T) {
	out := Render(sampleManifest(), "ar")
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "  ") {
			continue
		}
		if !strings.Contains(line, ":") {
			continue
		}
		r, _ := utf8.DecodeRuneInString(line)
		if !unicode.Is(unicode.Arabic, r) {
			t.Errorf("label line opens on a non Arabic character: %q", line)
		}
	}
}

// TestArabicProseHasNoSeparators enforces the other half of the rule: the
// Arabic lines carry no commas, full stops or dashes. Colons are allowed.
var latinValue = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._:/<>-]*`)

func TestArabicProseHasNoSeparators(t *testing.T) {
	out := Render(sampleManifest(), "ar")
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "  ") {
			continue
		}
		r, _ := utf8.DecodeRuneInString(line)
		if !unicode.Is(unicode.Arabic, r) {
			continue
		}
		// Values that come from the machine, such as a version number or a
		// path, keep their own punctuation. What is left is the prose.
		prose := latinValue.ReplaceAllString(line, "")
		for _, bad := range []string{",", ".", " - ", ";"} {
			if strings.Contains(prose, bad) {
				t.Errorf("Arabic line carries %q in its prose: %q", bad, line)
			}
		}
	}
}

func TestRenderVerifyIntact(t *testing.T) {
	v := &bundle.VerifyReport{
		Path: "case.tar.gz", Tool: "boxtriage", Version: "0.1.0", Host: "testhost",
		Started:        time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		Finished:       time.Date(2026, 12, 17, 9, 0, 2, 0, time.UTC),
		ManifestSHA256: "abc123", ManifestOK: true,
		FilesListed: 3, FilesVerified: 3, OK: true,
	}
	out := RenderVerify(v, "en")
	for _, want := range []string{"matches the hash recorded beside it", "3 listed  3 verified  0 missing  0 added  0 changed", "result    intact"} {
		if !strings.Contains(out, want) {
			t.Errorf("verify report is missing %q\n%s", want, out)
		}
	}
}

func TestRenderVerifyTampered(t *testing.T) {
	v := &bundle.VerifyReport{
		Path: "case.tar.gz", Tool: "boxtriage", Version: "0.1.0", Host: "testhost",
		ManifestSHA256: "abc123", ManifestOK: true,
		FilesListed: 3, FilesVerified: 2,
		Missing: []string{"raw/packages/dpkg-V.txt"},
		Changed: []bundle.Change{{Path: "raw/identity/id.txt", Want: "aaa", Got: "bbb"}},
	}
	out := RenderVerify(v, "en")
	for _, want := range []string{"missing", "raw/packages/dpkg-V.txt", "changed", "recorded aaa", "found    bbb", "result    NOT intact"} {
		if !strings.Contains(out, want) {
			t.Errorf("verify report is missing %q\n%s", want, out)
		}
	}
	if !strings.Contains(RenderVerify(v, "ar"), "الحزمة مش سليمة") {
		t.Errorf("Arabic verify report does not say the bundle is not intact")
	}
}
