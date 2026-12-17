package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testManifest() *Manifest {
	return &Manifest{
		Tool:     "boxtriage",
		Version:  "0.1.0",
		Started:  time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		Finished: time.Date(2026, 12, 17, 9, 0, 2, 0, time.UTC),
		Host:     Host{Hostname: "testhost", Kernel: "6.1.0", Distro: "Ubuntu 22.04", User: "sandbox", EUID: 1000},
		Checks: []CheckEntry{
			{ID: "identity", Title: "identity", Status: "review", Command: "id", Proves: "who you are", DoesNotProve: "who else was here"},
			{ID: "sockets", Title: "sockets", Status: "ok", Command: "ss -tulpn", Proves: "open ports", DoesNotProve: "whether they should be open"},
		},
	}
}

func testFiles() map[string][]byte {
	return map[string][]byte{
		"raw/identity/id.txt":      []byte("# command: id\n# exit: 0\nuid=1000(sandbox) gid=1000(sandbox)\n"),
		"raw/sockets/ss-tulpn.txt": []byte("# command: ss -tulpn\n# exit: 0\ntcp LISTEN 0 4096 *:8080 *:*\n"),
	}
}

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "b.tar.gz")
	files := testFiles()
	if err := Write(path, testManifest(), files); err != nil {
		t.Fatalf("write: %v", err)
	}

	m, got, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if m.FormatVersion != FormatVersion {
		t.Errorf("format version %d, want %d", m.FormatVersion, FormatVersion)
	}
	if len(m.Files) != len(files) {
		t.Errorf("manifest lists %d files, want %d", len(m.Files), len(files))
	}
	for p, want := range files {
		if !bytes.Equal(got[p], want) {
			t.Errorf("%s came back different", p)
		}
	}
	if m.Host.Hostname != "testhost" || len(m.Checks) != 2 {
		t.Errorf("manifest lost host or checks: %+v", m)
	}
}

func TestVerifyIntact(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "b.tar.gz")
	if err := Write(path, testManifest(), testFiles()); err != nil {
		t.Fatalf("write: %v", err)
	}
	v, err := Verify(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !v.OK {
		t.Fatalf("fresh bundle did not verify: %+v", v)
	}
	if !v.ManifestOK {
		t.Errorf("manifest hash did not match")
	}
	if v.FilesVerified != 2 {
		t.Errorf("verified %d files, want 2", v.FilesVerified)
	}
}

// rawBundle writes a tar.gz straight from a map, so a test can build a bundle
// whose contents do not match its manifest.
func rawBundle(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

// entriesFrom builds the map a real bundle holds, then lets a test change one
// thing before it is written again.
func entriesFrom(t *testing.T, path string) map[string][]byte {
	t.Helper()
	if err := Write(path, testManifest(), testFiles()); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, files, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return files
}

func TestVerifyDetectsChangedFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.tar.gz")
	files := entriesFrom(t, good)
	files["raw/identity/id.txt"] = []byte("# command: id\nuid=0(root)\n")

	bad := filepath.Join(dir, "bad.tar.gz")
	rawBundle(t, bad, files)

	v, err := Verify(bad)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if v.OK {
		t.Fatal("a changed file verified as intact")
	}
	if len(v.Changed) != 1 || v.Changed[0].Path != "raw/identity/id.txt" {
		t.Fatalf("changed list is %+v", v.Changed)
	}
}

func TestVerifyDetectsMissingFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.tar.gz")
	files := entriesFrom(t, good)
	delete(files, "raw/sockets/ss-tulpn.txt")

	bad := filepath.Join(dir, "bad.tar.gz")
	rawBundle(t, bad, files)

	v, err := Verify(bad)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if v.OK {
		t.Fatal("a bundle with a deleted file verified as intact")
	}
	if len(v.Missing) != 1 {
		t.Fatalf("missing list is %+v", v.Missing)
	}
}

func TestVerifyDetectsAddedFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.tar.gz")
	files := entriesFrom(t, good)
	files["raw/identity/extra.txt"] = []byte("planted\n")

	bad := filepath.Join(dir, "bad.tar.gz")
	rawBundle(t, bad, files)

	v, err := Verify(bad)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if v.OK {
		t.Fatal("a bundle with an added file verified as intact")
	}
	if len(v.Extra) != 1 {
		t.Fatalf("extra list is %+v", v.Extra)
	}
}

func TestVerifyDetectsEditedManifest(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.tar.gz")
	files := entriesFrom(t, good)

	// Rewrite the manifest and leave the recorded hash of the manifest alone.
	files[ManifestName] = []byte(`{"format_version":1,"tool":"boxtriage","version":"0.1.0","host":{"hostname":"testhost"}}`)

	bad := filepath.Join(dir, "bad.tar.gz")
	rawBundle(t, bad, files)

	v, err := Verify(bad)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if v.ManifestOK {
		t.Fatal("an edited manifest matched the hash recorded beside it")
	}
	if v.OK {
		t.Fatal("a bundle with an edited manifest verified as intact")
	}
}

func TestVerifyRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "not-a-bundle.tar.gz")
	if err := os.WriteFile(path, []byte("this is not a bundle\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(path); err == nil {
		t.Fatal("verify accepted a file that is not a bundle")
	}
}

func TestVerifyRejectsBundleWithNoManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "no-manifest.tar.gz")
	rawBundle(t, path, map[string][]byte{"raw/identity/id.txt": []byte("uid=1000\n")})
	if _, err := Verify(path); err == nil {
		t.Fatal("verify accepted a bundle with no manifest")
	}
}

func TestManifestCountByStatus(t *testing.T) {
	counts := testManifest().CountByStatus()
	if counts["review"] != 1 || counts["ok"] != 1 {
		t.Fatalf("counts are %+v", counts)
	}
}

func TestSumIsSHA256(t *testing.T) {
	want := sha256.Sum256([]byte("boxtriage"))
	if got := sum([]byte("boxtriage")); got != hex.EncodeToString(want[:]) {
		t.Fatalf("sum returned %s", got)
	}
}
