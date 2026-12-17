// Package bundle writes and reads the evidence bundle: a tar.gz holding the
// raw output of every check, a manifest with a sha256 for each of those files,
// and a hash of the manifest itself. The manifest is what makes the bundle
// checkable by someone who was not there when it was collected.
package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// FormatVersion changes when the manifest layout changes in a way an older
// verifier would misread.
const FormatVersion = 1

// ManifestName and ManifestHashName are the two files every bundle carries.
const (
	ManifestName     = "manifest.json"
	ManifestHashName = "manifest.sha256"
)

// FileEntry is one raw file in the bundle.
type FileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Check  string `json:"check"`
}

// CheckEntry is what one check concluded, with the command it ran and the
// limits of what that output proves.
type CheckEntry struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	Command      string   `json:"command"`
	Proves       string   `json:"proves"`
	DoesNotProve string   `json:"does_not_prove"`
	Status       string   `json:"status"`
	Reason       string   `json:"reason,omitempty"`
	Findings     []string `json:"findings,omitempty"`
	Files        []string `json:"files,omitempty"`
}

// Host is where the bundle came from.
type Host struct {
	Hostname string `json:"hostname"`
	Kernel   string `json:"kernel"`
	Distro   string `json:"distro"`
	User     string `json:"user"`
	EUID     int    `json:"euid"`
}

// Manifest is the index of a bundle.
type Manifest struct {
	FormatVersion int          `json:"format_version"`
	Tool          string       `json:"tool"`
	Version       string       `json:"version"`
	Started       time.Time    `json:"started"`
	Finished      time.Time    `json:"finished"`
	Host          Host         `json:"host"`
	Checks        []CheckEntry `json:"checks"`
	Files         []FileEntry  `json:"files"`
}

// Duration is how long collection took.
func (m *Manifest) Duration() time.Duration { return m.Finished.Sub(m.Started) }

// CountByStatus counts checks per status.
func (m *Manifest) CountByStatus() map[string]int {
	out := map[string]int{}
	for _, c := range m.Checks {
		out[c.Status]++
	}
	return out
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Write builds the bundle at dest from the manifest and the raw files, keyed
// by their path inside the bundle. It writes to a temporary file first so a
// failure never leaves half a bundle behind.
func Write(dest string, m *Manifest, files map[string][]byte) error {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	m.FormatVersion = FormatVersion
	m.Files = m.Files[:0]
	for _, p := range paths {
		checkID := ""
		if parts := strings.SplitN(strings.TrimPrefix(p, "raw/"), "/", 2); len(parts) == 2 {
			checkID = parts[0]
		}
		m.Files = append(m.Files, FileEntry{Path: p, SHA256: sum(files[p]), Size: int64(len(files[p])), Check: checkID})
	}

	manifestBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	manifestBytes = append(manifestBytes, '\n')
	manifestHash := []byte(sum(manifestBytes) + "  " + ManifestName + "\n")

	tmp, err := os.CreateTemp("", "boxtriage-*.tar.gz")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)

	add := func(name string, body []byte) error {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), ModTime: m.Finished, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(body)
		return err
	}

	for _, p := range paths {
		if err := add(p, files[p]); err != nil {
			return err
		}
	}
	if err := add(ManifestName, manifestBytes); err != nil {
		return err
	}
	if err := add(ManifestHashName, manifestHash); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		// Rename across filesystems fails, so fall back to a copy.
		src, err2 := os.Open(tmp.Name())
		if err2 != nil {
			return err
		}
		defer src.Close()
		out, err3 := os.Create(dest)
		if err3 != nil {
			return err3
		}
		defer out.Close()
		_, err4 := io.Copy(out, src)
		return err4
	}
	return nil
}

// Open reads every file in the bundle.
func Open(src string) (*Manifest, map[string][]byte, error) {
	f, err := os.Open(src)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, nil, fmt.Errorf("this is not a gzip file: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("this is not a tar file: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, tr); err != nil {
			return nil, nil, err
		}
		files[hdr.Name] = buf.Bytes()
	}
	raw, ok := files[ManifestName]
	if !ok {
		return nil, nil, fmt.Errorf("the bundle has no %s, so there is nothing to verify against", ManifestName)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, fmt.Errorf("%s is not valid JSON: %w", ManifestName, err)
	}
	return &m, files, nil
}

// Change is one file whose hash does not match the manifest.
type Change struct {
	Path string
	Want string
	Got  string
}

// VerifyReport is the answer to "has anything in this bundle been edited".
type VerifyReport struct {
	Path             string
	ManifestSHA256   string
	ManifestRecorded string
	ManifestOK       bool
	ManifestNote     string
	Tool             string
	Version          string
	Host             string
	Started          time.Time
	Finished         time.Time
	FilesListed      int
	FilesVerified    int
	Missing          []string
	Extra            []string
	Changed          []Change
	OK               bool
}

// Verify re-hashes everything in the bundle and compares it with the manifest.
func Verify(src string) (*VerifyReport, error) {
	m, files, err := Open(src)
	if err != nil {
		return nil, err
	}
	rep := &VerifyReport{
		Path:        src,
		Tool:        m.Tool,
		Version:     m.Version,
		Host:        m.Host.Hostname,
		Started:     m.Started,
		Finished:    m.Finished,
		FilesListed: len(m.Files),
	}

	manifestBytes := files[ManifestName]
	rep.ManifestSHA256 = sum(manifestBytes)
	if recorded, ok := files[ManifestHashName]; ok {
		rep.ManifestRecorded = strings.TrimSpace(strings.Fields(string(recorded))[0])
		rep.ManifestOK = rep.ManifestRecorded == rep.ManifestSHA256
		if !rep.ManifestOK {
			rep.ManifestNote = "the manifest does not match the hash recorded beside it, so the list of files and hashes was edited after collection"
		}
	} else {
		rep.ManifestNote = "the bundle has no " + ManifestHashName + ", so the manifest itself cannot be checked"
	}

	listed := map[string]bool{}
	for _, fe := range m.Files {
		listed[fe.Path] = true
		body, ok := files[fe.Path]
		if !ok {
			rep.Missing = append(rep.Missing, fe.Path)
			continue
		}
		if got := sum(body); got != fe.SHA256 {
			rep.Changed = append(rep.Changed, Change{Path: fe.Path, Want: fe.SHA256, Got: got})
			continue
		}
		rep.FilesVerified++
	}
	var extra []string
	for p := range files {
		if p == ManifestName || p == ManifestHashName || listed[p] {
			continue
		}
		extra = append(extra, p)
	}
	sort.Strings(extra)
	rep.Extra = extra

	rep.OK = rep.ManifestOK && len(rep.Missing) == 0 && len(rep.Changed) == 0 && len(rep.Extra) == 0
	return rep, nil
}
