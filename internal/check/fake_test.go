package check

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fake is a Runner that answers from maps. It is how every check in this
// package is tested: the check runs exactly as it would on a host, but the
// host is a captured file instead of the machine running the test.
type fake struct {
	exec  map[string]ExecResult
	files map[string][]byte
	globs map[string][]string
	stats map[string]fakeInfo
	fds   []ProcFD
	env   map[int][]byte
	euid  int
	host  string
	now   time.Time
}

func newFake() *fake {
	return &fake{
		exec:  map[string]ExecResult{},
		files: map[string][]byte{},
		globs: map[string][]string{},
		stats: map[string]fakeInfo{},
		env:   map[int][]byte{},
		euid:  1000,
		host:  "testhost",
		now:   time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
	}
}

func key(name string, args []string) string {
	return strings.TrimSpace(name + " " + strings.Join(args, " "))
}

func (f *fake) Run(_ context.Context, name string, args ...string) ExecResult {
	if r, ok := f.exec[key(name, args)]; ok {
		return r
	}
	return ExecResult{Err: os.ErrNotExist}
}

func (f *fake) ReadFile(path string) ([]byte, error) {
	if b, ok := f.files[path]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (f *fake) Glob(pattern string) ([]string, error) {
	return f.globs[pattern], nil
}

func (f *fake) Stat(path string) (os.FileInfo, error) {
	if fi, ok := f.stats[path]; ok {
		return fi, nil
	}
	return nil, os.ErrNotExist
}

func (f *fake) ProcFDs() []ProcFD { return f.fds }

func (f *fake) ProcEnv(pid int) ([]byte, error) {
	if b, ok := f.env[pid]; ok {
		return b, nil
	}
	return nil, os.ErrPermission
}

func (f *fake) EUID() int        { return f.euid }
func (f *fake) Hostname() string { return f.host }
func (f *fake) Now() time.Time   { return f.now }

type fakeInfo struct {
	name string
	size int64
	mode os.FileMode
	mod  time.Time
}

func (i fakeInfo) Name() string       { return i.name }
func (i fakeInfo) Size() int64        { return i.size }
func (i fakeInfo) Mode() os.FileMode  { return i.mode }
func (i fakeInfo) ModTime() time.Time { return i.mod }
func (i fakeInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fakeInfo) Sys() any           { return nil }

// fixture loads a captured file from testdata and drops the header comment
// the capture script wrote above the real output.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatalf("reading fixture %s: %v", name, err)
	}
	lines := strings.Split(string(data), "\n")
	i := 0
	for i < len(lines) && strings.HasPrefix(lines[i], "# ") {
		i++
	}
	return []byte(strings.Join(lines[i:], "\n"))
}
