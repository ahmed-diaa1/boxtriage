package check

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// CommandTimeout is how long one command may take before it is killed. A
// collector that hangs on a wedged host is worse than one that says the
// command timed out.
const CommandTimeout = 60 * time.Second

// Host is the real runner. Every method here is read-only: it runs a command,
// reads a file, reads a link, or reads /proc. There is no write path.
type Host struct {
	Timeout time.Duration
}

func NewHost() *Host { return &Host{Timeout: CommandTimeout} }

func (h *Host) Run(ctx context.Context, name string, args ...string) ExecResult {
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = CommandTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Stdin = nil
	err := cmd.Run()

	res := ExecResult{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		var exitErr *exec.ExitError
		switch {
		case errors.As(err, &exitErr):
			res.Exit = exitErr.ExitCode()
		case errors.Is(err, exec.ErrNotFound):
			res.Err = err
		case cctx.Err() == context.DeadlineExceeded:
			res.Err = err
			res.Stderr += "\n[boxtriage] command killed after " + timeout.String()
		default:
			res.Err = err
		}
	}
	return res
}

func (h *Host) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

func (h *Host) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }

func (h *Host) Stat(path string) (os.FileInfo, error) { return os.Stat(path) }

func (h *Host) EUID() int { return os.Geteuid() }

func (h *Host) Hostname() string {
	name, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return name
}

func (h *Host) Now() time.Time { return time.Now().UTC() }

// ProcFDs walks /proc/<pid>/fd for every process it is allowed to look at and
// reports what each descriptor points at. Descriptors it cannot read are
// reported with Err set, so a check can say how much of the process table it
// actually saw instead of implying it saw all of it.
func (h *Host) ProcFDs() []ProcFD {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []ProcFD
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		fdDir := "/proc/" + e.Name() + "/fd"
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			out = append(out, ProcFD{PID: pid, Err: err})
			continue
		}
		for _, fd := range fds {
			full := fdDir + "/" + fd.Name()
			target, err := os.Readlink(full)
			if err != nil {
				out = append(out, ProcFD{PID: pid, FD: fd.Name(), Err: err})
				continue
			}
			var mode os.FileMode
			if fi, err := os.Stat(full); err == nil {
				mode = fi.Mode()
			}
			out = append(out, ProcFD{PID: pid, FD: fd.Name(), Target: target, Mode: mode})
		}
	}
	return out
}

// ProcEnv reads the environment a process was started with.
func (h *Host) ProcEnv(pid int) ([]byte, error) {
	return os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
}

// KernelRelease is a convenience for host facts.
func (h *Host) KernelRelease() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}
