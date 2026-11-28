// Package evidence collects forensic evidence from a running pod, from the
// node's side: the collector never runs anything inside the compromised
// container and never trusts its binaries, only what the kernel reports
// about it.
package evidence

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Host reads the node through procfs. With hostPID, /proc lists every
// process on the node and /proc/1/root is the node's root filesystem.
type Host struct {
	// Proc is the procfs mount, "/proc" unless testing.
	Proc string
}

func (h Host) proc(parts ...string) string {
	p := h.Proc
	if p == "" {
		p = "/proc"
	}
	return filepath.Join(append([]string{p}, parts...)...)
}

var containerIDRe = regexp.MustCompile(`^[0-9a-f]{32,64}$`)

// ContainerID strips the runtime scheme ("cri-o://", "containerd://") and
// checks the rest is a container ID, so it can't match unrelated cgroups.
func ContainerID(s string) (string, error) {
	if _, id, ok := strings.Cut(s, "://"); ok {
		s = id
	}
	if !containerIDRe.MatchString(s) {
		return "", fmt.Errorf("not a container ID: %q", s)
	}
	return s, nil
}

// errNoProcesses means the container is not running on this node.
var errNoProcesses = errors.New("no processes of the container on this node: it has stopped, or runs elsewhere")

// PIDs returns the processes of a container, found by its ID in their
// cgroup path. The cgroup path must also contain the pod's UID (with
// dashes, or with underscores under the systemd cgroup driver), so a
// container ID can never lead to another pod's processes.
func (h Host) PIDs(containerID, podUID string) ([]int, error) {
	entries, err := os.ReadDir(h.proc())
	if err != nil {
		return nil, err
	}
	uidUnderscore := strings.ReplaceAll(podUID, "-", "_")
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(h.proc(e.Name(), "cgroup"))
		if err != nil {
			continue // exited
		}
		cg := string(b)
		if strings.Contains(cg, containerID) && (strings.Contains(cg, podUID) || strings.Contains(cg, uidUnderscore)) {
			pids = append(pids, pid)
		}
	}
	if len(pids) == 0 {
		return nil, errNoProcesses
	}
	sort.Ints(pids)
	return pids, nil
}

// UpperDir returns the writable layer of the process's root filesystem:
// the overlay upperdir holds exactly the files the container added,
// changed or deleted relative to its image. The path is in the node's
// mount namespace.
func (h Host) UpperDir(pid int) (string, error) {
	b, err := os.ReadFile(h.proc(strconv.Itoa(pid), "mountinfo"))
	if err != nil {
		return "", err
	}
	return upperDirFromMountinfo(b)
}

func upperDirFromMountinfo(b []byte) (string, error) {
	var root []string // the last mount on "/" is the visible one
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024) // lowerdir lists are long
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 5 && f[4] == "/" {
			root = f
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if root == nil {
		return "", errors.New("no root mount in mountinfo")
	}
	sep := -1
	for i, x := range root {
		if x == "-" {
			sep = i
			break
		}
	}
	if sep < 0 || len(root) < sep+4 {
		return "", errors.New("malformed mountinfo line for the root mount")
	}
	if fstype := root[sep+1]; fstype != "overlay" {
		return "", fmt.Errorf("root filesystem is %s, not overlay: only overlay is supported", fstype)
	}
	for _, opt := range strings.Split(root[sep+3], ",") {
		if v, ok := strings.CutPrefix(opt, "upperdir="); ok {
			return unescapeMountinfo(v), nil
		}
	}
	return "", errors.New("root overlay has no upperdir (read-only root filesystem?)")
}

// unescapeMountinfo decodes the octal escapes (\040 for space) the kernel
// uses in mountinfo.
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				out.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

// Process is what the kernel reports about one process of the container.
type Process struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	UID     string `json:"uid"`
	Comm    string `json:"comm"`
	Cmdline string `json:"cmdline"`
	// Exe is the executable. " (deleted)" means it was deleted after it
	// started, and "/memfd:" that it was never on disk: both are typical of
	// malware. Such executables are copied into the archive.
	Exe string `json:"exe"`
	Cwd string `json:"cwd"`
	// ExeCopied is the archive path of the executable's copy, if any.
	ExeCopied string `json:"exeCopied,omitempty"`
}

// Suspicious reports executables that no longer exist on disk.
func (p Process) Suspicious() bool {
	return strings.HasSuffix(p.Exe, " (deleted)") || strings.HasPrefix(p.Exe, "/memfd:")
}

// Process reads one process. It fails only if the process has exited.
func (h Host) Process(pid int) (Process, error) {
	ps := strconv.Itoa(pid)
	p := Process{PID: pid}
	status, err := os.ReadFile(h.proc(ps, "status"))
	if err != nil {
		return p, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, _ := strings.Cut(line, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "PPid":
			p.PPID, _ = strconv.Atoi(v)
		case "Uid":
			p.UID = strings.Fields(v + " ")[0]
		case "Name":
			p.Comm = v
		}
	}
	if b, err := os.ReadFile(h.proc(ps, "cmdline")); err == nil {
		p.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
	}
	p.Exe, _ = os.Readlink(h.proc(ps, "exe"))
	p.Cwd, _ = os.Readlink(h.proc(ps, "cwd"))
	return p, nil
}
