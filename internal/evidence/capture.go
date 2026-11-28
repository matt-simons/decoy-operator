package evidence

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// Limits bound a capture, so a container full of data can't fill the
// collector's disk or the bucket.
type Limits struct {
	// MaxBytes is the most file content captured in total (uncompressed).
	MaxBytes int64
	// MaxFileBytes is the most captured from one file.
	MaxFileBytes int64
}

// Manifest describes an archive. It is the archive's manifest.json.
type Manifest struct {
	Capture    string              `json:"capture"`
	Pod        decoyv1.CapturedPod `json:"pod"`
	Node       string              `json:"node"`
	Source     string              `json:"source"`
	Incident   string              `json:"incident,omitempty"`
	Rule       string              `json:"rule,omitempty"`
	Started    time.Time           `json:"started"`
	Finished   time.Time           `json:"finished"`
	Collector  string              `json:"collector"`
	Containers []ContainerManifest `json:"containers"`
	Files      int                 `json:"files"`
	Truncated  bool                `json:"truncated"`
	Warnings   []string            `json:"warnings,omitempty"`
}

// ContainerManifest is what was captured from one container.
type ContainerManifest struct {
	Name        string    `json:"name"`
	ContainerID string    `json:"containerID"`
	Image       string    `json:"image,omitempty"`
	ImageID     string    `json:"imageID,omitempty"`
	PIDs        []int     `json:"pids"`
	Processes   []Process `json:"processes"`
	// UpperDir is the overlay layer captured as rootfs/, as a node path.
	UpperDir string `json:"upperDir,omitempty"`
	// Deleted lists image files the container deleted (overlay whiteouts).
	Deleted []string `json:"deleted,omitempty"`
	Entries []Entry  `json:"entries"`
}

// Entry is one captured file, directory or link.
type Entry struct {
	Path    string    `json:"path"`
	Type    string    `json:"type"`
	Mode    string    `json:"mode"`
	UID     int       `json:"uid"`
	GID     int       `json:"gid"`
	Size    int64     `json:"size,omitempty"`
	ModTime time.Time `json:"modTime"`
	Link    string    `json:"link,omitempty"`
	// SHA256 of the captured content (of the captured part, if truncated).
	SHA256    string `json:"sha256,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Note      string `json:"note,omitempty"`
}

// capture writes one archive.
type capture struct {
	ctx       context.Context
	host      Host
	lim       Limits
	tw        *tar.Writer
	remaining int64
	m         *Manifest
}

// Capture writes a gzipped tar of the pod's evidence to w:
//
//	manifest.json                    what was captured, with hashes
//	<container>/rootfs/...           files the container added or changed
//	<container>/volumes/<path>/...   its emptyDir volumes
//	<container>/exe/<pid>            executables deleted from disk or run from memory
//	net/{tcp,tcp6,udp,udp6,unix}     the pod's sockets
//
// A container that can't be found is reported in the manifest and skipped;
// Capture fails only if nothing at all could be captured.
func (h Host) Capture(ctx context.Context, name string, spec decoyv1.EvidenceCaptureSpec, lim Limits, version string, w io.Writer) (*Manifest, error) {
	gz := gzip.NewWriter(w)
	c := &capture{ctx: ctx, host: h, lim: lim, tw: tar.NewWriter(gz), remaining: lim.MaxBytes,
		m: &Manifest{Capture: name, Pod: spec.Pod, Node: spec.NodeName, Source: spec.Source,
			Incident: spec.Incident, Rule: spec.Rule, Started: time.Now().UTC(), Collector: version}}

	netPID, found := 0, 0
	for _, ct := range spec.Containers {
		cm, err := c.container(ct, spec.Pod.UID)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			c.warn("container %s: %v", ct.Name, err)
		}
		if cm != nil {
			c.m.Containers = append(c.m.Containers, *cm)
			if len(cm.PIDs) > 0 {
				found++
				if netPID == 0 {
					netPID = cm.PIDs[0]
				}
			}
		}
	}
	if found == 0 {
		return nil, fmt.Errorf("nothing captured: %s", strings.Join(c.m.Warnings, "; "))
	}
	for _, f := range []string{"tcp", "tcp6", "udp", "udp6", "unix"} {
		if b, err := os.ReadFile(h.proc(strconv.Itoa(netPID), "net", f)); err == nil {
			if err := c.writeBytes("net/"+f, b); err != nil {
				return nil, err
			}
		}
	}

	c.m.Finished = time.Now().UTC()
	mb, _ := json.MarshalIndent(c.m, "", "  ")
	if err := c.writeBytes("manifest.json", mb); err != nil {
		return nil, err
	}
	if err := c.tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return c.m, nil
}

func (c *capture) warn(format string, args ...any) {
	c.m.Warnings = append(c.m.Warnings, fmt.Sprintf(format, args...))
}

func (c *capture) container(ct decoyv1.CapturedContainer, podUID string) (*ContainerManifest, error) {
	cm := &ContainerManifest{Name: ct.Name, ContainerID: ct.ContainerID, Image: ct.Image, ImageID: ct.ImageID}
	id, err := ContainerID(ct.ContainerID)
	if err != nil {
		return cm, err
	}
	pids, err := c.host.PIDs(id, podUID)
	if err != nil {
		return cm, err
	}
	cm.PIDs = pids

	// Processes first: they change fastest.
	for _, pid := range pids {
		p, err := c.host.Process(pid)
		if err != nil {
			continue // exited
		}
		if p.Suspicious() {
			name := fmt.Sprintf("%s/exe/%d", ct.Name, pid)
			if f, err := os.Open(c.host.proc(strconv.Itoa(pid), "exe")); err == nil {
				e, err := c.copyFile(name, f, time.Now())
				_ = f.Close()
				if err != nil {
					return cm, err
				}
				cm.Entries = append(cm.Entries, e)
				p.ExeCopied = name
			} else {
				c.warn("copy executable of pid %d: %v", pid, err)
			}
		}
		cm.Processes = append(cm.Processes, p)
	}

	// Files the container added, changed or deleted, from the node's side.
	if upper, err := c.host.UpperDir(pids[0]); err != nil {
		c.warn("container %s root filesystem: %v", ct.Name, err)
	} else {
		cm.UpperDir = upper
		if err := c.tree(cm, c.host.proc("1", "root"), upper, ct.Name+"/rootfs"); err != nil {
			return cm, err
		}
	}

	// emptyDir volumes, through the container's own view of its mounts.
	for _, mp := range ct.WritableVolumes {
		rel := strings.TrimPrefix(path.Clean("/"+mp), "/")
		if rel == "" {
			continue
		}
		if err := c.tree(cm, c.host.proc(strconv.Itoa(pids[0]), "root"), rel, ct.Name+"/volumes/"+rel); err != nil {
			return cm, err
		}
	}
	return cm, nil
}

// tree archives dir, resolved beneath base. Every path is opened through
// os.Root, so a symlink in the container (which an attacker controls) can
// never lead outside the tree being captured: links are recorded, not
// followed.
func (c *capture) tree(cm *ContainerManifest, base, dir, prefix string) error {
	baseRoot, err := os.OpenRoot(base)
	if err != nil {
		c.warn("%s: %v", prefix, err)
		return nil
	}
	defer baseRoot.Close()
	root, err := baseRoot.OpenRoot(strings.TrimPrefix(dir, "/"))
	if err != nil {
		c.warn("%s: %v", prefix, err)
		return nil
	}
	defer root.Close()

	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if cerr := c.ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			c.warn("%s/%s: %v", prefix, p, err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil // vanished
		}
		name := prefix + "/" + p
		mode := info.Mode()
		switch {
		case mode.IsRegular():
			f, err := root.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
			if err != nil {
				c.warn("%s: %v", name, err)
				return nil
			}
			e, err := c.copyFile(name, f, info.ModTime())
			_ = f.Close()
			if err != nil {
				return err
			}
			cm.Entries = append(cm.Entries, e)
		case mode&fs.ModeCharDevice != 0 && isWhiteout(info):
			cm.Deleted = append(cm.Deleted, "/"+p)
		default:
			e := entryOf(name, info)
			hdr, err := tar.FileInfoHeader(info, "")
			if mode&fs.ModeSymlink != 0 {
				e.Link, _ = root.Readlink(p)
				hdr, err = tar.FileInfoHeader(info, e.Link)
			}
			if err != nil || !(mode.IsDir() || mode&fs.ModeSymlink != 0) {
				// Sockets, FIFOs, devices: listed, not archived.
				e.Note = "not archived"
				cm.Entries = append(cm.Entries, e)
				return nil
			}
			hdr.Name = name
			if mode.IsDir() {
				hdr.Name += "/"
			}
			if err := c.tw.WriteHeader(hdr); err != nil {
				return err
			}
			cm.Entries = append(cm.Entries, e)
			c.m.Files++
		}
		return nil
	})
}

// isWhiteout reports overlay's marker for a deleted file: a character
// device 0/0.
func isWhiteout(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Rdev == 0
}

func entryOf(name string, info fs.FileInfo) Entry {
	e := Entry{Path: name, Mode: info.Mode().String(), ModTime: info.ModTime().UTC(), Type: "file"}
	switch m := info.Mode(); {
	case m.IsDir():
		e.Type = "dir"
	case m&fs.ModeSymlink != 0:
		e.Type = "symlink"
	case m&fs.ModeNamedPipe != 0:
		e.Type = "fifo"
	case m&fs.ModeSocket != 0:
		e.Type = "socket"
	case m&fs.ModeDevice != 0:
		e.Type = "device"
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		e.UID, e.GID = int(st.Uid), int(st.Gid)
	}
	return e
}

// copyFile archives an open file, within the limits. The file is checked
// after opening: the path may have been swapped for a FIFO or device since
// it was listed.
func (c *capture) copyFile(name string, f *os.File, mtime time.Time) (Entry, error) {
	info, err := f.Stat()
	if err != nil {
		return Entry{Path: name, Note: err.Error()}, nil
	}
	e := entryOf(name, info)
	e.ModTime = mtime.UTC()
	if !info.Mode().IsRegular() {
		e.Note = "changed type while capturing; not archived"
		return e, nil
	}
	n := min(info.Size(), c.lim.MaxFileBytes, max(c.remaining, 0))
	e.Size = info.Size()
	if n < info.Size() {
		e.Truncated, c.m.Truncated = true, true
	}
	hdr, _ := tar.FileInfoHeader(info, "")
	hdr.Name, hdr.Size, hdr.ModTime = name, n, mtime
	if err := c.tw.WriteHeader(hdr); err != nil {
		return e, err
	}
	h := sha256.New()
	copied, err := io.CopyN(c.tw, io.TeeReader(f, h), n)
	if err != nil && !errors.Is(err, io.EOF) {
		// A read error after the header: pad, so the archive stays valid.
		e.Note = "read error: " + err.Error()
	}
	if copied < n {
		if _, err := c.tw.Write(make([]byte, n-copied)); err != nil {
			return e, err
		}
		e.Truncated, c.m.Truncated = true, true
		if e.Note == "" {
			e.Note = "file shrank while capturing; padded with zeros"
		}
	}
	c.remaining -= n
	e.SHA256 = hex.EncodeToString(h.Sum(nil))
	c.m.Files++
	return e, nil
}

func (c *capture) writeBytes(name string, b []byte) error {
	hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), ModTime: time.Now(), Typeflag: tar.TypeReg}
	if err := c.tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := c.tw.Write(b)
	return err
}
