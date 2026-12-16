// Package mounts finds which mounted filesystem a path is on, from
// /proc/self/mountinfo. cryptik uses it to offer "New Vault" only on
// network storage (rclone and the like), not on local disks.
package mounts

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// NetworkTypes are the filesystem types counted as a server, as they
// appear in /proc/self/mountinfo.
var NetworkTypes = []string{"fuse.rclone", "fuse.sshfs", "nfs", "nfs4", "cifs", "smb3", "davfs"}

// ErrNotNetwork is returned by RequireNetwork for local folders.
var ErrNotNetwork = errors.New("not on a network mount")

// Mount is one line of mountinfo.
type Mount struct {
	Point  string
	FSType string
}

// Parse reads mountinfo lines.
func Parse(r io.Reader) ([]Mount, error) {
	var out []Mount
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		// ID parent maj:min root mountpoint options [optional...] - fstype source superopts
		fields := strings.Fields(sc.Text())
		sep := -1
		for i, f := range fields {
			if f == "-" && i >= 6 {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(fields) {
			continue
		}
		out = append(out, Mount{Point: unescape(fields[4]), FSType: fields[sep+1]})
	}
	return out, sc.Err()
}

// unescape decodes mountinfo's octal escapes (\040 for space, etc.).
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Find returns the mount holding path (absolute, symlinks resolved): the
// one with the longest mountpoint that contains it. Later mounts on the
// same point hide earlier ones, so the last match wins on ties.
func Find(ms []Mount, path string) (Mount, bool) {
	best, found := Mount{}, false
	for _, m := range ms {
		if within(path, m.Point) && (!found || len(m.Point) >= len(best.Point)) {
			best, found = m, true
		}
	}
	return best, found
}

func within(path, dir string) bool {
	if dir == "/" {
		return strings.HasPrefix(path, "/")
	}
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// IsNetwork reports whether fstype is one of NetworkTypes.
func IsNetwork(fstype string) bool {
	for _, t := range NetworkTypes {
		if fstype == t {
			return true
		}
	}
	return false
}

// RequireNetwork returns nil if dir is on a network mount, else an error
// wrapping ErrNotNetwork. Only works on Linux.
func RequireNetwork(dir string) error {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("can't tell what %s is stored on: %w", dir, err)
	}
	defer f.Close()
	ms, err := Parse(f)
	if err != nil {
		return err
	}
	m, ok := Find(ms, real)
	if !ok || !IsNetwork(m.FSType) {
		fs := "unknown"
		if ok {
			fs = m.FSType
		}
		return fmt.Errorf("%s is on a local disk (%s), %w: new vaults can only be created on a server mount (%s)",
			dir, fs, ErrNotNetwork, strings.Join(NetworkTypes, ", "))
	}
	return nil
}
