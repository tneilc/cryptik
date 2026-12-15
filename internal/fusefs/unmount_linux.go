package fusefs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// forceUnmount does a lazy unmount (MNT_DETACH) through the setuid
// fusermount helper, since unprivileged users cannot call umount2 directly.
func forceUnmount(mountpoint string) error {
	var lastErr error
	for _, bin := range []string{"fusermount3", "fusermount"} {
		path, err := exec.LookPath(bin)
		if err != nil {
			lastErr = err
			continue
		}
		out, err := exec.Command(path, "-u", "-z", mountpoint).CombinedOutput()
		if err == nil {
			return nil
		}
		lastErr = fmt.Errorf("%s -u -z: %v: %s", bin, err, strings.TrimSpace(string(out)))
	}
	return lastErr
}

// busyProcesses scans /proc for processes whose working directory or open
// files are inside mountpoint. Only the user's own processes are visible,
// which is what matters for a private mount.
func busyProcesses(mountpoint string) []Process {
	mp := filepath.Clean(mountpoint)
	inside := func(p string) bool { return p == mp || strings.HasPrefix(p, mp+"/") }
	self := os.Getpid()

	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var procs []Process
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid == self {
			continue
		}
		base := filepath.Join("/proc", d.Name())
		reason := ""
		if cwd, err := os.Readlink(filepath.Join(base, "cwd")); err == nil && inside(cwd) {
			reason = "working directory"
		} else if fds, err := os.ReadDir(filepath.Join(base, "fd")); err == nil {
			for _, fd := range fds {
				if t, err := os.Readlink(filepath.Join(base, "fd", fd.Name())); err == nil && inside(t) {
					reason = "open: " + strings.TrimPrefix(t, mp+"/")
					break
				}
			}
		}
		if reason == "" {
			continue
		}
		name := d.Name()
		if comm, err := os.ReadFile(filepath.Join(base, "comm")); err == nil {
			name = strings.TrimSpace(string(comm))
		}
		procs = append(procs, Process{PID: pid, Name: name, Reason: reason})
	}
	return procs
}
