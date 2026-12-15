package fusefs

import (
	"fmt"
	"strings"

	"github.com/hanwen/go-fuse/v2/fuse"
)

// Process is a program keeping a mounted vault busy.
type Process struct {
	PID    int
	Name   string
	Reason string // "working directory" or "open file: <path>"
}

func (p Process) String() string { return fmt.Sprintf("%s (pid %d, %s)", p.Name, p.PID, p.Reason) }

// BusyError means the vault could not be locked because files or folders in
// it are still in use. ForceUnmount can lock it anyway.
type BusyError struct {
	Mountpoint string
	Procs      []Process // best effort; may be empty
	Err        error
}

func (e *BusyError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s is in use", e.Mountpoint)
	if len(e.Procs) > 0 {
		b.WriteString(" by:")
		for _, p := range e.Procs {
			b.WriteString("\n  " + p.String())
		}
	}
	return b.String()
}

func (e *BusyError) Unwrap() error { return e.Err }

// Unmount locks the vault cleanly. If something still uses the mount it
// returns a *BusyError listing the processes involved, and stays mounted.
func Unmount(srv *fuse.Server, mountpoint string) error {
	err := srv.Unmount()
	if err == nil {
		return nil
	}
	return &BusyError{Mountpoint: mountpoint, Procs: busyProcesses(mountpoint), Err: err}
}

// ForceUnmount detaches the mount immediately even if it is busy. Callers
// must then wipe the keys and stop serving the filesystem (e.g. exit), which
// makes any still-open files fail with I/O errors instead of exposing data.
func ForceUnmount(mountpoint string) error {
	return forceUnmount(mountpoint)
}
