//go:build !linux

package fusefs

import (
	"fmt"
	"os/exec"
	"strings"
)

// forceUnmount on macOS (development only).
func forceUnmount(mountpoint string) error {
	out, err := exec.Command("umount", "-f", mountpoint).CombinedOutput()
	if err != nil {
		return fmt.Errorf("umount -f: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func busyProcesses(string) []Process { return nil }
