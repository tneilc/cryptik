package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/tneilc/cryptik/internal/fusefs"
	"github.com/tneilc/cryptik/internal/manager"
	"github.com/tneilc/cryptik/internal/vault"
)

// cmdMount mounts a vault in the foreground without the daemon, using the
// same manager (and config) as cryptikd.
func cmdMount(args []string) error {
	fl := flag.NewFlagSet("mount", flag.ContinueOnError)
	debug := fl.Bool("fuse-debug", false, "log every FUSE request")
	if err := fl.Parse(args); err != nil {
		return err
	}
	args = fl.Args()
	if err := needArgs(args, 1, 2); err != nil {
		return err
	}
	vaultDir, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	var mountpoint string
	if len(args) == 2 {
		mountpoint = args[1]
	}
	if !vault.IsVault(vaultDir) {
		return fmt.Errorf("%s: %w", vaultDir, vault.ErrNotAVault)
	}

	locked := make(chan struct{})
	m := manager.New(manager.Options{
		Debug: *debug,
		Log:   quietLogger(),
		OnEvent: func(ev manager.Event) {
			if ev.Kind == manager.Locked {
				close(locked)
			}
		},
	})
	pw, err := readPassword(fmt.Sprintf("Password for %s: ", filepath.Base(vaultDir)))
	if err != nil {
		return err
	}
	st, err := m.Unlock(vaultDir, pw, mountpoint)
	clear(pw)
	if err != nil {
		return err
	}
	mode := "read-write"
	if st.ReadOnly {
		mode = "read-only"
	}
	fmt.Fprintf(os.Stderr, "Unlocked %s at %s (%s). Press Ctrl-C to lock.\n", vaultDir, st.MountPoint, mode)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)

	busy := false // a clean lock already failed; the next Ctrl-C forces
	for {
		select {
		case <-locked: // our lock, fusermount3 -u, or Nautilus eject
			fmt.Fprintln(os.Stderr, "Locked.")
			return nil
		case s := <-sig:
			force := busy || s != os.Interrupt // SIGTERM/SIGHUP: logout, shutdown
			err := m.Lock(vaultDir, force)
			var be *fusefs.BusyError
			switch {
			case err == nil || errors.Is(err, manager.ErrNotUnlocked):
				// locked fires next
			case errors.As(err, &be):
				busy = true
				fmt.Fprintf(os.Stderr, "Can't lock: %v\nClose those and press Ctrl-C again, or press Ctrl-C again now to force-lock.\n", err)
			default:
				return err
			}
		}
	}
}
