// Command cryptik unlocks Cryptomator vaults from the terminal. It is the
// debugging front end for the same library the daemon will use.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/tneilc/cryptik/internal/cryptofs"
	"github.com/tneilc/cryptik/internal/fusefs"
	"github.com/tneilc/cryptik/internal/vault"
)

const usage = `cryptik - Cryptomator vaults for Linux

Usage:
  cryptik info  <vault>              unlock and show the vault's configuration
  cryptik ls    <vault> [path]       list a folder inside the vault
  cryptik cat   <vault> <path>       print a file from the vault
  cryptik mount [-debug] <vault> [mountpoint]
                                     mount read-only (default ~/Vaults/<name>);
                                     Ctrl-C or eject locks it again

The password is read from the terminal, or from the first line of stdin when
stdin is not a terminal.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "info":
		err = cmdInfo(args)
	case "ls":
		err = cmdLs(args)
	case "cat":
		err = cmdCat(args)
	case "mount":
		err = cmdMount(args)
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		err = fmt.Errorf("unknown command %q (see cryptik help)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cryptik:", err)
		os.Exit(1)
	}
}

func needArgs(args []string, min, max int) error {
	if len(args) < min || len(args) > max {
		return errors.New("wrong number of arguments (see cryptik help)")
	}
	return nil
}

// unlock asks for the password and opens the vault.
func unlock(dir string) (*vault.Vault, error) {
	if !vault.IsVault(dir) {
		return nil, fmt.Errorf("%s: %w", dir, vault.ErrNotAVault)
	}
	pw, err := readPassword(fmt.Sprintf("Password for %s: ", filepath.Base(filepath.Clean(dir))))
	if err != nil {
		return nil, err
	}
	defer clear(pw)
	return vault.Open(dir, pw)
}

func cmdInfo(args []string) error {
	if err := needArgs(args, 1, 1); err != nil {
		return err
	}
	v, err := unlock(args[0])
	if err != nil {
		return err
	}
	defer v.Close()
	fmt.Printf("format:               %d\n", v.Config.Format)
	fmt.Printf("cipher combo:         %s\n", v.Config.CipherCombo)
	fmt.Printf("shortening threshold: %d\n", v.Config.ShorteningThreshold)
	fmt.Printf("vault id (jti):       %s\n", v.Config.Jti)
	fmt.Printf("root data dir:        %s\n", v.DataPath(vault.RootDirID))
	return nil
}

func cmdLs(args []string) error {
	if err := needArgs(args, 1, 2); err != nil {
		return err
	}
	v, err := unlock(args[0])
	if err != nil {
		return err
	}
	defer v.Close()
	fsys := cryptofs.New(v)
	p := "/"
	if len(args) == 2 {
		p = args[1]
	}
	e, dirID, err := fsys.Resolve(p)
	if err != nil {
		return err
	}
	if e.Kind != cryptofs.KindDir {
		return printEntry(fsys, e)
	}
	ents, err := fsys.ReadDir(dirID)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := printEntry(fsys, e); err != nil {
			fmt.Fprintf(os.Stderr, "cryptik: %s: %v\n", e.Name, err)
		}
	}
	return nil
}

func printEntry(fsys *cryptofs.FS, e cryptofs.Entry) error {
	info, err := fsys.Stat(e)
	if err != nil {
		return err
	}
	ts := info.ModTime.Format("2006-01-02 15:04")
	switch info.Kind {
	case cryptofs.KindDir:
		fmt.Printf("d %12s  %s  %s/\n", "-", ts, e.Name)
	case cryptofs.KindSymlink:
		target, _ := fsys.Readlink(e)
		fmt.Printf("l %12s  %s  %s -> %s\n", "-", ts, e.Name, target)
	default:
		fmt.Printf("- %12d  %s  %s\n", info.Size, ts, e.Name)
	}
	return nil
}

func cmdCat(args []string) error {
	if err := needArgs(args, 2, 2); err != nil {
		return err
	}
	v, err := unlock(args[0])
	if err != nil {
		return err
	}
	defer v.Close()
	fsys := cryptofs.New(v)
	e, _, err := fsys.Resolve(args[1])
	if err != nil {
		return err
	}
	f, err := fsys.Open(e)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(os.Stdout, io.NewSectionReader(f, 0, f.Size()))
	return err
}

func cmdMount(args []string) error {
	fl := flag.NewFlagSet("mount", flag.ContinueOnError)
	debug := fl.Bool("debug", false, "log every FUSE request")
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
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		mountpoint = filepath.Join(home, "Vaults", filepath.Base(vaultDir))
	}
	created, err := prepareMountpoint(mountpoint)
	if err != nil {
		return err
	}
	if created {
		defer os.Remove(mountpoint) // only removes it if empty
	}

	v, err := unlock(vaultDir)
	if err != nil {
		return err
	}
	defer v.Close()

	server, err := fusefs.Mount(cryptofs.New(v), mountpoint, fusefs.Options{
		Name:  "cryptik:" + filepath.Base(vaultDir),
		Debug: *debug,
	})
	if err != nil {
		return fmt.Errorf("mount %s: %w", mountpoint, err)
	}
	fmt.Fprintf(os.Stderr, "Unlocked %s at %s (read-only). Press Ctrl-C to lock.\n", vaultDir, mountpoint)

	// Wait returns on any unmount: ours, fusermount3 -u, or Nautilus eject.
	done := make(chan struct{})
	go func() { server.Wait(); close(done) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)

	busy := false // a clean lock already failed; the next signal forces
	for {
		select {
		case <-done:
			fmt.Fprintln(os.Stderr, "Locked.")
			return nil
		case s := <-sig:
			if !busy && s == os.Interrupt {
				err := fusefs.Unmount(server, mountpoint)
				if err == nil {
					continue // done fires next
				}
				busy = true
				fmt.Fprintf(os.Stderr, "Can't lock: %v\nClose those and press Ctrl-C again, or press Ctrl-C again now to force-lock.\n", err)
				continue
			}
			// Second Ctrl-C, or SIGTERM/SIGHUP (logout, shutdown): force.
			// Clean unmount first in case the user closed things meanwhile.
			if fusefs.Unmount(server, mountpoint) == nil {
				continue
			}
			if err := fusefs.ForceUnmount(mountpoint); err != nil {
				return fmt.Errorf("force-lock failed: %w", err)
			}
			// Exit right away rather than return: the FUSE server may still be
			// answering requests, and wiping keys under it would race. Exiting
			// drops the keys with the process and closes the FUSE connection,
			// so files still open in the vault fail with I/O errors.
			if created {
				os.Remove(mountpoint)
			}
			fmt.Fprintln(os.Stderr, "Force-locked.")
			os.Exit(0)
		}
	}
}

// prepareMountpoint makes sure mountpoint is an empty directory, creating it
// (and ~/Vaults) if needed. It reports whether it created the mountpoint.
func prepareMountpoint(p string) (bool, error) {
	st, err := os.Stat(p)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return true, os.MkdirAll(p, 0o700)
	case errors.Is(err, syscall.ENOTCONN):
		return false, fmt.Errorf("%s is a stale mount; run: fusermount3 -u %q", p, p)
	case err != nil:
		return false, err
	case !st.IsDir():
		return false, fmt.Errorf("%s exists and is not a directory", p)
	}
	ents, err := os.ReadDir(p)
	if err != nil {
		return false, err
	}
	if len(ents) > 0 {
		return false, fmt.Errorf("%s is not empty (is the vault already unlocked?)", p)
	}
	return false, nil
}
