// Command cryptik unlocks Cryptomator vaults from the terminal, either on
// its own (info, ls, cat, mount) or by driving cryptikd (unlock, lock,
// status) the same way the Nautilus extension does.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/tneilc/cryptik/internal/cryptofs"
	"github.com/tneilc/cryptik/internal/vault"
)

const usage = `cryptik - Cryptomator vaults for Linux

Through the daemon (cryptikd), like the Nautilus extension:
  cryptik unlock <vault>                 unlock and mount (where the config says)
  cryptik lock [-force] <vault|mountpoint>
  cryptik status                         list unlocked and configured vaults
  cryptik create <folder> <name>         new vault in folder/name (server mounts only)
  cryptik passwd <vault>                 change a vault's password

Standalone, no daemon needed:
  cryptik mount [-fuse-debug] <vault> [mountpoint]
                                         mount in the foreground; Ctrl-C locks
  cryptik info  <vault>                  check the password, show vault settings
  cryptik ls    <vault> [path]           list a folder inside the vault
  cryptik cat   <vault> <path>           print a file from the vault
  cryptik config                         show the effective configuration

Passwords are read from the terminal, or one per line from stdin when stdin
is not a terminal.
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
	case "unlock":
		err = cmdUnlock(args)
	case "lock":
		err = cmdLock(args)
	case "status":
		err = cmdStatus(args)
	case "create":
		err = cmdCreate(args)
	case "passwd":
		err = cmdPasswd(args)
	case "config":
		err = cmdConfig(args)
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
	fsys := cryptofs.New(v, true)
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
	fsys := cryptofs.New(v, true)
	e, _, err := fsys.Resolve(args[1])
	if err != nil {
		return err
	}
	f, err := fsys.Open(e, false)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(os.Stdout, io.NewSectionReader(f, 0, f.Size()))
	return err
}
