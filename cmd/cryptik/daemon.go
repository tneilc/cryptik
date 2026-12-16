package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"text/tabwriter"

	"github.com/tneilc/cryptik/internal/config"
	"github.com/tneilc/cryptik/internal/ipc"
	"github.com/tneilc/cryptik/internal/manager"
	"github.com/tneilc/cryptik/internal/vault"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func withClient(f func(c *ipc.Client) error) error {
	c, err := ipc.Connect()
	if err != nil {
		return err
	}
	defer c.Close()
	return f(c)
}

func cmdUnlock(args []string) error {
	if err := needArgs(args, 1, 1); err != nil {
		return err
	}
	dir, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	if !vault.IsVault(dir) {
		return fmt.Errorf("%s: %w", dir, vault.ErrNotAVault)
	}
	return withClient(func(c *ipc.Client) error {
		pw, err := readPassword(fmt.Sprintf("Password for %s: ", filepath.Base(dir)))
		if err != nil {
			return err
		}
		defer clear(pw)
		mp, _, err := c.Unlock(dir, pw)
		if err != nil {
			return err
		}
		fmt.Printf("Unlocked at %s\n", mp)
		return nil
	})
}

func cmdLock(args []string) error {
	fl := flag.NewFlagSet("lock", flag.ContinueOnError)
	force := fl.Bool("force", false, "lock even if files in the vault are open")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if err := needArgs(fl.Args(), 1, 1); err != nil {
		return err
	}
	p, err := filepath.Abs(fl.Arg(0))
	if err != nil {
		return err
	}
	return withClient(func(c *ipc.Client) error {
		err := c.Lock(p, *force)
		var re *ipc.RemoteError
		if errors.As(err, &re) && re.Name == ipc.ErrBusy {
			return fmt.Errorf("%v\nclose those, or run: cryptik lock -force %q", err, p)
		}
		if err == nil {
			fmt.Println("Locked.")
		}
		return err
	})
}

func cmdStatus(args []string) error {
	if err := needArgs(args, 0, 0); err != nil {
		return err
	}
	return withClient(func(c *ipc.Client) error {
		list, err := c.List()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("No vaults unlocked.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tSTATE\tVAULT\tMOUNTED AT")
		for _, v := range list {
			state := "locked"
			if v.Unlocked {
				state = "unlocked"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", v.Name, state, v.Path, v.MountPoint)
		}
		return w.Flush()
	})
}

func cmdConfig(args []string) error {
	if err := needArgs(args, 0, 0); err != nil {
		return err
	}
	path := config.DefaultPath()
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	src := path
	if cfg.Path == "" {
		src = path + " (not found, using defaults)"
	}
	fmt.Printf("file:              %s\n", src)
	fmt.Printf("mount_dir:         %s\n", cfg.MountDir)
	fmt.Printf("open_after_unlock: %v\n", cfg.OpenAfterUnlock)
	fmt.Printf("read_only:         %v\n", cfg.ReadOnly)
	fmt.Printf("clean_thumbnails:  %v\n", cfg.CleanThumbnails)
	fmt.Printf("auto_lock:         on_suspend=%v on_screen_lock=%v idle_minutes=%d force=%v\n",
		cfg.AutoLock.OnSuspend, cfg.AutoLock.OnScreenLock, cfg.AutoLock.IdleMinutes, cfg.AutoLock.Force)
	for _, v := range cfg.Vaults {
		t := cfg.TargetFor(v.Path)
		ro := ""
		if t.ReadOnly {
			ro = ", read-only"
		}
		fmt.Printf("vault:             %s -> %s (%s%s)\n", v.Path, t.MountPoint, t.Name, ro)
	}
	return nil
}

func cmdCreate(args []string) error {
	if err := needArgs(args, 2, 2); err != nil {
		return err
	}
	parent, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	return withClient(func(c *ipc.Client) error {
		pw, err := readNewPassword(fmt.Sprintf("Password for the new vault (at least %d characters): ", manager.MinPasswordLength))
		if err != nil {
			return err
		}
		defer clear(pw)
		dir, err := c.CreateVault(parent, args[1], pw)
		if err != nil {
			return err
		}
		fmt.Printf("Created %s\nKeep the password safe: without it the files can't be recovered.\n", dir)
		return nil
	})
}

func cmdPasswd(args []string) error {
	if err := needArgs(args, 1, 1); err != nil {
		return err
	}
	dir, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	if !vault.IsVault(dir) {
		return fmt.Errorf("%s: %w", dir, vault.ErrNotAVault)
	}
	return withClient(func(c *ipc.Client) error {
		old, err := readPassword(fmt.Sprintf("Current password for %s: ", filepath.Base(dir)))
		if err != nil {
			return err
		}
		defer clear(old)
		pw, err := readNewPassword(fmt.Sprintf("New password (at least %d characters): ", manager.MinPasswordLength))
		if err != nil {
			return err
		}
		defer clear(pw)
		n, err := c.ChangePassword(dir, old, pw)
		if err != nil {
			return err
		}
		fmt.Println("Password changed.")
		if n > 0 {
			fmt.Printf("Note: %d older key backup(s) (masterkey.cryptomator.*.bkup, made by Cryptomator) still open the vault with the old password.\n"+
				"Delete them if someone may know the old password.\n", n)
		}
		return nil
	})
}
