package manager

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tneilc/cryptik/internal/vault"
)

// These tests cover everything before the FUSE mount (which needs Linux).

func setup(t *testing.T, configBody string) (*Manager, string, string) {
	t.Helper()
	root := t.TempDir()
	vaultDir := filepath.Join(root, "Personal")
	if err := vault.Create(vaultDir, []byte("pw"), vault.CreateOptions{ScryptCost: 1024}); err != nil {
		t.Fatal(err)
	}
	mountDir := filepath.Join(root, "Vaults")
	cfgPath := filepath.Join(root, "config.toml")
	body := "mount_dir = \"" + mountDir + "\"\n" + configBody
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return New(Options{ConfigPath: cfgPath, Log: nil}), vaultDir, mountDir
}

func TestWrongPasswordCleansUp(t *testing.T) {
	m, vaultDir, mountDir := setup(t, "")
	_, err := m.Unlock(vaultDir, []byte("nope"), "")
	if !errors.Is(err, vault.ErrWrongPassword) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(mountDir, "Personal")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("mountpoint left behind: %v", err)
	}
	if len(m.Unlocked()) != 0 {
		t.Error("vault listed as unlocked")
	}
}

func TestNotAVault(t *testing.T) {
	m, _, _ := setup(t, "")
	if _, err := m.Unlock(t.TempDir(), []byte("pw"), ""); !errors.Is(err, vault.ErrNotAVault) {
		t.Fatalf("err = %v", err)
	}
}

func TestConfigErrorBlocksUnlock(t *testing.T) {
	m, vaultDir, _ := setup(t, "bogus_key = 1\n")
	if _, err := m.Unlock(vaultDir, []byte("pw"), ""); err == nil || !strings.Contains(err.Error(), "unknown setting") {
		t.Fatalf("err = %v", err)
	}
}

func TestNonEmptyMountpointRefused(t *testing.T) {
	m, vaultDir, mountDir := setup(t, "")
	mp := filepath.Join(mountDir, "Personal")
	os.MkdirAll(mp, 0o700)
	os.WriteFile(filepath.Join(mp, "file"), nil, 0o600)
	if _, err := m.Unlock(vaultDir, []byte("pw"), ""); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(mp, "file")); err != nil {
		t.Error("existing folder was touched")
	}
}

func TestLockUnknown(t *testing.T) {
	m, vaultDir, _ := setup(t, "")
	if err := m.Lock(vaultDir, false); !errors.Is(err, ErrNotUnlocked) {
		t.Fatalf("err = %v", err)
	}
}

func TestListIncludesConfiguredVaults(t *testing.T) {
	m, vaultDir, _ := setup(t, "")
	cfg := m.opts.ConfigPath
	b, _ := os.ReadFile(cfg)
	b = append(b, []byte("[[vault]]\npath = \""+vaultDir+"\"\nname = \"Private\"\n")...)
	os.WriteFile(cfg, b, 0o600)
	list := m.List()
	if len(list) != 1 || list[0].Name != "Private" || list[0].Unlocked {
		t.Fatalf("List = %+v", list)
	}
}

func TestPrepareMountpoint(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	created, err := prepareMountpoint(dir)
	if err != nil || !created {
		t.Fatalf("new: %v %v", created, err)
	}
	created, err = prepareMountpoint(dir)
	if err != nil || created {
		t.Fatalf("existing empty: %v %v", created, err)
	}
	f := filepath.Join(dir, "x")
	os.WriteFile(f, nil, 0o600)
	if _, err := prepareMountpoint(f); err == nil {
		t.Fatal("file accepted as mountpoint")
	}
}

func TestCreateVault(t *testing.T) {
	m, vaultDir, _ := setup(t, "")
	server := t.TempDir()
	var checked []string
	m.opts.CheckCreateLocation = func(dir string) error {
		checked = append(checked, dir)
		if strings.HasPrefix(dir, server) {
			return nil
		}
		return errors.New("local disk")
	}
	pw := []byte("long enough")

	dir, err := m.CreateVault(server, "New Vault", pw)
	if err != nil {
		t.Fatal(err)
	}
	if string(pw) != "long enough" {
		t.Fatal("password buffer was modified")
	}
	if dir != filepath.Join(server, "New Vault") || !vault.IsVault(dir) {
		t.Fatalf("created %s", dir)
	}
	if v, err := vault.Open(dir, pw); err != nil {
		t.Fatal(err)
	} else {
		v.Close()
	}

	for _, c := range []struct {
		parent, name, pw, want string
	}{
		{server, "New Vault", "long enough", "already exists"},
		{server, "short", "1234567", "at least 8"},
		{server, "a/b", "long enough", "folder name"},
		{server, "..", "long enough", "folder name"},
		{server, "", "long enough", "folder name"},
		{t.TempDir(), "local", "long enough", "local disk"},
		{dir, "nested", "long enough", "inside the vault"},
		{filepath.Join(dir, "d"), "deeper", "long enough", "inside the vault"},
		{filepath.Dir(vaultDir), "x", "long enough", "local disk"},
	} {
		if c.parent == filepath.Join(dir, "d") {
			os.Mkdir(c.parent, 0o700)
		}
		_, err := m.CreateVault(c.parent, c.name, []byte(c.pw))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s / %q: err = %v, want %q", c.parent, c.name, err, c.want)
		}
	}
	if _, err := os.Stat(filepath.Join(server, "short")); !os.IsNotExist(err) {
		t.Error("folder left behind after a refused create")
	}
}

func TestChangePasswordManager(t *testing.T) {
	m, vaultDir, _ := setup(t, "")
	if _, err := m.ChangePassword(vaultDir, []byte("pw"), []byte("short")); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short: %v", err)
	}
	if _, err := m.ChangePassword(vaultDir, []byte("wrong"), []byte("new password")); !errors.Is(err, vault.ErrWrongPassword) {
		t.Fatalf("wrong: %v", err)
	}
	os.WriteFile(filepath.Join(vaultDir, "masterkey.cryptomator.A1B2C3D4.bkup"), []byte("{}"), 0o600)
	n, err := m.ChangePassword(vaultDir, []byte("pw"), []byte("new password"))
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if v, err := vault.Open(vaultDir, []byte("new password")); err != nil {
		t.Fatal(err)
	} else {
		v.Close()
	}
}
