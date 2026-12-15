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
