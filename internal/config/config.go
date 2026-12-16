// Package config loads ~/.config/cryptik/config.toml.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config is the user configuration. Every field is optional.
type Config struct {
	MountDir        string        `toml:"mount_dir"`
	OpenAfterUnlock bool          `toml:"open_after_unlock"`
	ReadOnly        bool          `toml:"read_only"`
	CleanThumbnails bool          `toml:"clean_thumbnails"`
	AutoLock        AutoLock      `toml:"auto_lock"`
	Vaults          []VaultConfig `toml:"vault"`

	// Path is the file the config was loaded from ("" for pure defaults).
	Path string `toml:"-"`
}

// AutoLock controls automatic locking.
type AutoLock struct {
	OnSuspend    bool `toml:"on_suspend"`
	OnScreenLock bool `toml:"on_screen_lock"`
	IdleMinutes  int  `toml:"idle_minutes"`
	Force        bool `toml:"force"`
}

// VaultConfig overrides settings for one vault.
type VaultConfig struct {
	Path       string `toml:"path"`
	Name       string `toml:"name"`
	MountPoint string `toml:"mount_point"`
	ReadOnly   *bool  `toml:"read_only"` // nil: use the global read_only
}

// Default returns the configuration used when there is no config file.
func Default() *Config {
	home, _ := os.UserHomeDir()
	return &Config{
		MountDir:        filepath.Join(home, "Vaults"),
		OpenAfterUnlock: true,
		CleanThumbnails: true,
		AutoLock:        AutoLock{OnSuspend: true},
	}
}

// DefaultPath is $XDG_CONFIG_HOME/cryptik/config.toml.
func DefaultPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "cryptik", "config.toml")
}

// Load reads the config file at path. A missing file yields the defaults;
// anything else wrong (syntax, unknown keys, bad values) is an error, so a
// typo never silently changes where a vault gets mounted.
func Load(path string) (*Config, error) {
	c := Default()
	md, err := toml.DecodeFile(path, c)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path = path
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("%s: unknown setting(s): %s", path, strings.Join(keys, ", "))
	}
	if err := c.normalize(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func (c *Config) normalize() error {
	var err error
	if c.MountDir, err = expandPath(c.MountDir); err != nil {
		return fmt.Errorf("mount_dir: %w", err)
	}
	if c.AutoLock.IdleMinutes < 0 {
		return errors.New("auto_lock.idle_minutes must be 0 or more")
	}
	seen := map[string]bool{}
	for i := range c.Vaults {
		v := &c.Vaults[i]
		if v.Path == "" {
			return fmt.Errorf("vault #%d: path is required", i+1)
		}
		if v.Path, err = expandPath(v.Path); err != nil {
			return fmt.Errorf("vault %q: path: %w", v.Path, err)
		}
		if seen[v.Path] {
			return fmt.Errorf("vault %q is listed twice", v.Path)
		}
		seen[v.Path] = true
		if v.Name != "" && (strings.ContainsRune(v.Name, '/') || v.Name == "." || v.Name == "..") {
			return fmt.Errorf("vault %q: name %q must be a plain folder name", v.Path, v.Name)
		}
		if v.MountPoint != "" {
			if v.MountPoint, err = expandPath(v.MountPoint); err != nil {
				return fmt.Errorf("vault %q: mount_point: %w", v.Path, err)
			}
		}
	}
	return nil
}

// expandPath expands a leading ~ and environment variables and requires an
// absolute result.
func expandPath(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		p = home + p[1:]
	}
	p = os.ExpandEnv(p)
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%q must be an absolute path or start with ~/", p)
	}
	return filepath.Clean(p), nil
}

// Target is where and under what name a vault gets mounted.
type Target struct {
	Name       string
	MountPoint string
	ReadOnly   bool
}

// TargetFor returns the mount target for the vault at vaultPath (absolute,
// cleaned), applying any [[vault]] override.
func (c *Config) TargetFor(vaultPath string) Target {
	t := Target{Name: filepath.Base(vaultPath), ReadOnly: c.ReadOnly}
	if v := c.Vault(vaultPath); v != nil {
		if v.Name != "" {
			t.Name = v.Name
		}
		if v.MountPoint != "" {
			t.MountPoint = v.MountPoint
		}
		if v.ReadOnly != nil {
			t.ReadOnly = *v.ReadOnly
		}
	}
	if t.MountPoint == "" {
		t.MountPoint = filepath.Join(c.MountDir, t.Name)
	}
	return t
}

// Vault returns the [[vault]] entry for vaultPath, or nil.
func (c *Config) Vault(vaultPath string) *VaultConfig {
	for i := range c.Vaults {
		if c.Vaults[i].Path == vaultPath {
			return &c.Vaults[i]
		}
	}
	return nil
}
