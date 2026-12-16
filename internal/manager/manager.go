// Package manager unlocks vaults into FUSE mounts and locks them again. It
// is shared by the daemon and by `cryptik mount`, so both behave the same.
package manager

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/hanwen/go-fuse/v2/fuse"

	"github.com/tneilc/cryptik/internal/config"
	"github.com/tneilc/cryptik/internal/cryptofs"
	"github.com/tneilc/cryptik/internal/fusefs"
	"github.com/tneilc/cryptik/internal/mounts"
	"github.com/tneilc/cryptik/internal/thumbs"
	"github.com/tneilc/cryptik/internal/vault"
)

// ErrNotUnlocked is returned when locking a vault that is not unlocked.
var ErrNotUnlocked = errors.New("vault is not unlocked")

// MinPasswordLength is the shortest password accepted for a new vault or a
// password change, in characters (the same minimum as Cryptomator).
const MinPasswordLength = 8

// ErrPasswordTooShort is returned for new passwords under MinPasswordLength.
var ErrPasswordTooShort = fmt.Errorf("the password must have at least %d characters", MinPasswordLength)

// Status describes a vault the manager knows about.
type Status struct {
	VaultPath  string
	Name       string
	MountPoint string // empty when locked
	Unlocked   bool
	ReadOnly   bool // mounted read-only (from the config)
}

// EventKind says what happened to a vault.
type EventKind int

const (
	Unlocked EventKind = iota
	Locked
)

// Event is delivered to the OnEvent callback.
type Event struct {
	Kind   EventKind
	Status Status
}

// Options configures a Manager.
type Options struct {
	ConfigPath string      // config.DefaultPath() if empty
	Debug      bool        // log every FUSE request
	OnEvent    func(Event) // called after every unlock/lock; must not block long
	Log        *slog.Logger
	// CheckCreateLocation says whether a new vault may be created in a
	// folder. Default: mounts.RequireNetwork (server mounts only).
	CheckCreateLocation func(dir string) error
}

// Manager owns the unlocked vaults.
type Manager struct {
	opts Options
	log  *slog.Logger

	mu     sync.Mutex
	mounts map[string]*mount // by vault path
}

type mount struct {
	status   Status
	fs       *cryptofs.FS
	server   *fuse.Server
	created  bool // we created the mountpoint folder, so remove it after
	thumbs   bool // delete thumbnails of the vault's files after locking
	once     sync.Once
	finished chan struct{}
}

// New returns a Manager with nothing unlocked.
func New(opts Options) *Manager {
	if opts.ConfigPath == "" {
		opts.ConfigPath = config.DefaultPath()
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	if opts.CheckCreateLocation == nil {
		opts.CheckCreateLocation = mounts.RequireNetwork
	}
	return &Manager{opts: opts, log: opts.Log, mounts: map[string]*mount{}}
}

// Config loads the current config file (re-read on every call, so edits
// apply to the next unlock without a restart).
func (m *Manager) Config() (*config.Config, error) { return config.Load(m.opts.ConfigPath) }

func (m *Manager) emit(kind EventKind, s Status) {
	if m.opts.OnEvent != nil {
		m.opts.OnEvent(Event{Kind: kind, Status: s})
	}
}

func cleanAbs(p string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	return filepath.Abs(p) // Abs also cleans
}

// Unlock opens the vault at vaultPath and mounts it. mountPoint overrides
// the configured location when non-empty. Unlocking a vault that is already
// unlocked returns its current status. The caller may clear password after.
func (m *Manager) Unlock(vaultPath string, password []byte, mountPoint string) (Status, error) {
	vaultPath, err := cleanAbs(vaultPath)
	if err != nil {
		return Status{}, err
	}
	st, err := m.unlock(vaultPath, password, mountPoint)
	if err != nil {
		return Status{}, err
	}
	m.log.Info("unlocked", "vault", st.VaultPath, "mountpoint", st.MountPoint)
	m.emit(Unlocked, st)
	return st, nil
}

func (m *Manager) unlock(vaultPath string, password []byte, mountPoint string) (Status, error) {
	// Held for the whole unlock so two requests can't race for the same
	// vault or mountpoint. Unlocking takes well under a second.
	m.mu.Lock()
	defer m.mu.Unlock()

	if mt, ok := m.mounts[vaultPath]; ok {
		return mt.status, nil
	}
	cfg, err := m.Config()
	if err != nil {
		return Status{}, err
	}
	target := cfg.TargetFor(vaultPath)
	if mountPoint != "" {
		if target.MountPoint, err = cleanAbs(mountPoint); err != nil {
			return Status{}, err
		}
	}
	for _, mt := range m.mounts {
		if mt.status.MountPoint == target.MountPoint {
			return Status{}, fmt.Errorf("%s is already used by vault %s; set a different name or mount_point for one of them in %s",
				target.MountPoint, mt.status.VaultPath, m.opts.ConfigPath)
		}
	}
	if !vault.IsVault(vaultPath) {
		return Status{}, fmt.Errorf("%s: %w", vaultPath, vault.ErrNotAVault)
	}

	if cfg.CleanThumbnails {
		// Leftovers from a lock that never finished (crash, power loss).
		m.cleanThumbnails(target.MountPoint)
	}

	created, err := prepareMountpoint(target.MountPoint)
	if err != nil {
		return Status{}, err
	}
	cleanupDir := func() {
		if created {
			os.Remove(target.MountPoint)
		}
	}

	v, err := vault.Open(vaultPath, password)
	if err != nil {
		cleanupDir()
		return Status{}, err
	}
	cfs := cryptofs.New(v, target.ReadOnly)
	server, err := fusefs.Mount(cfs, target.MountPoint, fusefs.Options{
		Name:  "cryptik:" + target.Name,
		Debug: m.opts.Debug,
	})
	if err != nil {
		cfs.Close()
		cleanupDir()
		return Status{}, fmt.Errorf("mount %s: %w", target.MountPoint, err)
	}

	mt := &mount{
		status:   Status{VaultPath: vaultPath, Name: target.Name, MountPoint: target.MountPoint, Unlocked: true, ReadOnly: target.ReadOnly},
		fs:       cfs,
		server:   server,
		created:  created,
		thumbs:   cfg.CleanThumbnails,
		finished: make(chan struct{}),
	}
	m.mounts[vaultPath] = mt
	// Wait returns on any unmount: ours, fusermount3 -u, or Nautilus eject.
	go func() {
		server.Wait()
		m.finish(mt)
	}()
	return mt.status, nil
}

// finish wipes the keys and forgets the mount. Safe to call more than once.
func (m *Manager) finish(mt *mount) {
	mt.once.Do(func() {
		mt.fs.Close()
		if mt.thumbs {
			m.cleanThumbnails(mt.status.MountPoint)
		}
		if mt.created {
			os.Remove(mt.status.MountPoint) // only succeeds once it is empty
		}
		m.mu.Lock()
		if m.mounts[mt.status.VaultPath] == mt {
			delete(m.mounts, mt.status.VaultPath)
		}
		m.mu.Unlock()
		m.log.Info("locked", "vault", mt.status.VaultPath)
		locked := mt.status
		locked.Unlocked, locked.MountPoint = false, ""
		m.emit(Locked, locked)
		close(mt.finished)
	})
}

// cleanThumbnails deletes the thumbnails Nautilus saved for files under
// mountpoint (see package thumbs for how it makes sure of that).
func (m *Manager) cleanThumbnails(mountpoint string) {
	dir, err := thumbs.Dir()
	if err != nil {
		return
	}
	n, err := thumbs.Clean(dir, mountpoint)
	if n > 0 {
		m.log.Info("deleted thumbnails of vault files", "mountpoint", mountpoint, "count", n)
	}
	if err != nil {
		m.log.Warn("cleaning thumbnails", "err", err)
	}
}

// find returns the mount for a vault path or mountpoint.
func (m *Manager) find(p string) (*mount, error) {
	p, err := cleanAbs(p)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if mt, ok := m.mounts[p]; ok {
		return mt, nil
	}
	for _, mt := range m.mounts {
		if mt.status.MountPoint == p {
			return mt, nil
		}
	}
	return nil, fmt.Errorf("%s: %w", p, ErrNotUnlocked)
}

// Lock unmounts the vault given by its folder or its mountpoint. If files in
// it are in use it returns a *fusefs.BusyError, unless force is set: then it
// detaches the mount anyway and wipes the keys, so programs that still have
// files open get I/O errors.
func (m *Manager) Lock(p string, force bool) error {
	mt, err := m.find(p)
	if err != nil {
		return err
	}
	err = fusefs.Unmount(mt.server, mt.status.MountPoint)
	if err == nil {
		<-mt.finished
		return nil
	}
	if !force {
		return err
	}
	m.log.Warn("force-locking a busy vault", "vault", mt.status.VaultPath, "err", err)
	if err := fusefs.ForceUnmount(mt.status.MountPoint); err != nil {
		return fmt.Errorf("force-lock: %w", err)
	}
	m.finish(mt)
	return nil
}

// LockAll locks every vault and returns the errors by vault path.
func (m *Manager) LockAll(force bool) map[string]error {
	errs := map[string]error{}
	for _, s := range m.Unlocked() {
		if err := m.Lock(s.VaultPath, force); err != nil {
			errs[s.VaultPath] = err
		}
	}
	return errs
}

// Unlocked lists the unlocked vaults, sorted by name.
func (m *Manager) Unlocked() []Status {
	m.mu.Lock()
	out := make([]Status, 0, len(m.mounts))
	for _, mt := range m.mounts {
		out = append(out, mt.status)
	}
	m.mu.Unlock()
	sortStatus(out)
	return out
}

// List returns the unlocked vaults plus the locked ones named in the config.
func (m *Manager) List() []Status {
	out := m.Unlocked()
	have := map[string]bool{}
	for _, s := range out {
		have[s.VaultPath] = true
	}
	if cfg, err := m.Config(); err == nil {
		for _, v := range cfg.Vaults {
			if !have[v.Path] {
				out = append(out, Status{VaultPath: v.Path, Name: cfg.TargetFor(v.Path).Name})
			}
		}
	}
	sortStatus(out)
	return out
}

// Idle returns the unlocked vaults not accessed for at least d.
func (m *Manager) Idle(d time.Duration) []Status {
	cutoff := time.Now().Add(-d)
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Status
	for _, mt := range m.mounts {
		if mt.fs.LastAccess().Before(cutoff) {
			out = append(out, mt.status)
		}
	}
	return out
}

func sortStatus(s []Status) {
	slices.SortFunc(s, func(a, b Status) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.VaultPath, b.VaultPath)
	})
}

// prepareMountpoint makes sure p is an empty directory, creating it (and its
// parents, e.g. ~/Vaults) if needed. It reports whether it created p.
func prepareMountpoint(p string) (bool, error) {
	st, err := os.Stat(p)
	if errors.Is(err, syscall.ENOTCONN) {
		// A dead FUSE mount left by a crashed daemon: detach it and go on.
		if uerr := fusefs.ForceUnmount(p); uerr != nil {
			return false, fmt.Errorf("%s is a stale mount and clearing it failed (%v); run: fusermount3 -uz %q", p, uerr, p)
		}
		st, err = os.Stat(p)
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return true, os.MkdirAll(p, 0o700)
	case err != nil:
		return false, err
	case !st.IsDir():
		return false, fmt.Errorf("%s exists and is not a folder", p)
	}
	ents, err := os.ReadDir(p)
	if err != nil {
		return false, err
	}
	if len(ents) > 0 {
		return false, fmt.Errorf("%s is not empty (another vault or files are there)", p)
	}
	return false, nil
}

// CreateVault makes a new, empty vault in a new folder parent/name and
// returns its path. parent must pass Options.CheckCreateLocation and must
// not be inside another vault.
func (m *Manager) CreateVault(parent, name string, password []byte) (string, error) {
	parent, err := cleanAbs(parent)
	if err != nil {
		return "", err
	}
	if name == "" || name == "." || name == ".." || len(name) > 255 || strings.ContainsAny(name, "/\x00") {
		return "", fmt.Errorf("%q can't be used as a folder name", name)
	}
	if utf8.RuneCount(password) < MinPasswordLength {
		return "", ErrPasswordTooShort
	}
	if err := m.opts.CheckCreateLocation(parent); err != nil {
		return "", err
	}
	for d := parent; ; d = filepath.Dir(d) {
		if vault.IsVault(d) {
			return "", fmt.Errorf("%s is inside the vault %s; create the new vault somewhere else", parent, d)
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	dir := filepath.Join(parent, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("%s already exists", dir)
		}
		return "", err
	}
	if err := vault.Create(dir, password, vault.CreateOptions{}); err != nil {
		os.RemoveAll(dir) // we just made it; it holds only what Create wrote
		return "", err
	}
	m.log.Info("created vault", "vault", dir)
	return dir, nil
}

// ChangePassword sets a new password on a vault (locked or unlocked). It
// returns how many Cryptomator masterkey backups (*.bkup) sit next to the
// key file: those still open the vault with the old password.
func (m *Manager) ChangePassword(vaultPath string, oldPassword, newPassword []byte) (int, error) {
	vaultPath, err := cleanAbs(vaultPath)
	if err != nil {
		return 0, err
	}
	if !vault.IsVault(vaultPath) {
		return 0, fmt.Errorf("%s: %w", vaultPath, vault.ErrNotAVault)
	}
	if utf8.RuneCount(newPassword) < MinPasswordLength {
		return 0, ErrPasswordTooShort
	}
	if err := vault.ChangePassword(vaultPath, oldPassword, newPassword); err != nil {
		return 0, err
	}
	m.log.Info("changed vault password", "vault", vaultPath)
	backups, _ := filepath.Glob(filepath.Join(vaultPath, vault.MasterkeyFile+".*.bkup"))
	return len(backups), nil
}
