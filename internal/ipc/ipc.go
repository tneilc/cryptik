// Package ipc is the D-Bus interface between cryptikd and its clients (the
// Nautilus extension and the cryptik CLI), on the user's session bus.
//
//	bus name   io.github.tneilc.Cryptik
//	object     /io/github/tneilc/Cryptik
//	interface  io.github.tneilc.Cryptik1
//
//	Unlock(s vault, ay password) -> (s mountpoint, b open_after_unlock)
//	Lock(s vault_or_mountpoint, b force)
//	List() -> a(ssbs)  [(vault_path, name, unlocked, mountpoint)]
//	CreateVault(s parent, s name, ay password) -> (s vault_path)
//	ChangePassword(s vault, ay old, ay new) -> (u old_backups)
//	signal Unlocked(s vault, s mountpoint)
//	signal Locked(s vault)
//
// Errors are io.github.tneilc.Cryptik1.Error.<Name> with a human-readable
// message: WrongPassword, Busy, NotAVault, Unsupported, NotUnlocked,
// PasswordTooShort, NotAllowed (create on a local disk), Failed.
package ipc

import (
	"errors"

	"github.com/godbus/dbus/v5"

	"github.com/tneilc/cryptik/internal/fusefs"
	"github.com/tneilc/cryptik/internal/manager"
	"github.com/tneilc/cryptik/internal/mounts"
	"github.com/tneilc/cryptik/internal/vault"
)

const (
	BusName    = "io.github.tneilc.Cryptik"
	ObjectPath = dbus.ObjectPath("/io/github/tneilc/Cryptik")
	Interface  = "io.github.tneilc.Cryptik1"
	errPrefix  = Interface + ".Error."
)

// D-Bus error names.
const (
	ErrWrongPassword = errPrefix + "WrongPassword"
	ErrBusy          = errPrefix + "Busy"
	ErrNotAVault     = errPrefix + "NotAVault"
	ErrUnsupported   = errPrefix + "Unsupported"
	ErrNotUnlocked   = errPrefix + "NotUnlocked"
	ErrPasswordShort = errPrefix + "PasswordTooShort"
	ErrNotAllowed    = errPrefix + "NotAllowed"
	ErrFailed        = errPrefix + "Failed"
)

// VaultStatus is the D-Bus struct (ssbs) returned by List.
type VaultStatus struct {
	Path       string
	Name       string
	Unlocked   bool
	MountPoint string
}

func toWire(s manager.Status) VaultStatus {
	return VaultStatus{Path: s.VaultPath, Name: s.Name, Unlocked: s.Unlocked, MountPoint: s.MountPoint}
}

// toDBusError maps library errors to named D-Bus errors.
func toDBusError(err error) *dbus.Error {
	if err == nil {
		return nil
	}
	var busy *fusefs.BusyError
	name := ErrFailed
	switch {
	case errors.Is(err, vault.ErrWrongPassword):
		name = ErrWrongPassword
	case errors.As(err, &busy):
		name = ErrBusy
	case errors.Is(err, vault.ErrNotAVault):
		name = ErrNotAVault
	case errors.Is(err, vault.ErrUnsupportedFormat):
		name = ErrUnsupported
	case errors.Is(err, manager.ErrNotUnlocked):
		name = ErrNotUnlocked
	case errors.Is(err, manager.ErrPasswordTooShort):
		name = ErrPasswordShort
	case errors.Is(err, mounts.ErrNotNetwork):
		name = ErrNotAllowed
	}
	return dbus.NewError(name, []any{err.Error()})
}

// RemoteError is a D-Bus error returned to a client.
type RemoteError struct {
	Name    string
	Message string
}

func (e *RemoteError) Error() string { return e.Message }

// Is lets errors.Is(err, vault.ErrWrongPassword) work on the client side.
func (e *RemoteError) Is(target error) bool {
	switch target {
	case vault.ErrWrongPassword:
		return e.Name == ErrWrongPassword
	case vault.ErrNotAVault:
		return e.Name == ErrNotAVault
	case manager.ErrNotUnlocked:
		return e.Name == ErrNotUnlocked
	case manager.ErrPasswordTooShort:
		return e.Name == ErrPasswordShort
	case mounts.ErrNotNetwork:
		return e.Name == ErrNotAllowed
	}
	return false
}

func fromDBusError(err error) error {
	var de dbus.Error
	if errors.As(err, &de) {
		msg := de.Name
		if len(de.Body) > 0 {
			if s, ok := de.Body[0].(string); ok {
				msg = s
			}
		}
		return &RemoteError{Name: de.Name, Message: msg}
	}
	var dep *dbus.Error
	if errors.As(err, &dep) {
		return fromDBusError(*dep)
	}
	return err
}
