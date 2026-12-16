package ipc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/godbus/dbus/v5"
)

// Client talks to a running cryptikd.
type Client struct {
	conn *dbus.Conn
	obj  dbus.BusObject
}

// Connect connects to the session bus. It does not check that cryptikd runs;
// the first call fails with a helpful error if it doesn't (or D-Bus starts
// it, when the package is installed).
func Connect() (*Client, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, fmt.Errorf("connect to session bus: %w", err)
	}
	return &Client{conn: conn, obj: conn.Object(BusName, ObjectPath)}, nil
}

// Close closes the bus connection.
func (c *Client) Close() error { return c.conn.Close() }

func (c *Client) call(timeout time.Duration, method string, args ...any) *dbus.Call {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return c.obj.CallWithContext(ctx, Interface+"."+method, 0, args...)
}

func wrap(err error) error {
	var de dbus.Error
	if errors.As(err, &de) && (de.Name == "org.freedesktop.DBus.Error.ServiceUnknown" ||
		de.Name == "org.freedesktop.DBus.Error.NameHasNoOwner") {
		return errors.New("cryptikd is not running (start it with `cryptikd`, or install the package for auto-start)")
	}
	return fromDBusError(err)
}

// Unlock asks the daemon to unlock and mount a vault.
func (c *Client) Unlock(vaultPath string, password []byte) (mountpoint string, open bool, err error) {
	call := c.call(2*time.Minute, "Unlock", vaultPath, password)
	if call.Err != nil {
		return "", false, wrap(call.Err)
	}
	err = call.Store(&mountpoint, &open)
	return mountpoint, open, err
}

// Lock asks the daemon to lock a vault, by vault folder or mountpoint.
func (c *Client) Lock(path string, force bool) error {
	if call := c.call(time.Minute, "Lock", path, force); call.Err != nil {
		return wrap(call.Err)
	}
	return nil
}

// List returns the unlocked vaults and those named in the config.
func (c *Client) List() ([]VaultStatus, error) {
	call := c.call(10*time.Second, "List")
	if call.Err != nil {
		return nil, wrap(call.Err)
	}
	var out []VaultStatus
	return out, call.Store(&out)
}

// CreateVault asks the daemon to create a vault in a new folder parent/name.
func (c *Client) CreateVault(parent, name string, password []byte) (string, error) {
	call := c.call(2*time.Minute, "CreateVault", parent, name, password)
	if call.Err != nil {
		return "", wrap(call.Err)
	}
	var dir string
	return dir, call.Store(&dir)
}

// ChangePassword asks the daemon to change a vault's password. It returns
// the number of old masterkey backups that still open with the old one.
func (c *Client) ChangePassword(vaultPath string, oldPassword, newPassword []byte) (int, error) {
	call := c.call(2*time.Minute, "ChangePassword", vaultPath, oldPassword, newPassword)
	if call.Err != nil {
		return 0, wrap(call.Err)
	}
	var n uint32
	err := call.Store(&n)
	return int(n), err
}
