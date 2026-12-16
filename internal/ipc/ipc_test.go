package ipc

import (
	"errors"
	"fmt"
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/tneilc/cryptik/internal/fusefs"
	"github.com/tneilc/cryptik/internal/manager"
	"github.com/tneilc/cryptik/internal/mounts"
	"github.com/tneilc/cryptik/internal/vault"
)

func TestErrorRoundTrip(t *testing.T) {
	cases := []struct {
		err  error
		name string
		is   error
	}{
		{vault.ErrWrongPassword, ErrWrongPassword, vault.ErrWrongPassword},
		{fmt.Errorf("x: %w", vault.ErrNotAVault), ErrNotAVault, vault.ErrNotAVault},
		{fmt.Errorf("x: %w", vault.ErrUnsupportedFormat), ErrUnsupported, nil},
		{fmt.Errorf("x: %w", manager.ErrNotUnlocked), ErrNotUnlocked, manager.ErrNotUnlocked},
		{&fusefs.BusyError{Mountpoint: "/m", Procs: []fusefs.Process{{PID: 1, Name: "bash", Reason: "working directory"}}}, ErrBusy, nil},
		{manager.ErrPasswordTooShort, ErrPasswordShort, manager.ErrPasswordTooShort},
		{fmt.Errorf("/home is on a local disk, %w", mounts.ErrNotNetwork), ErrNotAllowed, mounts.ErrNotNetwork},
		{errors.New("disk on fire"), ErrFailed, nil},
	}
	for _, tc := range cases {
		de := toDBusError(tc.err)
		if de.Name != tc.name {
			t.Errorf("%v: name %s, want %s", tc.err, de.Name, tc.name)
		}
		// What the client sees: godbus delivers error replies as dbus.Error values.
		back := fromDBusError(*de)
		var re *RemoteError
		if !errors.As(back, &re) || re.Name != tc.name || re.Message != tc.err.Error() {
			t.Errorf("%v: client got %#v", tc.err, back)
		}
		if tc.is != nil && !errors.Is(back, tc.is) {
			t.Errorf("%v: errors.Is(%v) false on client side", tc.err, tc.is)
		}
	}
	if toDBusError(nil) != nil {
		t.Error("nil error mapped")
	}
}

func TestServiceUnknownMessage(t *testing.T) {
	err := wrap(dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"})
	if err == nil || err.Error() == "" || errors.As(err, new(*RemoteError)) {
		t.Fatalf("got %v", err)
	}
}
