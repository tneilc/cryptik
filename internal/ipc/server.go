package ipc

import (
	"fmt"
	"log/slog"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"

	"github.com/tneilc/cryptik/internal/manager"
)

// api holds only the exported D-Bus methods (godbus exports every exported
// method of the value, so nothing else may live here).
type api struct {
	m   *manager.Manager
	log *slog.Logger
}

func (a *api) Unlock(vaultPath string, password []byte) (string, bool, *dbus.Error) {
	defer clear(password)
	st, err := a.m.Unlock(vaultPath, password, "")
	if err != nil {
		a.log.Info("unlock failed", "vault", vaultPath, "err", err)
		return "", false, toDBusError(err)
	}
	open := true
	if cfg, err := a.m.Config(); err == nil {
		open = cfg.OpenAfterUnlock
	}
	return st.MountPoint, open, nil
}

func (a *api) Lock(path string, force bool) *dbus.Error {
	if err := a.m.Lock(path, force); err != nil {
		a.log.Info("lock failed", "path", path, "force", force, "err", err)
		return toDBusError(err)
	}
	return nil
}

func (a *api) CreateVault(parent, name string, password []byte) (string, *dbus.Error) {
	defer clear(password)
	dir, err := a.m.CreateVault(parent, name, password)
	if err != nil {
		a.log.Info("create vault failed", "parent", parent, "err", err)
		return "", toDBusError(err)
	}
	return dir, nil
}

func (a *api) ChangePassword(vaultPath string, oldPassword, newPassword []byte) (uint32, *dbus.Error) {
	defer clear(oldPassword)
	defer clear(newPassword)
	n, err := a.m.ChangePassword(vaultPath, oldPassword, newPassword)
	if err != nil {
		a.log.Info("change password failed", "vault", vaultPath, "err", err)
		return 0, toDBusError(err)
	}
	return uint32(n), nil
}

func (a *api) List() ([]VaultStatus, *dbus.Error) {
	list := a.m.List()
	out := make([]VaultStatus, len(list))
	for i, s := range list {
		out[i] = toWire(s)
	}
	return out, nil
}

// Server publishes the manager on the session bus.
type Server struct {
	conn *dbus.Conn
	log  *slog.Logger
}

// Serve exports the API on conn and claims the bus name. It fails if another
// cryptikd already owns the name.
func Serve(conn *dbus.Conn, m *manager.Manager, log *slog.Logger) (*Server, error) {
	a := &api{m: m, log: log}
	if err := conn.Export(a, ObjectPath, Interface); err != nil {
		return nil, err
	}
	node := &introspect.Node{
		Name: string(ObjectPath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			{
				Name:    Interface,
				Methods: introspect.Methods(a),
				Signals: []introspect.Signal{
					{Name: "Unlocked", Args: []introspect.Arg{{Name: "vault", Type: "s"}, {Name: "mountpoint", Type: "s"}}},
					{Name: "Locked", Args: []introspect.Arg{{Name: "vault", Type: "s"}}},
				},
			},
		},
	}
	if err := conn.Export(introspect.NewIntrospectable(node), ObjectPath, "org.freedesktop.DBus.Introspectable"); err != nil {
		return nil, err
	}
	reply, err := conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return nil, err
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return nil, fmt.Errorf("another cryptikd is already running (if it's the installed one: systemctl --user stop cryptikd)")
	}
	return &Server{conn: conn, log: log}, nil
}

// Emit broadcasts a manager event as a D-Bus signal. Use it as the
// manager's OnEvent callback.
func (s *Server) Emit(ev manager.Event) {
	var err error
	switch ev.Kind {
	case manager.Unlocked:
		err = s.conn.Emit(ObjectPath, Interface+".Unlocked", ev.Status.VaultPath, ev.Status.MountPoint)
	case manager.Locked:
		err = s.conn.Emit(ObjectPath, Interface+".Locked", ev.Status.VaultPath)
	}
	if err != nil {
		s.log.Warn("emit signal", "err", err)
	}
}
