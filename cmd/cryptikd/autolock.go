package main

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/tneilc/cryptik/internal/fusefs"
	"github.com/tneilc/cryptik/internal/manager"
)

// autoLocker locks vaults on suspend, screen lock and inactivity, as the
// config says. The config is re-read on every trigger, so edits apply live.
type autoLocker struct {
	m      *manager.Manager
	log    *slog.Logger
	notify *notifier

	mu       sync.Mutex
	warnedAt map[string]time.Time // last "still in use" warning per vault
}

// lock locks the given vaults, honoring auto_lock.force, and tells the user
// about vaults it could not lock because they are in use.
func (a *autoLocker) lock(reason string, vaults []manager.Status) {
	if len(vaults) == 0 {
		return
	}
	cfg, err := a.m.Config()
	if err != nil {
		a.log.Warn("auto-lock skipped: config error", "err", err)
		return
	}
	for _, v := range vaults {
		err := a.m.Lock(v.VaultPath, cfg.AutoLock.Force)
		var busy *fusefs.BusyError
		switch {
		case err == nil:
			a.log.Info("auto-locked", "vault", v.VaultPath, "reason", reason)
		case errors.Is(err, manager.ErrNotUnlocked):
			// Locked meanwhile.
		case errors.As(err, &busy):
			a.warnBusy(v, reason, busy)
		default:
			a.log.Error("auto-lock failed", "vault", v.VaultPath, "err", err)
		}
	}
}

// warnBusy notifies at most every 10 minutes per vault, so the idle check
// doesn't nag every 30 seconds while a file stays open.
func (a *autoLocker) warnBusy(v manager.Status, reason string, busy *fusefs.BusyError) {
	a.log.Warn("auto-lock skipped: vault in use", "vault", v.VaultPath, "reason", reason, "err", busy)
	a.mu.Lock()
	if a.warnedAt == nil {
		a.warnedAt = map[string]time.Time{}
	}
	last := a.warnedAt[v.VaultPath]
	if time.Since(last) < 10*time.Minute {
		a.mu.Unlock()
		return
	}
	a.warnedAt[v.VaultPath] = time.Now()
	a.mu.Unlock()

	body := "Close the files open in it to let it lock."
	if len(busy.Procs) > 0 {
		body = "In use by " + busy.Procs[0].Name
		if n := len(busy.Procs) - 1; n > 0 {
			body += fmt.Sprintf(" and %d more", n)
		}
		body += ". Close it to let the vault lock."
	}
	a.notify.send(fmt.Sprintf("%s is still unlocked", v.Name), body)
}

// watchSuspend locks before the system sleeps. It holds a logind "delay"
// inhibitor so sleep waits (up to logind's InhibitDelayMaxSec, 5s by
// default) until the vaults are locked.
func (a *autoLocker) watchSuspend() {
	sys, err := dbus.ConnectSystemBus()
	if err != nil {
		a.log.Warn("lock on suspend unavailable: no system bus", "err", err)
		return
	}
	login := sys.Object("org.freedesktop.login1", "/org/freedesktop/login1")
	if err := sys.AddMatchSignal(
		dbus.WithMatchInterface("org.freedesktop.login1.Manager"),
		dbus.WithMatchMember("PrepareForSleep"),
	); err != nil {
		a.log.Warn("lock on suspend unavailable", "err", err)
		return
	}
	ch := make(chan *dbus.Signal, 4)
	sys.Signal(ch)

	inhibit := func() int {
		var fd dbus.UnixFD
		err := login.Call("org.freedesktop.login1.Manager.Inhibit", 0,
			"sleep", "cryptik", "Locking Cryptomator vaults", "delay").Store(&fd)
		if err != nil {
			a.log.Warn("could not delay suspend; vaults may lock after sleep starts", "err", err)
			return -1
		}
		return int(fd)
	}
	release := func(fd int) {
		if fd >= 0 {
			syscall.Close(fd)
		}
	}

	fd := -1
	if a.wantSuspendLock() {
		fd = inhibit()
	}
	for sig := range ch {
		if sig.Name != "org.freedesktop.login1.Manager.PrepareForSleep" || len(sig.Body) == 0 {
			continue
		}
		sleeping, _ := sig.Body[0].(bool)
		if sleeping {
			if a.wantSuspendLock() {
				a.lock("suspend", a.m.Unlocked())
			}
			release(fd)
			fd = -1
		} else if a.wantSuspendLock() {
			fd = inhibit()
		}
	}
}

func (a *autoLocker) wantSuspendLock() bool {
	cfg, err := a.m.Config()
	return err == nil && cfg.AutoLock.OnSuspend
}

// watchScreenLock locks when the screensaver/lock screen activates.
func (a *autoLocker) watchScreenLock(sess *dbus.Conn) {
	for _, iface := range []string{"org.gnome.ScreenSaver", "org.freedesktop.ScreenSaver"} {
		if err := sess.AddMatchSignal(dbus.WithMatchInterface(iface), dbus.WithMatchMember("ActiveChanged")); err != nil {
			a.log.Warn("lock on screen lock unavailable", "err", err)
			return
		}
	}
	ch := make(chan *dbus.Signal, 4)
	sess.Signal(ch)
	for sig := range ch {
		if len(sig.Body) == 0 || (sig.Name != "org.gnome.ScreenSaver.ActiveChanged" &&
			sig.Name != "org.freedesktop.ScreenSaver.ActiveChanged") {
			continue
		}
		if active, _ := sig.Body[0].(bool); !active {
			continue
		}
		if cfg, err := a.m.Config(); err == nil && cfg.AutoLock.OnScreenLock {
			a.lock("screen lock", a.m.Unlocked())
		}
	}
}

// watchIdle locks vaults nobody has touched for idle_minutes.
func (a *autoLocker) watchIdle() {
	for range time.Tick(30 * time.Second) {
		cfg, err := a.m.Config()
		if err != nil || cfg.AutoLock.IdleMinutes <= 0 {
			continue
		}
		a.lock("idle", a.m.Idle(time.Duration(cfg.AutoLock.IdleMinutes)*time.Minute))
	}
}

// notifier shows desktop notifications; failures are only logged.
type notifier struct {
	obj dbus.BusObject
	log *slog.Logger
}

func newNotifier(sess *dbus.Conn, log *slog.Logger) *notifier {
	return &notifier{obj: sess.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications"), log: log}
}

func (n *notifier) send(summary, body string) {
	call := n.obj.Call("org.freedesktop.Notifications.Notify", 0,
		"Cryptik", uint32(0), "changes-prevent-symbolic", summary, body,
		[]string{}, map[string]dbus.Variant{}, int32(-1))
	if call.Err != nil {
		n.log.Warn("notification failed", "err", call.Err)
	}
}
