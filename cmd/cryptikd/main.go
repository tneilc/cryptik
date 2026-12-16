// Command cryptikd is the cryptik daemon: it keeps unlocked vaults mounted
// and serves the D-Bus API used by the Nautilus extension and `cryptik`.
//
// Installed, D-Bus starts it on demand through systemd. For development just
// run it in a terminal: `go run ./cmd/cryptikd -v`.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"

	"github.com/godbus/dbus/v5"

	"github.com/tneilc/cryptik/internal/config"
	"github.com/tneilc/cryptik/internal/ipc"
	"github.com/tneilc/cryptik/internal/manager"
)

func main() {
	configPath := flag.String("config", config.DefaultPath(), "config file")
	verbose := flag.Bool("v", false, "verbose logging")
	fuseDebug := flag.Bool("fuse-debug", false, "log every FUSE request (very noisy)")
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	if err := run(*configPath, *fuseDebug, log); err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

func run(configPath string, fuseDebug bool, log *slog.Logger) error {
	if cfg, err := config.Load(configPath); err != nil {
		// Not fatal: the error is reported again on each unlock, and the
		// user may fix the file while we run.
		log.Warn("config has errors; unlocking will fail until it is fixed", "err", err)
	} else {
		log.Info("config", "file", configPath, "loaded", cfg.Path != "", "mount_dir", cfg.MountDir)
	}

	sess, err := dbus.ConnectSessionBus()
	if err != nil {
		return fmt.Errorf("connect to session bus: %w", err)
	}
	defer sess.Close()

	var srv atomic.Pointer[ipc.Server]
	m := manager.New(manager.Options{
		ConfigPath: configPath,
		Debug:      fuseDebug,
		Log:        log,
		OnEvent: func(ev manager.Event) {
			if s := srv.Load(); s != nil {
				s.Emit(ev)
			}
		},
	})
	s, err := ipc.Serve(sess, m, log)
	if err != nil {
		return err
	}
	srv.Store(s)
	log.Info("cryptikd ready", "bus", ipc.BusName)

	al := &autoLocker{m: m, log: log, notify: newNotifier(sess, log)}
	go al.watchSuspend()
	go al.watchScreenLock(sess)
	go al.watchIdle()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	got := <-sig
	log.Info("shutting down, locking all vaults", "signal", got.String())
	for path, err := range m.LockAll(true) {
		log.Error("lock on shutdown", "vault", path, "err", err)
	}
	return nil
}
