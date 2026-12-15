"""Cryptik for Nautilus: unlock and lock Cryptomator vaults from the context menu.

All crypto and mounting happens in cryptikd; this extension only shows menu
items, the password dialog and emblems, and talks to the daemon over D-Bus.
Set CRYPTIK_DEBUG=1 in Nautilus's environment to log to its stderr.
"""

import os

import gi

for _version in ("4.1", "4.0"):  # Nautilus 51+ ships 4.1, Nautilus 43–50 ship 4.0
    try:
        gi.require_version("Nautilus", _version)
        break
    except ValueError:
        continue
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, GObject, Gtk, Nautilus  # noqa: E402

BUS_NAME = "io.github.tneilc.Cryptik"
OBJECT_PATH = "/io/github/tneilc/Cryptik"
IFACE = "io.github.tneilc.Cryptik1"
ERR = IFACE + ".Error."
VAULT_FILES = ("vault.cryptomator", "masterkey.cryptomator")

EMBLEM_LOCKED = "emblem-readonly"
EMBLEM_UNLOCKED = "emblem-default"

DEBUG = bool(os.environ.get("CRYPTIK_DEBUG"))


def log(*args):
    if DEBUG:
        print("cryptik:", *args, flush=True)


def is_vault(path):
    return all(os.path.isfile(os.path.join(path, f)) for f in VAULT_FILES)


def active_window():
    app = Gio.Application.get_default()
    return app.get_active_window() if app else None


def show_message(heading, body):
    dlg = Adw.AlertDialog(heading=heading, body=body)
    dlg.add_response("ok", "OK")
    dlg.present(active_window())


def remote_error(err):
    """Returns (error_name, message) for a GLib.Error from a D-Bus call.

    GDBus encodes remote errors as "GDBus.Error:<name>: <message>"."""
    msg = err.message or ""
    prefix = "GDBus.Error:"
    if msg.startswith(prefix):
        name, _, text = msg[len(prefix):].partition(": ")
        return name, text
    return None, msg


class Daemon:
    """Client for cryptikd that keeps a cache of vault states for the menus."""

    def __init__(self, on_change):
        self.on_change = on_change
        self.unlocked = {}  # vault path -> mountpoint
        self.known = set()  # vault paths seen (config, menus), for emblems
        self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        self.bus.signal_subscribe(
            BUS_NAME, IFACE, None, OBJECT_PATH, None,
            Gio.DBusSignalFlags.NONE, self._on_signal)
        Gio.bus_watch_name_on_connection(
            self.bus, BUS_NAME, Gio.BusNameWatcherFlags.NONE,
            lambda *_: self.refresh(), self._on_vanished)

    def call(self, method, params, reply_type, callback, autostart=True, timeout_ms=120_000):
        """Calls a daemon method asynchronously: callback(result, error)."""
        flags = Gio.DBusCallFlags.NONE if autostart else Gio.DBusCallFlags.NO_AUTO_START

        def done(bus, res):
            try:
                result = bus.call_finish(res)
            except GLib.Error as e:
                name, msg = remote_error(e)
                log(method, "failed:", name, msg)
                callback(None, (name, msg))
                return
            callback(result.unpack(), None)

        self.bus.call(BUS_NAME, OBJECT_PATH, IFACE, method, params,
                      GLib.VariantType(reply_type) if reply_type else None,
                      flags, timeout_ms, None, done)

    def refresh(self):
        # Don't start the daemon just because Nautilus opened.
        self.call("List", None, "(a(ssbs))", self._on_list, autostart=False)

    def _on_list(self, result, error):
        if error:
            return
        (vaults,) = result
        self.unlocked = {p: mp for p, _name, unlocked, mp in vaults if unlocked}
        self.known.update(p for p, *_ in vaults)
        self.on_change(set(self.known))

    def _on_vanished(self, *_):
        changed = set(self.unlocked)
        self.unlocked = {}
        self.on_change(changed)

    def _on_signal(self, _bus, _sender, _path, _iface, signal, params):
        args = params.unpack()
        log("signal", signal, args)
        if signal == "Unlocked":
            vault, mountpoint = args
            self.unlocked[vault] = mountpoint
        elif signal == "Locked":
            (vault,) = args
            self.unlocked.pop(vault, None)
        else:
            return
        self.known.add(args[0])
        self.on_change({args[0]})

    def vault_for_mountpoint(self, path, inside=False):
        """The vault mounted at path (or, with inside, anywhere above it)."""
        for vault, mp in self.unlocked.items():
            if path == mp or (inside and path.startswith(mp + os.sep)):
                return vault
        return None


class CryptikExtension(GObject.GObject, Nautilus.MenuProvider, Nautilus.InfoProvider):
    def __init__(self):
        super().__init__()
        self.files = {}  # vault path -> FileInfo, to refresh emblems
        self.daemon = Daemon(self._on_change)
        log("loaded")

    # --- emblems ---------------------------------------------------------

    def update_file_info(self, file):
        # No disk access here: Nautilus calls this for every file it shows,
        # and vault folders may sit on a slow network mount.
        if file.get_uri_scheme() != "file" or not file.is_directory():
            return
        path = file.get_location().get_path()
        if path in self.daemon.unlocked:
            file.add_emblem(EMBLEM_UNLOCKED)
        elif path in self.daemon.known:
            file.add_emblem(EMBLEM_LOCKED)
        else:
            return
        self.files[path] = file

    def _on_change(self, paths):
        for p in paths:
            f = self.files.get(p)
            if f is not None:
                f.invalidate_extension_info()

    # --- menus -----------------------------------------------------------

    def get_file_items(self, files):
        if len(files) != 1:
            return []
        f = files[0]
        if f.get_uri_scheme() != "file" or not f.is_directory():
            return []
        return self._items_for(f.get_location().get_path())

    def get_background_items(self, folder):
        if folder.get_uri_scheme() != "file":
            return []
        return self._items_for(folder.get_location().get_path(), background=True)

    def _items_for(self, path, background=False):
        if not path:
            return []
        # Right-clicking empty space anywhere inside an unlocked vault offers
        # Lock (extensions can't add items to the sidebar's menu).
        vault = self.daemon.vault_for_mountpoint(path, inside=background)
        if vault:  # inside the unlocked view
            return [self._item("Lock", "Lock Vault", lambda: self.lock(vault))]
        if path in self.daemon.unlocked:
            mp = self.daemon.unlocked[path]
            return [
                self._item("Open", "Open Unlocked Vault", lambda: open_folder(mp)),
                self._item("Lock", "Lock Vault", lambda: self.lock(path)),
            ]
        if is_vault(path):
            if path not in self.daemon.known:
                self.daemon.known.add(path)
            return [self._item("Unlock", "Unlock Vault…", lambda: self.unlock(path))]
        return []

    @staticmethod
    def _item(name, label, action):
        item = Nautilus.MenuItem(name="Cryptik::" + name, label=label)
        item.connect("activate", lambda *_: action())
        return item

    # --- unlock ----------------------------------------------------------

    def unlock(self, vault, error=None):
        name = os.path.basename(vault)
        dlg = Adw.AlertDialog(
            heading=f"Unlock “{name}”",
            body=error or "Enter the vault password.")
        entry = Adw.PasswordEntryRow(title="Password")
        entry.set_activates_default(True)
        rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        rows.add_css_class("boxed-list")
        rows.append(entry)
        dlg.set_extra_child(rows)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("unlock", "Unlock")
        dlg.set_response_appearance("unlock", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_default_response("unlock")
        dlg.set_close_response("cancel")

        def on_response(_dlg, response):
            if response != "unlock":
                return
            password = entry.get_text().encode()
            entry.set_text("")
            if not password:
                self.unlock(vault, "The password can't be empty.")
                return
            self._do_unlock(vault, password)

        dlg.connect("response", on_response)
        dlg.present(active_window())
        entry.grab_focus()

    def _do_unlock(self, vault, password):
        def done(result, error):
            if error:
                name, msg = error
                if name == ERR + "WrongPassword":
                    self.unlock(vault, "Wrong password. Try again.")
                else:
                    show_message("Couldn't unlock vault", daemon_message(name, msg))
                return
            mountpoint, open_after = result
            if open_after:
                open_folder(mountpoint)

        self.daemon.call("Unlock", GLib.Variant("(say)", (vault, password)), "(sb)", done)

    # --- lock ------------------------------------------------------------

    def lock(self, vault, force=False):
        def done(_result, error):
            if not error:
                return
            name, msg = error
            if name == ERR + "Busy" and not force:
                self._confirm_force(vault, msg)
            else:
                show_message("Couldn't lock vault", daemon_message(name, msg))

        self.daemon.call("Lock", GLib.Variant("(sb)", (vault, force)), None, done, timeout_ms=60_000)

    def _confirm_force(self, vault, msg):
        dlg = Adw.AlertDialog(
            heading=f"“{os.path.basename(vault)}” is in use",
            body=msg + "\n\nClose these and try again, or force-lock: "
                       "programs still using files in the vault will get errors.")
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("force", "Force Lock")
        dlg.set_response_appearance("force", Adw.ResponseAppearance.DESTRUCTIVE)
        dlg.set_close_response("cancel")
        dlg.connect("response", lambda _d, r: r == "force" and self.lock(vault, force=True))
        dlg.present(active_window())


def daemon_message(name, msg):
    if name in ("org.freedesktop.DBus.Error.ServiceUnknown",
                "org.freedesktop.DBus.Error.NameHasNoOwner"):
        return "The cryptik service isn't running. Start it with “cryptikd” or install the package."
    return msg


def open_folder(path):
    """Opens path in a Nautilus window.

    Not via the desktop's default folder handler: on some systems that is a
    terminal or an editor. We run inside Nautilus, so ask it directly."""
    folder = Gio.File.new_for_path(path)
    app = Gio.Application.get_default()
    if app is not None and app.get_flags() & Gio.ApplicationFlags.HANDLES_OPEN:
        app.open([folder], "")
        return
    # Fallback: the standard file-manager D-Bus API, which Nautilus implements.
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        bus.call("org.freedesktop.FileManager1", "/org/freedesktop/FileManager1",
                 "org.freedesktop.FileManager1", "ShowFolders",
                 GLib.Variant("(ass)", ([folder.get_uri()], "")),
                 None, Gio.DBusCallFlags.NONE, -1, None, None)
    except GLib.Error as e:
        log("open folder failed:", e.message)
