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
MIN_PASSWORD = 8  # same as cryptikd and Cryptomator
# Filesystems counted as a server: "New Vault" is only offered on these.
# Keep in sync with internal/mounts.NetworkTypes (cryptikd enforces it too).
NETWORK_FS = ("fuse.rclone", "fuse.sshfs", "nfs", "nfs4", "cifs", "smb3", "davfs")

EMBLEM_LOCKED = "emblem-readonly"
EMBLEM_UNLOCKED = "emblem-default"

DEBUG = bool(os.environ.get("CRYPTIK_DEBUG"))


def log(*args):
    if DEBUG:
        print("cryptik:", *args, flush=True)


def is_vault(path):
    return all(os.path.isfile(os.path.join(path, f)) for f in VAULT_FILES)


def _unescape_mount(s):
    """Decodes mountinfo's octal escapes (\\040 for a space)."""
    out, i = bytearray(), 0
    raw = s.encode()
    while i < len(raw):
        if raw[i:i + 1] == b"\\" and i + 4 <= len(raw):
            try:
                out.append(int(raw[i + 1:i + 4], 8))
                i += 4
                continue
            except ValueError:
                pass
        out.append(raw[i])
        i += 1
    return out.decode(errors="replace")


def mount_of(path):
    """(mountpoint, fstype) of the filesystem holding path, from mountinfo."""
    best = ("", "")
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as f:
            for line in f:
                fields = line.split()
                if "-" not in fields[6:]:
                    continue
                sep = fields.index("-", 6)
                point, fstype = _unescape_mount(fields[4]), fields[sep + 1]
                inside = point == "/" or path == point or path.startswith(point + "/")
                if inside and len(point) >= len(best[0]):
                    best = (point, fstype)
    except OSError:
        pass
    return best


def can_create_vault_in(path):
    """True for folders on a server mount that aren't inside a vault."""
    path = os.path.realpath(path)
    point, fstype = mount_of(path)
    if fstype not in NETWORK_FS:
        return False
    d = path
    while True:  # a few stats on the (cached) mount; vaults don't nest
        if is_vault(d):
            return False
        if d == point or d == os.path.dirname(d):
            return True
        d = os.path.dirname(d)


def password_rows(*titles):
    """A boxed list of password rows; returns (listbox, [rows])."""
    box = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
    box.add_css_class("boxed-list")
    rows = []
    for t in titles:
        row = Adw.PasswordEntryRow(title=t)
        row.set_activates_default(True)
        box.append(row)
        rows.append(row)
    return box, rows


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
        passwd = self._item("ChangePassword", "Change Vault Password…", lambda: self.change_password(path))
        if path in self.daemon.unlocked:
            mp = self.daemon.unlocked[path]
            return [
                self._item("Open", "Open Unlocked Vault", lambda: open_folder(mp)),
                self._item("Lock", "Lock Vault", lambda: self.lock(path)),
                passwd,
            ]
        if is_vault(path):
            if path not in self.daemon.known:
                self.daemon.known.add(path)
            return [self._item("Unlock", "Unlock Vault…", lambda: self.unlock(path)), passwd]
        if background and can_create_vault_in(path):
            return [self._item("Create", "New Vault…", lambda: self.create_vault(path))]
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

    # --- create ----------------------------------------------------------

    def create_vault(self, parent, name="", error=None):
        dlg = Adw.AlertDialog(
            heading="New Vault",
            body=error or (
                f"Creates an encrypted vault in “{os.path.basename(parent) or parent}”. "
                "Files you put in it are encrypted before they reach the server.\n\n"
                "If you forget the password, the files can't be recovered."))
        box, (pw1, pw2) = password_rows("Password", "Repeat Password")
        name_row = Adw.EntryRow(title="Name", text=name)
        name_row.set_activates_default(True)
        box.prepend(name_row)
        dlg.set_extra_child(box)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("create", "Create")
        dlg.set_response_appearance("create", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_default_response("create")
        dlg.set_close_response("cancel")

        def on_response(_dlg, response):
            if response != "create":
                return
            new_name = name_row.get_text().strip()
            a, b = pw1.get_text(), pw2.get_text()
            pw1.set_text("")
            pw2.set_text("")
            if not new_name or "/" in new_name or new_name in (".", ".."):
                self.create_vault(parent, new_name, "Enter a name for the vault folder (no “/”).")
            elif len(a) < MIN_PASSWORD:
                self.create_vault(parent, new_name, f"The password must have at least {MIN_PASSWORD} characters.")
            elif a != b:
                self.create_vault(parent, new_name, "The passwords don't match.")
            else:
                self._do_create(parent, new_name, a.encode())

        dlg.connect("response", on_response)
        dlg.present(active_window())
        name_row.grab_focus()

    def _do_create(self, parent, name, password):
        def created(result, error):
            if error:
                ename, msg = error
                if ename in (ERR + "PasswordTooShort",) or "already exists" in msg:
                    self.create_vault(parent, name, msg)
                else:
                    show_message("Couldn't create vault", daemon_message(ename, msg))
                return
            (vault,) = result
            self.daemon.known.add(vault)
            self._do_unlock(vault, password)  # straight in, like Cryptomator

        self.daemon.call("CreateVault", GLib.Variant("(ssay)", (parent, name, password)), "(s)", created)

    # --- change password -------------------------------------------------

    def change_password(self, vault, error=None):
        dlg = Adw.AlertDialog(
            heading=f"Change Password of “{os.path.basename(vault)}”",
            body=error or "Files stay as they are; only the key file is re-encrypted.")
        box, (old, pw1, pw2) = password_rows("Current Password", "New Password", "Repeat New Password")
        dlg.set_extra_child(box)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("change", "Change")
        dlg.set_response_appearance("change", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_default_response("change")
        dlg.set_close_response("cancel")

        def on_response(_dlg, response):
            if response != "change":
                return
            o, a, b = old.get_text(), pw1.get_text(), pw2.get_text()
            for row in (old, pw1, pw2):
                row.set_text("")
            if len(a) < MIN_PASSWORD:
                self.change_password(vault, f"The new password must have at least {MIN_PASSWORD} characters.")
            elif a != b:
                self.change_password(vault, "The new passwords don't match.")
            else:
                self._do_change_password(vault, o.encode(), a.encode())

        dlg.connect("response", on_response)
        dlg.present(active_window())
        old.grab_focus()

    def _do_change_password(self, vault, old, new):
        def done(result, error):
            if error:
                ename, msg = error
                if ename == ERR + "WrongPassword":
                    self.change_password(vault, "The current password is wrong. Try again.")
                else:
                    show_message("Couldn't change password", daemon_message(ename, msg))
                return
            (backups,) = result
            body = "Use the new password from now on, also in Cryptomator on other devices."
            if backups:
                body += (f"\n\n{backups} older key backup(s) made by Cryptomator "
                         "(masterkey.cryptomator.*.bkup in the vault folder) still open the vault "
                         "with the old password. Delete them if someone may know it.")
            show_message("Password changed", body)

        self.daemon.call("ChangePassword", GLib.Variant("(sayay)", (vault, old, new)), "(u)", done)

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
