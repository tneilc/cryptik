# cryptik

Unlock [Cryptomator](https://cryptomator.org) vaults from inside Nautilus on
Arch Linux: right-click a vault folder → **Unlock Vault…**, type the password,
and the decrypted files open at `~/Vaults/<name>`. Right-click → **Lock Vault**
locks it again.

Works on any folder: local disk, USB, or an rclone mount such as a Hetzner
Storage Box. Vaults stay fully compatible with the official Cryptomator apps.

**Status:** read-only (v1). Vault format 8 (Cryptomator 1.6+), password vaults.

## Architecture

```
Nautilus extension (nautilus/cryptik.py)   menus, password dialog, emblems
        │ D-Bus, session bus: io.github.tneilc.Cryptik
cryptikd (Go)                              keys in RAM, mounts, auto-lock
        │ FUSE, read-only
~/Vaults/<name>   ← decrypted view
        │ plain file access
<vault folder>    ← e.g. ~/StorageBox/MyVault on an rclone mount
```

| Path | Role |
|---|---|
| `internal/primitive` | AES-SIV, AES-CMAC, AES key wrap (checked against RFC vectors) |
| `internal/vault` | masterkey, `vault.cryptomator`, name and content crypto (`SIV_GCM`, `SIV_CTRMAC`) |
| `internal/cryptofs` | cleartext view: list, look up, stat, read chunk-by-chunk; lockable |
| `internal/fusefs` | FUSE layer (go-fuse v2), unmount / force-unmount |
| `internal/manager` | unlock → mount, lock → unmount + wipe keys; shared by daemon and CLI |
| `internal/config` | `~/.config/cryptik/config.toml` |
| `internal/ipc` | D-Bus API (server + client) |
| `cmd/cryptikd` | the daemon, incl. auto-lock on suspend / screen lock / idle |
| `cmd/cryptik` | CLI |
| `nautilus/cryptik.py` | Nautilus extension |

## Install (Arch)

```sh
cd packaging/arch && makepkg -si
nautilus -q   # restart Nautilus to load the extension
```

Nothing to enable: D-Bus starts `cryptikd` the first time you unlock.
Logs: `journalctl --user -u cryptikd -f`.

## Run without installing (development)

```sh
sudo pacman -S go fuse3 python-nautilus
scripts/dev.sh            # builds, links the extension into ~/.local/share,
                          # restarts Nautilus, runs cryptikd in this terminal
                          # Ctrl-C locks all vaults, removes the extension link
                          # and restarts Nautilus: nothing is left behind
scripts/dev.sh unlink     # remove the link by hand (only needed after a crash)
```

Second terminal, to drive the daemon without Nautilus:

```sh
bin/cryptik unlock ~/StorageBox/MyVault
bin/cryptik status
bin/cryptik lock ~/StorageBox/MyVault          # -force if files are open
```

Extension logs: `nautilus -q; CRYPTIK_DEBUG=1 nautilus`.
Inspect the D-Bus API: `gdbus introspect --session -d io.github.tneilc.Cryptik -o /io/github/tneilc/Cryptik`.

Without any daemon at all:

```sh
bin/cryptik mount ~/StorageBox/MyVault   # foreground; Ctrl-C locks (twice = force)
bin/cryptik ls    ~/StorageBox/MyVault /
bin/cryptik cat   ~/StorageBox/MyVault /notes.txt
```

## Configuration

Optional. `~/.config/cryptik/config.toml`; see
[`data/config.example.toml`](data/config.example.toml). `cryptik config` shows
what is in effect. The file is re-read on every unlock, so no restart is
needed, and a mistake in it (typo, relative path) stops unlocking with a clear
error rather than mounting somewhere unexpected.

```toml
mount_dir = "~/Vaults"
open_after_unlock = true

[auto_lock]
on_suspend = true
on_screen_lock = false
idle_minutes = 0
force = false

[[vault]]
path = "~/StorageBox/Personal"
name = "Personal"
mount_point = "~/Documents/Private"
```

For vaults on an rclone mount, `--vfs-cache-mode full --dir-cache-time 1h`
helps a lot.

## Locking

- A normal lock fails if something has files in the vault open, and lists
  the processes. **Force lock** detaches the mount anyway and wipes the keys;
  programs still using it get I/O errors, never plaintext.
- Auto-lock (suspend, screen lock, idle) follows `auto_lock.force`; when it
  can't lock a busy vault it shows a notification instead.
- Stopping the daemon (logout, `systemctl --user stop cryptikd`, Ctrl-C)
  force-locks everything.
- If the daemon ever crashes, the next unlock clears its stale mount.

## Development notes

```sh
go test -race ./...         # macOS or Linux
GOOS=linux go build ./...   # mounting itself needs Linux
```

Tests build vaults with cryptik itself, so also check against vaults made by
the real Cryptomator app.

- Keys live only in daemon memory and are wiped on lock (best effort in Go).
- A listing treats every `.c9r` folder as a directory without checking
  (saves a round trip per subfolder on rclone); lookups resolve dir vs symlink.
- Directory IDs are cached per ciphertext path (fine while read-only).
- Sync-conflict copies and foreign files in the vault are skipped.

## Roadmap

1. ✅ Core library + CLI
2. ✅ Read-only FUSE mount
3. ✅ Daemon, D-Bus API, auto-lock, config
4. ✅ Nautilus extension, PKGBUILD (*first run on Arch pending*)
5. "Remember password" with GNOME Keyring
6. Write support, then "Create vault"
