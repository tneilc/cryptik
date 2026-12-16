# cryptik

Unlock [Cryptomator](https://cryptomator.org) vaults from inside Nautilus on
Arch Linux: right-click a vault folder → **Unlock Vault…**, type the password,
and the decrypted files open at `~/Vaults/<name>`. Right-click → **Lock Vault**
locks it again.

Also in the menu:
- **New Vault…** when right-clicking empty space in a folder on a server
  mount (rclone, sshfs, NFS, SMB, WebDAV). Not offered on local disks; the
  daemon refuses those too.
- **Change Vault Password…** on any vault folder. Only the key file is
  re-encrypted: the new file is written next to the old one and checked
  before it replaces it, so an interruption leaves the old password working.

Works on any folder: local disk, USB, or an rclone mount such as a Hetzner
Storage Box. Vaults stay fully compatible with the official Cryptomator apps.

**Status:** read and write. Vault format 8 (Cryptomator 1.6+), password
vaults. Checked against Cryptomator's own vault library in both directions
(see [Compatibility](#compatibility)).

## Architecture

```
Nautilus extension (nautilus/cryptik.py)   menus, password dialog, emblems
        │ D-Bus, session bus: io.github.tneilc.Cryptik
cryptikd (Go)                              keys in RAM, mounts, auto-lock
        │ FUSE (read-write, or read-only per config)
~/Vaults/<name>   ← decrypted view
        │ plain file access
<vault folder>    ← e.g. ~/StorageBox/MyVault on an rclone mount
```

| Path | Role |
|---|---|
| `internal/primitive` | AES-SIV, AES-CMAC, AES key wrap (checked against RFC vectors) |
| `internal/vault` | masterkey, `vault.cryptomator`, name and content crypto (`SIV_GCM`, `SIV_CTRMAC`) |
| `internal/cryptofs` | cleartext view: list, read, write (chunk read-modify-write), create, rename, delete; lockable |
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
bin/cryptik create ~/StorageBox "New Vault"    # server mounts only
bin/cryptik passwd ~/StorageBox/MyVault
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

`read_only = true` (globally or per `[[vault]]`) mounts vaults without write
access, e.g. for a vault you only want to browse.

For vaults on an rclone mount use `--vfs-cache-mode full` (needed for
writing: files are changed in place, 32 KiB at a time) and
`--dir-cache-time 1h` (fewer round trips).

## Locking

- A normal lock fails if something has files in the vault open, and lists
  the processes. **Force lock** detaches the mount anyway and wipes the keys;
  programs still using it get I/O errors, never plaintext.
- Auto-lock (suspend, screen lock, idle) follows `auto_lock.force`; when it
  can't lock a busy vault it shows a notification instead.
- Stopping the daemon (logout, `systemctl --user stop cryptikd`, Ctrl-C)
  force-locks everything.
- If the daemon ever crashes, the next unlock clears its stale mount.

## Compatibility

`interop/run.sh` checks cryptik against **cryptofs**, the Java library that
reads and writes vaults inside the Cryptomator apps, for both cipher modes:

1. Cryptomator writes a test tree, cryptik must read every byte back.
2. cryptik renames (short ↔ long names, across folders), writes across chunk
   boundaries, writes past the end, truncates, deletes, creates; Cryptomator
   must see exactly the same result as a plain folder given the same edits.
3. Cryptomator edits that vault further; cryptik must read the result.
4. cryptik creates a vault from scratch; Cryptomator must read it.
5. Cryptomator's recovery code must decrypt every `dirid.c9r` cryptik wrote.

It needs Java 25+ and Maven; by default it looks in
`~/.cache/cryptik-interop/{jdk,maven}` (or set `JAVA` and `MVN`).

## Robustness

- **Damaged or hostile vault data** (a broken sync, a half-finished upload,
  a tampered server) is fuzz-tested: `go test -fuzz FuzzTamperedVault
  ./internal/cryptofs` damages a vault at random (files cut short, deleted,
  overwritten, bits flipped, loops between folders) and then browses, reads,
  writes and renames in it. Other fuzz targets cover names, file contents,
  headers, `vault.cryptomator`, `masterkey.cryptomator`, conflict names,
  thumbnails and the mount table. Run one with
  `go test -run '^$' -fuzz '^FuzzContent$' -fuzztime 2m ./internal/vault`.
- A tampered `masterkey.cryptomator` can't make unlocking eat memory: key
  derivation is capped at 256 MiB (Cryptomator uses 32 MiB).
- **Connection drops while saving** are simulated byte by byte in
  `internal/cryptofs/outage_test.go`: the saving program always gets an
  error, and every 32 KiB block of the file then reads as its old content,
  its new content, or fails to decrypt (never as anything else); at most
  the one block being written is lost. A save retried after reconnecting
  completes. With rclone's `--vfs-cache-mode full`, writes go to rclone's
  local cache first and rclone uploads whole files, so a dropped connection
  normally delays the upload rather than damaging anything.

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
- Directory IDs are cached per ciphertext path and kept up to date on
  rename/rmdir. Changes made to the same vault from another computer at the
  same time can confuse the cache until the next unlock.
- Writes keep plaintext only in memory (at most 2 MiB per open file) and
  re-encrypt each changed chunk with a fresh nonce, in place, like Cryptomator.
- Nautilus saves unencrypted thumbnails of pictures, videos and PDFs it
  shows. After locking (and before unlocking, for leftovers) cryptik deletes
  those of the vault's files from `~/.cache/thumbnails`: only PNGs whose
  stored `Thumb::URI` is inside the mount folder *and* whose name is the MD5
  of that URI, as the freedesktop spec names them. `clean_thumbnails = false`
  turns it off.
- Mode, owner and xattr changes are accepted and ignored: the vault format
  doesn't store them.
- Sync conflicts (`<name> (1).c9r` and the like, left by sync tools when two
  devices change the same file) are resolved on listing, exactly like
  Cryptomator: the copy takes the original name if it's free, an identical
  duplicate folder is removed (only if it holds nothing else), otherwise the
  copy shows up as e.g. `notes (1).txt`. Read-only mounts leave them hidden.
  Over plain SFTP/rclone no conflict copies are made: the last save wins.

## Roadmap

1. ✅ Core library + CLI
2. ✅ FUSE mount
3. ✅ Daemon, D-Bus API, auto-lock, config
4. ✅ Nautilus extension, PKGBUILD
5. ✅ Write support (*verified against cryptofs; first FUSE run on Arch pending*)
6. ✅ "New Vault…" (server mounts only) and "Change Vault Password…"
