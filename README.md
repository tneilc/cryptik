# cryptik

Unlock [Cryptomator](https://cryptomator.org) vaults from inside Nautilus on
Arch Linux: right-click a vault folder → **Unlock Vault**, type the password,
and the decrypted files appear at `~/Vaults/<name>`. Right-click → **Lock
Vault** (or the sidebar eject button) locks it again.

Works on any folder: local disk, USB, or an rclone mount such as a Hetzner
Storage Box. Vaults stay fully compatible with the official Cryptomator apps.

**Status:** v1 is read-only. The crypto core, filesystem layer, FUSE mount
and CLI are written. The daemon and Nautilus extension come next.

## Architecture

```
Nautilus extension (python, GTK4)          ── right-click Unlock / Lock, password dialog
        │ D-Bus (session bus)
cryptikd (Go, systemd user service)        ── holds keys in RAM, manages mounts
        │ FUSE, read-only
~/Vaults/<name>   ← decrypted view
        │ plain file access
<vault folder>    ← e.g. ~/StorageBox/MyVault on an rclone mount
```

| Package | Role |
|---|---|
| `internal/primitive` | AES-SIV, AES-CMAC, AES key wrap (checked against RFC 5297/4493/3394 vectors) |
| `internal/vault` | masterkey (scrypt + key unwrap), `vault.cryptomator` JWT, name and content crypto (`SIV_GCM` and `SIV_CTRMAC`) |
| `internal/cryptofs` | cleartext view of the vault: list, look up, stat, read chunk-by-chunk |
| `internal/fusefs` | exposes `cryptofs` over FUSE (go-fuse v2) |
| `cmd/cryptik` | CLI: `info`, `ls`, `cat`, `mount` |
| `cmd/cryptikd` | *(next)* D-Bus daemon |
| `nautilus/` | *(next)* nautilus-python extension |
| `packaging/` | *(next)* PKGBUILD, systemd user unit, D-Bus activation |

Supported: vault format 8 (Cryptomator 1.6+), password-based vaults.
Not supported: format 7 and older (upgrade them in Cryptomator), Cryptomator Hub vaults.

## Try it on Arch

```sh
sudo pacman -S go fuse3
go build ./cmd/cryptik

./cryptik info ~/StorageBox/MyVault          # checks the password and config
./cryptik ls   ~/StorageBox/MyVault /
./cryptik cat  ~/StorageBox/MyVault /some/file.txt
./cryptik mount ~/StorageBox/MyVault         # → ~/Vaults/MyVault, Ctrl-C to lock
```

For vaults on an rclone mount, these rclone flags help a lot:
`--vfs-cache-mode full --dir-cache-time 1h`.

## Development

```sh
go test ./...                         # runs on macOS and Linux
GOOS=linux go build ./...             # FUSE code compiles anywhere; mounting needs Linux
```

The tests create vaults with cryptik itself, so they can't catch a
misunderstanding of the format shared by both reader and writer. **Always
check against a vault made by the real Cryptomator app** (both a new vault
and an older `SIV_CTRMAC` one, if you have it).

## Roadmap

1. ✅ Core library + CLI (`info`, `ls`, `cat`)
2. ✅ Read-only FUSE mount (`cryptik mount`), *not yet tested on Linux*
3. Daemon: D-Bus API `Unlock/Lock/List`, lock when unmounted externally, auto-lock on suspend
4. Nautilus extension: menu items, password dialog, lock/unlock emblems
5. GNOME Keyring "remember password", PKGBUILD
6. Write support (chunk read-modify-write, rename, long names), then "Create vault"

## Design notes

- **Keys live only in the daemon's memory** and are zeroed on lock (best
  effort; Go can't guarantee that no copies exist).
- **Lazy directory typing:** a listing treats every `.c9r` folder as a
  directory without checking it (one fewer round trip per subfolder on
  rclone). Lookup and stat then check whether it's really a directory or a symlink.
- **Directory IDs are cached** per ciphertext path. Safe for read-only use; needs
  invalidation once writes and renames exist.
- **Unrecognized entries are skipped:** sync-client conflict copies
  (`… (1).c9r`) and foreign files are hidden instead of breaking the listing.
