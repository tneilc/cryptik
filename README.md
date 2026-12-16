# cryptik

**Open your [Cryptomator](https://cryptomator.org) vaults right in Nautilus.**

> An unofficial, independent project, not made by or affiliated with Cryptomator.

Right-click a vault folder, choose **Unlock Vault…**, type the password, and
your files show up decrypted in `~/Vaults/<name>`. Right-click again to
**Lock**. Your vaults stay fully compatible with the official Cryptomator apps
on your phone and your other computers.

Made for Arch Linux and GNOME, and for vaults kept on a server through rclone
(for example a Hetzner Storage Box). Local folders and USB drives work too.

## Human Note

Tried my best overseeing any possible ways of failure and Claude tried every possible way of cracking it. Use it with caution but it has been working fine for me.

## Features

- **Unlock / Lock** from the right-click menu, or with the eject button in the sidebar
- **Read and write**: copy, edit, rename, move and delete, just like a normal folder
- **New Vault…** on server mounts (rclone, sshfs, NFS, SMB, WebDAV)
- **Change Vault Password…**, which is safe to interrupt
- **Auto-lock** on suspend, screen lock or after a set idle time
- **Thumbnail cleanup**: when a vault locks, the previews Nautilus cached of its files are deleted
- **Sync conflicts** are handled the same way Cryptomator handles them
- A **command-line tool** for everything above

## Footprint

| | |
|---|---|
| Install size | about 12 MB: `cryptikd` 6.4 MB, `cryptik` 5.3 MB, Nautilus extension 19 KB |
| Memory, idle | ~1 MiB of data per unlocked vault, plus the Go runtime |
| Memory, copying | 3–5 MiB of data during a 200 MiB copy, at most 2 MiB of buffered plaintext per open file |
| Unlocking | ~50 ms and a 32 MiB burst for the password hash (scrypt), freed right after |
| Speed | encrypts at ~1.4 GB/s and decrypts at ~3.3 GB/s, so your network sets the speed |
| When not in use | not running: D-Bus starts the daemon on the first unlock |

Measured on an Apple M-series Mac with the vault on a local disk. To check
the whole daemon on your machine, run `ps -o rss= -C cryptikd`, which prints
its memory use in KiB.

## Install

```sh
git clone https://github.com/tneilc/cryptik && cd cryptik/packaging/arch
makepkg -si
nautilus -q
```

That's it. Logs: `journalctl --user -u cryptikd -f`.

### rclone settings

```sh
rclone mount storagebox: ~/StorageBox --vfs-cache-mode full --dir-cache-time 30s
```

- `--vfs-cache-mode full` is required for writing.
- `--dir-cache-time 30s` makes changes made on other devices show up quickly.

## Command line

```sh
cryptik unlock ~/StorageBox/MyVault
cryptik lock   ~/StorageBox/MyVault          # -force if files are still open
cryptik status
cryptik create ~/StorageBox "New Vault"
cryptik passwd ~/StorageBox/MyVault
cryptik mount  ~/StorageBox/MyVault          # without the daemon; Ctrl-C locks
cryptik ls     ~/StorageBox/MyVault /
cryptik config                               # show the settings in use
```

## Configuration

Optional: `~/.config/cryptik/config.toml`. Changes apply on the next unlock.
[`data/config.example.toml`](data/config.example.toml) lists every setting.

```toml
mount_dir = "~/Vaults"
open_after_unlock = true
read_only = false
clean_thumbnails = true

[auto_lock]
on_suspend = true
on_screen_lock = false
idle_minutes = 0          # 0 = never
force = false             # also lock vaults with open files

[[vault]]                 # per-vault overrides
path = "~/StorageBox/Personal"
mount_point = "~/Documents/Private"
```

## Good to know

- **Your keys stay in memory only.** Locking wipes them. Decrypted files only
  exist in the mounted view, nothing is written to disk.
- **Locking with files open** fails and tells you which programs are using
  them. Force-lock still locks; those programs then get errors, never your data.
- **Don't edit the same file on two devices at the same time.** Over
  SFTP/rclone the last save wins.
- **After changing the password on another device,** remove and re-add the
  vault in the Cryptomator app if it keeps accepting the old password.
- Supports vault format 8 (Cryptomator 1.6 and later) with password vaults.

## How it's tested

- **Against Cryptomator itself.** `interop/run.sh` uses the Cryptomator
  library to write vaults that cryptik must read, and cryptik writes vaults
  the library must read. This covers both encryption modes, long names,
  renames, partial writes, password changes and sync conflicts.
- **Fuzzing.** Over 100 million random and damaged inputs, including vaults
  corrupted at random, without a crash, hang or wrong result.
- **Connection drops.** The connection is cut at every byte of a save. The
  program saving always gets an error, at most one 32 KiB block is lost, and
  saving again afterwards works.

## Development

```sh
scripts/dev.sh       # build and run from the source tree; Ctrl-C undoes everything
go test -race ./...  # works on macOS too; mounting needs Linux
```

| Folder | What's in it |
|---|---|
| `internal/primitive` | AES-SIV, AES-CMAC, AES key wrap |
| `internal/vault` | masterkey, vault config, name and content encryption |
| `internal/cryptofs` | the decrypted view: list, read, write, rename, conflicts |
| `internal/fusefs` | FUSE mount |
| `internal/manager` | unlock, lock, create and password change |
| `cmd/cryptikd`, `cmd/cryptik` | daemon (D-Bus, auto-lock) and CLI |
| `nautilus/cryptik.py` | Nautilus extension |

## Credits

cryptik is an independent project. It is **not affiliated with, endorsed by
or supported by Cryptomator or Skymatic GmbH**. "Cryptomator" is their
trademark, used here only to say which vaults cryptik opens.

Thanks to the Cryptomator team for documenting the vault format openly. The
sync-conflict handling (`internal/cryptofs/conflict.go`) follows the logic of
their [cryptofs](https://github.com/cryptomator/cryptofs) library
(AGPL-3.0), so that both pick the same names for conflict copies.

## License

[MIT](LICENSE)
