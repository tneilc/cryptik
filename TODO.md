# TODO

- [x] **FUSE getattr/setattr ignores the file handle** (`internal/fusefs/fusefs.go:193-222,403-409`, `internal/cryptofs/fs.go:301-332`, `internal/cryptofs/write.go:238-253`)
  - `nodeBase.getattr` always stats the ciphertext path from the entry, and `fileNode.Getattr` ignores the `FileHandle`. `setattr` only uses the handle for size, not mtime.
  - `unlink()` + `fstat()` on an open fd returns `ENOENT`.
  - Rename over an open destination makes the old inode report the moved source file's metadata because the path now points at the new file.
  - Fix: implement `Getattr`/`Setattr` on `fileNode` using the passed `*fileHandle`, and keep per-open-file size/mtime independent of the ciphertext path.

- [x] **Make password-change temp file safe** (`internal/vault/masterkey.go:210-238`)
  - Fixed temp name `masterkey.cryptomator.cryptik-new` is opened with `O_CREATE|O_TRUNC`, following symlinks and allowing overwrite of arbitrary files on a synced/server vault; `os.Rename` then moves the symlink over the real masterkey.
  - Concurrent password changes share the same temp path, so one can truncate/replace the other's file between verification and rename.
  - Fix: use a unique temp file created with `O_EXCL|O_NOFOLLOW` in the vault dir, fsync the directory after rename, and serialize password changes.

- [x] **Make `Rename` non-destructive / atomic** (`internal/cryptofs/write.go:334-359,378-416`)
  - Existing destinations are deleted before `f.move` runs; if the move fails, destination data is lost.
  - `move()` is multi-step: shortened→shortened file rename does `os.Rename` then writes `name.c9s`. If that write fails, the file is hidden/undecryptable; same for dir/symlink form conversions.
  - Fix: update metadata before the final rename where possible, roll back on failure, and only remove the destination after a successful move (or use rename-over-existing where supported).

- [x] **Fix zero-length `WriteAt` past EOF** (`internal/cryptofs/file.go:249-268`)
  - `WriteAt(nil, 100)` on an empty file grows it to 100 zero bytes; POSIX count-0 writes must not change size.
  - `off + int64(len(p))` is also not overflow-checked; huge offsets can wrap and report success.
  - Fix: return early after `begin(true)` when `len(p) == 0`, and reject overflowing offsets/sizes.

- [x] **Move thumbnail cleanup after mountpoint validation** (`internal/manager/manager.go:162-182`)
  - `cleanThumbnails` runs before `prepareMountpoint` and `vault.Open`. If `mount_point` points at a non-empty real folder or unlock fails, thumbnails under it are deleted even though the mount is refused.
  - Fix: only clean after `prepareMountpoint` succeeds (and ideally only for a confirmed vault mountpoint).

- [x] **Truncate conflict alternative names by byte length too** (`internal/cryptofs/conflict.go:194-207,279-298`)
  - `alternativeNames` limits by UTF-16 units, not bytes, while `validName` enforces 255 bytes. Long multibyte names produce alternatives rejected on every attempt, leaving conflict copies hidden forever.
  - Fix: truncate generated alternatives by UTF-8 byte length as well as UTF-16 units.

- [x] **Harden vault file creation against symlinks/races** (`internal/vault/vault.go:228-237`)
  - `vault.Create` checks the directory is empty then writes fixed filenames with `os.WriteFile`, which follows symlinks and can race a concurrent sync tool.
  - Fix: use `O_EXCL|O_NOFOLLOW` or create files before exposing the directory.

- [x] **Verify `versionMac` when loading the masterkey** (`internal/vault/masterkey.go:91-129`)
  - `loadMasterkey` ignores `versionMac`; integrity impact is limited because the version is fixed to `999`, but it is an existing Cryptomator check.
