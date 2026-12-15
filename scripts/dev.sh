#!/usr/bin/env bash
# Run cryptik from the source tree without installing anything system-wide.
#
#   scripts/dev.sh          build, link the Nautilus extension into ~/.local,
#                           restart Nautilus, run cryptikd here in the foreground.
#                           Ctrl-C locks all vaults, removes the link and
#                           restarts Nautilus, so nothing is left behind.
#   scripts/dev.sh unlink   remove the link by hand (e.g. after a crash)
#
# Extra arguments go to cryptikd, e.g. `scripts/dev.sh -fuse-debug`.
# To see the extension's own logs, run in a second terminal:
#   nautilus -q; CRYPTIK_DEBUG=1 nautilus
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
ext_dir="${XDG_DATA_HOME:-$HOME/.local/share}/nautilus-python/extensions"
link="$ext_dir/cryptik.py"
target="$root/nautilus/cryptik.py"

die()  { echo "dev.sh: $*" >&2; exit 1; }
warn() { echo "dev.sh: warning: $*" >&2; }

# unlink removes the extension link, but only if it is ours, and restarts
# Nautilus so the menu items disappear.
unlink_extension() {
	if [[ -L "$link" && "$(readlink "$link")" == "$target" ]]; then
		rm -f "$link"
		nautilus -q 2>/dev/null || true
		echo "Extension unlinked and Nautilus restarted; nothing from this session is left installed."
	fi
}

if [[ "${1:-}" == "unlink" ]]; then
	unlink_extension
	exit 0
fi

command -v go >/dev/null          || die "Go is missing: sudo pacman -S go"
command -v fusermount3 >/dev/null || die "FUSE is missing: sudo pacman -S fuse3"
if command -v pacman >/dev/null && ! pacman -Q python-nautilus >/dev/null 2>&1; then
	die "nautilus-python is missing: sudo pacman -S python-nautilus"
fi
# Nautilus runs extensions with the system Python, not whatever python3 is
# first in PATH (venv, pyenv, conda...), so check with that one.
if ! gi_err=$(/usr/bin/python3 -c '
import gi
for v in ("4.1", "4.0"):
    try:
        gi.require_version("Nautilus", v)
        break
    except ValueError:
        pass
gi.require_version("Adw", "1")
from gi.repository import Nautilus, Adw' 2>&1); then
	die "the system Python can't load what the extension needs:
$gi_err
(needs packages: libnautilus-extension, python-gobject, libadwaita)"
fi

if [[ -e /usr/share/nautilus-python/extensions/cryptik.py ]]; then
	warn "the installed package's extension is also present, so menu items will show twice"
fi
if [[ -e "$link" && ! ( -L "$link" && "$(readlink "$link")" == "$target" ) ]]; then
	die "$link exists and isn't this checkout's link; move it away first"
fi
if systemctl --user is-active --quiet cryptikd 2>/dev/null; then
	echo "Stopping the installed cryptikd so this one can take its place..."
	systemctl --user stop cryptikd
fi

make -C "$root" build >/dev/null
mkdir -p "$ext_dir"
ln -sfn "$target" "$link"
# From here on, always clean up: normal exit, Ctrl-C, closed terminal, errors.
trap unlink_extension EXIT
nautilus -q 2>/dev/null || true

cat <<EOF
Extension linked: $link -> nautilus/cryptik.py
Nautilus was restarted; open it and right-click a vault folder.
Running cryptikd in the foreground. Ctrl-C locks all vaults and unlinks the extension.

EOF

# Ctrl-C (or a closed terminal) reaches cryptikd too, which locks every vault
# and exits. The no-op traps keep this script alive until it has finished,
# so the EXIT trap runs after the vaults are locked, not before.
trap ':' INT TERM HUP
status=0
"$root/bin/cryptikd" -v "$@" || status=$?
exit "$status"
