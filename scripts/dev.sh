#!/usr/bin/env bash
# Run cryptik from the source tree without installing anything system-wide.
#
#   scripts/dev.sh          build, link the Nautilus extension into ~/.local,
#                           restart Nautilus, run cryptikd here in the foreground
#   scripts/dev.sh unlink   remove the extension link again
#
# Extra arguments go to cryptikd, e.g. `scripts/dev.sh -fuse-debug`.
# To see the extension's own logs, run in a second terminal:
#   nautilus -q; CRYPTIK_DEBUG=1 nautilus
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
ext_dir="${XDG_DATA_HOME:-$HOME/.local/share}/nautilus-python/extensions"
link="$ext_dir/cryptik.py"

die()  { echo "dev.sh: $*" >&2; exit 1; }
warn() { echo "dev.sh: warning: $*" >&2; }

if [[ "${1:-}" == "unlink" ]]; then
	rm -f "$link"
	nautilus -q 2>/dev/null || true
	echo "Removed $link (Nautilus restarts without it next time you open it)."
	exit 0
fi

command -v go >/dev/null          || die "Go is missing: sudo pacman -S go"
command -v fusermount3 >/dev/null || die "FUSE is missing: sudo pacman -S fuse3"
python3 -c 'import gi; gi.require_version("Nautilus", "4.0")' 2>/dev/null \
	|| die "nautilus-python is missing: sudo pacman -S python-nautilus"

if [[ -e /usr/share/nautilus-python/extensions/cryptik.py ]]; then
	warn "the installed package's extension is also present, so menu items will show twice"
fi
if systemctl --user is-active --quiet cryptikd 2>/dev/null; then
	echo "Stopping the installed cryptikd so this one can take its place..."
	systemctl --user stop cryptikd
fi

make -C "$root" build >/dev/null
mkdir -p "$ext_dir"
ln -sfn "$root/nautilus/cryptik.py" "$link"
nautilus -q 2>/dev/null || true

cat <<EOF
Extension linked: $link -> nautilus/cryptik.py
Nautilus was restarted; open it and right-click a vault folder.
Running cryptikd in the foreground. Ctrl-C stops it and locks all vaults.

EOF
exec "$root/bin/cryptikd" -v "$@"
