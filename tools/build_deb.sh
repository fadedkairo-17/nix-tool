#!/bin/sh
# Builds dist/nix-tool_<version>_all.deb for Debian, Ubuntu, Mint, Pop!_OS and friends.
#
#   sh tools/build_deb.sh
#
# Needs dpkg-deb (already on every Debian-based system) and python3.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
VERSION=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$ROOT/nixtool/__init__.py")
[ -n "$VERSION" ] || { echo "could not read the version" >&2; exit 1; }
command -v dpkg-deb >/dev/null 2>&1 || { echo "dpkg-deb is missing; run this on a Debian-based system" >&2; exit 1; }

STAGE=$(mktemp -d)            # built in a temp folder so file modes are right on any filesystem
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/nix-tool_${VERSION}_all"
LIB="$PKG/usr/lib/nix-tool"

install -d -m 755 "$PKG/DEBIAN" "$LIB/nixtool/data" "$PKG/usr/bin" "$PKG/usr/share/applications" \
    "$PKG/usr/share/icons/hicolor/256x256/apps" "$PKG/usr/share/doc/nix-tool"
install -m 644 "$ROOT/nix-tool.py" "$LIB/nix-tool.py"
for f in "$ROOT"/nixtool/*.py; do install -m 644 "$f" "$LIB/nixtool/"; done
for f in "$ROOT"/nixtool/data/*; do install -m 644 "$f" "$LIB/nixtool/data/"; done
install -m 644 "$ROOT/nixtool/data/logo.png" "$PKG/usr/share/icons/hicolor/256x256/apps/nix-tool.png"
install -m 644 "$ROOT/LICENSE" "$PKG/usr/share/doc/nix-tool/copyright"
install -m 644 "$ROOT/README.md" "$PKG/usr/share/doc/nix-tool/README.md"

# Finds its files relative to itself, so it also works from an unpacked copy.
cat > "$PKG/usr/bin/nix-tool" <<'EOF'
#!/bin/sh
HERE=$(dirname -- "$(readlink -f -- "$0")")
exec python3 "$HERE/../lib/nix-tool/nix-tool.py" "$@"
EOF
chmod 755 "$PKG/usr/bin/nix-tool"

cat > "$PKG/usr/share/applications/nix-tool.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Nix Tool
Comment=Minecraft screenshare scanner
Exec=nix-tool --gui
Icon=nix-tool
Terminal=false
Categories=Utility;Game;
Keywords=minecraft;screenshare;anticheat;
EOF
chmod 644 "$PKG/usr/share/applications/nix-tool.desktop"

SIZE=$(du -sk "$PKG/usr" | cut -f1)
cat > "$PKG/DEBIAN/control" <<EOF
Package: nix-tool
Version: $VERSION
Section: utils
Priority: optional
Architecture: all
Depends: python3 (>= 3.8)
Recommends: python3-tk
Installed-Size: $SIZE
Maintainer: fadedkairo-17 <fadedkairo-17@users.noreply.github.com>
Homepage: https://github.com/fadedkairo-17/nix-tool
Description: read-only Minecraft screenshare scanner
 Nix Tool looks for Minecraft cheat clients, injected code and leftover
 traces on the computer it is run on, and reports exactly where each trace
 was found. It only reads: nothing is changed, deleted or uploaded.
 .
 Run "nix-tool" in a terminal, or "nix-tool --gui" for the window (the
 window needs python3-tk).
EOF

mkdir -p "$ROOT/dist"
OUT="$ROOT/dist/nix-tool_${VERSION}_all.deb"
dpkg-deb --build --root-owner-group "$PKG" "$OUT" >/dev/null
echo "Built $OUT"
