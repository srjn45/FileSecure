#!/bin/sh
# Installs this FileSecure bundle (with its own Java runtime) for the current user: no root, no sudo.
#   ~/.local/share/filesecure/   the program and its runtime
#   ~/.local/bin/secure          a link to its launcher
set -eu
cd "$(dirname "$0")"

if [ -n "${SUDO_USER:-}" ]; then
    echo "Run this without sudo: FileSecure installs into your own home folder." >&2
    exit 1
fi

# downloaded with a browser on macOS, the runtime is quarantined and would be refused: this copy is trusted
if [ "$(uname -s)" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
    xattr -dr com.apple.quarantine . 2>/dev/null || true
fi

./runtime/bin/java -version >/dev/null 2>&1 || {
    echo "The Java runtime in this folder doesn't run on this computer. Is this the bundle for $(uname -s) $(uname -m)?" >&2
    exit 1
}

bin="$HOME/.local/bin"
share="$HOME/.local/share/filesecure"
mkdir -p "$bin" "$(dirname "$share")"
# copy next to the old install, then swap, so a failed copy leaves the old one working
rm -rf "$share.new"
mkdir "$share.new"
cp -R . "$share.new/"
rm -rf "$share.old"
if [ -e "$share" ]; then
    mv "$share" "$share.old"
fi
mv "$share.new" "$share"
rm -rf "$share.old"
chmod 755 "$share/secure"
rm -f "$bin/secure"
ln -s "$share/secure" "$bin/secure"
echo "Installed $bin/secure ($("$bin/secure" --version))"

found=$(command -v secure || true)
if [ "$found" != "$bin/secure" ]; then
    if [ -n "$found" ]; then
        echo "Warning: 'secure' currently runs $found (an older FileSecure?)."
    fi
    echo "Put this line at the end of ~/.profile (or your shell's startup file), then log in again:"
    echo "    export PATH=\"\$HOME/.local/bin:\$PATH\""
fi
