#!/bin/sh
# Installs FileSecure 4 for the current user: no root, no sudo.
#   ~/.local/bin/secure                    the command
#   ~/.local/share/filesecure/secure.jar   the program
set -eu
cd "$(dirname "$0")"

if [ -n "${SUDO_USER:-}" ]; then
    echo "Run this without sudo: FileSecure 4 installs into your own home folder." >&2
    exit 1
fi

bin="$HOME/.local/bin"
share="$HOME/.local/share/filesecure"
mkdir -p "$bin" "$share"
# copy under a temporary name, then rename, so a running copy is never half overwritten
cp secure.jar "$share/secure.jar.new"
chmod 644 "$share/secure.jar.new"
mv -f "$share/secure.jar.new" "$share/secure.jar"
cp secure "$bin/secure.new"
chmod 755 "$bin/secure.new"
mv -f "$bin/secure.new" "$bin/secure"
echo "Installed $bin/secure"

command -v java >/dev/null 2>&1 || echo "Warning: java was not found. FileSecure needs Java 8 or later."
found=$(command -v secure || true)
if [ "$found" != "$bin/secure" ]; then
    if [ -n "$found" ]; then
        echo "Warning: 'secure' currently runs $found (an older FileSecure?)."
    fi
    echo "Put this line at the end of ~/.profile (or your shell's startup file), then log in again:"
    echo "    export PATH=\"\$HOME/.local/bin:\$PATH\""
fi
