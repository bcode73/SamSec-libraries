#!/bin/sh
# SamSec installer. Downloads the samsec binary for your platform.
#
# Usage:
#   curl -fsSL https://get.samsec.com.ng | sh
#
# Override the install directory with SAMSEC_INSTALL, e.g.
#   SAMSEC_INSTALL="$HOME/.local/bin" sh install.sh
#
# Run this only to install tooling you intend to use for authorized testing.
set -e

BASE="https://get.samsec.com.ng"
DEST="${SAMSEC_INSTALL:-/usr/local/bin}"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "samsec: unsupported architecture: $arch" >&2; exit 1 ;;
esac
case "$os" in
  linux|darwin) ;;
  *) echo "samsec: unsupported OS: $os (Linux and macOS are supported)" >&2; exit 1 ;;
esac

bin="samsec-$os-$arch"
tmp=$(mktemp)
echo "samsec: downloading $os/$arch build..."
curl -fsSL "$BASE/bin/$bin" -o "$tmp"
chmod +x "$tmp"

target="$DEST/samsec"
if [ -w "$DEST" ]; then
  mv "$tmp" "$target"
else
  echo "samsec: installing to $DEST (needs sudo)"
  sudo mv "$tmp" "$target"
fi

echo "samsec: installed at $target"
case ":$PATH:" in
  *":$DEST:"*) ;;
  *) echo "samsec: note: $DEST is not on your PATH; add it or move the binary" >&2 ;;
esac
"$target" --version 2>/dev/null || true
