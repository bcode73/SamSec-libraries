#!/bin/sh
# samsec-lab installer. Downloads the samsec-lab binary for your platform.
#
# Usage:
#   curl -fsSL https://get.samsec.com.ng/lab | sh
#
# Override the install directory with SAMSEC_LAB_INSTALL, e.g.
#   SAMSEC_LAB_INSTALL="$HOME/.local/bin" sh -c "$(curl -fsSL https://get.samsec.com.ng/lab)"
#
# samsec-lab is an offline training lab for LLM/AI security. It runs entirely
# on your machine and probes nothing external.
set -e

BASE="https://get.samsec.com.ng"
DEST="${SAMSEC_LAB_INSTALL:-/usr/local/bin}"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "samsec-lab: unsupported architecture: $arch" >&2; exit 1 ;;
esac
case "$os" in
  linux|darwin) ;;
  *) echo "samsec-lab: unsupported OS: $os (Linux and macOS are supported)" >&2; exit 1 ;;
esac

bin="samsec-lab-$os-$arch"
tmp=$(mktemp)
echo "samsec-lab: downloading $os/$arch build..."
curl -fsSL "$BASE/bin/$bin" -o "$tmp"
chmod +x "$tmp"

target="$DEST/samsec-lab"
if [ -w "$DEST" ]; then
  mv "$tmp" "$target"
else
  echo "samsec-lab: installing to $DEST (needs sudo)"
  sudo mv "$tmp" "$target"
fi

echo "samsec-lab: installed at $target"
case ":$PATH:" in
  *":$DEST:"*) ;;
  *) echo "samsec-lab: note: $DEST is not on your PATH; add it or move the binary" >&2 ;;
esac
"$target" --version 2>/dev/null || true
echo "samsec-lab: run 'samsec-lab start' and open http://127.0.0.1:8080"
