#!/usr/bin/env sh
# Install the latest samsec release binary.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/bcode73/SamSec-libraries/main/install.sh | sh
#
# Override the install directory with PREFIX, e.g. PREFIX=$HOME/.local sh install.sh

set -eu

REPO="bcode73/SamSec-libraries"
BINARY="samsec"
PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="$PREFIX/bin"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$arch" in
	x86_64 | amd64) arch="amd64" ;;
	aarch64 | arm64) arch="arm64" ;;
	*)
		echo "unsupported architecture: $arch" >&2
		exit 1
		;;
esac

case "$os" in
	linux | darwin) ;;
	*)
		echo "unsupported OS: $os" >&2
		exit 1
		;;
esac

asset="${BINARY}-${os}-${arch}"
url="https://github.com/${REPO}/releases/latest/download/${asset}"

tmp="$(mktemp)"
echo "downloading $asset"
if ! curl -fsSL "$url" -o "$tmp"; then
	echo "download failed. no release binary for ${os}/${arch} yet." >&2
	echo "build from source instead: go install github.com/${REPO}/cmd/${BINARY}@latest" >&2
	rm -f "$tmp"
	exit 1
fi

chmod +x "$tmp"
if [ -w "$BIN_DIR" ]; then
	mv "$tmp" "$BIN_DIR/$BINARY"
else
	echo "installing to $BIN_DIR needs sudo"
	sudo mv "$tmp" "$BIN_DIR/$BINARY"
fi

echo "installed $BINARY to $BIN_DIR"
"$BIN_DIR/$BINARY" --version || true
