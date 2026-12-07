#!/bin/sh
# Build the OS package-manager artifacts from the binaries in dist/: a signed
# APT repository, a Homebrew formula, and a Scoop manifest. Everything lands in
# pkgdist/ under the exact keys it is served from on get.samsec.com.ng.
#
# Requires: the binaries already built in dist/, plus gpg, dpkg-deb, gzip and
# sha256sum. The signing key is taken from the current GNUPGHOME; pass its id or
# email as GPG_KEY_ID.
set -eu

VERSION="${1:-}"
BASE="https://get.samsec.com.ng"
GPG_KEY_ID="${GPG_KEY_ID:-packages@samsec.com.ng}"

if [ -z "$VERSION" ]; then
  echo "packages: usage: packages.sh <version>" >&2
  exit 2
fi
VERSION="${VERSION#v}"

cd "$(dirname "$0")/.."
[ -d dist ] || { echo "packages: dist/ not found, build the binaries first" >&2; exit 1; }

OUT="pkgdist"
APT="$OUT/apt"
rm -rf "$OUT"
mkdir -p "$APT/pool/main" "$OUT/brew" "$OUT/scoop"

sha() { sha256sum "$1" | cut -d' ' -f1; }

# --- APT: one .deb per architecture -----------------------------------------
build_deb() {
  arch="$1"; gobin="dist/samsec-linux-$arch"
  [ -f "$gobin" ] || { echo "packages: missing $gobin" >&2; exit 1; }
  root=$(mktemp -d)
  mkdir -p "$root/usr/bin" "$root/DEBIAN"
  install -m0755 "$gobin" "$root/usr/bin/samsec"
  cat > "$root/DEBIAN/control" <<CTRL
Package: samsec
Version: $VERSION
Section: utils
Priority: optional
Architecture: $arch
Maintainer: SamSec <packages@samsec.com.ng>
Homepage: https://samsec.com.ng/tools
Description: External reconnaissance and web and API assessment toolkit
 SamSec runs external reconnaissance against a domain and turns the results
 into a graded report you can act on or hand to a client. For authorized
 security testing only.
CTRL
  dpkg-deb --build --root-owner-group "$root" "$APT/pool/main/samsec_${VERSION}_${arch}.deb" >/dev/null
  rm -rf "$root"
}

# --- APT: Packages index per architecture -----------------------------------
gen_packages() {
  arch="$1"
  deb="$APT/pool/main/samsec_${VERSION}_${arch}.deb"
  rel="pool/main/samsec_${VERSION}_${arch}.deb"
  dir="$APT/dists/stable/main/binary-$arch"
  mkdir -p "$dir"
  {
    dpkg-deb -f "$deb"
    printf 'Filename: %s\n' "$rel"
    printf 'Size: %s\n' "$(stat -c%s "$deb")"
    printf 'MD5sum: %s\n' "$(md5sum "$deb" | cut -d' ' -f1)"
    printf 'SHA1: %s\n' "$(sha1sum "$deb" | cut -d' ' -f1)"
    printf 'SHA256: %s\n' "$(sha "$deb")"
    printf '\n'
  } > "$dir/Packages"
  gzip -9c "$dir/Packages" > "$dir/Packages.gz"
}

# --- APT: signed Release ------------------------------------------------------
gen_release() {
  d="$APT/dists/stable"
  (
    cd "$d"
    {
      echo "Origin: SamSec"
      echo "Label: SamSec"
      echo "Suite: stable"
      echo "Codename: stable"
      echo "Components: main"
      echo "Architectures: amd64 arm64"
      echo "Date: $(date -Ru | sed 's/+0000/GMT/')"
      echo "SHA256:"
      for f in main/binary-amd64/Packages main/binary-amd64/Packages.gz \
               main/binary-arm64/Packages main/binary-arm64/Packages.gz; do
        printf ' %s %s %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c%s "$f")" "$f"
      done
    } > Release
    gpg --batch --yes --default-key "$GPG_KEY_ID" -abs -o Release.gpg Release
    gpg --batch --yes --default-key "$GPG_KEY_ID" --clearsign -o InRelease Release
  )
}

for arch in amd64 arm64; do
  build_deb "$arch"
  gen_packages "$arch"
done
gen_release
gpg --armor --export "$GPG_KEY_ID" > "$APT/key.asc"

# --- Homebrew formula ---------------------------------------------------------
DARM=$(sha dist/samsec-darwin-arm64)
DAMD=$(sha dist/samsec-darwin-amd64)
LARM=$(sha dist/samsec-linux-arm64)
LAMD=$(sha dist/samsec-linux-amd64)
cat > "$OUT/brew/samsec.rb" <<RB
class Samsec < Formula
  desc "External reconnaissance and web and API assessment toolkit"
  homepage "https://samsec.com.ng/tools"
  version "$VERSION"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "$BASE/bin/samsec-darwin-arm64"
      sha256 "$DARM"
    else
      url "$BASE/bin/samsec-darwin-amd64"
      sha256 "$DAMD"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "$BASE/bin/samsec-linux-arm64"
      sha256 "$LARM"
    else
      url "$BASE/bin/samsec-linux-amd64"
      sha256 "$LAMD"
    end
  end

  def install
    bin.install Dir["samsec-*"].first => "samsec"
  end

  test do
    assert_match "samsec version", shell_output("#{bin}/samsec --version")
  end
end
RB

# --- Scoop manifest -----------------------------------------------------------
WAMD=$(sha dist/samsec-windows-amd64.exe)
WARM=$(sha dist/samsec-windows-arm64.exe)
cat > "$OUT/scoop/samsec.json" <<JSON
{
  "version": "$VERSION",
  "description": "External reconnaissance and web and API assessment toolkit",
  "homepage": "https://samsec.com.ng/tools",
  "license": "MIT",
  "architecture": {
    "64bit": {
      "url": "$BASE/bin/samsec-windows-amd64.exe",
      "hash": "$WAMD",
      "bin": [["samsec-windows-amd64.exe", "samsec"]]
    },
    "arm64": {
      "url": "$BASE/bin/samsec-windows-arm64.exe",
      "hash": "$WARM",
      "bin": [["samsec-windows-arm64.exe", "samsec"]]
    }
  },
  "checkver": {
    "url": "$BASE/scoop/samsec.json",
    "jsonpath": "$.version"
  }
}
JSON

echo "packages: built APT repo, Homebrew formula and Scoop manifest in $OUT/"
find "$OUT" -type f | sort
