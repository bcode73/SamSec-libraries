#!/bin/sh
# Build the samsec binaries and publish them to Cloudflare R2, so that
# "curl -fsSL https://get.samsec.com.ng | sh" installs the new version.
#
# This is the whole release: it cross-compiles every supported platform,
# uploads each binary to the R2 bucket, and refreshes the hosted install
# script from this repository's install.sh.
set -eu

VERSION=""
BUCKET="samsec-dist"
ACCOUNT_ID="${CLOUDFLARE_ACCOUNT_ID:-745d7c4f1d69fd5afe3b259de147858b}"
SKIP_INSTALL=0
SKIP_PACKAGES=0
DEST="https://get.samsec.com.ng"

usage() {
  cat <<'EOF'
release.sh - build and publish a samsec release to Cloudflare R2

USAGE:
  ./release.sh <version> [options]
  ./release.sh --version 0.2.0

ARGUMENTS:
  <version>              Version string to stamp into the binary, e.g. 0.2.0.
                         The leading "v" is optional and is stripped.

OPTIONS:
  --version <v>          Same as the positional version argument.
  --bucket <name>        R2 bucket to publish to (default: samsec-dist).
  --account <id>         Cloudflare account id (default: $CLOUDFLARE_ACCOUNT_ID
                         or the built-in SamSec account).
  --skip-install         Do not re-upload the install scripts.
  --skip-packages        Do not build or publish the APT, Homebrew and Scoop
                         artifacts, only the binaries and install scripts.
  -h, --help             Show this help and exit.

ENVIRONMENT:
  CLOUDFLARE_API_TOKEN   Required. A token with R2 edit on the bucket.
  CLOUDFLARE_ACCOUNT_ID  Optional. Overrides the default account id.
  GPG_KEY_ID             APT signing key id or email in the active GNUPGHOME.
                         Defaults to packages@samsec.com.ng. Packaging is
                         skipped when gpg or dpkg-deb is not installed.

EXAMPLES:
  CLOUDFLARE_API_TOKEN=xxxx ./release.sh 0.2.0
  CLOUDFLARE_API_TOKEN=xxxx GPG_KEY_ID=packages@samsec.com.ng ./release.sh 0.2.0
  CLOUDFLARE_API_TOKEN=xxxx ./release.sh 0.2.0 --skip-packages

Platforms built: linux, darwin and windows, each on amd64 and arm64.
Package channels: APT repository, Homebrew formula, Scoop manifest.
EOF
}

# Parse arguments. The version may be positional or come from --version.
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --bucket) BUCKET="${2:-}"; shift 2 ;;
    --account) ACCOUNT_ID="${2:-}"; shift 2 ;;
    --skip-install) SKIP_INSTALL=1; shift ;;
    --skip-packages) SKIP_PACKAGES=1; shift ;;
    -*) echo "release: unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)
      if [ -z "$VERSION" ]; then VERSION="$1"; shift
      else echo "release: unexpected argument: $1" >&2; exit 2; fi
      ;;
  esac
done

if [ -z "$VERSION" ]; then
  echo "release: a version is required (e.g. ./release.sh 0.2.0)" >&2
  echo "run ./release.sh --help for usage" >&2
  exit 2
fi
VERSION="${VERSION#v}"

if [ -z "${CLOUDFLARE_API_TOKEN:-}" ]; then
  echo "release: CLOUDFLARE_API_TOKEN is not set" >&2
  echo "export a token with R2 edit access, then run again" >&2
  exit 2
fi

# Run from the repository root so ./cmd/samsec and ./install.sh resolve.
cd "$(dirname "$0")"
if [ ! -d cmd/samsec ]; then
  echo "release: run this from the samsec repository (cmd/samsec not found)" >&2
  exit 1
fi

API="https://api.cloudflare.com/client/v4/accounts/$ACCOUNT_ID/r2/buckets/$BUCKET/objects"

# put uploads one file to R2, retrying when R2 asks us to slow down, and fails
# loudly on any other error.
put() {
  key="$1"; file="$2"; ctype="$3"
  attempt=1
  while :; do
    code=$(curl -s -o /tmp/samsec-release-resp.json -w "%{http_code}" -X PUT \
      "$API/$key" \
      -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
      -H "Content-Type: $ctype" \
      --data-binary @"$file")
    if [ "$code" = "200" ]; then
      echo "  uploaded $key"
      return 0
    fi
    if [ "$code" = "429" ] && [ "$attempt" -le 5 ]; then
      sleep $((attempt * 2))
      attempt=$((attempt + 1))
      continue
    fi
    echo "release: upload of $key failed (HTTP $code):" >&2
    cat /tmp/samsec-release-resp.json >&2; echo >&2
    exit 1
  done
}

echo "release: building samsec $VERSION"
rm -rf dist
mkdir -p dist

for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${pair%/*}; arch=${pair#*/}
  ext=""
  [ "$os" = "windows" ] && ext=".exe"
  out="dist/samsec-$os-$arch$ext"
  echo "  building $os/$arch"
  GOTOOLCHAIN=local GOOS="$os" GOARCH="$arch" \
    go build -ldflags "-s -w -X main.version=$VERSION" -o "$out" ./cmd/samsec
done

echo "release: publishing to r2://$BUCKET"
for f in dist/samsec-*; do
  put "$(basename "$f")" "$f" "application/octet-stream"
  sleep 1
done

if [ "$SKIP_INSTALL" -eq 0 ]; then
  put "install.sh" "install.sh" "text/plain"
  put "install.ps1" "install.ps1" "text/plain"
fi

# Build and publish the APT repository, Homebrew formula and Scoop manifest.
# This needs a signing key, so it is skipped when the tools are not present.
if [ "$SKIP_PACKAGES" -eq 0 ]; then
  if command -v gpg >/dev/null 2>&1 && command -v dpkg-deb >/dev/null 2>&1; then
    echo "release: building OS packages"
    GPG_KEY_ID="${GPG_KEY_ID:-packages@samsec.com.ng}" ./scripts/packages.sh "$VERSION"
    echo "release: publishing OS packages to r2://$BUCKET"
    for key in $(cd pkgdist && find . -type f | sed 's|^\./||' | sort); do
      put "$key" "pkgdist/$key" "application/octet-stream"
      sleep 1
    done
  else
    echo "release: gpg or dpkg-deb missing, skipping OS packages" >&2
  fi
fi

echo
echo "release: samsec $VERSION is live"
echo "  install: curl -fsSL $DEST | sh"

# Confirm the installer is actually being served before declaring success.
if curl -fsS -o /dev/null "$DEST/install.sh"; then
  echo "  verified: $DEST/install.sh responds"
else
  echo "  warning: could not reach $DEST/install.sh, check the Worker" >&2
fi
