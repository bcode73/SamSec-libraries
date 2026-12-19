#!/bin/sh
# Build the samsec-lab binaries and publish them to Cloudflare R2, so that
# "curl -fsSL https://get.samsec.com.ng/lab | sh" installs the new version.
#
# samsec-lab ships on the same get.samsec.com.ng distribution as the samsec
# CLI, under its own object names, so the two never collide:
#
#   R2 key                      served at
#   samsec-lab-<os>-<arch>      https://get.samsec.com.ng/bin/samsec-lab-<os>-<arch>
#   lab                         https://get.samsec.com.ng/lab        (POSIX installer)
#   lab.ps1                     https://get.samsec.com.ng/lab.ps1    (Windows installer)
#
# The get.samsec.com.ng Worker serves any R2 key generically, so no Worker
# change is needed to add these paths.
set -eu

VERSION=""
BUCKET="samsec-dist"
ACCOUNT_ID="${CLOUDFLARE_ACCOUNT_ID:-745d7c4f1d69fd5afe3b259de147858b}"
SKIP_INSTALL=0
DEST="https://get.samsec.com.ng"

usage() {
  cat <<'EOF'
release.sh - build and publish a samsec-lab release to Cloudflare R2

USAGE:
  ./release.sh <version> [options]

ARGUMENTS:
  <version>              Version string to stamp into the binary, e.g. 0.1.0.
                         The leading "v" is optional and is stripped.

OPTIONS:
  --version <v>          Same as the positional version argument.
  --bucket <name>        R2 bucket to publish to (default: samsec-dist).
  --account <id>         Cloudflare account id.
  --skip-install         Do not re-upload the install scripts.
  -h, --help             Show this help and exit.

ENVIRONMENT:
  CLOUDFLARE_API_TOKEN   A token with R2 edit on the bucket. Not required when
                         running inside an environment whose proxy already
                         authenticates api.cloudflare.com.

Platforms built: linux, darwin and windows, each on amd64 and arm64.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --bucket) BUCKET="${2:-}"; shift 2 ;;
    --account) ACCOUNT_ID="${2:-}"; shift 2 ;;
    --skip-install) SKIP_INSTALL=1; shift ;;
    -*) echo "release: unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)
      if [ -z "$VERSION" ]; then VERSION="$1"; shift
      else echo "release: unexpected argument: $1" >&2; exit 2; fi
      ;;
  esac
done

if [ -z "$VERSION" ]; then
  echo "release: a version is required (e.g. ./release.sh 0.1.0)" >&2
  exit 2
fi
VERSION="${VERSION#v}"

cd "$(dirname "$0")"
if [ ! -f main.go ]; then
  echo "release: run this from the samsec-lab directory (main.go not found)" >&2
  exit 1
fi

API="https://api.cloudflare.com/client/v4/accounts/$ACCOUNT_ID/r2/buckets/$BUCKET/objects"
AUTH=""
[ -n "${CLOUDFLARE_API_TOKEN:-}" ] && AUTH="-H Authorization:Bearer\ $CLOUDFLARE_API_TOKEN"

put() {
  key="$1"; file="$2"; ctype="$3"
  attempt=1
  while :; do
    # shellcheck disable=SC2086
    code=$(curl -s -o /tmp/samsec-lab-release-resp.json -w "%{http_code}" -X PUT \
      "$API/$key" $AUTH -H "Content-Type: $ctype" --data-binary @"$file")
    if [ "$code" = "200" ]; then echo "  uploaded $key"; return 0; fi
    if [ "$code" = "429" ] && [ "$attempt" -le 5 ]; then
      sleep $((attempt * 2)); attempt=$((attempt + 1)); continue
    fi
    echo "release: upload of $key failed (HTTP $code):" >&2
    cat /tmp/samsec-lab-release-resp.json >&2; echo >&2
    exit 1
  done
}

echo "release: building samsec-lab $VERSION"
rm -rf dist && mkdir -p dist
for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${pair%/*}; arch=${pair#*/}
  ext=""; [ "$os" = "windows" ] && ext=".exe"
  out="dist/samsec-lab-$os-$arch$ext"
  echo "  building $os/$arch"
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
    go build -ldflags "-s -w -X main.version=$VERSION" -o "$out" .
done

echo "release: publishing to r2://$BUCKET"
for f in dist/samsec-lab-*; do
  put "$(basename "$f")" "$f" "application/octet-stream"
  sleep 1
done

if [ "$SKIP_INSTALL" -eq 0 ]; then
  put "lab" "install.sh" "text/plain"
  put "lab.ps1" "install.ps1" "text/plain"
fi

echo
echo "release: samsec-lab $VERSION is live"
echo "  install: curl -fsSL $DEST/lab | sh"
if curl -fsS -o /dev/null "$DEST/lab"; then
  echo "  verified: $DEST/lab responds"
else
  echo "  warning: could not reach $DEST/lab, check the Worker" >&2
fi
