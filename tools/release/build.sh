#!/bin/bash
# Builds a release into dist/: the server for Linux (deb, rpm and plain
# program for amd64 and arm64) and Windows, the browser extensions,
# third-party licenses and, with the release key, the signed manifest of
# dist/release-V (the files that go on GitHub).
#   bash tools/release/build.sh 0.5.0 [release-notes.md]
set -euo pipefail
V=${1:?version}
NOTES=${2:-}
KEY=${PASSZIT_RELEASE_KEY:-/c/Users/Mili/Ai/release-keys/passzit-release.key}
cd "$(dirname "$0")/../.."
export GOTMPDIR=$PWD/.gotmp CGO_ENABLED=0
mkdir -p dist "$GOTMPDIR"
# Argon2id for the browser (embedded into the server).
go run ./tools/buildwasm
for arch in amd64 arm64; do
  GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$V" -o "dist/passzit-server-$V-linux-$arch" ./cmd/passzit-server
done
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$V" -o "dist/passzit-server-$V-windows-amd64.exe" ./cmd/passzit-server
# The helper that opens RDP, SSH and WinBox for the browser extension.
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$V" -o "dist/passzit-helper-$V-windows-amd64.exe" ./cmd/passzit-helper
for arch in amd64 arm64; do
  GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$V" -o "dist/passzit-helper-$V-linux-$arch" ./cmd/passzit-helper
done
# The command-line client.
for t in linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64; do
  ext=""; [ "${t%/*}" = windows ] && ext=".exe"
  GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -ldflags "-s -w -X main.version=$V" -o "dist/passzit-cli-$V-${t%/*}-${t#*/}$ext" ./cmd/passzit
done
# Browser extensions (Chromium browsers and Firefox), with their own version
# (extension/VERSION): an unchanged extension keeps it, so the stores need
# no new review.
EV=$(tr -d "[:space:]" < extension/VERSION)
go run ./tools/extpack -version "$EV" >/dev/null
# Licenses of everything linked into the programs (fails on an unknown license).
go run ./tools/licenses -out THIRD_PARTY_LICENSES.md "dist/passzit-server-$V-linux-amd64" "dist/passzit-server-$V-linux-arm64" "dist/passzit-server-$V-windows-amd64.exe" "dist/passzit-helper-$V-windows-amd64.exe" "dist/passzit-cli-$V-linux-amd64" "dist/passzit-cli-$V-windows-amd64.exe" ./tools/argon2wasm ./tools/qrwasm
# the programs carry this file themselves (licenses.go): it must be the one
# they were built with
git diff --quiet HEAD -- THIRD_PARTY_LICENSES.md || { echo "THIRD_PARTY_LICENSES.md changed: commit it and build again" >&2; exit 1; }
cp THIRD_PARTY_LICENSES.md "dist/THIRD_PARTY_LICENSES-$V.md"

# The MaxZit Launcher comes from the newest WatchZit release (built there);
# MAXZIT_LAUNCHER=path overrides it. Without it the packages offer only the
# PassZit helper. The downloaded files must match the signed manifest of
# that same WatchZit release (WatchZit's release key below, from
# internal/update of the WatchZit repository), or the build stops: the
# PassZit packages signed here carry them.
WATCHZIT_RELEASE_KEY="m6v0l8smmYzzu/067UcjEIa7OwhXq/npz9VngRrs/K0=" # gitleaks:allow (public key)
LAUNCHER=${MAXZIT_LAUNCHER:-}
if [ -z "$LAUNCHER" ]; then
  WZ=dist/watchzit-release
  rm -rf "$WZ" && mkdir -p "$WZ"
  rm -f dist/maxzit-launcher-*-windows-amd64.exe dist/maxzit-launcher-*-x64.msi
  # one download, so the files and the manifest come from the same release
  if gh release download --repo Max-Zit/watchzit --pattern "maxzit-launcher-*-windows-amd64.exe" --pattern "maxzit-launcher-*-x64.msi" \
       --pattern manifest.json --pattern manifest.json.sig --dir "$WZ" >/dev/null 2>&1 && ls "$WZ"/maxzit-launcher-*-windows-amd64.exe >/dev/null 2>&1; then
    for f in "$WZ"/maxzit-launcher-*; do
      go run ./tools/relsign verify -product watchzit -pubkey "$WATCHZIT_RELEASE_KEY" -dir "$WZ" -file "$(basename "$f")" ||
        { echo "error: $(basename "$f") does not match the signed WatchZit release" >&2; exit 1; }
    done
    cp "$WZ"/maxzit-launcher-* dist/
    LAUNCHER=$(ls dist/maxzit-launcher-*-windows-amd64.exe | head -1)
    echo "MaxZit Launcher: $LAUNCHER"
    # its installer with the setup wizard (WatchZit releases from 1.3.1 on)
    LAUNCHER_MSI=$(ls dist/maxzit-launcher-*-x64.msi 2>/dev/null | head -1 || true)
  else
    echo "note: the MaxZit Launcher could not be downloaded from the WatchZit release; packages offer only the PassZit helper"
  fi
fi

# Linux packages of the server.
NFPM="go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.43.0"
export VERSION=$V
for arch in amd64 arm64; do
  rm -rf bin/pkg && mkdir -p bin/pkg
  cp "dist/passzit-server-$V-linux-$arch" bin/pkg/passzit-server
  # programs users download from the console (Launcher page): the PassZit
  # helper for Windows and, when given, the MaxZit Launcher from the
  # WatchZit release (MAXZIT_LAUNCHER=path/to/maxzit-launcher-…-windows-amd64.exe)
  mkdir -p bin/pkg/downloads
  cp "dist/passzit-helper-$V-windows-amd64.exe" bin/pkg/downloads/passzit-helper.exe
  if [ -n "$LAUNCHER" ]; then cp "$LAUNCHER" bin/pkg/downloads/maxzit-launcher.exe; fi
  if [ -n "${LAUNCHER_MSI:-}" ]; then cp "$LAUNCHER_MSI" bin/pkg/downloads/maxzit-launcher-x64.msi; fi
  export ARCH=$arch
  rm -f "dist/passzit-server_${V}_$arch.deb" dist/passzit-server-"${V}"-1.*.rpm.$arch
  $NFPM package --config packaging/linux/nfpm-server.yaml --packager deb --target dist/ >/dev/null
  $NFPM package --config packaging/linux/nfpm-server.yaml --packager rpm --target dist/ >/dev/null
done

# What goes on GitHub, with the signed manifest.
R="dist/release-$V"
rm -rf "$R" && mkdir -p "$R"
cp "dist/passzit-server-$V-linux-amd64" "dist/passzit-server-$V-linux-arm64" "dist/passzit-server-$V-windows-amd64.exe" \
   "dist/passzit-server_${V}_amd64.deb" "dist/passzit-server_${V}_arm64.deb" \
   "dist/passzit-server-${V}-1.x86_64.rpm" "dist/passzit-server-${V}-1.aarch64.rpm" \
   "dist/passzit-extension-chromium-$EV.zip" "dist/passzit-extension-firefox-$EV.zip" \
   "dist/passzit-helper-$V-windows-amd64.exe" "dist/passzit-helper-$V-linux-amd64" "dist/passzit-helper-$V-linux-arm64" \
   dist/passzit-cli-"$V"-* \
   "dist/THIRD_PARTY_LICENSES-$V.md" packaging/install.sh "$R/"
(cd "$R" && sha256sum $(ls | grep -v '^SHA256SUMS') > SHA256SUMS)
if [ -f "$KEY" ]; then
  go run ./tools/relsign sign -key "$KEY" -version "$V" -dir "$R" ${NOTES:+-notes "$NOTES"}
else
  echo "note: no release key at $KEY; the release is not signed"
fi
echo "built $V"
