#!/usr/bin/env bash
# DNSGuard modülünü kaynaktan derler. Gereken: git, go (1.27+), zip. NDK gerekmez.
#   ./build.sh  →  DNSGuard.zip
set -euo pipefail
cd "$(dirname "$0")"
TAG=2.1.22
COMMIT=83bf82e4bbf65394ebb69cd0d1342d0714ce1842   # etiket sonradan değiştirilirse derleme durur
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT

git clone -q --depth 1 --branch "$TAG" https://github.com/DNSCrypt/dnscrypt-proxy "$W/src" 2>/dev/null
[ "$(git -C "$W/src" rev-parse HEAD)" = "$COMMIT" ] || { echo "dnscrypt-proxy kaynağı beklenen commit değil"; exit 1; }
git -C "$W/src" apply "$PWD"/patches/*.patch
mkdir "$W/src/dnsguard" && cp daemon/*.go "$W/src/dnsguard/"

export CGO_ENABLED=0 GOOS=android GOARCH=arm64 GOFLAGS=-mod=vendor
cp -a module "$W/mod"; mkdir -p "$W/mod/bin"; touch "$W/mod/skip_mount"; rm -f "$W/mod/bin/"*
F=(-trimpath -buildvcs=false -ldflags="-s -w -buildid=")
(cd "$W/src/dnscrypt-proxy" && go build "${F[@]}" -o "$W/mod/bin/dnscrypt-proxy" .)
(cd "$W/src" && go build "${F[@]}" -o "$W/mod/bin/dnsguard" ./dnsguard)

chmod 755 "$W/mod/bin/"* "$W/mod/"*.sh
find "$W/mod" -exec touch -d "2026-12-26 00:00:00 UTC" {} +
OUT="$PWD/DNSGuard.zip"; rm -f "$OUT"
(cd "$W/mod" && find . -type f | sed 's#^\./##' | LC_ALL=C sort | zip -q -9 -X -@ "$OUT")
sha256sum "$OUT"
