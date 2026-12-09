#!/usr/bin/env bash
# Builds the release files for one architecture into dist/:
#   panjereh-linux-ARCH.tar.gz        panjereh, the cores, install.sh, service files
#   panjereh_VERSION_ARCH.deb / .rpm  when nfpm is installed
#
#   scripts/build-release.sh VERSION ARCH      ARCH is amd64 or arm64
#
# Needs Go, curl, tar, unzip and sha256sum. Downloads are checked against
# the digests in packaging/cores.env and cached in build/cache.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
VERSION=${1:?usage: build-release.sh VERSION ARCH}
VERSION=${VERSION#v}
ARCH=${2:?usage: build-release.sh VERSION ARCH}
. packaging/cores.env

case $ARCH in
amd64) SB_SHA=$SINGBOX_SHA256_AMD64 XR_ZIP=Xray-linux-64.zip XR_SHA=$XRAY_SHA256_AMD64 ;;
arm64) SB_SHA=$SINGBOX_SHA256_ARM64 XR_ZIP=Xray-linux-arm64-v8a.zip XR_SHA=$XRAY_SHA256_ARM64 ;;
*) echo "unknown arch $ARCH (amd64 or arm64)" >&2; exit 1 ;;
esac

NAME=panjereh-linux-$ARCH
# BUILD_DIR moves the scratch files (handy when the tree is on a mount
# that cannot keep file modes).
WORK=${BUILD_DIR:-$ROOT/build}/release/$ARCH
STAGE=$WORK/$NAME
CACHE=$ROOT/build/cache
rm -rf "$WORK"
mkdir -p "$STAGE" "$CACHE" "$ROOT/dist"

# fetch URL SHA256 FILE: download unless a good copy is cached, then verify.
fetch() {
	if ! { [ -f "$3" ] && echo "$2  $3" | sha256sum -c - >/dev/null 2>&1; }; then
		curl -fsSL --retry 3 -o "$3" "$1"
		echo "$2  $3" | sha256sum -c - >/dev/null || { echo "digest mismatch: $1" >&2; exit 1; }
	fi
}

echo "== panjereh $VERSION ($ARCH)"
GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" \
	-o "$STAGE/panjereh" ./cmd/panjereh

echo "== sing-box $SINGBOX_VERSION"
sb=$CACHE/sing-box-$SINGBOX_VERSION-linux-$ARCH.tar.gz
fetch "https://github.com/SagerNet/sing-box/releases/download/v$SINGBOX_VERSION/sing-box-$SINGBOX_VERSION-linux-$ARCH.tar.gz" "$SB_SHA" "$sb"
tar -xzf "$sb" -C "$WORK"
install -m755 "$WORK/sing-box-$SINGBOX_VERSION-linux-$ARCH/sing-box" "$STAGE/sing-box"
install -m644 "$WORK/sing-box-$SINGBOX_VERSION-linux-$ARCH/LICENSE" "$STAGE/LICENSE.sing-box"

echo "== Xray $XRAY_VERSION"
xr=$CACHE/xray-$XRAY_VERSION-$XR_ZIP
fetch "https://github.com/XTLS/Xray-core/releases/download/v$XRAY_VERSION/$XR_ZIP" "$XR_SHA" "$xr"
mkdir -p "$WORK/xray"
unzip -qo "$xr" xray LICENSE -d "$WORK/xray"
install -m755 "$WORK/xray/xray" "$STAGE/xray"
install -m644 "$WORK/xray/LICENSE" "$STAGE/LICENSE.xray"

echo "== dnstt-client $DNSTT_VERSION"
mod=$WORK/dnstt-build
mkdir -p "$mod"
(
	cd "$mod"
	go mod init dnsttbuild >/dev/null 2>&1
	go get "www.bamsoftware.com/git/dnstt.git/dnstt-client@$DNSTT_VERSION" >/dev/null 2>&1
	GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" \
		-o "$STAGE/dnstt-client" www.bamsoftware.com/git/dnstt.git/dnstt-client
	dir=$(go list -m -f '{{.Dir}}' www.bamsoftware.com/git/dnstt.git)
	[ -f "$dir/COPYING" ] && install -m644 "$dir/COPYING" "$STAGE/LICENSE.dnstt"
)

install -m755 install.sh "$STAGE/install.sh"
install -m644 LICENSE README.md packaging/panjereh.service packaging/panjereh.desktop packaging/panjereh.svg "$STAGE/"
cat >"$STAGE/NOTICE" <<EOF
Panjereh $VERSION - https://github.com/samsampour/panjereh - GPL-3.0-or-later

This package also contains these programs, unchanged, each under its own
license (the LICENSE.* files next to them where shipped):

  sing-box $SINGBOX_VERSION     GPL-3.0-or-later  https://github.com/SagerNet/sing-box/tree/v$SINGBOX_VERSION
  Xray $XRAY_VERSION       MPL-2.0           https://github.com/XTLS/Xray-core/tree/v$XRAY_VERSION
  dnstt-client $DNSTT_VERSION  public domain (CC0)  https://www.bamsoftware.com/git/dnstt.git

The source of each is at the address next to it.
EOF

echo "== archive"
tar -C "$WORK" --owner=0 --group=0 --mode=u+rwX,go+rX,go-w -czf "$ROOT/dist/$NAME.tar.gz" "$NAME"

if command -v nfpm >/dev/null 2>&1; then
	echo "== deb, rpm"
	# nfpm does not expand variables in file paths, so fill them in here.
	sed -e "s|\${PJ_STAGE}|$STAGE|g" -e "s|\${PJ_ARCH}|$ARCH|g" -e "s|\${PJ_VERSION}|$VERSION|g" \
		packaging/nfpm.yaml >"$WORK/nfpm.yaml"
	nfpm package -f "$WORK/nfpm.yaml" -p deb -t "$ROOT/dist/"
	nfpm package -f "$WORK/nfpm.yaml" -p rpm -t "$ROOT/dist/"
else
	echo "(nfpm not found: no deb/rpm)"
fi
ls -l "$ROOT/dist"
