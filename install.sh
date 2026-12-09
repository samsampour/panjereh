#!/bin/sh
# Panjereh installer for any Linux with systemd (Ubuntu, Debian, Fedora,
# Arch, openSUSE, Mint ...).
#
#   curl -fsSL https://raw.githubusercontent.com/samsampour/panjereh/main/install.sh | sudo sh
#   sudo ./install.sh                  inside an unpacked release: installs those files
#   sudo ./install.sh --uninstall      remove (keeps saved profiles)
#   sudo ./install.sh --uninstall --purge
#
# PANJEREH_VERSION=v0.1.0 picks a release instead of the latest.
set -eu

REPO=samsampour/panjereh
PREFIX=/usr/local
LIB=/usr/lib/panjereh
UNIT=/etc/systemd/system/panjereh.service
STATE=/var/lib/panjereh

say() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }
systemd() { [ -d /run/systemd/system ]; }

[ "$(id -u)" = 0 ] || die "run as root: sudo sh install.sh"

uninstall() {
	if systemd; then
		systemctl disable --now panjereh.service 2>/dev/null || true
	fi
	rm -f "$UNIT" "$PREFIX/bin/panjereh" "$PREFIX/share/applications/panjereh.desktop" \
		"$PREFIX/share/icons/hicolor/scalable/apps/panjereh.svg"
	rm -rf "$LIB"
	systemd && systemctl daemon-reload || true
	if [ "${1:-}" = --purge ]; then
		rm -rf "$STATE"
		groupdel panjereh 2>/dev/null || true
		say "Panjereh and its saved profiles are removed."
	else
		say "Panjereh is removed. Saved profiles stay in $STATE (--purge deletes them)."
	fi
}

case "${1:-}" in
--uninstall | uninstall) uninstall "${2:-}"; exit 0 ;;
"" | --install) ;;
*) die "unknown option $1 (use --uninstall [--purge])" ;;
esac

# A deb/rpm install owns /usr/bin/panjereh; mixing the two would leave two copies.
if [ -x /usr/bin/panjereh ]; then
	die "Panjereh is installed from a package (/usr/bin/panjereh); update or remove it with your package manager"
fi

case $(uname -m) in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "no build for $(uname -m) yet (amd64 and arm64 only)" ;;
esac

here=$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo .)
if [ -f "$here/panjereh" ] && [ -f "$here/sing-box" ]; then
	SRC=$here
else
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	if [ -n "${PANJEREH_VERSION:-}" ]; then
		base=https://github.com/$REPO/releases/download/$PANJEREH_VERSION
	else
		base=https://github.com/$REPO/releases/latest/download
	fi
	file=panjereh-linux-$ARCH.tar.gz
	say "Downloading $base/$file"
	if has curl; then
		curl -fsSL -o "$tmp/$file" "$base/$file" && curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS"
	elif has wget; then
		wget -qO "$tmp/$file" "$base/$file" && wget -qO "$tmp/SHA256SUMS" "$base/SHA256SUMS"
	else
		die "needs curl or wget"
	fi || die "download failed"
	(cd "$tmp" && grep " $file\$" SHA256SUMS | sha256sum -c - >/dev/null) || die "checksum mismatch: the download is damaged"
	# -m: no "time stamp in the future" noise when the clock is behind
	tar -xzmf "$tmp/$file" -C "$tmp"
	SRC=$tmp/panjereh-linux-$ARCH
fi

if systemd; then
	systemctl stop panjereh.service 2>/dev/null || true
fi

say "Installing to $PREFIX/bin and $LIB"
install -d "$PREFIX/bin" "$LIB"
install -m755 "$SRC/panjereh" "$PREFIX/bin/panjereh"
for c in sing-box xray dnstt-client; do
	[ -f "$SRC/$c" ] && install -m755 "$SRC/$c" "$LIB/$c"
done
install -d "$PREFIX/share/applications" "$PREFIX/share/icons/hicolor/scalable/apps"
install -m644 "$SRC/panjereh.desktop" "$PREFIX/share/applications/panjereh.desktop"
install -m644 "$SRC/panjereh.svg" "$PREFIX/share/icons/hicolor/scalable/apps/panjereh.svg"
has update-desktop-database && update-desktop-database -q "$PREFIX/share/applications" 2>/dev/null || true

getent group panjereh >/dev/null 2>&1 || groupadd --system panjereh
who=${SUDO_USER:-}
if [ -z "$who" ] && [ -n "${PKEXEC_UID:-}" ]; then
	who=$(id -nu "$PKEXEC_UID" 2>/dev/null || true)
fi
if [ -n "$who" ] && [ "$who" != root ]; then
	usermod -aG panjereh "$who"
fi

has ip || warn "the 'ip' command is missing: install iproute2"
has nft || has iptables || warn "the kill switch needs nftables or iptables"
[ -c /dev/net/tun ] || warn "/dev/net/tun is missing: whole-system mode will not work (try: modprobe tun)"

if systemd; then
	sed "s|/usr/bin/panjereh|$PREFIX/bin/panjereh|" "$SRC/panjereh.service" >"$UNIT"
	systemctl daemon-reload
	systemctl enable --now panjereh.service
	say "The panjereh service is running."
else
	warn "no systemd: start 'panjereh daemon' as root from your init system"
fi

say ""
say "Done. Open \"Panjereh\" from the app menu, or use the command line:"
say "  panjereh import 'ssh://user:pass@server:22#name'"
say "  panjereh connect 1"
if [ -n "$who" ] && [ "$who" != root ]; then
	say "Log out and back in once so $who can use panjereh without sudo."
fi
