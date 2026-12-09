#!/bin/sh
# deb prerm gets "remove" or "upgrade"; rpm %preun gets 0 (erase) or 1 (upgrade).
# Stopping the service disconnects and removes the kill-switch rules.
case "${1:-}" in
remove | 0)
	if [ -d /run/systemd/system ]; then
		systemctl disable --now panjereh.service || true
	fi
	;;
esac
exit 0
