#!/bin/sh
# deb postinst / rpm %post: the group that may use the daemon, the user
# who ran the install in it, and the service started (restarted on upgrade).
set -e
getent group panjereh >/dev/null 2>&1 || groupadd --system panjereh
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
	usermod -aG panjereh "$SUDO_USER" || true
fi
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
	systemctl enable panjereh.service || true
	systemctl restart panjereh.service || true
fi
exit 0
