#!/bin/sh
# deb postrm "purge" also deletes saved profiles and settings.
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi
if [ "${1:-}" = purge ]; then
	rm -rf /var/lib/panjereh
fi
exit 0
