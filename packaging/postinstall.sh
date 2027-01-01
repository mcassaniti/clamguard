#!/bin/sh
set -e

# Reload systemd to recognize the newly installed or updated service
systemctl daemon-reload || true

# Load or reload the AppArmor profile if AppArmor is active
if command -v apparmor_parser >/dev/null 2>&1 && [ -d /sys/kernel/security/apparmor ]; then
    apparmor_parser -r -T -W /etc/apparmor.d/clamguard || true
fi
