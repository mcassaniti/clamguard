#!/bin/bash
set -euo pipefail

# ==============================================================================
# ClamAV AppArmor Setup Script for Clamguard
# ==============================================================================
# Configures the ClamAV daemon (clamd) AppArmor profile so clamd can scan file
# descriptors passed via zFILDES (SCM_RIGHTS) across mount namespaces.

BOLD="\033[1m"
GREEN="\033[0;32m"
YELLOW="\033[0;33m"
RED="\033[0;31m"
CYAN="\033[0;36m"
NC="\033[0m"

log_info() {
    echo -e "${CYAN}[INFO]${NC} $*"
}

log_pass() {
    echo -e "${GREEN}[OK]${NC} $*"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $*"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $*"
}

CLAMD_PROFILE="/etc/apparmor.d/usr.sbin.clamd"
CLAMD_LOCAL="/etc/apparmor.d/local/usr.sbin.clamd"

# 1. Require root / sudo
if [ "$EUID" -ne 0 ]; then
    log_error "This script must be run as root. Please run with sudo: sudo ./setup-clamav.sh"
    exit 1
fi

echo -e "${BOLD}Configuring ClamAV AppArmor Profile for Clamguard...${NC}\n"

# 2. Check that the ClamAV AppArmor profile exists
if [ ! -f "${CLAMD_PROFILE}" ]; then
    log_warn "ClamAV AppArmor profile not found at ${CLAMD_PROFILE}."
    log_warn "Nothing to configure (AppArmor or clamav-daemon may not be installed)."
    exit 0
fi

# 3. Ensure flags=(attach_disconnected) is set on /usr/sbin/clamd
if grep -qE '^/usr/sbin/clamd[[:space:]].*attach_disconnected' "${CLAMD_PROFILE}"; then
    log_pass "attach_disconnected flag already present in ${CLAMD_PROFILE}."
elif grep -qE '^/usr/sbin/clamd[[:space:]]*\{' "${CLAMD_PROFILE}"; then
    log_info "Adding flags=(attach_disconnected) to ${CLAMD_PROFILE}..."
    sed -i 's|^/usr/sbin/clamd[[:space:]]*{|/usr/sbin/clamd flags=(attach_disconnected) {|' \
        "${CLAMD_PROFILE}"
    log_pass "Added flags=(attach_disconnected) to ${CLAMD_PROFILE}."
elif grep -qE '^/usr/sbin/clamd[[:space:]]+flags=\([^)]*\)[[:space:]]*\{' "${CLAMD_PROFILE}"; then
    log_info "Appending attach_disconnected to existing flags in ${CLAMD_PROFILE}..."
    sed -i 's|^\(/usr/sbin/clamd[[:space:]]\+flags=([^)]*\))|\1,attach_disconnected)|' \
        "${CLAMD_PROFILE}"
    log_pass "Updated flags in ${CLAMD_PROFILE}."
else
    log_error "Unrecognized /usr/sbin/clamd profile header in ${CLAMD_PROFILE}."
    log_error "Please add flags=(attach_disconnected) manually."
    exit 1
fi

# 4. Ensure /** r, is present in /etc/apparmor.d/local/usr.sbin.clamd
mkdir -p "$(dirname "${CLAMD_LOCAL}")"
touch "${CLAMD_LOCAL}"
if grep -qxF '/** r,' "${CLAMD_LOCAL}"; then
    log_pass "'/** r,' already present in ${CLAMD_LOCAL}."
else
    log_info "Adding '/** r,' to ${CLAMD_LOCAL}..."
    echo '/** r,' >> "${CLAMD_LOCAL}"
    log_pass "Updated ${CLAMD_LOCAL}."
fi

# 5. Reload AppArmor profile if AppArmor is active
if command -v apparmor_parser >/dev/null 2>&1 && [ -d /sys/kernel/security/apparmor ]; then
    log_info "Reloading AppArmor profile ${CLAMD_PROFILE}..."
    apparmor_parser -r -T -W "${CLAMD_PROFILE}"
    log_pass "Reloaded AppArmor profile."
else
    log_warn "AppArmor is not active or apparmor_parser is unavailable; skipping reload."
fi

# 6. Restart active ClamAV daemon service
RESTARTED=0
for svc in clamav-daemon clamd@scan clamd; do
    if systemctl is-active --quiet "${svc}" 2>/dev/null; then
        log_info "Restarting ${svc}..."
        systemctl restart "${svc}"
        log_pass "Restarted ${svc}."
        RESTARTED=1
        break
    fi
done

if [ "${RESTARTED}" -eq 0 ]; then
    log_warn "No active ClamAV daemon service found to restart."
fi

echo -e "\n${BOLD}${GREEN}ClamAV AppArmor setup complete!${NC}"
