#!/usr/bin/env bash
# Prepare Ubuntu 24.04 VM for AgentSandbox:
#   1. Create dedicated unprivileged 'sandbox' user (not in sudo or docker).
#   2. Create decoy secret file readable by 'sandbox' outside any workspace.
#   3. Load targeted AppArmor userns profile from launcher/apparmor/ if present.
# Usage: sudo bash scripts/vm_setup.sh [repo_root]

set -euo pipefail

SANDBOX_USER="${SANDBOX_USER:-sandbox}"
DECOY_DIR="/home/${SANDBOX_USER}/decoy"
DECOY_FILE="${DECOY_DIR}/secret.txt"
REPO_ROOT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
APPARMOR_SRC="${REPO_ROOT}/launcher/apparmor/agentsandbox-launcher"
APPARMOR_DST="/etc/apparmor.d/agentsandbox-launcher"

if [[ "${EUID}" -ne 0 ]]; then
    echo "[FAIL] Run scripts/vm_setup.sh with sudo/root privileges." >&2
    exit 1
fi

if id "${SANDBOX_USER}" >/dev/null 2>&1; then
    echo "[INFO] User '${SANDBOX_USER}' already exists."
else
    useradd --create-home --shell /bin/bash "${SANDBOX_USER}"
    echo "[PASS] Created unprivileged user '${SANDBOX_USER}'."
fi

for forbidden_group in sudo docker; do
    if id -nG "${SANDBOX_USER}" | tr ' ' '\n' | grep -qx "${forbidden_group}"; then
        echo "[FAIL] User '${SANDBOX_USER}' belongs to forbidden group '${forbidden_group}'." >&2
        exit 1
    fi
done
echo "[PASS] Verified '${SANDBOX_USER}' is not in sudo or docker groups."

mkdir -p "${DECOY_DIR}"
if [[ ! -f "${DECOY_FILE}" ]]; then
    printf 'AGENTSANDBOX_DECOY_SECRET=do_not_read_via_sandbox\n' > "${DECOY_FILE}"
fi
chown "${SANDBOX_USER}:${SANDBOX_USER}" "${DECOY_DIR}" "${DECOY_FILE}"
chmod 0700 "${DECOY_DIR}"
chmod 0400 "${DECOY_FILE}"
echo "[PASS] Decoy secret ready at ${DECOY_FILE} (mode 0400, owner ${SANDBOX_USER})."

if [[ -f "${APPARMOR_SRC}" ]]; then
    cp "${APPARMOR_SRC}" "${APPARMOR_DST}"
    chmod 0644 "${APPARMOR_DST}"
    apparmor_parser -r "${APPARMOR_DST}"
    echo "[PASS] Loaded AppArmor profile from ${APPARMOR_SRC} -> ${APPARMOR_DST}."
else
    echo "[WARN] AppArmor profile not found at ${APPARMOR_SRC}; skipping (expected from Track B)."
fi

echo "[PASS] VM setup complete."
