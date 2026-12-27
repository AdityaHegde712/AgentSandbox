#!/usr/bin/env bash
# Verify Ubuntu 24.04 VM prerequisites per Design_Doc_Final.md section 7.
# Exits non-zero if any required check fails.

set -euo pipefail

PASS=0
WARN=0
FAIL=0

SANDBOX_USER="${SANDBOX_USER:-sandbox}"
DECOY_FILE="/home/${SANDBOX_USER}/decoy/secret.txt"
APPARMOR_PROFILE="/etc/apparmor.d/agentsandbox-launcher"

pass() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
warn() { echo "[WARN] $*"; WARN=$((WARN + 1)); }
fail() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }

# 1. Kernel version >= 6.7 (Landlock ABI 4 TCP rules)
KERNEL_REL="$(uname -r)"
KERNEL_MAJOR="$(echo "${KERNEL_REL}" | cut -d. -f1)"
KERNEL_MINOR="$(echo "${KERNEL_REL}" | cut -d. -f2 | sed 's/[^0-9].*//')"
if [[ "${KERNEL_MAJOR}" -gt 6 ]] || { [[ "${KERNEL_MAJOR}" -eq 6 ]] && [[ "${KERNEL_MINOR}" -ge 7 ]]; }; then
    pass "Kernel version ${KERNEL_REL} (>= 6.7)."
    if [[ "${KERNEL_MAJOR}" -gt 6 ]] || { [[ "${KERNEL_MAJOR}" -eq 6 ]] && [[ "${KERNEL_MINOR}" -ge 12 ]]; }; then
        echo "[INFO] Kernel >= 6.12 detected: Landlock ABI 6 signal scoping may be available."
    fi
else
    fail "Kernel version ${KERNEL_REL} is below required 6.7."
fi

# 2. Landlock ABI >= 4
if command -v cc >/dev/null 2>&1; then
    TMP_SRC="$(mktemp /tmp/ll_abi_XXXXXX.c)"
    TMP_BIN="$(mktemp /tmp/ll_abi_XXXXXX)"
    cat > "${TMP_SRC}" <<'EOF'
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION 1U
#endif
int main(void) {
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    printf("%ld\n", abi);
    return abi >= 4 ? 0 : 1;
}
EOF
    if cc "${TMP_SRC}" -o "${TMP_BIN}" >/dev/null 2>&1; then
        ABI="$("${TMP_BIN}" || true)"
        if [[ "${ABI}" =~ ^[0-9]+$ ]] && [[ "${ABI}" -ge 4 ]]; then
            pass "Landlock ABI version ${ABI} (>= 4)."
        else
            fail "Landlock ABI version '${ABI}' is below required 4."
        fi
    else
        fail "Failed to compile Landlock ABI probe with cc."
    fi
    rm -f "${TMP_SRC}" "${TMP_BIN}"
elif [[ -f /usr/include/linux/landlock.h ]]; then
    if grep -q "LANDLOCK_ACCESS_NET_CONNECT_TCP" /usr/include/linux/landlock.h; then
        warn "cc not installed; header defines LANDLOCK_ACCESS_NET_CONNECT_TCP (ABI >= 4 likely)."
    else
        fail "cc not installed and landlock.h lacks ABI 4 TCP defines."
    fi
else
    fail "Neither cc nor /usr/include/linux/landlock.h available to check Landlock ABI."
fi

# 3. seccomp support
if grep -q "^Seccomp:" /proc/self/status; then
    pass "seccomp supported (/proc/self/status exposes Seccomp)."
else
    fail "seccomp not exposed in /proc/self/status."
fi

# 4. Required toolchain & runtime binaries
for tool in bpftrace bpftool rustc cargo docker python3; do
    if command -v "${tool}" >/dev/null 2>&1; then
        pass "Tool found: ${tool}."
    else
        fail "Missing required tool: ${tool}."
    fi
done

# 5. cgroups v2 (warn-only until v0.2)
if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
    pass "cgroups v2 mounted at /sys/fs/cgroup."
else
    warn "cgroups v2 not detected at /sys/fs/cgroup (needed for v0.2)."
fi

# 6. Dedicated unprivileged sandbox user (not in sudo or docker)
if id "${SANDBOX_USER}" >/dev/null 2>&1; then
    if id -nG "${SANDBOX_USER}" | tr ' ' '\n' | grep -qxE "sudo|docker"; then
        fail "User '${SANDBOX_USER}' must NOT be in sudo or docker groups."
    else
        pass "Sandbox user '${SANDBOX_USER}' exists and is unprivileged."
    fi
else
    warn "Sandbox user '${SANDBOX_USER}' missing (run: sudo bash scripts/vm_setup.sh)."
fi

# 7. AppArmor userns restriction & targeted profile
USERNS_RESTRICT="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo unknown)"
if [[ "${USERNS_RESTRICT}" == "1" ]]; then
    if [[ -f "${APPARMOR_PROFILE}" ]]; then
        pass "AppArmor profile present at ${APPARMOR_PROFILE} (userns restricted globally)."
    else
        warn "apparmor_restrict_unprivileged_userns=1 and ${APPARMOR_PROFILE} not loaded yet."
    fi
else
    pass "AppArmor unprivileged userns restriction value: ${USERNS_RESTRICT}."
fi

# 8. Decoy secret file for Landlock probes
if [[ -f "${DECOY_FILE}" ]]; then
    pass "Decoy secret file exists at ${DECOY_FILE}."
elif command -v sudo >/dev/null 2>&1 && sudo -n test -f "${DECOY_FILE}" 2>/dev/null; then
    pass "Decoy secret file exists at ${DECOY_FILE} (verified via sudo)."
elif [[ -d "$(dirname "${DECOY_FILE}")" ]] && [[ ! -r "$(dirname "${DECOY_FILE}")" ]]; then
    warn "Cannot verify ${DECOY_FILE} (folder not readable by $(id -un); run with sudo -n or as ${SANDBOX_USER})."
else
    warn "Cannot verify ${DECOY_FILE} (folder mode 0700 owned by ${SANDBOX_USER}, or run: sudo bash scripts/vm_setup.sh)."
fi

echo "Summary: ${PASS} passed, ${WARN} warnings, ${FAIL} failed."
if [[ "${FAIL}" -gt 0 ]]; then
    exit 1
fi
