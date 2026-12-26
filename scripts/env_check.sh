#!/usr/bin/env bash
# Ubuntu 24.04 VM environment check for AgentSandbox.
# Validates kernel version, Landlock ABI, seccomp support, required tools,
# and AppArmor unprivileged user namespace restriction.

set -euo pipefail

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '[PASS] %s\n' "$1"
}

warn() {
    WARN_COUNT=$((WARN_COUNT + 1))
    printf '[WARN] %s\n' "$1"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '[FAIL] %s\n' "$1"
}

info() {
    printf '[INFO] %s\n' "$1"
}

version_ge() {
    local actual_major="$1"
    local actual_minor="$2"
    local req_major="$3"
    local req_minor="$4"

    if (( actual_major > req_major )); then
        return 0
    fi
    if (( actual_major == req_major && actual_minor >= req_minor )); then
        return 0
    fi
    return 1
}

check_kernel() {
    local os_name
    os_name="$(uname -s)"
    if [[ "$os_name" != "Linux" ]]; then
        fail "OS is '$os_name' (Linux kernel >= 6.7 required)"
        return
    fi

    local release
    release="$(uname -r)"
    if [[ ! "$release" =~ ^([0-9]+)\.([0-9]+) ]]; then
        fail "Unable to parse kernel version from 'uname -r': $release"
        return
    fi

    local major="${BASH_REMATCH[1]}"
    local minor="${BASH_REMATCH[2]}"

    if version_ge "$major" "$minor" 6 7; then
        pass "Linux kernel version: $release (>= 6.7 required for Landlock ABI 4 / TCP rules)"
        if version_ge "$major" "$minor" 6 12; then
            info "Kernel $release >= 6.12: Landlock ABI 6 signal scoping is supported."
        else
            info "Kernel $release < 6.12: Landlock ABI 6 signal scoping is not available (known v0.1 gap)."
        fi
    else
        fail "Linux kernel version: $release (>= 6.7 required)"
    fi
}

check_landlock() {
    local tmp_dir=""
    local abi=""

    if command -v cc >/dev/null 2>&1; then
        tmp_dir="$(mktemp -d)"
        local src="$tmp_dir/landlock_abi.c"
        local bin="$tmp_dir/landlock_abi"

        cat > "$src" <<'EOF'
#include <stdio.h>
#include <errno.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif

#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION 1U
#endif

int main(void) {
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        fprintf(stderr, "errno=%d\n", errno);
        return 1;
    }
    printf("%ld\n", abi);
    return 0;
}
EOF

        if cc -O2 -Wall -Wextra -o "$bin" "$src" 2>"$tmp_dir/cc.err"; then
            if abi="$("$bin" 2>"$tmp_dir/run.err")"; then
                rm -rf "$tmp_dir"
                if [[ "$abi" =~ ^[0-9]+$ ]] && (( abi >= 4 )); then
                    pass "Landlock runtime ABI version: $abi (>= 4 required)"
                    if (( abi >= 6 )); then
                        info "Landlock ABI $abi supports signal scoping."
                    fi
                else
                    fail "Landlock runtime ABI version: ${abi:-unknown} (>= 4 required)"
                fi
                return
            else
                local run_err
                run_err="$(tr '\n' ' ' < "$tmp_dir/run.err" || true)"
                rm -rf "$tmp_dir"
                fail "Landlock syscall check failed at runtime (${run_err:-unknown error})"
                return
            fi
        else
            local cc_err
            cc_err="$(tr '\n' ' ' < "$tmp_dir/cc.err" || true)"
            rm -rf "$tmp_dir"
            warn "Failed to compile inline Landlock ABI probe (${cc_err:-unknown compiler error}); checking header fallback."
        fi
    else
        warn "C compiler 'cc' not found; cannot probe runtime Landlock ABI. Checking /usr/include/linux/landlock.h fallback."
    fi

    local header="/usr/include/linux/landlock.h"
    if [[ -r "$header" ]]; then
        if grep -q "LANDLOCK_ACCESS_NET_BIND_TCP" "$header" && grep -q "LANDLOCK_ACCESS_NET_CONNECT_TCP" "$header"; then
            warn "Header $header defines Landlock TCP flags (ABI >= 4), but runtime kernel ABI was not executed (install 'cc' / build-essential to verify)."
            fail "Landlock runtime ABI check incomplete without 'cc' compiler."
        else
            fail "Header $header exists but lacks Landlock ABI 4 TCP definitions (LANDLOCK_ACCESS_NET_BIND_TCP / CONNECT_TCP)."
        fi
    else
        fail "Neither runtime 'cc' probe nor $header is available to verify Landlock ABI >= 4."
    fi
}

check_seccomp() {
    local status_file="/proc/self/status"
    if [[ ! -r "$status_file" ]]; then
        fail "seccomp check failed: $status_file is not readable"
        return
    fi

    local seccomp_line
    seccomp_line="$(grep -E '^Seccomp:' "$status_file" || true)"
    if [[ -n "$seccomp_line" ]]; then
        pass "seccomp supported ($status_file reports '$seccomp_line')"
    else
        fail "seccomp field 'Seccomp:' missing from $status_file"
    fi

    local kconfig="/boot/config-$(uname -r)"
    if [[ -r "$kconfig" ]]; then
        if grep -qE '^CONFIG_SECCOMP=(y|m)$' "$kconfig" && grep -qE '^CONFIG_SECCOMP_FILTER=(y|m)$' "$kconfig"; then
            info "Kernel config $kconfig confirms CONFIG_SECCOMP and CONFIG_SECCOMP_FILTER."
        else
            warn "Kernel config $kconfig is missing CONFIG_SECCOMP or CONFIG_SECCOMP_FILTER."
        fi
    elif [[ -r /proc/config.gz ]] && command -v zgrep >/dev/null 2>&1; then
        if zgrep -qE '^CONFIG_SECCOMP=(y|m)$' /proc/config.gz && zgrep -qE '^CONFIG_SECCOMP_FILTER=(y|m)$' /proc/config.gz; then
            info "Kernel config /proc/config.gz confirms CONFIG_SECCOMP and CONFIG_SECCOMP_FILTER."
        else
            warn "Kernel config /proc/config.gz is missing CONFIG_SECCOMP or CONFIG_SECCOMP_FILTER."
        fi
    else
        info "Kernel config not readable ($kconfig); skipped CONFIG_SECCOMP inspection."
    fi
}

check_tools() {
    local tools=("bpftrace" "bpftool" "rustc" "cargo" "docker" "python3")
    local tool
    for tool in "${tools[@]}"; do
        if command -v "$tool" >/dev/null 2>&1; then
            local tool_path
            tool_path="$(command -v "$tool")"
            pass "Tool available: $tool ($tool_path)"
        else
            fail "Tool missing: $tool"
        fi
    done
}

check_apparmor_userns() {
    local param="kernel.apparmor_restrict_unprivileged_userns"
    local sysctl_path="/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
    local value=""

    if command -v sysctl >/dev/null 2>&1; then
        value="$(sysctl -n "$param" 2>/dev/null || true)"
    fi
    if [[ -z "$value" && -r "$sysctl_path" ]]; then
        value="$(tr -d '[:space:]' < "$sysctl_path" || true)"
    fi

    if [[ "$value" == "1" ]]; then
        warn "$param=1 (unprivileged user namespaces restricted by AppArmor; informational only, not a hard failure)."
    elif [[ "$value" == "0" ]]; then
        pass "$param=0 (unprivileged user namespaces allowed)."
    else
        info "$param not available or unreadable on this system."
    fi
}

main() {
    info "AgentSandbox environment check starting..."
    check_kernel
    check_landlock
    check_seccomp
    check_tools
    check_apparmor_userns

    printf '\nSummary: %d passed, %d warning(s), %d failed\n' "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT"
    if (( FAIL_COUNT > 0 )); then
        exit 1
    fi
}

main "$@"
