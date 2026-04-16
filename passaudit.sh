#!/bin/bash
# Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
#====================================================================
# Password Auditor - Linux Password Security Checker
# Author: Fran Rudes (@Erothan-11)
# Description: Audits password security on Linux systems - checks
#              shadow file, password policies, aging, weak passwords,
#              account lockout and PAM configuration.
# Usage: sudo ./passaudit.sh [--wordlist FILE] [--report]
#====================================================================

set -uo pipefail

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# --- Config ---
WORDLIST=""
REPORT_FILE=""
FINDINGS=0
CRITICALS=0
WARNINGS=0

# --- Common weak passwords ---
COMMON_PASSWORDS=(
    "password" "123456" "12345678" "qwerty" "abc123" "monkey" "1234567"
    "letmein" "trustno1" "dragon" "baseball" "iloveyou" "master" "sunshine"
    "ashley" "bailey" "shadow" "123123" "654321" "superman" "qazwsx"
    "michael" "football" "password1" "password123" "admin" "admin123"
    "root" "toor" "changeme" "test" "guest" "welcome" "linux" "server"
)

# --- Parse args ---
for arg in "$@"; do
    case $arg in
        --wordlist=*) WORDLIST="${arg#*=}" ;;
        --wordlist)   shift; WORDLIST="$2" ;;
        --report)     REPORT_FILE="passaudit_$(date +%Y%m%d_%H%M%S).txt" ;;
        -h|--help)
            echo "Usage: sudo $0 [--wordlist FILE] [--report]"
            echo "  --wordlist FILE  Custom wordlist for password testing"
            echo "  --report         Save output to file"
            exit 0 ;;
    esac
done

# Check root
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[!] This script must be run as root${NC}"
    exit 1
fi

# --- Output helpers ---
log() {
    if [[ -n "$REPORT_FILE" ]]; then
        echo -e "$@" | tee -a "$REPORT_FILE"
    else
        echo -e "$@"
    fi
}

header() {
    log ""
    log "${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
    log "${CYAN}║${NC} ${BOLD}$1${NC}"
    log "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
}

ok()   { log "  ${GREEN}[OK]${NC} $1"; }
warn() { log "  ${YELLOW}[WARN]${NC} $1"; ((WARNINGS++)); ((FINDINGS++)); }
crit() { log "  ${RED}[CRIT]${NC} $1"; ((CRITICALS++)); ((FINDINGS++)); }
info() { log "  ${CYAN}[INFO]${NC} $1"; }

# ===================================================================
# START AUDIT
# ===================================================================
log ""
log "${BOLD}========================================${NC}"
log "${BOLD}  PASSWORD SECURITY AUDIT${NC}"
log "${BOLD}  $(date '+%Y-%m-%d %H:%M:%S')${NC}"
log "${BOLD}========================================${NC}"

# -------------------------------------------------------------------
header "1. SHADOW FILE ANALYSIS"
# -------------------------------------------------------------------

if [[ ! -f /etc/shadow ]]; then
    crit "/etc/shadow not found"
else
    # Check shadow file permissions
    shadow_perms=$(stat -c "%a" /etc/shadow 2>/dev/null)
    shadow_owner=$(stat -c "%U:%G" /etc/shadow 2>/dev/null)

    if [[ "$shadow_perms" == "640" || "$shadow_perms" == "600" ]]; then
        ok "/etc/shadow permissions: $shadow_perms ($shadow_owner)"
    else
        crit "/etc/shadow permissions: $shadow_perms (should be 640 or 600)"
    fi

    # Empty passwords
    empty_pass=$(awk -F: '($2 == "" || $2 == "!" || $2 == "!!") && $1 != "*" {print $1}' /etc/shadow 2>/dev/null)
    if [[ -n "$empty_pass" ]]; then
        for user in $empty_pass; do
            # Check if it's a system account with nologin
            shell=$(grep "^${user}:" /etc/passwd | cut -d: -f7)
            if [[ "$shell" == */nologin || "$shell" == */false ]]; then
                info "$user: no password (nologin shell - OK)"
            else
                crit "$user: empty/no password with login shell ($shell)"
            fi
        done
    else
        ok "No users with empty passwords"
    fi

    # Password hash algorithms
    info "Password hash algorithms in use:"
    while IFS=: read -r user hash _; do
        if [[ -z "$hash" || "$hash" == "!" || "$hash" == "!!" || "$hash" == "*" ]]; then
            continue
        fi

        algo="unknown"
        case "$hash" in
            '$1$'*)  algo="MD5 (WEAK)"; warn "$user uses MD5 password hash" ;;
            '$5$'*)  algo="SHA-256" ;;
            '$6$'*)  algo="SHA-512" ;;
            '$y$'*)  algo="yescrypt" ;;
            '$2b$'*) algo="bcrypt" ;;
            '$2a$'*) algo="bcrypt" ;;
            *)       algo="unknown"; warn "$user uses unknown hash algorithm" ;;
        esac
    done < /etc/shadow

    # Count unique algorithms
    algos=$(awk -F: '$2 ~ /^\$/ {split($2,a,"$"); print a[2]}' /etc/shadow 2>/dev/null | sort -u)
    for a in $algos; do
        count=$(awk -F: -v algo="\$$a\$" '$2 ~ algo {c++} END {print c+0}' /etc/shadow 2>/dev/null)
        case "$a" in
            1) info "  MD5 (\$1\$): $count users" ;;
            5) info "  SHA-256 (\$5\$): $count users" ;;
            6) info "  SHA-512 (\$6\$): $count users" ;;
            y) info "  yescrypt (\$y\$): $count users" ;;
            2b|2a) info "  bcrypt (\$${a}\$): $count users" ;;
        esac
    done
fi

# -------------------------------------------------------------------
header "2. PASSWORD AGING POLICY"
# -------------------------------------------------------------------

if [[ -f /etc/login.defs ]]; then
    max_days=$(grep -E "^PASS_MAX_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}')
    min_days=$(grep -E "^PASS_MIN_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}')
    min_len=$(grep -E "^PASS_MIN_LEN" /etc/login.defs 2>/dev/null | awk '{print $2}')
    warn_age=$(grep -E "^PASS_WARN_AGE" /etc/login.defs 2>/dev/null | awk '{print $2}')

    info "Global policy (/etc/login.defs):"

    if [[ -n "$max_days" ]]; then
        if [[ "$max_days" -gt 90 ]]; then
            warn "  PASS_MAX_DAYS: $max_days (recommended: <=90)"
        elif [[ "$max_days" -eq 99999 ]]; then
            crit "  PASS_MAX_DAYS: $max_days (passwords never expire!)"
        else
            ok "  PASS_MAX_DAYS: $max_days"
        fi
    fi

    if [[ -n "$min_days" && "$min_days" -lt 1 ]]; then
        warn "  PASS_MIN_DAYS: $min_days (recommended: >=1)"
    elif [[ -n "$min_days" ]]; then
        ok "  PASS_MIN_DAYS: $min_days"
    fi

    if [[ -n "$min_len" ]]; then
        if [[ "$min_len" -lt 8 ]]; then
            warn "  PASS_MIN_LEN: $min_len (recommended: >=12)"
        elif [[ "$min_len" -lt 12 ]]; then
            info "  PASS_MIN_LEN: $min_len (consider >=12)"
        else
            ok "  PASS_MIN_LEN: $min_len"
        fi
    fi

    if [[ -n "$warn_age" ]]; then
        ok "  PASS_WARN_AGE: $warn_age days"
    fi
fi

# Per-user aging
info ""
info "Per-user password aging:"
log "  ${CYAN}%-15s %-10s %-10s %-10s %-12s %-12s${NC}" "USER" "MAX_DAYS" "MIN_DAYS" "WARN" "LAST_CHANGE" "EXPIRES"

while IFS=: read -r user _ uid _ _ _ shell; do
    [[ $uid -lt 1000 && "$user" != "root" ]] && continue
    [[ "$shell" == */nologin || "$shell" == */false ]] && continue

    aging=$(chage -l "$user" 2>/dev/null)
    if [[ -n "$aging" ]]; then
        max=$(echo "$aging" | grep "Maximum" | cut -d: -f2 | tr -d ' ')
        min=$(echo "$aging" | grep "Minimum" | cut -d: -f2 | tr -d ' ')
        warn_d=$(echo "$aging" | grep "warning" | cut -d: -f2 | tr -d ' ')
        last=$(echo "$aging" | grep "Last password" | cut -d: -f2 | tr -d ' ')
        expires=$(echo "$aging" | grep "Password expires" | cut -d: -f2 | tr -d ' ')

        log "  %-15s %-10s %-10s %-10s %-12s %-12s" "$user" "$max" "$min" "$warn_d" "$last" "$expires"

        if [[ "$expires" == "never" && "$user" != "root" ]]; then
            warn "  $user: password never expires"
        fi
    fi
done < /etc/passwd

# -------------------------------------------------------------------
header "3. WEAK PASSWORD CHECK"
# -------------------------------------------------------------------

if command -v openssl &>/dev/null; then
    info "Testing accounts against common passwords..."

    # Build wordlist
    passwords=("${COMMON_PASSWORDS[@]}")
    if [[ -n "$WORDLIST" && -f "$WORDLIST" ]]; then
        info "Loading custom wordlist: $WORDLIST"
        while IFS= read -r word; do
            passwords+=("$word")
        done < "$WORDLIST"
    fi
    info "Testing ${#passwords[@]} passwords per user"

    weak_found=0
    while IFS=: read -r user hash _; do
        # Skip locked/empty/system accounts
        [[ -z "$hash" || "$hash" == "!" || "$hash" == "!!" || "$hash" == "*" ]] && continue

        # Extract salt
        salt=""
        case "$hash" in
            '$6$'*|'$5$'*|'$1$'*|'$y$'*)
                # $algo$salt$hash or $algo$params$salt$hash
                salt=$(echo "$hash" | cut -d'$' -f1-3)
                salt="\$${salt#\$}" # Ensure leading $
                ;;
            *) continue ;;
        esac

        # Test common passwords
        for pass in "${passwords[@]}"; do
            # Also test username as password
            test_hash=$(openssl passwd -stdin -"$(echo "$hash" | cut -d'$' -f2)" -salt "$(echo "$hash" | cut -d'$' -f3)" <<< "$pass" 2>/dev/null)
            if [[ "$test_hash" == "$hash" ]]; then
                crit "$user has weak password: '$pass'"
                ((weak_found++))
                break
            fi
        done

        # Test username as password
        test_hash=$(openssl passwd -stdin -"$(echo "$hash" | cut -d'$' -f2)" -salt "$(echo "$hash" | cut -d'$' -f3)" <<< "$user" 2>/dev/null)
        if [[ "$test_hash" == "$hash" ]]; then
            crit "$user uses username as password!"
            ((weak_found++))
        fi
    done < /etc/shadow

    if [[ $weak_found -eq 0 ]]; then
        ok "No weak passwords found in common password check"
    fi
else
    warn "openssl not found, skipping weak password check"
fi

# -------------------------------------------------------------------
header "4. PAM CONFIGURATION"
# -------------------------------------------------------------------

# Check for password quality module
if [[ -f /etc/pam.d/common-password ]] || [[ -f /etc/pam.d/system-auth ]]; then
    pam_file=""
    if [[ -f /etc/pam.d/common-password ]]; then
        pam_file="/etc/pam.d/common-password"
    else
        pam_file="/etc/pam.d/system-auth"
    fi

    # pam_pwquality / pam_cracklib
    if grep -q "pam_pwquality\|pam_cracklib" "$pam_file" 2>/dev/null; then
        ok "Password quality module found in $pam_file"
        grep -E "pam_pwquality|pam_cracklib" "$pam_file" 2>/dev/null | while read -r line; do
            info "  $line"
        done
    else
        warn "No password quality module (pam_pwquality/pam_cracklib) in $pam_file"
    fi

    # pam_faillock / pam_tally2
    if grep -rq "pam_faillock\|pam_tally2" /etc/pam.d/ 2>/dev/null; then
        ok "Account lockout module found"
        grep -rn "pam_faillock\|pam_tally2" /etc/pam.d/ 2>/dev/null | head -3 | while read -r line; do
            info "  $line"
        done
    else
        warn "No account lockout module (pam_faillock/pam_tally2) configured"
    fi

    # pam_unix hash algorithm
    unix_line=$(grep "pam_unix" "$pam_file" 2>/dev/null | head -1)
    if [[ -n "$unix_line" ]]; then
        if echo "$unix_line" | grep -q "sha512\|yescrypt"; then
            ok "PAM using strong hash: $(echo "$unix_line" | grep -oE 'sha512|yescrypt')"
        elif echo "$unix_line" | grep -q "md5"; then
            crit "PAM using MD5 hash — upgrade to sha512 or yescrypt"
        else
            info "PAM unix config: $unix_line"
        fi
    fi
else
    info "PAM password config not found at standard locations"
fi

# pwquality.conf
if [[ -f /etc/security/pwquality.conf ]]; then
    info "Password quality config (/etc/security/pwquality.conf):"
    grep -v '^#' /etc/security/pwquality.conf 2>/dev/null | grep -v '^$' | while read -r line; do
        info "  $line"
    done
fi

# -------------------------------------------------------------------
header "5. ACCOUNT SECURITY"
# -------------------------------------------------------------------

# Accounts with no password expiry
no_expiry=$(awk -F: '$5 == "" || $5 == 99999 {print $1}' /etc/shadow 2>/dev/null | \
    while read -r user; do
        uid=$(id -u "$user" 2>/dev/null)
        if [[ -n "$uid" && "$uid" -ge 1000 ]]; then
            echo "$user"
        fi
    done)
if [[ -n "$no_expiry" ]]; then
    warn "Accounts with no password expiry:"
    for user in $no_expiry; do
        info "  $user"
    done
fi

# Accounts that haven't changed password in >180 days
info "Stale passwords (>180 days old):"
today=$(( $(date +%s) / 86400 ))
while IFS=: read -r user _ last_change _; do
    [[ -z "$last_change" || "$last_change" == "0" ]] && continue
    uid=$(id -u "$user" 2>/dev/null || echo 0)
    [[ "$uid" -lt 1000 && "$user" != "root" ]] && continue

    age=$(( today - last_change ))
    if [[ $age -gt 180 ]]; then
        warn "  $user: password is $age days old"
    fi
done < /etc/shadow

# Check default useradd settings
if [[ -f /etc/default/useradd ]]; then
    inactive=$(grep "^INACTIVE" /etc/default/useradd 2>/dev/null | cut -d= -f2)
    if [[ -z "$inactive" || "$inactive" == "-1" ]]; then
        warn "Default INACTIVE not set (accounts not auto-locked after password expiry)"
    else
        ok "Default INACTIVE: $inactive days"
    fi
fi

# Duplicate UIDs
dup_uids=$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d)
if [[ -n "$dup_uids" ]]; then
    for uid in $dup_uids; do
        users=$(awk -F: -v uid="$uid" '$3 == uid {print $1}' /etc/passwd | tr '\n' ', ')
        crit "Duplicate UID $uid: $users"
    done
else
    ok "No duplicate UIDs"
fi

# Duplicate usernames
dup_users=$(awk -F: '{print $1}' /etc/passwd | sort | uniq -d)
if [[ -n "$dup_users" ]]; then
    crit "Duplicate usernames: $dup_users"
else
    ok "No duplicate usernames"
fi

# -------------------------------------------------------------------
header "6. SUDO SECURITY"
# -------------------------------------------------------------------

# NOPASSWD entries
if grep -rq "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
    warn "NOPASSWD entries in sudoers:"
    grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | while read -r line; do
        info "  $line"
    done
else
    ok "No NOPASSWD entries in sudoers"
fi

# sudoers file permissions
if [[ -f /etc/sudoers ]]; then
    sudoers_perms=$(stat -c "%a" /etc/sudoers 2>/dev/null)
    if [[ "$sudoers_perms" == "440" || "$sudoers_perms" == "400" ]]; then
        ok "/etc/sudoers permissions: $sudoers_perms"
    else
        warn "/etc/sudoers permissions: $sudoers_perms (should be 440)"
    fi
fi

# Users in sudo/wheel group
for group in sudo wheel; do
    members=$(getent group "$group" 2>/dev/null | cut -d: -f4)
    if [[ -n "$members" ]]; then
        info "$group group members: $members"
    fi
done

# ===================================================================
# SUMMARY
# ===================================================================
header "AUDIT SUMMARY"
log ""
log "  ${BOLD}Total findings:${NC}  $FINDINGS"
log "  ${RED}Critical:${NC}        $CRITICALS"
log "  ${YELLOW}Warnings:${NC}        $WARNINGS"
log ""

if [[ $CRITICALS -gt 0 ]]; then
    log "  ${RED}${BOLD}>> CRITICAL issues found - immediate action required <<${NC}"
elif [[ $WARNINGS -gt 0 ]]; then
    log "  ${YELLOW}${BOLD}>> Warnings found - review recommended <<${NC}"
else
    log "  ${GREEN}${BOLD}>> Password security looks good <<${NC}"
fi

if [[ -n "$REPORT_FILE" ]]; then
    log ""
    log "  Report saved to: ${BOLD}$REPORT_FILE${NC}"
fi

log ""
