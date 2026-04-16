# Password Auditor

![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat-square&logo=gnubash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![License](https://img.shields.io/badge/License-GPL_3.0-blue?style=flat-square)

Linux password security auditor. Checks shadow file integrity, password policies, aging, weak passwords, PAM configuration, account security and sudo settings.

## What it checks

| # | Category | Checks |
|---|---|---|
| 1 | **Shadow File** | Permissions, empty passwords, hash algorithms (MD5/SHA-256/SHA-512/yescrypt/bcrypt) |
| 2 | **Password Aging** | Global policy (login.defs), per-user aging, never-expiring passwords |
| 3 | **Weak Passwords** | Tests accounts against 35+ common passwords + custom wordlist, username-as-password check |
| 4 | **PAM Config** | Password quality module, account lockout, hash algorithm, pwquality.conf |
| 5 | **Account Security** | No-expiry accounts, stale passwords (>180 days), duplicate UIDs/usernames, inactive policy |
| 6 | **Sudo Security** | NOPASSWD entries, sudoers permissions, sudo/wheel group members |

## Usage

```bash
# Run audit
sudo ./passaudit.sh

# With custom wordlist
sudo ./passaudit.sh --wordlist /path/to/passwords.txt

# Save report
sudo ./passaudit.sh --report

# Both
sudo ./passaudit.sh --wordlist rockyou-top1000.txt --report
```

## Output

Findings are color-coded:
- `[OK]` — Check passed
- `[WARN]` — Non-critical, review recommended
- `[CRIT]` — Critical issue, fix immediately
- `[INFO]` — Informational

## Requirements

- Linux (Debian/Ubuntu, RHEL/Rocky/CentOS)
- Root privileges
- Optional: openssl (for weak password testing)
- Optional: custom wordlist (rockyou, etc.)
- No external dependencies (pure Bash)

## License

GPL-3.0
