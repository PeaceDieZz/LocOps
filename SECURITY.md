# Security Policy

**English** · [Русский](SECURITY.ru.md)

LocOps manages reverse-proxy routing, local domains, TLS certificates, and Windows Firewall rules, making security integrity a core requirement.

---

## Reporting Vulnerabilities

Please **do not report security vulnerabilities through public GitHub issues**.

To report a security issue:
1. Contact the repository maintainer privately or use GitHub's **Private vulnerability reporting** feature in the *Security* tab when enabled.
2. Include a clear description of the issue, reproduction steps, and your Windows / LocOps version.
3. Maintainers will review the report and prepare a fix before public disclosure.

---

## Core Security Principles

1. **Least Privilege:** the desktop UI runs unprivileged. Windows service control and firewall changes are isolated to the narrow `locops-helper.exe` binary with explicit UAC prompts.
2. **Zero Shell Interpolation:** user-supplied parameters are never passed to `cmd.exe` or `powershell.exe`; native Windows APIs and validated discrete arguments are used instead.
3. **Secret Isolation:** credentials, sensitive header tokens, and custom TLS private keys are stored in **Windows Credential Manager** (or encrypted fallback vault), never in plain SQLite or logs.
4. **Loopback-Only Admin API:** Caddy Admin API communication is strictly restricted to `127.0.0.1` / `::1`.
5. **Read-Only Docker Boundary:** Docker integration performs read-only container and port discovery without mutating containers.
6. **Untrusted Input Validation:** imported configurations, themes, locale packs, and backup files are strictly validated for schema, size caps, and symlinks before use.
