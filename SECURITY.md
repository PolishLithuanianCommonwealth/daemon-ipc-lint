# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |

## Scope

`daemon-ipc-lint` performs read-only static analysis without executing target code or following directory symlinks outside the audited tree (`followlinks=False`).

## Reporting a Vulnerability

Please report any symlink-traversal, ReDoS, or SARIF injection issue privately through [GitHub Private Vulnerability Reporting](https://github.com/PolishLithuanianCommonwealth/daemon-ipc-lint/security/advisories/new).
