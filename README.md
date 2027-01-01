# daemon-ipc-lint

[![CI](https://github.com/PolishLithuanianCommonwealth/daemon-ipc-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/PolishLithuanianCommonwealth/daemon-ipc-lint/actions/workflows/ci.yml)

Static security linter for privileged local C, Go, and Python daemons, Unix domain socket services, and confined filesystem stores. Focuses on cross-UID privilege escalation patterns that regular general-purpose linters frequently miss.

## Rules

| Rule ID | CWE | Severity | Pattern Audited |
| :--- | :--- | :--- | :--- |
| `DIPC001` | CWE-88 | High | Subprocess execution (`exec.Command`, `subprocess.run`, `execvp`) mixing option flags and caller-supplied positional variables without a `--` end-of-options terminator |
| `DIPC002` | CWE-59 | High / Medium | Writable `open()`/`openat()` missing `O_NOFOLLOW` in C or `os.WriteFile` inside a store root without `EvalSymlinks` / `os.OpenRoot` in Go |
| `DIPC003` | CWE-732 | High | Overly permissive socket/secret permissions (`0666`, `0777`, group-readable `0440` token files) or `umask(0)` before socket `bind()` |
| `DIPC004` | CWE-284 | Medium | `AF_UNIX` / `net.Listen("unix", ...)` listener without visible `SO_PEERCRED` / `LOCAL_PEERCRED` peer-UID verification |
| `DIPC005` | CWE-22 | High | `filepath.Join(root, name)` or `os.path.join(root, name)` lacking a post-join canonical root-confinement check |
| `DIPC006` | CWE-273 | Critical | Unchecked `setuid` / `seteuid` / `setgid` / `setgroups` return value during daemon privilege drop |

## Usage

```bash
pip install -e .

# Audit a daemon source repository
daemon-ipc-lint /path/to/daemon-repo

# Output SARIF 2.1.0 and return non-zero on High+ findings
daemon-ipc-lint /path/to/daemon-repo --format sarif --fail-on high > daemon.sarif
```

## Tests

```bash
python -m unittest discover -s tests -v
```
