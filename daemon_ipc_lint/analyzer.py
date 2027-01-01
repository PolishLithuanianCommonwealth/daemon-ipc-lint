from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Sequence


SUPPORTED_EXTS = {".c", ".cc", ".cpp", ".h", ".go", ".py"}
SEVERITY_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True)
class LintFinding:
    rule_id: str
    severity: str
    cwe: str
    file: str
    line: int
    title: str
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def iter_source_files(target: Path) -> Iterator[Path]:
    if target.is_file():
        if target.suffix.lower() in SUPPORTED_EXTS:
            yield target
        return

    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = [
            d for d in dirnames
            if d not in {".git", "vendor", "node_modules", "__pycache__", "build", "dist"}
        ]
        for fname in sorted(filenames):
            if os.path.splitext(fname)[1].lower() in SUPPORTED_EXTS:
                yield Path(dirpath) / fname


_EXEC_CALL_RE = re.compile(
    r"\b(?:exec\.Command(?:Context)?|subprocess\.(?:run|Popen|call|check_output)|execv[pe]?|posix_spawnp?)\s*\(([^)\n]{1,320})\)"
)
_PERMISSIVE_MODE_RE = re.compile(
    r"(?:\b(?:chmod|fchmod|os\.Chmod|os\.OpenFile|os\.MkdirAll)\s*\([^)\n]*(?:0o?(?:666|777|664)|0o?440)[^)\n]*\)|\bumask\s*\(\s*0\s*\))"
)
_UNIX_SOCKET_RE = re.compile(r'(?:\bAF_UNIX\b|\bAF_LOCAL\b|net\.Listen\s*\(\s*"unix")')
_PEERCRED_RE = re.compile(r"\b(?:SO_PEERCRED|LOCAL_PEERCRED|ucred|Getpeereid|SyscallConn|PeerCred)\b")

_PATH_JOIN_GO_RE = re.compile(r"\bfilepath\.Join\s*\(\s*([a-zA-Z_]\w*)\s*,\s*([a-zA-Z_][\w.\[\]]*)")
_PATH_JOIN_PY_RE = re.compile(r"\bos\.path\.join\s*\(\s*([a-zA-Z_]\w*)\s*,\s*([a-zA-Z_][\w.\[\]]*)")
_CONFINEMENT_GUARD_RE = re.compile(
    r"(?:filepath\.Rel|strings\.HasPrefix|os\.path\.commonpath|relative_to\s*\(|EvalSymlinks|realpath)"
)

_C_WRITE_OPEN_RE = re.compile(r"\bopen(?:at)?\s*\(([^;\n]*(?:O_WRONLY|O_RDWR|O_CREAT|O_TRUNC)[^;\n]*)\)")
_C_UNCHECKED_SETUID_RE = re.compile(r"^\s*(?:setuid|seteuid|setgid|setegid|setreuid|setresuid|setgroups)\s*\([^;\n]+\)\s*;", re.MULTILINE)
_GO_WRITE_FILE_RE = re.compile(r"\bos\.(?:WriteFile|Create|OpenFile)\s*\(([^)\n]+)\)")


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _line_text(lines: Sequence[str], line: int) -> str:
    return lines[line - 1].strip()[:180] if 1 <= line <= len(lines) else ""


def scan_file(path: Path, base: Path) -> List[LintFinding]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    rel = path.resolve().relative_to(base.resolve()).as_posix() if base.is_dir() else path.name
    ext = path.suffix.lower()
    lines = text.splitlines()
    out: List[LintFinding] = []

    # DIPC001: Dynamic argument passed to subprocess/exec without "--" option terminator
    for match in _EXEC_CALL_RE.finditer(text):
        args_blob = match.group(1)
        has_flag = bool(re.search(r'["\']-[a-zA-Z]', args_blob))
        has_terminator = bool(re.search(r'["\']--["\']', args_blob))
        has_variable_tail = bool(re.search(r",\s*[a-zA-Z_][\w.\[\]]*\s*$", args_blob.strip()))
        if has_flag and has_variable_tail and not has_terminator:
            ln = _line_no(text, match.start())
            out.append(
                LintFinding(
                    rule_id="DIPC001",
                    severity="high",
                    cwe="CWE-88",
                    file=rel,
                    line=ln,
                    title="Subprocess execution mixes flags and dynamic variable without '--' option delimiter",
                    evidence=_line_text(lines, ln),
                    remediation="Insert '--' before caller-controlled positional arguments or validate inputs against a strict allowlist.",
                )
            )

    # DIPC002: Symlink-following privileged file open/write
    if ext in {".c", ".cc", ".cpp", ".h"}:
        for match in _C_WRITE_OPEN_RE.finditer(text):
            if "O_NOFOLLOW" not in match.group(1):
                ln = _line_no(text, match.start())
                out.append(
                    LintFinding(
                        rule_id="DIPC002",
                        severity="high",
                        cwe="CWE-59",
                        file=rel,
                        line=ln,
                        title="Writable open()/openat() call omits O_NOFOLLOW symlink protection",
                        evidence=_line_text(lines, ln),
                        remediation="Include O_NOFOLLOW (and prefer openat with O_NOFOLLOW | O_CLOEXEC on pinned directory descriptors).",
                    )
                )
        for match in _C_UNCHECKED_SETUID_RE.finditer(text):
            ln = _line_no(text, match.start())
            out.append(
                LintFinding(
                    rule_id="DIPC006",
                    severity="critical",
                    cwe="CWE-273",
                    file=rel,
                    line=ln,
                    title="Privilege-drop syscall (set*uid/set*gid/setgroups) return value ignored",
                    evidence=_line_text(lines, ln),
                    remediation="Check the return code of every setgroups/setgid/setuid call and abort immediately if dropping privileges fails.",
                )
            )
    elif ext == ".go":
        for match in _GO_WRITE_FILE_RE.finditer(text):
            window = text[max(0, match.start() - 500) : match.end() + 200]
            if "EvalSymlinks" not in window and "O_NOFOLLOW" not in window and "os.OpenRoot" not in window:
                ln = _line_no(text, match.start())
                out.append(
                    LintFinding(
                        rule_id="DIPC002",
                        severity="medium",
                        cwe="CWE-59",
                        file=rel,
                        line=ln,
                        title="Go file write lacks visible EvalSymlinks / os.OpenRoot intermediate symlink check",
                        evidence=_line_text(lines, ln),
                        remediation="Use os.OpenRoot or resolve intermediate parent symlinks via filepath.EvalSymlinks before writing inside a confined store.",
                    )
                )

    # DIPC003: Overly permissive socket or credential/secret file permissions
    for match in _PERMISSIVE_MODE_RE.finditer(text):
        snippet_blob = match.group(0)
        ln = _line_no(text, match.start())
        line_str = _line_text(lines, ln)
        if "440" in snippet_blob and not re.search(r"(?:secret|token|key|cred)", line_str, re.IGNORECASE):
            continue
        out.append(
            LintFinding(
                rule_id="DIPC003",
                severity="high",
                cwe="CWE-732",
                file=rel,
                line=ln,
                title="Overly permissive file/socket mode or zeroed umask on sensitive IPC/secret resource",
                evidence=line_str,
                remediation="Use 0600 (or 0660 with a dedicated service group) for sockets/secrets and set umask(0077) prior to bind().",
            )
        )

    # DIPC004: Unix domain socket listener without peer credential inspection
    if _UNIX_SOCKET_RE.search(text) and not _PEERCRED_RE.search(text):
        first = _UNIX_SOCKET_RE.search(text)
        assert first is not None
        ln = _line_no(text, first.start())
        out.append(
            LintFinding(
                rule_id="DIPC004",
                severity="medium",
                cwe="CWE-284",
                file=rel,
                line=ln,
                title="Unix domain socket endpoint lacks visible SO_PEERCRED / peer-UID authorization check",
                evidence=_line_text(lines, ln),
                remediation="Query SO_PEERCRED / LOCAL_PEERCRED on accepted Unix socket connections and verify caller UID/GID against an explicit allowlist.",
            )
        )

    # DIPC005: Unsanitized path join without root-prefix confinement check
    join_re = _PATH_JOIN_GO_RE if ext == ".go" else (_PATH_JOIN_PY_RE if ext == ".py" else None)
    if join_re is not None:
        for match in join_re.finditer(text):
            second_arg = match.group(2)
            if second_arg.isupper():
                continue
            window = text[match.start() : match.end() + 450]
            if not _CONFINEMENT_GUARD_RE.search(window):
                ln = _line_no(text, match.start())
                out.append(
                    LintFinding(
                        rule_id="DIPC005",
                        severity="high",
                        cwe="CWE-22",
                        file=rel,
                        line=ln,
                        title="Dynamic path join lacks post-join canonical root-confinement check",
                        evidence=_line_text(lines, ln),
                        remediation="Canonicalize the joined path and verify containment with os.path.commonpath / Path.relative_to / filepath.Rel before I/O.",
                    )
                )

    return out


def scan_target(target: Path, excludes: Sequence[str] = ()) -> List[LintFinding]:
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {target}")
    findings: List[LintFinding] = []
    for src in iter_source_files(target):
        rel = src.resolve().relative_to(target.resolve()).as_posix() if target.is_dir() else src.name
        if any(fnmatch.fnmatch(rel, pat) for pat in excludes):
            continue
        findings.extend(scan_file(src, target))
    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file, f.line, f.rule_id))
    return findings
