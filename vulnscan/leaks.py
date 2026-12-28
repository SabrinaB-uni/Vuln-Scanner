"""Look for secrets and internal addresses in files and in git history.

Matched secrets are always redacted: a report that repeats a password in full
would be one more place for it to leak from.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

from .dependencies import NPM_LOCKS, SKIP_DIRS
from .models import Finding

MAX_BYTES = 1_000_000
IGNORE_MARK = "vulnscan:ignore"
SKIP_FILES = {*NPM_LOCKS, "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Pipfile.lock"}

# (name, severity, pattern). Group "value", when present, is the secret itself.
RULES = [
    ("Private key", "CRITICAL", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----"),
    ("AWS access key", "CRITICAL", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("GitHub token", "CRITICAL", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    ("Stripe live key", "CRITICAL", r"\b[sr]k_live_[A-Za-z0-9]{16,}"),
    ("Slack token", "HIGH", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
    ("Google API key", "HIGH", r"\bAIza[A-Za-z0-9_-]{35}"),
    ("AI provider key", "HIGH", r"\bsk-(?:ant-|proj-)[A-Za-z0-9_-]{20,}"),
    ("Password in URL", "HIGH", r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]*:(?P<value>[^\s/@'\"]{3,})@"),
    (
        "Hardcoded secret", "HIGH",
        r"(?i)(?:password|passwd|secret|token|api_?key|access_?key|private_?key)[A-Za-z0-9_]*"
        r"['\"]?\s*(?::|=)\s*(?P<quote>['\"])(?P<value>[^'\"\s]{8,})(?P=quote)",
    ),
    (
        "Internal address", "MEDIUM",
        r"(?<![\d.])(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}"
        r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?!\d|\.\d|/\d)",
    ),
    (
        "Internal address", "MEDIUM",
        r"(?i)://(?P<value>[a-z0-9][a-z0-9.-]*\.(?:internal|intranet|corp|lan|local))\b",
    ),
]
RULES = [(name, level, re.compile(pattern)) for name, level, pattern in RULES]

# .env files hold unquoted values, which would be too noisy to match in code.
ENV_RULE = (
    "Hardcoded secret", "HIGH",
    re.compile(
        r"(?i)^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY)"
        r"[A-Z0-9_]*\s*=\s*(?P<value>[^\s'\"#]{8,})"
    ),
)
PLACEHOLDER = re.compile(
    r"(?i)^(?:<.*>|\$.*|%.*|\{.*|x+|\*+|\.+)$|example|placeholder|change_?-?me|your[_-]|dummy|redacted"
    r"|process\.env|os\.environ|getenv"
)
FIXES = {
    "Internal address": "move it to configuration that is not committed",
}
SECRET_FIX = "revoke and replace it, then load it from the environment"


def redact(value: str) -> str:
    return f"{value[:4]}... ({len(value)} characters)" if len(value) >= 16 else "(hidden)"


def scan_line(line: str, filename: str) -> list[tuple[str, str, str]]:
    """Return (rule, severity, value) for each leak on one line."""
    if IGNORE_MARK in line or len(line) > 5000:
        return []
    rules = RULES
    if filename.startswith(".env") or filename.endswith(".env"):
        rules = [*RULES, ENV_RULE]
    hits, claimed = [], []
    for name, level, pattern in rules:
        for match in pattern.finditer(line):
            group = "value" if "value" in pattern.groupindex else 0
            value, (start, end) = match[group], match.span(group)
            if name in ("Hardcoded secret", "Password in URL") and PLACEHOLDER.search(value):
                continue
            # Specific rules come first, so a later overlap is the same secret.
            if any(start < e and s < end for s, e in claimed):
                continue
            claimed.append((start, end))
            hits.append((name, level, value))
    return hits


def _finding(kind: str, hit: tuple[str, str, str], path: str, line: int, commit: str = "") -> Finding:
    name, level, value = hit
    internal = name == "Internal address"
    digest = hashlib.sha256(value.encode()).hexdigest()[:16]
    shown = value if internal else redact(value)
    fix = FIXES.get(name, SECRET_FIX)
    if commit:
        fix += "; deleting it from the latest version does not remove it from history"
    return Finding(
        key=f"{kind}:{name}:{path}:{digest}",
        kind=kind,
        severity=level,
        id=name,
        title=f"{name}: {shown}",
        location=f"{path}:{line}" + (f" (commit {commit[:10]})" if commit else ""),
        fix=fix,
    )


def _git(root: Path, *args: str) -> list[str]:
    # fsmonitor can name a program to run, so a scanned repo must not set it.
    return ["git", "-C", str(root), "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", *args]


def is_git_repo(root: Path) -> bool:
    try:
        result = subprocess.run(
            _git(root, "rev-parse", "--is-inside-work-tree"), capture_output=True, text=True
        )
    except FileNotFoundError:
        return False
    return result.returncode == 0 and result.stdout.strip() == "true"


def _files(root: Path) -> list[Path]:
    if is_git_repo(root):
        # Ignored files, such as a local .env, are not going to be published.
        listing = subprocess.run(
            _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"),
            capture_output=True, check=True,
        ).stdout
        return [root / os.fsdecode(name) for name in sorted(set(listing.split(b"\0"))) if name]
    found = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        found += [Path(folder) / f for f in sorted(files)]
    return found


def scan_files(root: Path) -> list[Finding]:
    findings: dict[str, Finding] = {}
    for path in _files(root):
        try:
            if path.name in SKIP_FILES or path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_size > MAX_BYTES:
                continue
            content = path.read_bytes()
        except OSError:
            continue
        if b"\0" in content[:8000]:  # binary
            continue
        rel = path.relative_to(root).as_posix()
        for number, line in enumerate(content.decode("utf-8", "replace").splitlines(), 1):
            for hit in scan_line(line, path.name):
                finding = _finding("secret", hit, rel, number)
                findings.setdefault(finding.key, finding)
    return list(findings.values())


def scan_history(root: Path) -> list[Finding]:
    """Scan every line ever added, including ones that were later deleted."""
    command = _git(
        root, "log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff",
        "--no-textconv", "--no-renames", "--relative", "--format=commit %H", "--", ".",
    )
    findings: dict[str, Finding] = {}
    commit, path, number, in_hunk = "", "", 0, False
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        for raw in process.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("commit "):
                commit, in_hunk = line[7:], False
            elif line.startswith("diff --git "):
                path, in_hunk = "", False
            elif not in_hunk and line.startswith("+++ b/"):
                path = line[6:].rstrip("\t")
            elif line.startswith("@@ "):
                in_hunk = True
                number = int(re.search(r"\+(\d+)", line)[1])
            elif in_hunk and line.startswith("+"):
                name = path.rpartition("/")[2]
                if path and name not in SKIP_FILES:
                    for hit in scan_line(line[1:], name):
                        finding = _finding("history", hit, path, number, commit)
                        findings[finding.key] = finding  # ends on the oldest commit
                number += 1
    if process.returncode:
        raise RuntimeError("git could not read the repository history")
    return list(findings.values())