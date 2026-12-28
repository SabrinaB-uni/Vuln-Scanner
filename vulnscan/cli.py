"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from . import __version__, dependencies, leaks, osv, tracker
from .models import SEVERITY_RANK, Finding

COLOURS = {"CRITICAL": "1;31", "HIGH": "31", "MEDIUM": "33", "UNKNOWN": "35", "LOW": "36"}
LEVELS = ("low", "medium", "high", "critical")


def show(text: str = "", colour: str = "") -> None:
    # Names and summaries come from other people: drop terminal control codes.
    text = "".join(c if c.isprintable() else " " for c in text)
    if colour and sys.stdout.isatty() and "NO_COLOR" not in os.environ:
        text = f"\033[{colour}m{text}\033[0m"
    print(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnscan", description="Dependency vulnerability scanner and CVE tracker."
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--db", type=Path, default=tracker.DEFAULT_DB, help="tracking database")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="scan a project")
    scan.add_argument("project", type=Path)
    scan.add_argument("--git-history", action="store_true", help="also search old commits for secrets")
    scan.add_argument("--skip-deps", action="store_true", help="do not check dependencies")
    scan.add_argument("--skip-secrets", action="store_true", help="do not look for secrets in files")
    scan.add_argument("--min-severity", choices=LEVELS, default="low", help="hide anything below this")
    scan.add_argument("--fail-on", choices=LEVELS, default="low", help="exit with 1 at this level or above")
    scan.add_argument("--json", type=Path, metavar="FILE", help="also write a JSON report")
    scan.add_argument("--no-track", action="store_true", help="do not save this scan")

    past = commands.add_parser("history", help="show tracked findings, open and fixed")
    past.add_argument("project", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Exit codes: 0 nothing found, 1 findings, 2 the scan could not finish."""
    args = build_parser().parse_args(argv)
    root = args.project.resolve()
    if not root.is_dir():
        print(f"error: {args.project} is not a folder", file=sys.stderr)
        return 2
    try:
        return run_history(args, root) if args.command == "history" else run_scan(args, root)
    except (osv.OSVError, RuntimeError, OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f"error: scan incomplete, do not treat as clean: {exc}", file=sys.stderr)
        return 2


def run_scan(args: argparse.Namespace, root: Path) -> int:
    findings: list[Finding] = []
    warnings: list[str] = []
    scanned: set[str] = set()
    packages = []

    if not args.skip_deps:
        packages, warnings = dependencies.collect(root)
        print(f"Checking {len(packages)} packages against OSV.dev...", file=sys.stderr)
        findings += osv.find_vulnerabilities(packages)
        scanned.add("dependency")
        if not packages:
            warnings.append("no scannable dependencies were found")
    if not args.skip_secrets:
        findings += leaks.scan_files(root)
        scanned.add("secret")
    if args.git_history:
        if not leaks.is_git_repo(root):
            raise RuntimeError("--git-history needs a git repository")
        present = {f.key.partition(":")[2] for f in findings if f.kind == "secret"}
        findings += [
            f for f in leaks.scan_history(root) if f.key.partition(":")[2] not in present
        ]
        scanned.add("history")

    new: set[str] = set()
    fixed: list[str] = []
    if not args.no_track:
        new, fixed = tracker.record(args.db, str(root), findings, scanned)

    findings.sort(key=lambda f: (-f.rank, -(f.score or 0), f.location, f.id))
    visible = [f for f in findings if f.rank >= SEVERITY_RANK[args.min_severity.upper()]]
    print_report(root, len(packages), visible, len(findings) - len(visible), new, fixed, warnings)

    if args.json:
        report = {
            "project": str(root),
            "packages_scanned": len(packages),
            "findings": [{**asdict(f), "new": f.key in new} for f in visible],
            "fixed_since_last_scan": fixed,
            "warnings": warnings,
        }
        args.json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return int(any(f.rank >= SEVERITY_RANK[args.fail_on.upper()] for f in findings))


def print_report(root, package_count, findings, hidden, new, fixed, warnings) -> None:
    show(f"Scan of {root}", "1")
    for f in findings:
        score = f" {f.score}" if f.score is not None else ""
        show()
        show(f"[{f.severity}{score}] {f.id}{'  NEW' if f.key in new else ''}", COLOURS[f.severity])
        show(f"  {f.title}")
        show(f"  Found in: {f.location}")
        if " -> " in f.detail:
            show(f"  Pulled in by: {f.detail}")
        show(f"  Fix: {f.fix}")
        if f.url:
            show(f"  More: {f.url}")
    if fixed:
        show()
        show("Fixed since the last scan:", "32")
        for title in fixed:
            show(f"  {title}")
    if warnings:
        show()
        show("Warnings:", "33")
        for warning in warnings:
            show(f"  {warning}")
    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[s]} {s.lower()}" for s in COLOURS if counts[s]) or "no findings"
    show()
    show(f"{package_count} packages checked: {summary}" + (f" ({hidden} hidden)" if hidden else ""), "1")


def run_history(args: argparse.Namespace, root: Path) -> int:
    rows = tracker.history(args.db, str(root))
    if not rows:
        show("No findings have been recorded for this project.")
    for row in rows:
        state = f"fixed {row['fixed_at'][:10]}" if row["fixed_at"] else "OPEN"
        show(f"{state:<17} {row['severity']:<9} first seen {row['first_seen'][:10]}  {row['id']}  {row['title']}")
    return 0