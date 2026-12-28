"""Client for the OSV.dev API, and conversion of its records into findings.

Lookups take two steps: /v1/querybatch says which advisory ids affect each
package, then /v1/vulns/{id} returns the full record for each id.
"""

from __future__ import annotations

import json
import math
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from .models import SEVERITY_RANK, Finding, Package

API = "https://api.osv.dev/v1"
BATCH_SIZE = 1000  # the most queries OSV accepts in one batch
LABELS = {"LOW": "LOW", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "HIGH": "HIGH", "CRITICAL": "CRITICAL"}


class OSVError(RuntimeError):
    """OSV could not be queried, so the results would be incomplete."""


def _request(path: str, body: dict | None = None, attempts: int = 4) -> dict:
    request = urllib.request.Request(
        f"{API}{path}",
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "vulnscan/1.0"},
    )
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code != 429 and exc.code < 500:
                raise OSVError(f"OSV rejected the request to {path}: HTTP {exc.code}") from exc
            error: Exception = exc
        except (OSError, ValueError) as exc:
            error = exc
        if attempt < attempts - 1:
            time.sleep(2**attempt)
    raise OSVError(f"could not reach OSV.dev: {error}") from error


def find_vulnerabilities(packages: list[Package]) -> list[Finding]:
    # The same package can appear in several files; ask about it only once.
    unique = list(dict.fromkeys((p.ecosystem, p.name, p.version) for p in packages))
    ids = _query_ids(unique)
    wanted = sorted(set().union(*ids.values())) if ids else []
    with ThreadPoolExecutor(max_workers=8) as pool:
        details = pool.map(lambda i: _request(f"/vulns/{quote(i, safe='')}"), wanted)
        records = dict(zip(wanted, details))

    findings = []
    for package in packages:
        matched = [records[i] for i in ids.get((package.ecosystem, package.name, package.version), ())]
        for group in merge_aliases([r for r in matched if not r.get("withdrawn")]):
            findings.append(to_finding(package, group))
    return findings


def _query_ids(unique: list[tuple[str, str, str]]) -> dict[tuple, set[str]]:
    found: dict[tuple, set[str]] = {}
    pending = [(key, None) for key in unique]
    while pending:
        batch, pending = pending[:BATCH_SIZE], pending[BATCH_SIZE:]
        queries = []
        for (ecosystem, name, version), token in batch:
            query = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
            if token:
                query["page_token"] = token
            queries.append(query)
        results = _request("/querybatch", {"queries": queries}).get("results", [])
        if len(results) != len(batch):
            raise OSVError("OSV returned an incomplete batch of results")
        for (key, _), result in zip(batch, results):
            result = result or {}
            for vuln in result.get("vulns") or []:
                found.setdefault(key, set()).add(vuln["id"])
            if result.get("next_page_token"):
                pending.append((key, result["next_page_token"]))
    return found


def merge_aliases(records: list[dict]) -> list[list[dict]]:
    """Group records describing the same flaw (e.g. a GHSA and a PYSEC entry)."""
    groups: list[tuple[set[str], list[dict]]] = []
    for record in records:
        names, members = {record["id"], *record.get("aliases", [])}, [record]
        separate = []
        for other_names, other_members in groups:
            if names & other_names:
                names |= other_names
                members = other_members + members
            else:
                separate.append((other_names, other_members))
        groups = [*separate, (names, members)]
    return [members for _, members in groups]


def to_finding(package: Package, group: list[dict]) -> Finding:
    # GitHub's advisories usually have the best summary and a reviewed severity.
    group = sorted(group, key=lambda r: (not r["id"].startswith("GHSA-"), r["id"]))
    names = {n for r in group for n in (r["id"], *r.get("aliases", []))}
    cves = sorted(n for n in names if n.startswith("CVE-"))
    main = cves[0] if cves else group[0]["id"]

    rated = [severity(r, package) for r in group]
    label = max((s for s, _ in rated if s != "UNKNOWN"), key=SEVERITY_RANK.get, default="UNKNOWN")
    score = max((n for _, n in rated if n is not None), default=None)
    fixed = next((f for f in (fixed_version(r, package) for r in group) if f), None)
    summary = next(
        (t for r in group if (t := r.get("summary") or r.get("details", "").strip().split("\n")[0])),
        "No description available",
    )
    return Finding(
        key=f"dependency:{package.source}:{package.ecosystem}:{package.name}:{main}",
        kind="dependency",
        severity=label,
        id=main,
        title=f"{package.name} {package.version}: {summary[:200]}",
        location=package.source,
        detail=" -> ".join(package.path),
        fix=f"upgrade {package.name} to {fixed} or later" if fixed else "no fixed version listed",
        url=f"https://osv.dev/vulnerability/{group[0]['id']}",
        score=score,
    )


# --- severity --------------------------------------------------------------

def _affected(record: dict, package: Package) -> list[dict]:
    from .dependencies import pypi_name

    clean = pypi_name if package.ecosystem == "PyPI" else str
    return [
        a for a in record.get("affected", [])
        if a.get("package", {}).get("ecosystem") == package.ecosystem
        and clean(a["package"].get("name", "")) == package.name
    ]


def severity(record: dict, package: Package) -> tuple[str, float | None]:
    """Return a label and, where a CVSS v3 vector exists, its base score."""
    affected = _affected(record, package)
    vectors = list(record.get("severity") or [])
    for item in affected:
        vectors += item.get("severity") or []
    scores = [cvss3_score(v.get("score", "")) for v in vectors]
    score = max((s for s in scores if s is not None), default=None)

    sources = [record, *affected]
    for source in sources:
        for field in ("database_specific", "ecosystem_specific"):
            raw = (source.get(field) or {}).get("severity")
            if isinstance(raw, str) and raw.upper() in LABELS:
                return LABELS[raw.upper()], score
    if score is None:
        return "UNKNOWN", None
    if score >= 9:
        return "CRITICAL", score
    if score >= 7:
        return "HIGH", score
    return ("MEDIUM" if score >= 4 else "LOW"), score


def cvss3_score(vector: str) -> float | None:
    """Base score from a CVSS v3.x vector, following the FIRST specification."""
    if not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(part.split(":") for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        impact = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - impact[m["C"]]) * (1 - impact[m["I"]]) * (1 - impact[m["A"]])
        privileges = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}
        exploitability = (
            8.22
            * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
            * {"L": 0.77, "H": 0.44}[m["AC"]]
            * privileges[m["PR"]]
            * {"N": 0.85, "R": 0.62}[m["UI"]]
        )
    except (KeyError, ValueError):
        return None
    if changed:
        total = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        total = 6.42 * iss
    if total <= 0:
        return 0.0
    raw = min((1.08 if changed else 1.0) * (total + exploitability), 10)
    # The specification rounds up, using integers to avoid floating point error.
    scaled = round(raw * 100_000)
    return scaled / 100_000 if scaled % 10_000 == 0 else (math.floor(scaled / 10_000) + 1) / 10


# --- fixed versions --------------------------------------------------------

def version_key(version: str) -> tuple:
    """Approximate ordering that is good enough for picking an upgrade."""
    match = re.match(r"v?(\d+(?:\.\d+)*)(.*)", version)
    if not match:
        return ((), 0)
    release = [int(n) for n in match[1].split(".")]
    while release and release[-1] == 0:
        release.pop()
    rest = match[2]
    final = not rest or rest.startswith("+") or "post" in rest
    return (tuple(release), 1 if final else 0)


def fixed_version(record: dict, package: Package) -> str | None:
    """The nearest release after the installed one that contains the fix."""
    fixes = {
        event["fixed"]
        for item in _affected(record, package)
        for span in item.get("ranges", [])
        if span.get("type") != "GIT"
        for event in span.get("events", [])
        if "fixed" in event
    }
    current = version_key(package.version)
    return min((f for f in fixes if version_key(f) > current), key=version_key, default=None)