from __future__ import annotations

from dataclasses import dataclass

# UNKNOWN ranks alongside MEDIUM so that an unscored advisory is never hidden
# just because nobody has rated it yet.
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "UNKNOWN": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str  # OSV ecosystem name: "npm" or "PyPI"
    source: str  # file it was found in, relative to the project
    path: tuple[str, ...] = ()  # how it got here: direct dependency -> ... -> this


@dataclass
class Finding:
    key: str  # stable identity, used to track a finding between scans
    kind: str  # "dependency", "secret" or "history"
    severity: str
    id: str  # CVE/GHSA id, or the name of the secret rule
    title: str
    location: str
    detail: str = ""
    fix: str = ""
    url: str = ""
    score: float | None = None

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]