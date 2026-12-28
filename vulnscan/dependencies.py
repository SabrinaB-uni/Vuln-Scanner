"""Find dependency files and walk the dependency tree they describe.

Lockfiles are used wherever possible because they record exact versions of
transitive dependencies, not only the ones listed by hand.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections import deque
from pathlib import Path

from .models import Package

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "site-packages",
    "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", "dist", "build",
    ".next",
}
UNSUPPORTED = {
    "yarn.lock", "pnpm-lock.yaml", "bun.lock", "go.mod", "Cargo.lock",
    "Gemfile.lock", "composer.lock", "pom.xml",
}
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
PINNED = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([^\s;,]+)"
)


def pypi_name(name: str) -> str:
    """Normalise a Python package name as described in PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


def collect(root: Path) -> tuple[list[Package], list[str]]:
    """Return every package found under root, plus warnings about gaps."""
    root = root.resolve()
    packages: dict[Package, None] = {}
    warnings: list[str] = []

    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        here, names = Path(folder), set(files)

        for name in sorted(names):
            path = here / name
            rel = path.relative_to(root).as_posix()
            try:
                if name in NPM_LOCKS:
                    found = parse_npm_lock(path, rel)
                elif name in ("poetry.lock", "uv.lock"):
                    found = parse_toml_lock(path, rel)
                elif name == "Pipfile.lock":
                    found = parse_pipfile_lock(path, rel)
                elif _is_requirements(path):
                    found = parse_requirements(path, root, warnings)
                else:
                    if name in UNSUPPORTED:
                        warnings.append(f"{rel}: format not supported, NOT scanned")
                    continue
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                warnings.append(f"{rel}: could not be read, NOT scanned ({exc})")
                continue
            packages.update(dict.fromkeys(found))

        if "package.json" in names and not _has_npm_lock(here, root):
            warnings.append(
                f"{(here / 'package.json').relative_to(root).as_posix()}: no lockfile, "
                "NOT scanned (run `npm install --package-lock-only`)"
            )
    return list(packages), warnings


def _has_npm_lock(folder: Path, root: Path) -> bool:
    """Look upwards too: npm workspaces share the lockfile at the top."""
    while True:
        if any((folder / n).exists() for n in (*NPM_LOCKS, "yarn.lock", "pnpm-lock.yaml", "bun.lock")):
            return True
        if folder == root:
            return False
        folder = folder.parent


def _is_requirements(path: Path) -> bool:
    return path.suffix == ".txt" and (
        path.name.startswith("requirements") or path.parent.name == "requirements"
    )


# --- npm -------------------------------------------------------------------

def parse_npm_lock(path: Path, source: str) -> list[Package]:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("packages")
    if entries is None:  # lockfileVersion 1
        entries = _npm_v1_entries(data, path)

    # Walk breadth-first, so the first path to reach a package is the shortest.
    paths: dict[str, tuple[str, ...]] = {}
    queue: deque[tuple[str, tuple[str, ...]]] = deque()
    for key in entries:
        if "node_modules/" not in key:  # the project itself, or a workspace
            queue.append((key, ()))
    visited_roots = {key for key, _ in queue}

    while queue:
        key, trail = queue.popleft()
        entry = entries[key]
        wanted = {}
        for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            if field == "devDependencies" and key not in visited_roots:
                continue
            wanted.update(entry.get(field) or {})
        for name in wanted:
            child = _npm_resolve(entries, key, name)
            if child is None or child in paths or child in visited_roots:
                continue
            label = f"{name}@{entries[child].get('version', '?')}"
            paths[child] = (*trail, label)
            queue.append((child, paths[child]))

    result = {}
    for key, entry in entries.items():
        if "node_modules/" not in key or entry.get("link") or not entry.get("version"):
            continue
        name = entry.get("name") or key.rpartition("node_modules/")[2]
        trail = paths.get(key, (f"{name}@{entry['version']}",))
        known = result.get((name, entry["version"]))
        if known is None or len(trail) < len(known.path):
            result[name, entry["version"]] = Package(name, entry["version"], "npm", source, trail)
    return list(result.values())


def _npm_resolve(entries: dict, key: str, name: str) -> str | None:
    """Find which installed copy `key` would load, the way Node does it."""
    while True:
        candidate = f"{key}/node_modules/{name}" if key else f"node_modules/{name}"
        if candidate in entries:
            entry = entries[candidate]
            if entry.get("link"):
                return entry.get("resolved") if entry.get("resolved") in entries else None
            return candidate
        if not key:
            return None
        key = key.rpartition("/node_modules/")[0]


def _npm_v1_entries(data: dict, path: Path) -> dict:
    """Convert the old nested lockfile layout into the modern flat one."""
    entries: dict[str, dict] = {}

    def flatten(dependencies: dict, prefix: str) -> None:
        for name, info in dependencies.items():
            key = f"{prefix}node_modules/{name}"
            requires = info.get("requires")
            entries[key] = {
                "version": info.get("version"),
                "dependencies": requires if isinstance(requires, dict) else {},
            }
            flatten(info.get("dependencies") or {}, f"{key}/")

    top = data.get("dependencies") or {}
    flatten(top, "")
    manifest = path.with_name("package.json")
    if manifest.exists():
        root = json.loads(manifest.read_text(encoding="utf-8"))
    else:
        root = {"dependencies": top}
    entries[""] = root
    return entries


# --- Python ----------------------------------------------------------------

def parse_toml_lock(path: Path, source: str) -> list[Package]:
    """Parse poetry.lock and uv.lock, which both hold [[package]] tables."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    versions: dict[str, set[str]] = {}
    children: dict[str, set[str]] = {}
    projects: set[str] = set()

    for item in data.get("package", []):
        name = pypi_name(item["name"])
        children.setdefault(name, set()).update(_toml_children(item))
        origin = item.get("source") or {}
        if "virtual" in origin or "editable" in origin:
            projects.add(name)  # local code, not something OSV knows about
        elif item.get("version"):
            versions.setdefault(name, set()).add(item["version"])

    direct = set().union(*(children[p] for p in projects)) if projects else set()
    direct |= _pyproject_dependencies(path.with_name("pyproject.toml"))
    if not direct & versions.keys():
        required = set().union(*children.values()) if children else set()
        direct = versions.keys() - required

    paths: dict[str, tuple[str, ...]] = {}
    queue = deque((name, ()) for name in sorted(direct))
    while queue:
        name, trail = queue.popleft()
        if name in paths or name not in versions:
            continue
        paths[name] = (*trail, name)
        queue.extend((child, paths[name]) for child in sorted(children.get(name, ())))

    return [
        Package(name, version, "PyPI", source, (*paths.get(name, (name,))[:-1], f"{name}@{version}"))
        for name, found in versions.items()
        for version in sorted(found)
    ]


def _toml_children(item: dict) -> set[str]:
    dependencies = item.get("dependencies") or {}
    if isinstance(dependencies, dict):  # poetry
        return {pypi_name(n) for n in dependencies}
    found = {pypi_name(d["name"]) for d in dependencies}  # uv
    for field in ("optional-dependencies", "dev-dependencies"):
        for group in (item.get(field) or {}).values():
            found |= {pypi_name(d["name"]) for d in group}
    return found


def _pyproject_dependencies(path: Path) -> set[str]:
    if not path.exists():
        return set()
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project", {})
    specs = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        specs += group
    for group in data.get("dependency-groups", {}).values():
        specs += [s for s in group if isinstance(s, str)]
    names = {pypi_name(re.split(r"[^A-Za-z0-9._-]", s.strip(), maxsplit=1)[0]) for s in specs}

    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for table in tables:
        names |= {pypi_name(n) for n in table}
    return names - {"python"}


def parse_pipfile_lock(path: Path, source: str) -> list[Package]:
    data = json.loads(path.read_text(encoding="utf-8"))
    result = []
    for section in ("default", "develop"):
        for raw, info in data.get(section, {}).items():
            version = (info.get("version") or "").lstrip("=")
            if version:
                name = pypi_name(raw)
                result.append(Package(name, version, "PyPI", source, (f"{name}@{version}",)))
    return result


def parse_requirements(
    path: Path, root: Path, warnings: list[str], seen: set[Path] | None = None
) -> list[Package]:
    seen = set() if seen is None else seen
    path = path.resolve()
    if path in seen or not path.is_relative_to(root):
        return []
    seen.add(path)

    source = path.relative_to(root).as_posix()
    text = path.read_text(encoding="utf-8-sig").replace("\\\r\n", " ").replace("\\\n", " ")
    result, unpinned = [], []
    for raw in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        include = re.match(r"(?:-r|--requirement)[\s=]*(.+)", line)
        if include:
            target = path.parent / include[1].strip()
            if target.is_file():
                result += parse_requirements(target, root, warnings, seen)
            else:
                warnings.append(f"{source}: included file {include[1].strip()} is missing")
            continue
        if line.startswith("-") and not line.startswith(("-e", "--editable")):
            continue  # pip options such as --index-url
        match = PINNED.match(line)
        if match and "*" not in match[2]:
            name = pypi_name(match[1])
            result.append(Package(name, match[2], "PyPI", source, (f"{name}@{match[2]}",)))
        else:
            unpinned.append(re.split(r"[\s;<>=!~\[@]", line, maxsplit=1)[0])
    if unpinned:
        message = (
            f"{source}: no exact version, NOT scanned: {', '.join(unpinned)} "
            "(pin with == or use `pip freeze`)"
        )
        if message not in warnings:
            warnings.append(message)
    return result