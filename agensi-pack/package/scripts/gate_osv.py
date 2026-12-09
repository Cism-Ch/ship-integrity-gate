#!/usr/bin/env python3
"""
Multi-ecosystem OSV.dev batch CVE client, pure-Python CVSS v3.0/v3.1 Base Score
calculator, and Python 3.10+ compatible lockfile parsers for Ship Integrity Gate (v2).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TEMPLATE = "https://api.osv.dev/v1/vulns/{vuln_id}"
OSV_BATCH_SIZE = 1000
OSV_MAX_PAGES = 5
OSV_CACHE_TTL_SEC = 1800  # 30 minutes local TTL cache in system temp dir

_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_CIA_WEIGHTS = {"H": 0.56, "L": 0.22, "N": 0.0}

_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}


class OsvNetworkError(RuntimeError):
    """Raised when api.osv.dev is unreachable, rate-limited (429), or times out."""


@dataclass(frozen=True)
class PackageDep:
    """Normalized package dependency extracted from a repository lockfile."""

    name: str
    version: str
    ecosystem: str
    lockfile: str


def _cvss_roundup(value: float) -> float:
    """Implements the official FIRST.org CVSS v3.x Roundup() function without float drift."""
    int_input = round(value * 100_000)
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def compute_cvss_v3_score(vector: str) -> float | None:
    """
    Computes the exact CVSS v3.0 or v3.1 Base Score (0.0 - 10.0) from a vector string.
    Returns None if the vector is not a valid CVSS:3.0 / CVSS:3.1 base vector.
    """
    if not vector or not (
        vector.startswith("CVSS:3.1/") or vector.startswith("CVSS:3.0/")
    ):
        return None
    is_v31 = vector.startswith("CVSS:3.1/")
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v

    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if not all(k in metrics for k in required):
        return None

    scope = metrics["S"]
    if scope not in ("U", "C"):
        return None

    av = _AV_WEIGHTS.get(metrics["AV"])
    ac = _AC_WEIGHTS.get(metrics["AC"])
    ui = _UI_WEIGHTS.get(metrics["UI"])
    pr = (_PR_CHANGED if scope == "C" else _PR_UNCHANGED).get(metrics["PR"])
    c_val = _CIA_WEIGHTS.get(metrics["C"])
    i_val = _CIA_WEIGHTS.get(metrics["I"])
    a_val = _CIA_WEIGHTS.get(metrics["A"])

    if (
        av is None
        or ac is None
        or ui is None
        or pr is None
        or c_val is None
        or i_val is None
        or a_val is None
    ):
        return None

    iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))
    if iss <= 0.0:
        return 0.0

    if scope == "U":
        impact = 6.42 * iss
    else:
        if is_v31:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss * 0.9731 - 0.02) ** 13)
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0.0:
        return 0.0

    if scope == "U":
        return _cvss_roundup(min(impact + exploitability, 10.0))
    return _cvss_roundup(min(1.08 * (impact + exploitability), 10.0))


def classify_osv_vuln_severity(vuln: dict[str, Any]) -> str:
    """
    Determines maximum severity ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') from an OSV record.
    Checks CVSS v3.0/v3.1 vectors, database_specific.severity, and ecosystem_specific.severity.
    Conservatively defaults to 'HIGH' when no parseable severity metadata is published.
    """
    best_rank = 0
    best_label = "LOW"

    def _record_label(raw: Any) -> None:
        nonlocal best_rank, best_label
        if not isinstance(raw, str):
            return
        up = raw.strip().upper()
        if up == "MODERATE":
            up = "MEDIUM"
        rank = _SEVERITY_RANK.get(up, 0)
        if rank > best_rank:
            best_rank = rank
            best_label = up

    def _record_score(score: float) -> None:
        if score >= 9.0:
            _record_label("CRITICAL")
        elif score >= 7.0:
            _record_label("HIGH")
        elif score >= 4.0:
            _record_label("MEDIUM")
        else:
            _record_label("LOW")

    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict):
        _record_label(db_spec.get("severity"))

    sev_list = list(vuln.get("severity") or [])
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        eco_spec = aff.get("ecosystem_specific")
        if isinstance(eco_spec, dict):
            _record_label(eco_spec.get("severity"))
        aff_db = aff.get("database_specific")
        if isinstance(aff_db, dict):
            _record_label(aff_db.get("severity"))
        sev_list.extend(aff.get("severity") or [])

    for sev_item in sev_list:
        if not isinstance(sev_item, dict):
            continue
        raw_score = sev_item.get("score")
        if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
            _record_score(float(raw_score))
        elif isinstance(raw_score, str):
            s = raw_score.strip()
            if s.startswith(("CVSS:3.1/", "CVSS:3.0/")):
                computed = compute_cvss_v3_score(s)
                if computed is not None:
                    _record_score(computed)
            else:
                try:
                    _record_score(float(s))
                except ValueError:
                    pass

    if best_rank == 0:
        # Conservative fail-safe when advisory has only CVSS:4.0 or omits severity
        return "HIGH"
    return best_label


def _strip_jsonc(raw_text: str) -> str:
    """Safely strips // line comments and trailing commas outside JSON string literals."""
    out: list[str] = []
    in_str = False
    escape = False
    i = 0
    n = len(raw_text)
    while i < n:
        ch = raw_text[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < n and raw_text[i + 1] == "/":
            nl = raw_text.find("\n", i + 2)
            if nl == -1:
                break
            i = nl
            continue

        out.append(ch)
        i += 1

    no_comments = "".join(out)
    return re.sub(r",\s*([}\]])", r"\1", no_comments)


def parse_package_lock_json(lock_path: Path, rel_lock: str) -> list[PackageDep]:
    """Extracts production npm packages from package-lock.json (v1, v2, v3)."""
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []

    deps: set[PackageDep] = set()
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_key, info in packages.items():
            if not pkg_key or not isinstance(info, dict):
                continue
            if info.get("dev") is True or info.get("link") is True:
                continue
            version = info.get("version")
            if not isinstance(version, str) or not version.strip():
                continue
            name = info.get("name")
            if not isinstance(name, str) or not name.strip():
                if "node_modules/" in pkg_key:
                    name = pkg_key.rsplit("node_modules/", 1)[1]
                else:
                    continue
            deps.add(PackageDep(name.strip(), version.strip(), "npm", rel_lock))
        return sorted(deps, key=lambda d: (d.name, d.version))

    def _walk_v1(dep_map: Any) -> None:
        if not isinstance(dep_map, dict):
            return
        for name, info in dep_map.items():
            if not isinstance(info, dict) or info.get("dev") is True:
                continue
            ver = info.get("version")
            if isinstance(ver, str) and ver.strip():
                deps.add(PackageDep(name.strip(), ver.strip(), "npm", rel_lock))
            _walk_v1(info.get("dependencies"))

    _walk_v1(data.get("dependencies"))
    return sorted(deps, key=lambda d: (d.name, d.version))


def parse_pnpm_lock_yaml(lock_path: Path, rel_lock: str) -> list[PackageDep]:
    """Extracts non-dev npm packages from pnpm-lock.yaml (v6 - v9)."""
    try:
        lines = lock_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    deps: set[PackageDep] = set()
    in_packages = False
    current_pkg: tuple[str, str] | None = None
    current_is_dev = False

    pkg_header_re = re.compile(r"^  ['\"]?/?(@?[^@'\":\s]+?)@([0-9][^('\":\s]*)")

    def _flush() -> None:
        nonlocal current_pkg, current_is_dev
        if current_pkg and not current_is_dev:
            deps.add(PackageDep(current_pkg[0], current_pkg[1], "npm", rel_lock))
        current_pkg = None
        current_is_dev = False

    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            _flush()
            top = line.strip()
            in_packages = top in ("packages:", "snapshots:")
            continue
        if not in_packages:
            continue

        m = pkg_header_re.match(line)
        if m:
            _flush()
            current_pkg = (m.group(1), m.group(2))
            if "dev: true" in line:
                current_is_dev = True
            continue

        if current_pkg and line.strip() == "dev: true":
            current_is_dev = True

    _flush()
    return sorted(deps, key=lambda d: (d.name, d.version))


def parse_yarn_lock(lock_path: Path, rel_lock: str) -> list[PackageDep]:
    """Extracts npm packages from Yarn Classic (v1) and Berry (v2+) yarn.lock."""
    try:
        lines = lock_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    deps: set[PackageDep] = set()
    current_names: list[str] = []
    ver_re = re.compile(r'^\s+version:?\s+"?([0-9][^"\s]*)"?')

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("__metadata"):
            continue
        if not line.startswith(" ") and stripped.endswith(":"):
            current_names = []
            header = stripped[:-1].strip('"')
            for spec in header.split(","):
                s = spec.strip().strip('"')
                if "@workspace:" in s or "@portal:" in s or "@link:" in s:
                    continue
                at_idx = s.find("@", 1 if s.startswith("@") else 0)
                if at_idx > 0:
                    current_names.append(s[:at_idx])
            continue

        if current_names:
            m = ver_re.match(line)
            if m:
                ver = m.group(1)
                if ver != "0.0.0-use.local":
                    for name in current_names:
                        deps.add(PackageDep(name, ver, "npm", rel_lock))
                current_names = []

    return sorted(deps, key=lambda d: (d.name, d.version))


def parse_bun_lock(lock_path: Path, rel_lock: str) -> list[PackageDep]:
    """Extracts npm packages from text-based bun.lock (JSONC)."""
    try:
        cleaned = _strip_jsonc(lock_path.read_text(encoding="utf-8", errors="replace"))
        data = json.loads(cleaned)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []

    deps: set[PackageDep] = set()
    packages = data.get("packages")
    if isinstance(packages, dict):
        for _, entry in packages.items():
            if not isinstance(entry, list) or not entry:
                continue
            ident = entry[0]
            if not isinstance(ident, str) or "@workspace:" in ident:
                continue
            at_idx = ident.find("@", 1 if ident.startswith("@") else 0)
            if at_idx > 0:
                name, ver = ident[:at_idx], ident[at_idx + 1 :]
                if ver and ver[0].isdigit():
                    deps.add(PackageDep(name, ver, "npm", rel_lock))
    return sorted(deps, key=lambda d: (d.name, d.version))


def parse_toml_package_lock(
    lock_path: Path, rel_lock: str, ecosystem: str
) -> list[PackageDep]:
    """
    Python 3.10+ zero-dependency state-machine parser for [[package]] blocks
    in uv.lock (PyPI), poetry.lock (PyPI, skipping dev), and Cargo.lock (crates.io).
    """
    try:
        lines = lock_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    deps: set[PackageDep] = set()
    in_pkg = False
    pkg_fields: dict[str, str] = {}
    kv_re = re.compile(r'^([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"')

    def _commit() -> None:
        if not in_pkg:
            return
        name = pkg_fields.get("name", "").strip()
        version = pkg_fields.get("version", "").strip()
        category = pkg_fields.get("category", "").strip().lower()
        source = pkg_fields.get("source", "").strip()
        if not name or not version:
            return
        if category == "dev":
            return
        # Skip editable/local workspace crates or packages without external versions
        if source in ("virtual", "editable") or source.startswith("directory+"):
            return
        deps.add(PackageDep(name, version, ecosystem, rel_lock))

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[[package]]":
            _commit()
            in_pkg = True
            pkg_fields = {}
            continue
        if line.startswith("[") and line.endswith("]"):
            _commit()
            in_pkg = False
            pkg_fields = {}
            continue
        if in_pkg:
            m = kv_re.match(line)
            if m:
                pkg_fields[m.group(1)] = m.group(2)

    _commit()
    return sorted(deps, key=lambda d: (d.name, d.version))


def parse_requirements_txt(lock_path: Path, rel_lock: str) -> list[PackageDep]:
    """Extracts pinned PyPI packages (pkg==version) from requirements.txt."""
    try:
        lines = lock_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    deps: set[PackageDep] = set()
    pin_re = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)")

    for raw in lines:
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = pin_re.match(line)
        if m:
            deps.add(PackageDep(m.group(1), m.group(2), "PyPI", rel_lock))
    return sorted(deps, key=lambda d: (d.name, d.version))


def parse_go_mod(lock_path: Path, rel_lock: str) -> list[PackageDep]:
    """Extracts Go module dependencies from go.mod."""
    try:
        lines = lock_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    deps: set[PackageDep] = set()
    in_require = False
    req_line_re = re.compile(r"^([^\s]+)\s+(v[0-9][^\s/]+)")

    for raw in lines:
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        target = line[len("require ") :].strip() if line.startswith("require ") else (line if in_require else "")
        if target:
            m = req_line_re.match(target)
            if m:
                mod = m.group(1)
                ver = m.group(2).removesuffix("+incompatible")
                deps.add(PackageDep(mod, ver, "Go", rel_lock))
    return sorted(deps, key=lambda d: (d.name, d.version))


def collect_lockfile_dependencies(
    root_dir: Path, *, include_graph_ambiguous_node: bool = True
) -> tuple[list[PackageDep], list[str]]:
    """
    Collects dependencies across supported lockfiles in root_dir.
    Returns (packages, detected_lockfiles).
    """
    all_deps: list[PackageDep] = []
    lockfiles: list[str] = []

    # Node.js lockfiles (pick primary present lockfile)
    if (root_dir / "package-lock.json").is_file():
        lockfiles.append("package-lock.json")
        all_deps.extend(
            parse_package_lock_json(root_dir / "package-lock.json", "package-lock.json")
        )
    elif include_graph_ambiguous_node and (root_dir / "pnpm-lock.yaml").is_file():
        lockfiles.append("pnpm-lock.yaml")
        all_deps.extend(
            parse_pnpm_lock_yaml(root_dir / "pnpm-lock.yaml", "pnpm-lock.yaml")
        )
    elif include_graph_ambiguous_node and (root_dir / "yarn.lock").is_file():
        lockfiles.append("yarn.lock")
        all_deps.extend(parse_yarn_lock(root_dir / "yarn.lock", "yarn.lock"))
    elif include_graph_ambiguous_node and (root_dir / "bun.lock").is_file():
        lockfiles.append("bun.lock")
        all_deps.extend(parse_bun_lock(root_dir / "bun.lock", "bun.lock"))

    # Python lockfiles
    if (root_dir / "uv.lock").is_file():
        lockfiles.append("uv.lock")
        all_deps.extend(parse_toml_package_lock(root_dir / "uv.lock", "uv.lock", "PyPI"))
    elif (root_dir / "poetry.lock").is_file():
        lockfiles.append("poetry.lock")
        all_deps.extend(
            parse_toml_package_lock(root_dir / "poetry.lock", "poetry.lock", "PyPI")
        )
    elif (root_dir / "requirements.txt").is_file():
        lockfiles.append("requirements.txt")
        all_deps.extend(
            parse_requirements_txt(root_dir / "requirements.txt", "requirements.txt")
        )

    # Rust Cargo.lock
    if (root_dir / "Cargo.lock").is_file():
        lockfiles.append("Cargo.lock")
        all_deps.extend(
            parse_toml_package_lock(root_dir / "Cargo.lock", "Cargo.lock", "crates.io")
        )

    # Go go.mod
    if (root_dir / "go.mod").is_file():
        lockfiles.append("go.mod")
        all_deps.extend(parse_go_mod(root_dir / "go.mod", "go.mod"))

    return (all_deps, lockfiles)


def _http_json(
    url: str, *, payload: dict[str, Any] | None = None, timeout: float = 10.0
) -> dict[str, Any]:
    """Executes an HTTP GET/POST returning parsed JSON or raising OsvNetworkError."""
    headers = {
        "Accept": "application/json",
        "User-Agent": "ship-integrity-gate/2.0.0",
    }
    data_bytes: bytes | None = None
    method = "GET"
    if payload is not None:
        data_bytes = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        method = "POST"

    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as exc:
        raise OsvNetworkError(f"OSV HTTP {exc.code} on {url}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise OsvNetworkError(f"OSV network error: {exc}") from exc


def extract_fixed_version(
    vuln: dict[str, Any], pkg_name: str, ecosystem: str
) -> str | None:
    """
    Extracts the recommended fixed version from OSV `affected[].ranges[].events[].fixed`
    for the matching package and ecosystem, if published.
    """
    target_name = pkg_name.lower()
    target_eco = ecosystem.lower()
    fixed_candidates: list[str] = []

    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package")
        if isinstance(pkg, dict):
            p_name = str(pkg.get("name") or "").lower()
            p_eco = str(pkg.get("ecosystem") or "").lower()
            if p_name and p_name != target_name:
                continue
            if p_eco and p_eco != target_eco:
                continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict):
                    fx = ev.get("fixed")
                    if isinstance(fx, str) and fx.strip():
                        fixed_candidates.append(fx.strip())

    if not fixed_candidates:
        return None
    return fixed_candidates[0]


def _get_osv_cache_path(deps: list[PackageDep]) -> Path:
    cache_dir = Path(tempfile.gettempdir()) / "ship-integrity-gate-osv-cache"
    sig_items = [f"{d.ecosystem}|{d.name}|{d.version}|{d.lockfile}" for d in deps]
    digest = hashlib.sha256("\n".join(sorted(sig_items)).encode("utf-8")).hexdigest()[:32]
    return cache_dir / f"osv_{digest}.json"


def _read_osv_cache(
    cache_path: Path, ttl_sec: float = OSV_CACHE_TTL_SEC
) -> list[dict[str, Any]] | None:
    try:
        if not cache_path.is_file():
            return None
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        now = time.time()
        if (
            isinstance(data, dict)
            and isinstance(data.get("findings"), list)
            and isinstance(data.get("written_at"), (int, float))
        ):
            age = now - float(data["written_at"])
            if age < -5.0 or age > ttl_sec:
                return None
            return data["findings"]
        if isinstance(data, list):
            age = now - cache_path.stat().st_mtime
            if age < -5.0 or age > ttl_sec:
                return None
            return data
    except Exception:
        return None
    return None


def _write_osv_cache(cache_path: Path, findings: list[dict[str, Any]]) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"written_at": time.time(), "findings": findings}
        cache_path.write_text(json.dumps(payload), encoding="utf-8")
    except OSError:
        pass


def query_osv_vulnerabilities(
    deps: list[PackageDep],
    *,
    timeout_budget_sec: float = 15.0,
    use_cache: bool = True,
) -> list[dict[str, Any]]:
    """
    Queries api.osv.dev/v1/querybatch (following next_page_token up to OSV_MAX_PAGES),
    hydrates unique vulnerability IDs in parallel, extracts fixed versions, and returns
    HIGH/CRITICAL findings (with optional 30-minute local temp TTL cache).
    """
    if not deps:
        return []

    cache_path = _get_osv_cache_path(deps)
    if use_cache:
        cached = _read_osv_cache(cache_path)
        if cached is not None:
            return cached

    deadline = time.monotonic() + timeout_budget_sec
    vuln_to_deps: dict[str, list[PackageDep]] = {}

    for start in range(0, len(deps), OSV_BATCH_SIZE):
        chunk = deps[start : start + OSV_BATCH_SIZE]
        pending: list[tuple[PackageDep, str | None]] = [(d, None) for d in chunk]
        page = 0

        while pending and page < OSV_MAX_PAGES:
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                raise OsvNetworkError("OSV batch query exceeded timeout budget.")

            queries: list[dict[str, Any]] = []
            for dep, page_token in pending:
                q: dict[str, Any] = {
                    "package": {"name": dep.name, "ecosystem": dep.ecosystem},
                    "version": dep.version,
                }
                if page_token:
                    q["page_token"] = page_token
                queries.append(q)

            resp = _http_json(
                OSV_QUERYBATCH_URL,
                payload={"queries": queries},
                timeout=min(10.0, remaining),
            )
            results = resp.get("results") or []
            next_pending: list[tuple[PackageDep, str | None]] = []

            for idx, res_obj in enumerate(results):
                if idx >= len(pending) or not isinstance(res_obj, dict):
                    continue
                dep = pending[idx][0]
                for v in res_obj.get("vulns") or []:
                    if isinstance(v, dict) and isinstance(v.get("id"), str):
                        vuln_to_deps.setdefault(v["id"], []).append(dep)
                next_tok = res_obj.get("next_page_token")
                if isinstance(next_tok, str) and next_tok:
                    next_pending.append((dep, next_tok))

            pending = next_pending
            page += 1

    if not vuln_to_deps:
        return []

    unique_ids = sorted(vuln_to_deps.keys())
    hydrated: dict[str, dict[str, Any]] = {}

    def _fetch_one(vid: str) -> tuple[str, dict[str, Any]]:
        rem = max(1.0, min(8.0, deadline - time.monotonic()))
        url = OSV_VULN_URL_TEMPLATE.format(vuln_id=vid)
        return (vid, _http_json(url, timeout=rem))

    with ThreadPoolExecutor(max_workers=min(8, len(unique_ids))) as pool:
        futures = [pool.submit(_fetch_one, vid) for vid in unique_ids]
        for fut in as_completed(futures):
            vid, data = fut.result()
            hydrated[vid] = data

    findings: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str, str]] = set()
    for vid in unique_ids:
        vuln_doc = hydrated.get(vid, {"id": vid})
        sev = classify_osv_vuln_severity(vuln_doc)
        if sev not in ("HIGH", "CRITICAL"):
            continue
        summary = str(vuln_doc.get("summary") or "").strip()
        for dep in vuln_to_deps[vid]:
            key = (vid, dep.name, dep.version)
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            fixed_ver = extract_fixed_version(vuln_doc, dep.name, dep.ecosystem)
            findings.append(
                {
                    "id": vid,
                    "package": dep.name,
                    "version": dep.version,
                    "ecosystem": dep.ecosystem,
                    "severity": sev,
                    "fixed": fixed_ver,
                    "lockfile": dep.lockfile,
                    "summary": summary[:120],
                }
            )
    if use_cache:
        _write_osv_cache(cache_path, findings)
    return findings
