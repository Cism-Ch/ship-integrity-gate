#!/usr/bin/env python3
"""
Line-number-resilient SHA-256 baseline & ratchet mode for Ship Integrity Gate (v2).
Security invariant: 'dependency_cves' and 'secrets' can NEVER be baselined.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from gate_config import ConfigError, normalize_rel_posix  # noqa: E402

DEFAULT_BASELINE_FILENAME = ".shipgate-baseline.json"
ELIGIBLE_BASELINE_CHECKS = (
    "public_assets",
    "db_n_plus_one",
    "ui_lcp_advisory",
    "server_security",
    "db_migrations",
    "env_sync",
    "runtime_hardening",
)


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def canonicalize_finding(
    check_key: str, item: Any
) -> tuple[str, str, str, str] | None:
    """
    Converts a check finding into a line-independent canonical 4-tuple:
    (check_key, normalized_posix_file, subrule, normalized_target).
    Returns None for non-eligible checks (e.g., secrets, cves).
    """
    if check_key not in ELIGIBLE_BASELINE_CHECKS:
        return None

    if check_key == "public_assets" and isinstance(item, dict):
        return (
            check_key,
            normalize_rel_posix(str(item.get("file", ""))),
            "oversized-asset",
            "",
        )

    if check_key == "db_n_plus_one" and isinstance(item, dict):
        return (
            check_key,
            normalize_rel_posix(str(item.get("file", ""))),
            "n-plus-one",
            _norm_ws(str(item.get("sample", ""))),
        )

    if check_key == "ui_lcp_advisory":
        if isinstance(item, str):
            return (check_key, normalize_rel_posix(item), "modified-page", "")
        if isinstance(item, dict):
            return (
                check_key,
                normalize_rel_posix(str(item.get("file", ""))),
                str(item.get("rule", "lcp-hint")),
                "",
            )

    if check_key in (
        "server_security",
        "db_migrations",
        "env_sync",
        "runtime_hardening",
    ) and isinstance(item, dict):
        return (
            check_key,
            normalize_rel_posix(str(item.get("file", ""))),
            str(item.get("rule", "finding")),
            _norm_ws(str(item.get("target", item.get("message", "")))),
        )

    return None


def fingerprint_tuple(canon: tuple[str, str, str, str]) -> str:
    """Computes a stable 32-hex SHA-256 fingerprint for a canonicalized finding."""
    payload = "|".join(canon).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:32]


def build_baseline_payload(checks: dict[str, Any]) -> dict[str, Any]:
    """Builds a count-aware baseline dictionary from eligible checks in a gate report."""
    counts: Counter[str] = Counter()
    meta: dict[str, dict[str, str]] = {}

    for check_key in ELIGIBLE_BASELINE_CHECKS:
        chk = checks.get(check_key)
        if not isinstance(chk, dict):
            continue

        raw_list: list[Any] = []
        if check_key == "ui_lcp_advisory":
            raw_list.extend(chk.get("pages") or [])
            raw_list.extend(chk.get("hints") or [])
        else:
            raw_list.extend(chk.get("items") or [])

        for item in raw_list:
            canon = canonicalize_finding(check_key, item)
            if canon is None:
                continue
            fp = fingerprint_tuple(canon)
            counts[fp] += 1
            meta[fp] = {
                "check": canon[0],
                "file": canon[1],
                "rule": canon[2],
            }

    entries: dict[str, dict[str, Any]] = {}
    for fp in sorted(counts.keys()):
        entries[fp] = {
            **meta[fp],
            "count": counts[fp],
        }

    return {
        "version": "2.0.0",
        "entries": entries,
    }


def save_baseline_file(
    root_dir: Path, checks: dict[str, Any], baseline_path: str | None = None
) -> Path:
    """Writes .shipgate-baseline.json (excluding secrets & CVEs) and returns its Path."""
    rel_or_abs = Path(baseline_path) if baseline_path else Path(DEFAULT_BASELINE_FILENAME)
    out_path = rel_or_abs if rel_or_abs.is_absolute() else (root_dir / rel_or_abs)
    payload = build_baseline_payload(checks)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out_path


def load_baseline_file(root_dir: Path, baseline_path: str) -> dict[str, Any]:
    """Loads and validates a .shipgate-baseline.json file."""
    p = Path(baseline_path)
    resolved = p if p.is_absolute() else (root_dir / p)
    if not resolved.is_file():
        raise ConfigError(f"Baseline file not found: {resolved}")
    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Invalid baseline JSON in {resolved.name}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise ConfigError(
            f"Malformed baseline file {resolved.name}: expected object with 'entries'."
        )

    for fp, entry in data["entries"].items():
        if not isinstance(entry, dict):
            raise ConfigError(f"Invalid baseline entry {fp!r} in {resolved.name}.")
        chk = entry.get("check")
        if chk in ("dependency_cves", "secrets", "cves"):
            raise ConfigError(
                f"Security violation in {resolved.name}: '{chk}' cannot be baselined."
            )
        cnt = entry.get("count", 1)
        if isinstance(cnt, bool) or not isinstance(cnt, int) or cnt < 1:
            raise ConfigError(
                f"Invalid count for baseline entry {fp!r} in {resolved.name}."
            )

    return data


def filter_findings_with_baseline(
    check_key: str,
    items: list[Any],
    remaining_quotas: dict[str, int],
) -> tuple[list[Any], int]:
    """
    Filters a list of findings against remaining multiplicity quotas.
    Returns (kept_items, suppressed_count).
    """
    if check_key not in ELIGIBLE_BASELINE_CHECKS:
        return (items, 0)

    kept: list[Any] = []
    suppressed = 0
    for item in items:
        canon = canonicalize_finding(check_key, item)
        if canon is None:
            kept.append(item)
            continue
        fp = fingerprint_tuple(canon)
        quota = remaining_quotas.get(fp, 0)
        if quota > 0:
            remaining_quotas[fp] = quota - 1
            suppressed += 1
        else:
            kept.append(item)
    return (kept, suppressed)
