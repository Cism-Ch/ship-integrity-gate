#!/usr/bin/env python3
"""
Validator for the Agensi skill package under `agensi-pack/`.
Checks all Agensi `submit_skill` schema limits, zero-external-link policy,
script parity with `.agents/skills/ship-integrity-gate/scripts/`, and runs
the bundled runtime from a temporary folder exactly as Agensi buyers' agents do.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

PACK_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PACK_ROOT.parent
PKG_DIR = PACK_ROOT / "package"
LISTING_FILE = PACK_ROOT / "agensi-listing.json"
CANONICAL_SCRIPTS_DIR = (
    REPO_ROOT / ".agents" / "skills" / "ship-integrity-gate" / "scripts"
)

ALLOWED_PERMISSION_TOOLS = {
    "terminal",
    "file_read",
    "file_write",
    "browser",
    "network",
    "env_vars",
}
URL_RE = re.compile(r"https?://", re.IGNORECASE)
KEBAB_ONLY_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)+$")


def _collect_text_fields_for_url_check(listing: dict[str, Any]) -> list[tuple[str, str]]:
    """Extracts buyer-facing listing fields where external website URLs are disallowed."""
    fields: list[tuple[str, str]] = []
    for key in (
        "name",
        "summary",
        "description",
        "technical_details",
        "requirement_note",
        "compatibility_note",
        "usage_example",
        "known_limitations",
        "support_method",
    ):
        val = listing.get(key)
        if isinstance(val, str):
            fields.append((key, val))

    for idx, feat in enumerate(listing.get("features") or []):
        fields.append((f"features[{idx}]", str(feat)))
    for idx, uc in enumerate(listing.get("use_cases") or []):
        fields.append((f"use_cases[{idx}]", str(uc)))
    for idx, aud in enumerate(listing.get("audiences") or []):
        if isinstance(aud, dict):
            for sub in ("short", "niche", "pitch", "try"):
                fields.append((f"audiences[{idx}].{sub}", str(aud.get(sub, ""))))
    for idx, item in enumerate(listing.get("faq") or []):
        if isinstance(item, dict):
            fields.append((f"faq[{idx}].question", str(item.get("question", ""))))
            fields.append((f"faq[{idx}].answer", str(item.get("answer", ""))))
    return fields


def validate_agensi_pack() -> list[str]:
    errors: list[str] = []

    # 1. Read listing version first so SKILL.md and runtime GATE_VERSION stay aligned
    if not LISTING_FILE.is_file():
        errors.append("Missing agensi-listing.json")
        return errors

    listing = json.loads(LISTING_FILE.read_text(encoding="utf-8"))
    expected_version = str(listing.get("version", "")).strip()
    if not re.match(r"^\d+\.\d+\.\d+$", expected_version):
        errors.append(f"listing.version must be semver X.Y.Z (got {expected_version!r})")

    # 2. Package files, limits & UTF-8 text check
    skill_md = PKG_DIR / "SKILL.md"
    if not skill_md.is_file():
        errors.append("Missing required package/SKILL.md")
    else:
        sm_txt = skill_md.read_text(encoding="utf-8")
        expected_fm = f'version: "{expected_version}"'
        if not sm_txt.startswith("---\n") or expected_fm not in sm_txt:
            errors.append(
                f"package/SKILL.md must declare YAML frontmatter with {expected_fm}"
            )
        if URL_RE.search(sm_txt):
            errors.append("package/SKILL.md contains external http(s):// link(s)")

    # Verify runtime GATE_VERSION matches listing.version
    main_script = PKG_DIR / "scripts" / "ship_integrity_gate.py"
    if main_script.is_file():
        ms_txt = main_script.read_text(encoding="utf-8")
        if f'GATE_VERSION = "{expected_version}"' not in ms_txt:
            errors.append(
                f'package/scripts/ship_integrity_gate.py must declare GATE_VERSION = "{expected_version}"'
            )

    pkg_files = sorted(p for p in PKG_DIR.rglob("*") if p.is_file())
    if len(pkg_files) > 100:
        errors.append(f"Package exceeds 100 files limit ({len(pkg_files)})")

    total_bytes = 0
    for fpath in pkg_files:
        raw = fpath.read_bytes()
        total_bytes += len(raw)
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"Non-UTF-8 file in package: {fpath.relative_to(PKG_DIR)}")
    if total_bytes > 5 * 1024 * 1024:
        errors.append(f"Package exceeds 5 MB limit ({total_bytes} bytes)")

    # 2. Byte-for-byte parity between package/scripts and canonical skill scripts
    pkg_scripts = sorted((PKG_DIR / "scripts").glob("*.py"))
    if not pkg_scripts:
        errors.append("No Python scripts found in package/scripts/")
    for ps in pkg_scripts:
        if ps.name.startswith("test_"):
            errors.append(f"Test file should not be bundled in runtime pack: {ps.name}")
            continue
        canonical = CANONICAL_SCRIPTS_DIR / ps.name
        if not canonical.is_file():
            errors.append(f"Bundled script missing from canonical skill dir: {ps.name}")
        elif ps.read_bytes() != canonical.read_bytes():
            errors.append(f"Script out of sync with canonical skill: {ps.name}")

    # 3. Validate agensi-listing.json against Agensi submit_skill constraints
    name = str(listing.get("name", ""))
    if not name or len(name) > 60:
        errors.append(f"listing.name must be 1..60 chars (got {len(name)})")
    if KEBAB_ONLY_RE.match(name):
        errors.append(f"listing.name cannot be kebab-case: {name!r}")

    features = listing.get("features") or []
    if not (3 <= len(features) <= 6):
        errors.append(f"listing.features must have 3..6 items (got {len(features)})")
    for idx, feat in enumerate(features):
        if len(str(feat)) >= 110:
            errors.append(f"listing.features[{idx}] must be < 110 chars (got {len(str(feat))})")

    audiences = listing.get("audiences") or []
    if len(audiences) > 4:
        errors.append(f"listing.audiences must have <= 4 items (got {len(audiences)})")
    for idx, aud in enumerate(audiences):
        if len(str(aud.get("short", ""))) >= 18:
            errors.append(f"audiences[{idx}].short must be < 18 chars")
        if len(str(aud.get("niche", ""))) >= 60:
            errors.append(f"audiences[{idx}].niche must be < 60 chars")
        if len(str(aud.get("pitch", ""))) >= 140:
            errors.append(f"audiences[{idx}].pitch must be < 140 chars")
        if len(str(aud.get("try", ""))) >= 120:
            errors.append(f"audiences[{idx}].try must be < 120 chars")

    tech = str(listing.get("technical_details", ""))
    if len(tech) > 1500:
        errors.append(f"technical_details exceeds 1,500 chars (got {len(tech)})")

    req_note = str(listing.get("requirement_note", ""))
    if len(req_note) > 300:
        errors.append(f"requirement_note exceeds 300 chars (got {len(req_note)})")

    for req_field in ("requirements", "optional_requirements"):
        for idx, item in enumerate(listing.get(req_field) or []):
            if len(str(item)) >= 40:
                errors.append(f"{req_field}[{idx}] must be < 40 chars: {item!r}")

    if len(listing.get("faq") or []) > 10:
        errors.append("listing.faq exceeds 10 items")

    perms = listing.get("permissions") or {}
    bad_tools = set(perms.get("tools") or []) - ALLOWED_PERMISSION_TOOLS
    if bad_tools:
        errors.append(f"Invalid permissions.tools: {sorted(bad_tools)}")

    for field_name, text_val in _collect_text_fields_for_url_check(listing):
        if URL_RE.search(text_val):
            errors.append(f"External website URL disallowed in listing.{field_name}")

    # 4. End-to-end temp-directory runtime smoke test (simulating Agensi buyer agent)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_scripts = Path(tmp) / "ship-integrity-gate"
        shutil.copytree(PKG_DIR / "scripts", tmp_scripts)
        res = subprocess.run(
            [
                sys.executable,
                str(tmp_scripts / "ship_integrity_gate.py"),
                "--cwd",
                str(REPO_ROOT),
                "--skip-cve",
                "--strict",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            errors.append(
                f"Temp-dir runtime smoke test failed (exit {res.returncode}): {res.stdout} {res.stderr}"
            )

    return errors


def main() -> int:
    errors = validate_agensi_pack()
    if errors:
        print("[FAIL] Agensi pack validation failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    pkg_files = sorted(p for p in PKG_DIR.rglob("*") if p.is_file())
    total_kb = round(sum(p.stat().st_size for p in pkg_files) / 1024, 1)
    print(
        f"[PASS] Agensi pack validated ({len(pkg_files)} files, {total_kb} KB, 100% synced, temp-dir smoke test passed)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
