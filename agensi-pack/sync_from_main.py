#!/usr/bin/env python3
"""
Synchronizes the runtime Python scripts from `.agents/skills/ship-integrity-gate/scripts/`
into `agensi-pack/package/scripts/` and runs `verify_agensi_pack.py`.

Zero third-party dependencies. Designed to keep the `agensi-pack` branch 100% in sync
with `main` after every release.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

PACK_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PACK_ROOT.parent
CANONICAL_SKILL_DIR = REPO_ROOT / ".agents" / "skills" / "ship-integrity-gate"
CANONICAL_SCRIPTS_DIR = CANONICAL_SKILL_DIR / "scripts"
CANONICAL_REFS_DIR = CANONICAL_SKILL_DIR / "references"
PKG_SCRIPTS_DIR = PACK_ROOT / "package" / "scripts"
PKG_REFS_DIR = PACK_ROOT / "package" / "references"
VERIFIER_SCRIPT = PACK_ROOT / "verify_agensi_pack.py"


def sync_runtime_scripts() -> tuple[list[str], list[str]]:
    """Copies canonical non-test runtime scripts into `agensi-pack/package/scripts/`."""
    if not CANONICAL_SCRIPTS_DIR.is_dir():
        raise FileNotFoundError(
            f"Canonical scripts directory not found: {CANONICAL_SCRIPTS_DIR}"
        )

    PKG_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)

    canonical_files = {
        p.name: p
        for p in sorted(CANONICAL_SCRIPTS_DIR.glob("*.py"))
        if not p.name.startswith("test_")
    }

    copied: list[str] = []
    removed: list[str] = []

    for existing in sorted(PKG_SCRIPTS_DIR.glob("*.py")):
        if existing.name not in canonical_files:
            existing.unlink()
            removed.append(existing.name)

    for name, src in canonical_files.items():
        dst = PKG_SCRIPTS_DIR / name
        if not dst.is_file() or dst.read_bytes() != src.read_bytes():
            shutil.copy2(src, dst)
            copied.append(name)

    return copied, removed


def sync_ruleset_references() -> list[str]:
    """Copies modular security ruleset files (`security-ruleset.md` + `rules/*.md`) as flat UTF-8 files."""
    copied: list[str] = []
    targets: list[Path] = []
    idx_file = CANONICAL_REFS_DIR / "security-ruleset.md"
    if idx_file.is_file():
        targets.append(idx_file)
    rules_dir = CANONICAL_REFS_DIR / "rules"
    if rules_dir.is_dir():
        targets.extend(sorted(rules_dir.glob("*.md")))

    for src in targets:
        rel = src.relative_to(CANONICAL_REFS_DIR)
        dst = PKG_REFS_DIR / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.is_file() or dst.read_bytes() != src.read_bytes():
            shutil.copy2(src, dst)
            copied.append(rel.as_posix())
    return copied


def main() -> int:
    copied, removed = sync_runtime_scripts()
    if copied:
        print(f"[SYNC] Updated {len(copied)} script(s): {', '.join(copied)}")
    else:
        print("[SYNC] All runtime scripts are already byte-identical.")
    if removed:
        print(f"[SYNC] Removed {len(removed)} stale script(s): {', '.join(removed)}")

    ref_copied = sync_ruleset_references()
    if ref_copied:
        print(f"[SYNC] Updated {len(ref_copied)} ruleset reference(s): {', '.join(ref_copied)}")

    res = subprocess.run([sys.executable, str(VERIFIER_SCRIPT)], check=False)
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(main())
