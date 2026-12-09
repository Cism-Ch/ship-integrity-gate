#!/usr/bin/env python3
"""
Developer Experience (DX) scaffolding utilities for Ship Integrity Gate (v2):
  - `--init [--force]`          : Stack-aware strict JSON `.shipgate.json` generator
  - `--install-hook [--pre-push]`: Portable, worktree-safe, idempotent Git/Husky hook installer
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from gate_config import (  # noqa: E402
    DEFAULT_CONFIG_FILENAME,
    DEFAULT_ENTROPY_THRESHOLD,
    DEFAULT_MAX_ASSET_KB,
    DEFAULT_RULES,
    load_gate_config,
)

HOOK_BEGIN_MARKER = "# >>> ship-integrity-gate >>>"
HOOK_END_MARKER = "# <<< ship-integrity-gate <<<"


def run_init_config(root_dir: Path, *, force: bool = False) -> tuple[int, str]:
    """
    Inspects the target repository stack and generates a strictly valid RFC 8259
    `.shipgate.json` file (verified immediately with `load_gate_config`).
    """
    cfg_path = root_dir / DEFAULT_CONFIG_FILENAME
    if cfg_path.exists() and not force:
        return (
            2,
            f"[ERROR] {DEFAULT_CONFIG_FILENAME} already exists at {cfg_path} (pass --force to overwrite).",
        )

    has_next = any(
        (root_dir / name).exists()
        for name in ("next.config.js", "next.config.mjs", "next.config.ts")
    )
    has_src_app = (root_dir / "src" / "app").is_dir() or (root_dir / "app").is_dir()
    has_migrations = any(
        (root_dir / d).is_dir()
        for d in ("prisma/migrations", "supabase/migrations", "drizzle", "migrations")
    )
    has_env_tpl = any(
        (root_dir / f).is_file()
        for f in (".env.example", ".env.sample", ".env.template", ".env.schema", "src/env.ts")
    )

    rules = dict(DEFAULT_RULES)
    if not (has_next or has_src_app):
        rules["uiLcp"] = "off"
    if not has_migrations:
        rules["dbMigrations"] = "info"
    if not has_env_tpl:
        rules["envSync"] = "info"

    ignore_paths: list[str] = []
    if (root_dir / "prisma" / "seed.ts").is_file() or (
        root_dir / "src" / "seed"
    ).is_dir():
        ignore_paths.append("**/seed/**")
        ignore_paths.append("prisma/seed.ts")

    payload: dict[str, Any] = {
        "maxAssetKb": DEFAULT_MAX_ASSET_KB,
        "cveEngine": "auto",
        "entropyThreshold": DEFAULT_ENTROPY_THRESHOLD,
        "ignorePaths": ignore_paths,
        "rules": rules,
    }

    cfg_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    # Self-verify strict schema compliance immediately
    load_gate_config(root_dir)
    return (0, f"[OK] Generated strict configuration at {cfg_path}")


def _build_portable_hook_block(*, pre_push: bool = False) -> str:
    """
    Builds a machine-independent POSIX sh snippet resolving repo-local skill,
    PATH CLI (`pipx`/`uvx`), or global `~/.agents/skills/` installation.
    """
    gate_flags = "--diff-only" if pre_push else "--staged --skip-cve"
    lines = [
        HOOK_BEGIN_MARKER,
        'PY_BIN="$(command -v python3 2>/dev/null || command -v python 2>/dev/null)"',
        'if [ -f ".agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py" ] && [ -n "$PY_BIN" ]; then',
        f'  "$PY_BIN" ".agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py" {gate_flags}',
        "elif command -v ship-integrity-gate >/dev/null 2>&1; then",
        f"  ship-integrity-gate {gate_flags}",
        'elif [ -f "$HOME/.agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py" ] && [ -n "$PY_BIN" ]; then',
        f'  "$PY_BIN" "$HOME/.agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py" {gate_flags}',
        "fi",
        HOOK_END_MARKER,
    ]
    return "\n".join(lines)


def _resolve_hooks_dir(root_dir: Path) -> Path | None:
    """Resolves .husky if present, otherwise uses `git rev-parse --git-path hooks` (worktree-safe)."""
    husky_dir = root_dir / ".husky"
    if husky_dir.is_dir():
        return husky_dir

    git_bin = shutil.which("git")
    if not git_bin:
        return None
    try:
        res = subprocess.run(
            [git_bin, "rev-parse", "--git-path", "hooks"],
            cwd=str(root_dir),
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode != 0 or not res.stdout.strip():
            return None
        raw = Path(res.stdout.strip())
        return raw if raw.is_absolute() else (root_dir / raw).resolve()
    except Exception:
        return None


def run_install_hook(root_dir: Path, *, pre_push: bool = False) -> tuple[int, str]:
    """
    Idempotently installs or updates a portable POSIX pre-commit (or pre-push) hook.
    """
    hooks_dir = _resolve_hooks_dir(root_dir)
    if hooks_dir is None:
        return (
            2,
            f"[ERROR] Cannot resolve Git hooks directory in {root_dir} (is this a Git repository?).",
        )

    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_name = "pre-push" if pre_push else "pre-commit"
    hook_file = hooks_dir / hook_name
    block = _build_portable_hook_block(pre_push=pre_push)

    if hook_file.is_file():
        existing = hook_file.read_text(encoding="utf-8", errors="replace").replace(
            "\r\n", "\n"
        )
        if HOOK_BEGIN_MARKER in existing and HOOK_END_MARKER in existing:
            start = existing.index(HOOK_BEGIN_MARKER)
            end = existing.index(HOOK_END_MARKER) + len(HOOK_END_MARKER)
            updated = existing[:start] + block + existing[end:]
        else:
            sep = "" if existing.endswith("\n") else "\n"
            updated = existing + sep + "\n" + block + "\n"
    else:
        updated = "#!/usr/bin/env sh\nset -e\n\n" + block + "\n"

    # Always write POSIX LF line endings so Git Bash / macOS / Linux sh never choke on CR
    with hook_file.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(updated)

    try:
        cur_mode = hook_file.stat().st_mode
        os.chmod(hook_file, cur_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass

    return (0, f"[OK] Installed portable {hook_name} hook at {hook_file}")
