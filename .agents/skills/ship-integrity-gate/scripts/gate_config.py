#!/usr/bin/env python3
"""
Configuration loader, Python 3.10+ POSIX glob matcher, and Git diff discovery
for Ship Integrity Gate (v1).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_MAX_ASSET_KB = 500
DEFAULT_CONFIG_FILENAME = ".shipgate.json"

ALLOWED_SEVERITIES = {"off", "info", "warn", "fail"}
ALLOWED_RULE_KEYS = {"cves", "secrets", "publicAssets", "dbNPlusOne", "uiLcp"}
ALLOWED_TOP_KEYS = {"maxAssetKb", "ignorePaths", "rules"}

DEFAULT_RULES: dict[str, str] = {
    "cves": "fail",
    "secrets": "fail",
    "publicAssets": "warn",
    "dbNPlusOne": "warn",
    "uiLcp": "info",
}


class ConfigError(ValueError):
    """Raised when .shipgate.json is malformed or violates the strict schema."""


@dataclass
class GateConfig:
    max_asset_kb: int = DEFAULT_MAX_ASSET_KB
    ignore_paths: list[str] = field(default_factory=list)
    rules: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_RULES))
    config_path: str | None = None


def compile_posix_glob(pattern: str) -> re.Pattern[str]:
    """
    Compiles a POSIX glob pattern supporting **, *, and ? into a regex.
    Works identically on Python 3.10, 3.11, 3.12, and 3.13+ (no PurePosixPath.full_match needed).
    """
    norm = pattern.strip().replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]

    regex_parts: list[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        ch = norm[i]
        if ch == "*":
            if i + 1 < n and norm[i + 1] == "*":
                # Handle /**/ or **/ or trailing /** cleanly (0 or more directories)
                if i + 2 < n and norm[i + 2] == "/":
                    regex_parts.append("(?:.*/)?")
                    i += 3
                else:
                    regex_parts.append(".*")
                    i += 2
            else:
                regex_parts.append("[^/]*")
                i += 1
        elif ch == "?":
            regex_parts.append("[^/]")
            i += 1
        else:
            regex_parts.append(re.escape(ch))
            i += 1
    regex_parts.append("$")
    return re.compile("".join(regex_parts))


def is_path_ignored(rel_path: str, compiled_patterns: list[re.Pattern[str]]) -> bool:
    """Returns True if normalized relative POSIX path matches any compiled glob."""
    norm = rel_path.replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    return any(pat.match(norm) is not None for pat in compiled_patterns)


def load_gate_config(
    root_dir: Path, explicit_config: str | None = None
) -> GateConfig:
    """Loads and strictly validates .shipgate.json if present (or explicitly provided)."""
    if explicit_config:
        cfg_path = Path(explicit_config)
        if not cfg_path.is_absolute():
            cfg_path = (root_dir / cfg_path).resolve()
        if not cfg_path.is_file():
            raise ConfigError(f"Config file not found: {cfg_path}")
    else:
        cfg_path = root_dir / DEFAULT_CONFIG_FILENAME
        if not cfg_path.is_file():
            return GateConfig()

    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
        data: Any = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {cfg_path.name}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"Cannot read {cfg_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"{cfg_path.name} root must be a JSON object.")

    unknown_top = set(data.keys()) - ALLOWED_TOP_KEYS
    if unknown_top:
        raise ConfigError(
            f"Unknown key(s) in {cfg_path.name}: {', '.join(sorted(unknown_top))}"
        )

    cfg = GateConfig(config_path=str(cfg_path))

    if "maxAssetKb" in data:
        val = data["maxAssetKb"]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise ConfigError("maxAssetKb must be an integer >= 1.")
        cfg.max_asset_kb = val

    if "ignorePaths" in data:
        raw_ignores = data["ignorePaths"]
        if not isinstance(raw_ignores, list) or not all(
            isinstance(item, str) and item.strip() for item in raw_ignores
        ):
            raise ConfigError("ignorePaths must be a list of non-empty glob strings.")
        cfg.ignore_paths = [item.strip() for item in raw_ignores]

    if "rules" in data:
        raw_rules = data["rules"]
        if not isinstance(raw_rules, dict):
            raise ConfigError("rules must be a JSON object.")
        unknown_rules = set(raw_rules.keys()) - ALLOWED_RULE_KEYS
        if unknown_rules:
            raise ConfigError(
                f"Unknown rule key(s) in {cfg_path.name}: {', '.join(sorted(unknown_rules))}"
            )
        for rule_key, sev in raw_rules.items():
            if not isinstance(sev, str) or sev not in ALLOWED_SEVERITIES:
                raise ConfigError(
                    f"Invalid severity for rule '{rule_key}': {sev!r} "
                    f"(allowed: {', '.join(sorted(ALLOWED_SEVERITIES))})"
                )
            cfg.rules[rule_key] = sev

    return cfg


def get_modified_workspace_files(root_dir: Path) -> list[str]:
    """Returns non-deleted modified/untracked files from git status --porcelain -uall."""
    git_bin = shutil.which("git")
    if not git_bin:
        return []
    try:
        res = subprocess.run(
            [
                git_bin,
                "-c",
                "core.quotepath=false",
                "status",
                "--porcelain",
                "-uall",
            ],
            cwd=str(root_dir),
            shell=False,
            capture_output=True,
            text=True,
            timeout=15,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode != 0:
            return []
        files: list[str] = []
        for raw_line in res.stdout.splitlines():
            if len(raw_line) < 4:
                continue
            status_xy = raw_line[:2]
            if "D" in status_xy and "R" not in status_xy:
                continue
            path_part = raw_line[3:].strip()
            if " -> " in path_part:
                path_part = path_part.split(" -> ", 1)[1].strip()
            path_part = path_part.strip('"').replace("\\", "/")
            if path_part:
                files.append(path_part)
        return sorted(set(files))
    except Exception:
        return []


def get_diff_files_against_base(root_dir: Path, base_ref: str) -> list[str]:
    """
    Returns non-deleted files added/copied/modified/renamed between <base_ref>...HEAD,
    unioned with local uncommitted workspace changes.
    """
    git_bin = shutil.which("git")
    if not git_bin:
        return []

    found: set[str] = set(get_modified_workspace_files(root_dir))
    try:
        res = subprocess.run(
            [
                git_bin,
                "-c",
                "core.quotepath=false",
                "diff",
                "--name-only",
                "--diff-filter=ACMR",
                f"{base_ref}...HEAD",
            ],
            cwd=str(root_dir),
            shell=False,
            capture_output=True,
            text=True,
            timeout=15,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                cleaned = line.strip().strip('"').replace("\\", "/")
                if cleaned and (root_dir / cleaned).exists():
                    found.add(cleaned)
    except Exception:
        pass
    return sorted(found)


def get_tracked_files(root_dir: Path) -> list[str]:
    """Returns git-tracked files (used to detect tracked .env secrets)."""
    git_bin = shutil.which("git")
    if not git_bin:
        return []
    try:
        res = subprocess.run(
            [git_bin, "-c", "core.quotepath=false", "ls-files"],
            cwd=str(root_dir),
            shell=False,
            capture_output=True,
            text=True,
            timeout=15,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode != 0:
            return []
        return [
            line.strip().strip('"').replace("\\", "/")
            for line in res.stdout.splitlines()
            if line.strip()
        ]
    except Exception:
        return []
