#!/usr/bin/env python3
"""
Configuration loader, Python 3.10+ POSIX glob matcher, Git diff discovery,
and unified Workspace / Staged Git Index content reader for Ship Integrity Gate (v2).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

DEFAULT_MAX_ASSET_KB = 500
DEFAULT_ENTROPY_THRESHOLD = 4.2
DEFAULT_CONFIG_FILENAME = ".shipgate.json"

ALLOWED_SEVERITIES = {"off", "info", "warn", "fail"}
ALLOWED_CVE_ENGINES = {"auto", "osv", "pm"}
ALLOWED_RULE_KEYS = {
    "cves",
    "secrets",
    "publicAssets",
    "dbNPlusOne",
    "uiLcp",
    "serverSecurity",
    "dbMigrations",
    "envSync",
    "runtimeHardening",
}
ALLOWED_TOP_KEYS = {
    "maxAssetKb",
    "ignorePaths",
    "rules",
    "cveEngine",
    "entropyThreshold",
    "baselinePath",
    "workspaces",
}

DEFAULT_RULES: dict[str, str] = {
    "cves": "fail",
    "secrets": "fail",
    "publicAssets": "warn",
    "dbNPlusOne": "warn",
    "uiLcp": "info",
    "serverSecurity": "warn",
    "dbMigrations": "warn",
    "envSync": "warn",
    "runtimeHardening": "warn",
}

DEFAULT_IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".next",
    "dist",
    "build",
    "out",
    "generated",
    "__pycache__",
    ".venv",
    "venv",
    "coverage",
    ".turbo",
    ".cache",
    ".vercel",
    ".agents",
    ".agent",
}


class ConfigError(ValueError):
    """Raised when .shipgate.json is malformed or violates the strict schema."""


@dataclass
class GateConfig:
    """Validated configuration model for Ship Integrity Gate v2."""

    max_asset_kb: int = DEFAULT_MAX_ASSET_KB
    ignore_paths: list[str] = field(default_factory=list)
    rules: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_RULES))
    cve_engine: str = "auto"
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD
    baseline_path: str | None = None
    workspaces: list[str] = field(default_factory=list)
    config_path: str | None = None


def normalize_rel_posix(rel_path: str) -> str:
    """Normalizes a relative path into strict POSIX form without leading './' or '/'."""
    norm = rel_path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def compile_posix_glob(pattern: str) -> re.Pattern[str]:
    """
    Compiles a POSIX glob pattern supporting **, *, and ? into a regex.
    Works identically on Python 3.10, 3.11, 3.12, and 3.13+.
    """
    norm = normalize_rel_posix(pattern)

    regex_parts: list[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        ch = norm[i]
        if ch == "*":
            if i + 1 < n and norm[i + 1] == "*":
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
    norm = normalize_rel_posix(rel_path)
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

    if "cveEngine" in data:
        eng = data["cveEngine"]
        if not isinstance(eng, str) or eng not in ALLOWED_CVE_ENGINES:
            raise ConfigError(
                f"Invalid cveEngine: {eng!r} (allowed: {', '.join(sorted(ALLOWED_CVE_ENGINES))})"
            )
        cfg.cve_engine = eng

    if "entropyThreshold" in data:
        ent = data["entropyThreshold"]
        if (
            isinstance(ent, bool)
            or not isinstance(ent, (int, float))
            or float(ent) < 3.0
            or float(ent) > 6.0
        ):
            raise ConfigError("entropyThreshold must be a number between 3.0 and 6.0.")
        cfg.entropy_threshold = float(ent)

    if "baselinePath" in data and data["baselinePath"] is not None:
        bpath = data["baselinePath"]
        if not isinstance(bpath, str) or not bpath.strip():
            raise ConfigError("baselinePath must be a non-empty string.")
        cfg.baseline_path = bpath.strip()

    if "workspaces" in data:
        raw_ws = data["workspaces"]
        if not isinstance(raw_ws, list) or not all(
            isinstance(item, str) and item.strip() for item in raw_ws
        ):
            raise ConfigError(
                "workspaces must be a list of non-empty directory or glob strings."
            )
        cfg.workspaces = [item.strip() for item in raw_ws]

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
            path_part = normalize_rel_posix(path_part.strip('"'))
            if path_part:
                files.append(path_part)
        return sorted(set(files))
    except Exception:
        return []


def get_staged_files(root_dir: Path) -> list[str]:
    """Returns non-deleted staged files (Added/Copied/Modified/Renamed) in the Git index."""
    git_bin = shutil.which("git")
    if not git_bin:
        return []
    try:
        res = subprocess.run(
            [
                git_bin,
                "-c",
                "core.quotepath=false",
                "diff",
                "--cached",
                "--name-only",
                "--diff-filter=ACMR",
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
        return sorted(
            {
                normalize_rel_posix(line.strip().strip('"'))
                for line in res.stdout.splitlines()
                if line.strip()
            }
        )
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
                cleaned = normalize_rel_posix(line.strip().strip('"'))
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
            normalize_rel_posix(line.strip().strip('"'))
            for line in res.stdout.splitlines()
            if line.strip()
        ]
    except Exception:
        return []


def _parse_pnpm_workspace_patterns(yaml_path: Path) -> list[str]:
    """Extracts package globs from pnpm-workspace.yaml without external YAML libs."""
    try:
        lines = yaml_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    patterns: list[str] = []
    in_packages = False
    for raw in lines:
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        if not raw.startswith((" ", "\t", "-")):
            in_packages = stripped == "packages:"
            continue
        if in_packages and stripped.startswith("-"):
            val = stripped[1:].strip().strip('"').strip("'")
            if val and not val.startswith("!"):
                patterns.append(val)
    return patterns


def _parse_package_json_workspace_patterns(pkg_path: Path) -> list[str]:
    """Extracts workspace globs from root package.json ('workspaces' array or object)."""
    try:
        data = json.loads(pkg_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    ws = data.get("workspaces")
    raw_list: list[Any] = []
    if isinstance(ws, list):
        raw_list = ws
    elif isinstance(ws, dict) and isinstance(ws.get("packages"), list):
        raw_list = ws["packages"]
    return [
        item.strip()
        for item in raw_list
        if isinstance(item, str) and item.strip() and not item.strip().startswith("!")
    ]


def discover_workspace_roots(
    root_dir: Path, configured_workspaces: list[str] | None = None
) -> list[str]:
    """
    Returns repository root ('') plus any monorepo workspace subdirectories
    configured in `.shipgate.json` (`workspaces`) or auto-detected from
    `pnpm-workspace.yaml` / root `package.json`.
    """
    patterns: list[str] = []
    if configured_workspaces:
        patterns = list(configured_workspaces)
    else:
        pnpm_ws = root_dir / "pnpm-workspace.yaml"
        pkg_json = root_dir / "package.json"
        if pnpm_ws.is_file():
            patterns.extend(_parse_pnpm_workspace_patterns(pnpm_ws))
        if not patterns and pkg_json.is_file():
            patterns.extend(_parse_package_json_workspace_patterns(pkg_json))

    found: set[str] = {""}
    for pat in patterns:
        norm_pat = normalize_rel_posix(pat).rstrip("/")
        if not norm_pat:
            continue
        try:
            for candidate in root_dir.glob(norm_pat):
                if not candidate.is_dir() or candidate.is_symlink():
                    continue
                rel = normalize_rel_posix(str(candidate.relative_to(root_dir)))
                if not rel:
                    continue
                if set(Path(rel).parts) & DEFAULT_IGNORED_DIRS:
                    continue
                found.add(rel)
        except OSError:
            continue

    return sorted(found)


def _is_context_index_file(rel_path: str) -> bool:
    """
    Identifies auxiliary index files preloaded during --staged runs so cross-file
    checks (Supabase RLS migrations and envSync templates/schemas) see the exact
    committed+staged index state without touching unstaged working-tree drafts.
    Supports both root and monorepo workspace paths.
    """
    name = Path(rel_path).name
    if name == ".env" or name.startswith(".env."):
        return True
    if rel_path.endswith(".sql") and (
        rel_path.startswith("supabase/migrations/")
        or "/supabase/migrations/" in rel_path
    ):
        return True
    if rel_path.endswith(
        (
            "src/env.ts",
            "src/env.mjs",
            "src/env.js",
            "src/lib/env.ts",
            "src/lib/env.mjs",
            "src/lib/env.js",
        )
    ):
        return True
    return False


class RepoReader:
    """
    Thread-safe, read-only repository content provider.
    - staged=False (WorkspaceReader): reads regular non-symlink files from disk.
    - staged=True (StagedIndexReader): reads exclusively from the Git index using a
      single batched `git cat-file --batch` subprocess (never reading unstaged edits).
    """

    def __init__(self, root_dir: Path, *, staged: bool = False) -> None:
        self.root_dir = root_dir
        self.staged = staged
        self._staged_changed: set[str] = set()
        self._index_shas: dict[str, str] = {}
        self._blob_cache: dict[str, bytes] = {}

        if staged:
            self._preload_staged_index()

    @property
    def staged_changed_files(self) -> list[str]:
        """Returns sorted staged ACMR files when staged=True."""
        return sorted(self._staged_changed)

    def _preload_staged_index(self) -> None:
        git_bin = shutil.which("git")
        if not git_bin:
            return

        self._staged_changed = set(get_staged_files(self.root_dir))
        try:
            ls_res = subprocess.run(
                [git_bin, "-c", "core.quotepath=false", "ls-files", "--stage", "-z"],
                cwd=str(self.root_dir),
                shell=False,
                capture_output=True,
                timeout=15,
            )
            if ls_res.returncode != 0:
                return

            shas_to_fetch: set[str] = set()
            for entry in ls_res.stdout.split(b"\x00"):
                if not entry or b"\t" not in entry:
                    continue
                meta_bytes, path_bytes = entry.split(b"\t", 1)
                meta_parts = meta_bytes.decode("ascii", errors="ignore").split()
                if len(meta_parts) < 2:
                    continue
                mode, sha = meta_parts[0], meta_parts[1]
                # Skip symlinks (120000) and submodule gitlinks (160000)
                if mode in ("120000", "160000"):
                    continue
                rel = normalize_rel_posix(path_bytes.decode("utf-8", errors="replace"))
                if not rel:
                    continue
                self._index_shas[rel] = sha
                if rel in self._staged_changed or _is_context_index_file(rel):
                    shas_to_fetch.add(sha)

            if not shas_to_fetch:
                return

            batch_input = ("\n".join(sorted(shas_to_fetch)) + "\n").encode("ascii")
            cat_res = subprocess.run(
                [git_bin, "cat-file", "--batch"],
                cwd=str(self.root_dir),
                input=batch_input,
                shell=False,
                capture_output=True,
                timeout=30,
            )
            if cat_res.returncode != 0:
                return

            buf = cat_res.stdout
            pos = 0
            total = len(buf)
            while pos < total:
                nl = buf.find(b"\n", pos)
                if nl == -1:
                    break
                header = buf[pos:nl].decode("ascii", errors="replace").split()
                pos = nl + 1
                if len(header) >= 3 and header[1] == "blob":
                    sha = header[0]
                    size = int(header[2])
                    self._blob_cache[sha] = buf[pos : pos + size]
                    pos += size + 1  # trailing LF after blob payload
                else:
                    continue
        except Exception:
            return

    def file_exists(self, rel_path: str) -> bool:
        """Checks whether a relative file exists in the active scope (disk or Git index)."""
        norm = normalize_rel_posix(rel_path)
        if self.staged:
            return norm in self._index_shas
        p = self.root_dir / norm
        return p.is_file() and not p.is_symlink()

    def file_size(self, rel_path: str) -> int | None:
        """Returns file byte length, or None if unavailable."""
        norm = normalize_rel_posix(rel_path)
        if self.staged:
            sha = self._index_shas.get(norm)
            if not sha or sha not in self._blob_cache:
                return None
            return len(self._blob_cache[sha])
        p = self.root_dir / norm
        if not p.is_file() or p.is_symlink():
            return None
        try:
            return p.stat().st_size
        except OSError:
            return None

    def read_text(self, rel_path: str, *, max_bytes: int | None = None) -> str | None:
        """Reads UTF-8 text from disk or preloaded staged Git blob."""
        norm = normalize_rel_posix(rel_path)
        if self.staged:
            sha = self._index_shas.get(norm)
            if not sha:
                return None
            raw = self._blob_cache.get(sha)
            if raw is None:
                return None
            if max_bytes is not None and len(raw) > max_bytes:
                return None
            return raw.decode("utf-8", errors="ignore")

        p = self.root_dir / norm
        if not p.is_file() or p.is_symlink():
            return None
        try:
            if max_bytes is not None and p.stat().st_size > max_bytes:
                return None
            return p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None

    def tracked_or_staged_env_candidates(
        self, diff_files: set[str] | None = None
    ) -> list[str]:
        """Returns tracked/staged file paths to inspect for forbidden .env* files."""
        if self.staged:
            return sorted(self._staged_changed)
        combined = set(get_tracked_files(self.root_dir)) | set(
            get_staged_files(self.root_dir)
        )
        if diff_files is not None:
            combined &= diff_files
        return sorted(combined)

    def list_files(
        self,
        subdir: str = "",
        *,
        allowed_extensions: set[str] | None = None,
        ignore_patterns: list[re.Pattern[str]] | None = None,
        diff_files: set[str] | None = None,
        ignored_dirs: set[str] | None = None,
        include_all_index_in_staged: bool = False,
    ) -> list[str]:
        """
        Lists normalized relative POSIX file paths matching directory, extension,
        ignore globs, and optional diff filter.
        """
        patterns = ignore_patterns or []
        skip_dirs = ignored_dirs if ignored_dirs is not None else DEFAULT_IGNORED_DIRS
        norm_sub = normalize_rel_posix(subdir) if subdir else ""
        prefix = f"{norm_sub}/" if norm_sub else ""

        if self.staged:
            pool = (
                sorted(self._index_shas.keys())
                if include_all_index_in_staged
                else sorted(
                    self._staged_changed
                    if diff_files is None
                    else (self._staged_changed & diff_files)
                )
            )
            results: list[str] = []
            for rel in pool:
                if prefix and not rel.startswith(prefix):
                    continue
                parts = set(Path(rel).parts[:-1])
                if parts & skip_dirs:
                    continue
                if (
                    allowed_extensions is not None
                    and Path(rel).suffix.lower() not in allowed_extensions
                ):
                    continue
                if is_path_ignored(rel, patterns):
                    continue
                results.append(rel)
            return results

        base_dir = (self.root_dir / norm_sub) if norm_sub else self.root_dir
        if not base_dir.is_dir():
            return []

        if diff_files is not None:
            results = []
            for raw_rel in sorted(diff_files):
                rel = normalize_rel_posix(raw_rel)
                if prefix and not rel.startswith(prefix):
                    continue
                p = self.root_dir / rel
                if not p.is_file() or p.is_symlink():
                    continue
                parts = set(Path(rel).parts[:-1])
                if parts & skip_dirs:
                    continue
                if (
                    allowed_extensions is not None
                    and p.suffix.lower() not in allowed_extensions
                ):
                    continue
                if is_path_ignored(rel, patterns):
                    continue
                results.append(rel)
            return results

        walked: list[str] = []
        for root, dirs, files in os.walk(base_dir):
            dirs[:] = [
                d
                for d in dirs
                if d not in skip_dirs and not (Path(root) / d).is_symlink()
            ]
            for fname in files:
                p = Path(root) / fname
                if p.is_symlink():
                    continue
                if (
                    allowed_extensions is not None
                    and p.suffix.lower() not in allowed_extensions
                ):
                    continue
                rel = normalize_rel_posix(str(p.relative_to(self.root_dir)))
                if is_path_ignored(rel, patterns):
                    continue
                walked.append(rel)
        return sorted(walked)
