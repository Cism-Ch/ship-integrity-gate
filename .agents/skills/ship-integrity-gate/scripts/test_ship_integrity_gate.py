#!/usr/bin/env python3
"""Comprehensive offline unit tests for Ship Integrity Gate (v1.0.0)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ship_integrity_gate as sig
from gate_config import is_path_ignored


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(root), check=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=str(root),
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=str(root),
        check=True,
    )


class TestShipIntegrityGateV1(unittest.TestCase):
    def test_posix_glob_supports_double_star_across_python_versions(self) -> None:
        patterns = [
            sig.compile_posix_glob("src/app/api/seed/**"),
            sig.compile_posix_glob("**/demo-*.ts"),
            sig.compile_posix_glob("public/hero-?.jpg"),
        ]
        self.assertTrue(is_path_ignored("src/app/api/seed/route.ts", patterns))
        self.assertTrue(is_path_ignored("src/app/api/seed/sub/a.ts", patterns))
        self.assertTrue(is_path_ignored("demo-actions.ts", patterns))
        self.assertTrue(is_path_ignored("src/app/actions/demo-actions.ts", patterns))
        self.assertTrue(is_path_ignored("public/hero-1.jpg", patterns))
        self.assertFalse(is_path_ignored("public/hero-12.jpg", patterns))
        self.assertFalse(is_path_ignored("src/app/api/other/route.ts", patterns))

    def test_shipgate_json_validation_and_strict_schema_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file = root / ".shipgate.json"

            # Valid config
            cfg_file.write_text(
                json.dumps(
                    {
                        "maxAssetKb": 250,
                        "ignorePaths": ["src/seed/**"],
                        "rules": {"secrets": "warn", "uiLcp": "off"},
                    }
                ),
                encoding="utf-8",
            )
            cfg = sig.load_gate_config(root)
            self.assertEqual(cfg.max_asset_kb, 250)
            self.assertEqual(cfg.ignore_paths, ["src/seed/**"])
            self.assertEqual(cfg.rules["secrets"], "warn")
            self.assertEqual(cfg.rules["uiLcp"], "off")
            self.assertEqual(cfg.rules["cves"], "fail")

            # Unknown top-level key rejected
            cfg_file.write_text(json.dumps({"unknownKey": 123}), encoding="utf-8")
            with self.assertRaises(sig.ConfigError):
                sig.load_gate_config(root)

            # Unknown rule key rejected
            cfg_file.write_text(
                json.dumps({"rules": {"badRule": "warn"}}), encoding="utf-8"
            )
            with self.assertRaises(sig.ConfigError):
                sig.load_gate_config(root)

            # Invalid severity rejected
            cfg_file.write_text(
                json.dumps({"rules": {"cves": "critical"}}), encoding="utf-8"
            )
            with self.assertRaises(sig.ConfigError):
                sig.load_gate_config(root)

            # Invalid maxAssetKb rejected (including bool True which is subclass of int)
            cfg_file.write_text(json.dumps({"maxAssetKb": True}), encoding="utf-8")
            with self.assertRaises(sig.ConfigError):
                sig.load_gate_config(root)

            # CLI exits with code 2 on malformed config
            err = io.StringIO()
            with redirect_stderr(err):
                code = sig.main(["--cwd", str(root), "--skip-cve"])
            self.assertEqual(code, 2)
            self.assertIn("maxAssetKb", err.getvalue())

    def test_detects_oversized_assets_and_respects_ignore_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub = root / "public" / "images"
            pub.mkdir(parents=True)
            (pub / "hero.jpg").write_bytes(b"x" * (600 * 1024))
            (pub / "banner.jpg").write_bytes(b"x" * (650 * 1024))
            (pub / "icon.png").write_bytes(b"x" * (50 * 1024))

            ignores = [sig.compile_posix_glob("public/images/hero.jpg")]
            heavy = sig.audit_heavy_public_assets(
                root, max_asset_kb=500, ignore_patterns=ignores
            )
            self.assertEqual(len(heavy), 1)
            self.assertEqual(heavy[0]["file"], "public/images/banner.jpg")

            with self.assertRaises(ValueError):
                sig.audit_heavy_public_assets(root, max_asset_kb=0)

    def test_multi_orm_n_plus_one_brace_awareness_and_inline_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src" / "services"
            src.mkdir(parents=True)

            # 1. Real Prisma N+1 in for-of loop
            (src / "prisma_n1.ts").write_text(
                "export async function a(ids: string[]) {\n"
                "  for (const id of ids) {\n"
                "    const u = await prisma.user.findUnique({ where: { id } });\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

            # 2. Real Supabase N+1 in while loop + Mongoose in forEach(async)
            (src / "multi_orm.ts").write_text(
                "export async function b(queue: string[]) {\n"
                "  while (queue.length > 0) {\n"
                "    await supabase.from('quotes').select('*');\n"
                "  }\n"
                "  queue.forEach(async (id) => {\n"
                "    await UserModel.findOne({ id });\n"
                "  });\n"
                "}\n",
                encoding="utf-8",
            )

            # 3. Ignored via // ship-gate-ignore (previous line & same line)
            (src / "ignored.ts").write_text(
                "export async function seed(rows: any[]) {\n"
                "  for (const r of rows) {\n"
                "    // ship-gate-ignore: one-time seed\n"
                "    await prisma.vehicle.upsert({ where: { id: r.id }, update: {}, create: r });\n"
                "  }\n"
                "  for await (const r of rows) {\n"
                "    await prisma.user.create({ data: r }); // ship-gate-ignore\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

            # 4. Safe patterns: closed loops, Promise.all(.map(async)), Array.find
            (src / "safe.ts").write_text(
                "export async function safe(items: string[]) {\n"
                "  let sum = 0;\n"
                "  for (const x of items) { sum += x.length; }\n"
                "  const u = await prisma.user.findUnique({ where: { id: '1' } });\n"
                "  const parallel = await Promise.all(items.map(async (id) => {\n"
                "    return await prisma.user.findUnique({ where: { id } });\n"
                "  }));\n"
                "  for (const x of items) {\n"
                "    const hit = items.find((y) => y === x);\n"
                "  }\n"
                "  return { sum, u, parallel };\n"
                "}\n",
                encoding="utf-8",
            )

            hits = sig.audit_n_plus_one_queries(root)
            hit_files = [(h["file"], h["line"]) for h in hits]
            self.assertIn(("src/services/prisma_n1.ts", 3), hit_files)
            self.assertIn(("src/services/multi_orm.ts", 3), hit_files)
            self.assertIn(("src/services/multi_orm.ts", 6), hit_files)
            self.assertEqual(len(hits), 3)

    def test_secret_shield_blocks_leaks_and_cannot_be_bypassed_inline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            # Tracked .env must FAIL; tracked .env.example must PASS
            (root / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (root / ".env.example").write_text("SECRET=placeholder\n", encoding="utf-8")

            src = root / "src"
            src.mkdir()
            # Build fake tokens dynamically so static audits of this test file stay clean
            aws_token = "AKIA" + "0123456789ABCDEF"
            public_secret_var = "NEXT_PUBLIC_" + "STRIPE_SECRET"
            (src / "leak.ts").write_text(
                f'// ship-gate-ignore\nexport const K = "{aws_token}"; // ship-gate-ignore\n'
                f"export const BAD = process.env.{public_secret_var};\n",
                encoding="utf-8",
            )
            (src / "safe_doc.ts").write_text(
                'export const DOC = "postgresql://user:pass@localhost:5432/dummy";\n',
                encoding="utf-8",
            )

            subprocess.run(["git", "add", "."], cwd=str(root), check=True)
            subprocess.run(
                ["git", "commit", "-q", "-m", "init"], cwd=str(root), check=True
            )

            hits = sig.audit_secrets(root, ignore_patterns=[])
            types_found = {(h["file"], h["type"]) for h in hits}
            self.assertIn((".env", "Tracked .env file in Git"), types_found)
            self.assertIn(("src/leak.ts", "AWS Access Key ID"), types_found)
            self.assertIn(
                (
                    "src/leak.ts",
                    "Public env var exposing secret name (NEXT_PUBLIC_*)",
                ),
                types_found,
            )
            self.assertFalse(any(h["file"] == ".env.example" for h in hits))
            self.assertFalse(any(h["file"] == "src/safe_doc.ts" for h in hits))

            # Full gate MUST FAIL on secrets
            report = sig.run_ship_integrity_gate(
                root, skip_cve=True, emit_output=False
            )
            self.assertFalse(report["passed"])
            self.assertEqual(report["checks"]["secrets"]["status"], "FAIL")

    def test_diff_only_and_base_filters_legacy_but_always_runs_cves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            # Base commit has legacy oversized asset + legacy N+1
            (root / "package.json").write_text("{}", encoding="utf-8")
            pub = root / "public"
            pub.mkdir()
            (pub / "legacy.jpg").write_bytes(b"x" * (600 * 1024))
            src = root / "src"
            src.mkdir()
            (src / "legacy.ts").write_text(
                "for (const id of ids) {\n  await prisma.user.findUnique({ where: { id } });\n}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(root), check=True)
            subprocess.run(
                ["git", "commit", "-q", "-m", "base"], cwd=str(root), check=True
            )
            base_sha = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=str(root), text=True
            ).strip()

            # New commit adds only a clean file (lockfile & legacy untouched)
            (src / "clean.ts").write_text("export const ok = true;\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(root), check=True)
            subprocess.run(
                ["git", "commit", "-q", "-m", "feature"], cwd=str(root), check=True
            )

            # Mock CVE audit returning FAIL to prove --diff-only NEVER skips CVEs!
            with patch.object(
                sig,
                "run_dependency_cve_audit",
                return_value=("FAIL", "pnpm audit reported 1 critical CVE"),
            ) as cve_mock:
                rep = sig.run_ship_integrity_gate(
                    root,
                    diff_only=True,
                    base_ref=base_sha,
                    emit_output=False,
                )
                cve_mock.assert_called_once()
                self.assertEqual(rep["checks"]["public_assets"]["count"], 0)
                self.assertEqual(rep["checks"]["db_n_plus_one"]["count"], 0)
                self.assertEqual(rep["checks"]["dependency_cves"]["status"], "FAIL")
                self.assertFalse(rep["passed"])

    def test_cve_audit_combines_stdout_and_stderr_and_supports_bun_and_yarn_berry(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text("{}", encoding="utf-8")

            # stderr warning + stdout network error -> WARN
            net_res = MagicMock(
                returncode=1,
                stderr="npm warn Unknown project config",
                stdout="ERR_PNPM_AUDIT ENOTFOUND registry.npmjs.org",
            )
            with patch("gate_checks.shutil.which", return_value="npm"), patch(
                "gate_checks.subprocess.run", return_value=net_res
            ):
                status, msg = sig.run_dependency_cve_audit(root)
                self.assertEqual(status, "WARN")
                self.assertIn("network unavailable", msg)

            # stderr warning + stdout CVE summary -> FAIL preserving stdout details
            cve_res = MagicMock(
                returncode=1,
                stderr="npm warn deprecated foo",
                stdout="3 high severity vulnerabilities\nRun npm audit fix",
            )
            with patch("gate_checks.shutil.which", return_value="npm"), patch(
                "gate_checks.subprocess.run", return_value=cve_res
            ):
                status, msg = sig.run_dependency_cve_audit(root)
                self.assertEqual(status, "FAIL")
                self.assertIn("3 high severity vulnerabilities", msg)

            # Bun detection + exact `bun audit --prod --audit-level=high` command
            (root / "bun.lock").write_text("", encoding="utf-8")
            self.assertEqual(sig.detect_package_manager(root), "bun")
            ok_res = MagicMock(returncode=0, stdout="", stderr="")
            with patch("gate_checks.shutil.which", return_value="bun"), patch(
                "gate_checks.subprocess.run", return_value=ok_res
            ) as run_mock:
                status, _ = sig.run_dependency_cve_audit(root)
                self.assertEqual(status, "OK")
                self.assertEqual(
                    run_mock.call_args[0][0],
                    ["bun", "audit", "--prod", "--audit-level=high"],
                )
            (root / "bun.lock").unlink()

            # Yarn Berry detection
            (root / "yarn.lock").write_text("", encoding="utf-8")
            (root / ".yarnrc.yml").write_text(
                "nodeLinker: node-modules\n", encoding="utf-8"
            )
            with patch("gate_checks.shutil.which", return_value="yarn"), patch(
                "gate_checks.subprocess.run", return_value=ok_res
            ) as run_mock:
                status, _ = sig.run_dependency_cve_audit(root)
                self.assertEqual(status, "OK")
                self.assertEqual(
                    run_mock.call_args[0][0][:3], ["yarn", "npm", "audit"]
                )

    def test_strict_mode_fails_closed_on_cve_warn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(
                sig,
                "run_dependency_cve_audit",
                return_value=("WARN", "pnpm audit skipped (network unavailable)."),
            ):
                normal = sig.run_ship_integrity_gate(
                    root, strict=False, emit_output=False
                )
                self.assertTrue(normal["passed"])

                strict = sig.run_ship_integrity_gate(
                    root, strict=True, emit_output=False
                )
                self.assertFalse(strict["passed"])

    def test_git_lcp_detection_handles_untracked_subdirs_root_app_and_deletions(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            old_page = root / "src" / "app" / "old" / "page.tsx"
            old_page.parent.mkdir(parents=True)
            old_page.write_text("export default function Old() {}", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(root), check=True)
            subprocess.run(
                ["git", "commit", "-q", "-m", "init"], cwd=str(root), check=True
            )
            old_page.unlink()

            new_src_page = root / "src" / "app" / "new-feature" / "page.tsx"
            new_src_page.parent.mkdir(parents=True)
            new_src_page.write_text("export default function New() {}", encoding="utf-8")

            new_root_page = root / "app" / "marketing" / "page.tsx"
            new_root_page.parent.mkdir(parents=True)
            new_root_page.write_text("export default function Mkt() {}", encoding="utf-8")

            report = sig.run_ship_integrity_gate(
                root, skip_cve=True, emit_output=False
            )
            pages = report["checks"]["ui_lcp_advisory"]["pages"]
            self.assertIn("src/app/new-feature/page.tsx", pages)
            self.assertIn("app/marketing/page.tsx", pages)
            self.assertNotIn("src/app/old/page.tsx", pages)

    def test_formatters_and_cli_flag_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub = root / "public"
            pub.mkdir()
            (pub / "big.png").write_bytes(b"x" * (600 * 1024))

            # JSON format
            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                code = sig.main(["--cwd", str(root), "--skip-cve", "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(buf_json.getvalue())
            self.assertEqual(payload["version"], "1.0.0")
            self.assertEqual(payload["checks"]["public_assets"]["count"], 1)

            # Markdown format
            buf_md = io.StringIO()
            with redirect_stdout(buf_md):
                code = sig.main(
                    ["--cwd", str(root), "--skip-cve", "--format", "markdown"]
                )
            self.assertEqual(code, 0)
            self.assertIn("## Ship Integrity Gate", buf_md.getvalue())
            self.assertIn("`public/big.png`", buf_md.getvalue())

            # GitHub Actions annotations format
            buf_gh = io.StringIO()
            with redirect_stdout(buf_gh):
                code = sig.main(
                    ["--cwd", str(root), "--skip-cve", "--format", "github"]
                )
            self.assertEqual(code, 0)
            self.assertIn("::warning file=public/big.png", buf_gh.getvalue())

            # Conflicting --json + --format markdown -> exit 2
            err1 = io.StringIO()
            with redirect_stderr(err1):
                code_err = sig.main(
                    ["--cwd", str(root), "--json", "--format", "markdown"]
                )
            self.assertEqual(code_err, 2)

            # Conflicting --delegate-rsi + --diff-only -> exit 2
            err2 = io.StringIO()
            with redirect_stderr(err2):
                code_err2 = sig.main(
                    ["--cwd", str(root), "--delegate-rsi", "--diff-only"]
                )
            self.assertEqual(code_err2, 2)
            self.assertIn("--delegate-rsi", err2.getvalue())


if __name__ == "__main__":
    unittest.main()
