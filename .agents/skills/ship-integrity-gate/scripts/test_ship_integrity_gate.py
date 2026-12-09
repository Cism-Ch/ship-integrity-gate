#!/usr/bin/env python3
"""Comprehensive offline unit tests for Ship Integrity Gate (v1 + v2.0.0)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gate_osv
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


class TestShipIntegrityGateV1Compat(unittest.TestCase):
    """Preserves all 10 original v1.0.0 backwards-compatibility tests."""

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

            # Invalid maxAssetKb rejected (including bool True)
            cfg_file.write_text(json.dumps({"maxAssetKb": True}), encoding="utf-8")
            with self.assertRaises(sig.ConfigError):
                sig.load_gate_config(root)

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

            (src / "prisma_n1.ts").write_text(
                "export async function a(ids: string[]) {\n"
                "  for (const id of ids) {\n"
                "    const u = await prisma.user.findUnique({ where: { id } });\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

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

            (root / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (root / ".env.example").write_text("SECRET=placeholder\n", encoding="utf-8")

            src = root / "src"
            src.mkdir()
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

            report = sig.run_ship_integrity_gate(
                root, skip_cve=True, emit_output=False
            )
            self.assertFalse(report["passed"])
            self.assertEqual(report["checks"]["secrets"]["status"], "FAIL")

    def test_diff_only_and_base_filters_legacy_but_always_runs_cves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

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

            (src / "clean.ts").write_text("export const ok = true;\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(root), check=True)
            subprocess.run(
                ["git", "commit", "-q", "-m", "feature"], cwd=str(root), check=True
            )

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

            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                code = sig.main(["--cwd", str(root), "--skip-cve", "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(buf_json.getvalue())
            self.assertEqual(payload["version"], sig.GATE_VERSION)
            self.assertEqual(payload["checks"]["public_assets"]["count"], 1)

            buf_md = io.StringIO()
            with redirect_stdout(buf_md):
                code = sig.main(
                    ["--cwd", str(root), "--skip-cve", "--format", "markdown"]
                )
            self.assertEqual(code, 0)
            self.assertIn("## Ship Integrity Gate", buf_md.getvalue())
            self.assertIn("`public/big.png`", buf_md.getvalue())

            buf_gh = io.StringIO()
            with redirect_stdout(buf_gh):
                code = sig.main(
                    ["--cwd", str(root), "--skip-cve", "--format", "github"]
                )
            self.assertEqual(code, 0)
            self.assertIn("::warning file=public/big.png", buf_gh.getvalue())

            err1 = io.StringIO()
            with redirect_stderr(err1):
                code_err = sig.main(
                    ["--cwd", str(root), "--json", "--format", "markdown"]
                )
            self.assertEqual(code_err, 2)

            err2 = io.StringIO()
            with redirect_stderr(err2):
                code_err2 = sig.main(
                    ["--cwd", str(root), "--delegate-rsi", "--diff-only"]
                )
            self.assertEqual(code_err2, 2)
            self.assertIn("--delegate-rsi", err2.getvalue())


class TestShipIntegrityGateV2(unittest.TestCase):
    """Comprehensive v2.0.0 feature, security, and edge-case tests."""

    def test_v2_init_generates_strict_valid_json_and_respects_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "next.config.ts").write_text("export default {};\n", encoding="utf-8")
            (root / "prisma" / "migrations").mkdir(parents=True)
            (root / "prisma" / "seed.ts").write_text("// seed\n", encoding="utf-8")
            (root / ".env.example").write_text("DATABASE_URL=\n", encoding="utf-8")

            out = io.StringIO()
            with redirect_stdout(out):
                code = sig.main(["--cwd", str(root), "--init"])
            self.assertEqual(code, 0)

            # Generated .shipgate.json must pass strict schema validation immediately
            cfg = sig.load_gate_config(root)
            self.assertEqual(cfg.cve_engine, "auto")
            self.assertEqual(cfg.rules["uiLcp"], "info")
            self.assertEqual(cfg.rules["dbMigrations"], "warn")
            self.assertEqual(cfg.rules["envSync"], "warn")
            self.assertIn("prisma/seed.ts", cfg.ignore_paths)

            # Re-running --init without --force must exit 2
            err = io.StringIO()
            with redirect_stderr(err):
                code2 = sig.main(["--cwd", str(root), "--init"])
            self.assertEqual(code2, 2)

            # Re-running with --init --force must succeed
            with redirect_stdout(io.StringIO()):
                code3 = sig.main(["--cwd", str(root), "--init", "--force"])
            self.assertEqual(code3, 0)

    def test_v2_secret_redaction_never_exfiltrates_across_all_5_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()

            stripe_secret = "sk_live_" + "9876543210abcdefGHIJKL"
            gh_pat = "github_pat_" + "11AABBCCDDEEFF00112233445566"
            supa_tok = "sbp_" + "a1b2c3d4e5f60718293a4b5c6d7e8f90"
            resend_key = "re_" + "ZzYyXxWwVvUuTtSsRrQq1234"
            db_pass = "SuperSecretProdPass99!"
            entropy_val = "x9#Kp2$mQ8!vL5@nR3&wZ7*jB4"

            (src / "secrets.ts").write_text(
                f'export const S1 = "{stripe_secret}";\n'
                f'export const S2 = "{gh_pat}";\n'
                f'export const S3 = "{supa_tok}";\n'
                f'export const S4 = "{resend_key}";\n'
                f'export const DB = "postgresql://admin:{db_pass}@db.prod.internal:5432/app";\n'
                f'export const CUSTOM_API_SECRET = "{entropy_val}";\n',
                encoding="utf-8",
            )

            raw_secrets = (
                stripe_secret,
                gh_pat,
                supa_tok,
                resend_key,
                db_pass,
                entropy_val,
            )

            for fmt in ("text", "json", "markdown", "github", "sarif"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    exit_code = sig.main(
                        ["--cwd", str(root), "--skip-cve", "--format", fmt]
                    )
                self.assertEqual(exit_code, 1)
                rendered = buf.getvalue()
                for raw_val in raw_secrets:
                    self.assertNotIn(
                        raw_val,
                        rendered,
                        f"Raw secret leaked in format={fmt}: {raw_val[:8]}...",
                    )

    def test_v2_staged_mode_reads_git_index_blobs_and_ignores_unstaged_drafts(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            src = root / "src"
            src.mkdir()
            (src / "base.ts").write_text("export const v = 1;\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(root), check=True)
            subprocess.run(
                ["git", "commit", "-q", "-m", "init"], cwd=str(root), check=True
            )

            # 1. Stage a file containing a Drizzle N+1 loop
            target = src / "orders.ts"
            target.write_text(
                "export async function sync(ids: string[]) {\n"
                "  for (const id of ids) {\n"
                "    await db.update(orders);\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "src/orders.ts"], cwd=str(root), check=True)

            # 2. Overwrite working-tree file with clean code WITHOUT staging it!
            target.write_text("export const cleanOnDisk = true;\n", encoding="utf-8")

            # 3. Create an unstaged scratch file on disk with an AWS secret
            aws_tok = "AKIA" + "FEDCBA9876543210"
            (src / "unstaged_scratch.ts").write_text(
                f'export const K = "{aws_tok}";\n', encoding="utf-8"
            )

            report = sig.run_ship_integrity_gate(
                root, staged=True, skip_cve=True, emit_output=False
            )
            # Staged N+1 MUST be caught from the Git index blob
            self.assertEqual(report["checks"]["db_n_plus_one"]["count"], 1)
            self.assertEqual(
                report["checks"]["db_n_plus_one"]["items"][0]["file"], "src/orders.ts"
            )
            # Unstaged scratch secret MUST NOT be scanned in --staged mode
            self.assertEqual(report["checks"]["secrets"]["count"], 0)
            self.assertTrue(report["passed"])

    def test_v2_cvss_v3_vector_math_and_osv_severity_classification(self) -> None:
        # Critical 10.0 (Scope Changed: Log4Shell-style vector)
        self.assertEqual(
            sig.compute_cvss_v3_score(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
            ),
            10.0,
        )
        # Critical 9.8 (Scope Unchanged)
        self.assertEqual(
            sig.compute_cvss_v3_score(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            ),
            9.8,
        )
        # High 7.5
        self.assertEqual(
            sig.compute_cvss_v3_score(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            ),
            7.5,
        )
        # Medium 5.3
        self.assertEqual(
            sig.compute_cvss_v3_score(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            ),
            5.3,
        )
        # Zero impact -> 0.0
        self.assertEqual(
            sig.compute_cvss_v3_score(
                "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
            ),
            0.0,
        )

        # Classification: ecosystem_specific, CVSS v3 medium, and CVSS:4.0 conservative HIGH fallback
        self.assertEqual(
            gate_osv.classify_osv_vuln_severity(
                {"affected": [{"ecosystem_specific": {"severity": "CRITICAL"}}]}
            ),
            "CRITICAL",
        )
        self.assertEqual(
            gate_osv.classify_osv_vuln_severity(
                {
                    "severity": [
                        {
                            "type": "CVSS_V3",
                            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        }
                    ]
                }
            ),
            "MEDIUM",
        )
        self.assertEqual(
            gate_osv.classify_osv_vuln_severity(
                {"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L"}]}
            ),
            "HIGH",
        )

    def test_v2_lockfile_parsers_python310_compat_and_osv_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # package-lock.json v3 (prod vs dev filtering)
            (root / "package-lock.json").write_text(
                json.dumps(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "app", "version": "1.0.0"},
                            "node_modules/next": {"version": "15.0.0"},
                            "node_modules/vitest": {"version": "2.0.0", "dev": True},
                        },
                    }
                ),
                encoding="utf-8",
            )
            # poetry.lock (prod vs dev category)
            (root / "poetry.lock").write_text(
                '[[package]]\nname = "fastapi"\nversion = "0.110.0"\ncategory = "main"\n\n'
                '[[package]]\nname = "pytest"\nversion = "8.0.0"\ncategory = "dev"\n',
                encoding="utf-8",
            )
            # Cargo.lock
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "tokio"\nversion = "1.36.0"\n',
                encoding="utf-8",
            )
            # go.mod
            (root / "go.mod").write_text(
                "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/net v0.21.0\n)\n",
                encoding="utf-8",
            )

            deps, lockfiles = gate_osv.collect_lockfile_dependencies(root)
            names = {(d.name, d.version, d.ecosystem) for d in deps}
            self.assertIn(("next", "15.0.0", "npm"), names)
            self.assertNotIn(("vitest", "2.0.0", "npm"), names)
            self.assertIn(("fastapi", "0.110.0", "PyPI"), names)
            self.assertNotIn(("pytest", "8.0.0", "PyPI"), names)
            self.assertIn(("tokio", "1.36.0", "crates.io"), names)
            self.assertIn(("golang.org/x/net", "v0.21.0", "Go"), names)
            self.assertEqual(
                lockfiles,
                ["package-lock.json", "poetry.lock", "Cargo.lock", "go.mod"],
            )

            # Test OSV querybatch pagination (next_page_token) + hydration
            calls: list[tuple[str, dict[str, Any] | None]] = []

            def fake_http_json(
                url: str, *, payload: dict[str, Any] | None = None, timeout: float = 10.0
            ) -> dict[str, Any]:
                calls.append((url, payload))
                if url.endswith("/querybatch"):
                    assert payload is not None
                    q0 = payload["queries"][0]
                    if "page_token" not in q0:
                        res = [{"vulns": [], "next_page_token": "page2"}] + [
                            {"vulns": []} for _ in payload["queries"][1:]
                        ]
                        return {"results": res}
                    return {"results": [{"vulns": [{"id": "GHSA-test-high"}]}]}
                return {
                    "id": "GHSA-test-high",
                    "summary": "Critical RCE",
                    "database_specific": {"severity": "CRITICAL"},
                }

            with patch.object(gate_osv, "_http_json", side_effect=fake_http_json):
                status, msg = sig.run_dependency_cve_audit(
                    root, cve_engine="osv", use_cache=False
                )
                self.assertEqual(status, "FAIL")
                self.assertIn("GHSA-test-high", msg)
                self.assertGreaterEqual(len(calls), 3)

            # Test bun.lock JSONC parser with trailing commas & comments
            (root / "package-lock.json").unlink()
            (root / "bun.lock").write_text(
                '{\n  // comment\n  "packages": {\n    "zod": ["zod@3.23.8", {}],\n  },\n}\n',
                encoding="utf-8",
            )
            bun_deps = gate_osv.parse_bun_lock(root / "bun.lock", "bun.lock")
            self.assertEqual(len(bun_deps), 1)
            self.assertEqual((bun_deps[0].name, bun_deps[0].version), ("zod", "3.23.8"))

    def test_v2_n_plus_one_stack_reports_multiple_hits_long_loops_drizzle_and_fetch(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()

            filler = "\n".join(
                f'    const msg{i} = "brace_in_string_{{_{i}_}}";' for i in range(50)
            )
            (src / "long_loop.ts").write_text(
                "export async function processAll(rows: any[]) {\n"
                "  for (const row of rows) {\n"
                f"{filler}\n"
                "    await db.select().from(users);\n"
                "    await fetch('https://api.example.com/sync');\n"
                "    await resend.emails.send({ to: row.email });\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

            hits = sig.audit_n_plus_one_queries(root)
            self.assertEqual(len(hits), 3)

    def test_v2_ui_lcp_static_hints_raw_img_and_force_dynamic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            page = root / "src" / "app" / "landing" / "page.tsx"
            page.parent.mkdir(parents=True)
            page.write_text(
                'export const dynamic = "force-dynamic";\n'
                "export default function Page() {\n"
                '  return <img src="/hero.png" alt="hero" />;\n'
                "}\n",
                encoding="utf-8",
            )

            rep = sig.run_ship_integrity_gate(
                root, skip_cve=True, emit_output=False
            )
            lcp = rep["checks"]["ui_lcp_advisory"]
            self.assertEqual(lcp["pages"], ["src/app/landing/page.tsx"])
            hint_rules = {h["rule"] for h in lcp["hints"]}
            self.assertEqual(hint_rules, {"force-dynamic-page", "raw-img-tag"})

    def test_v2_server_security_client_leak_per_function_actions_and_webhooks(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            client_comp = root / "src" / "components" / "BadClient.tsx"
            client_comp.parent.mkdir(parents=True)
            client_comp.write_text(
                '"use client";\n'
                'import { prisma } from "@/lib/prisma";\n'
                "export function BadClient() { return null; }\n",
                encoding="utf-8",
            )

            actions = root / "src" / "app" / "actions" / "orders.ts"
            actions.parent.mkdir(parents=True)
            actions.write_text(
                '"use server";\n'
                "export async function safeAction(input: unknown) {\n"
                "  const s = await auth();\n"
                "  const d = OrderSchema.safeParse(input);\n"
                "  return { s, d };\n"
                "}\n"
                "export async function missingAuthAction(input: unknown) {\n"
                "  const d = OrderSchema.parse(input);\n"
                "  return d;\n"
                "}\n"
                "export async function missingZodAction(orderId: string) {\n"
                "  const s = await getSession();\n"
                "  return s;\n"
                "}\n"
                "// ship-gate-ignore: intentional public health ping\n"
                "export async function publicAction(ping: string) {\n"
                "  return ping;\n"
                "}\n",
                encoding="utf-8",
            )

            bad_wh = root / "src" / "app" / "api" / "webhooks" / "stripe" / "route.ts"
            bad_wh.parent.mkdir(parents=True)
            bad_wh.write_text(
                "export async function POST(req: Request) {\n"
                "  const body = await req.json();\n"
                "  return Response.json({ ok: true });\n"
                "}\n",
                encoding="utf-8",
            )

            ok_wh = root / "src" / "app" / "api" / "webhooks" / "qstash" / "route.ts"
            ok_wh.parent.mkdir(parents=True)
            ok_wh.write_text(
                "export async function POST(req: Request) {\n"
                "  await receiver.verify({ signature: '', body: '' });\n"
                "  return Response.json({ ok: true });\n"
                "}\n",
                encoding="utf-8",
            )

            hits = sig.audit_server_security(root)
            found = {(h["rule"], h["target"]) for h in hits}
            self.assertIn(("client-server-leak", "@/lib/prisma"), found)
            self.assertIn(("server-action-missing-auth", "missingAuthAction"), found)
            self.assertIn(
                ("server-action-missing-validation", "missingZodAction"), found
            )
            self.assertIn(
                (
                    "webhook-missing-verify",
                    "src/app/api/webhooks/stripe/route.ts",
                ),
                found,
            )
            self.assertEqual(len(hits), 4)

    def test_v2_db_migrations_destructive_sql_and_cross_file_supabase_rls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            supa = root / "supabase" / "migrations"
            supa.mkdir(parents=True)
            (supa / "001_init.sql").write_text(
                "CREATE TABLE public.accounts (id uuid PRIMARY KEY);\n"
                "CREATE TABLE public.audit_logs (id uuid PRIMARY KEY);\n"
                "CREATE TEMP TABLE scratch_import (id int);\n",
                encoding="utf-8",
            )
            (supa / "002_rls_and_alter.sql").write_text(
                "ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;\n"
                "ALTER TABLE public.accounts ADD COLUMN org_id uuid NOT NULL;\n"
                "ALTER TABLE public.accounts ADD COLUMN active boolean NOT NULL DEFAULT true;\n",
                encoding="utf-8",
            )

            hits = sig.audit_db_migrations(root)
            rules_targets = {(h["rule"], h["target"]) for h in hits}
            # accounts has RLS enabled in 002; scratch_import is TEMP; only audit_logs lacks RLS!
            self.assertIn(("supabase-missing-rls", "audit_logs"), rules_targets)
            self.assertNotIn(("supabase-missing-rls", "accounts"), rules_targets)
            self.assertNotIn(("supabase-missing-rls", "scratch_import"), rules_targets)
            # ADD COLUMN org_id NOT NULL without DEFAULT flagged; active DEFAULT true allowed!
            self.assertEqual(
                sum(1 for h in hits if h["rule"] == "add-not-null-without-default"), 1
            )

    def test_v2_env_sync_templates_commented_vars_and_typed_env_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tpl_content = "DATABASE_URL=postgres://...\n# REDIS_URL=redis://...\n"
            (root / ".env.example").write_text(tpl_content, encoding="utf-8")

            src = root / "src"
            src.mkdir()
            (src / "env.ts").write_text(
                "export const env = { DATABASE_URL: z.string() };\n",
                encoding="utf-8",
            )
            (src / "client.ts").write_text(
                'import { env } from "@/env";\n'
                "export const dbUrl = env.DATABASE_URL;\n"
                "export const redis = process.env.REDIS_URL;\n"
                "export const missing = process.env.RESEND_API_KEY;\n"
                "export const mode = process.env.NODE_ENV;\n",
                encoding="utf-8",
            )
            (src / "local_env_obj.ts").write_text(
                "const env = { LOCAL_ONLY: 1 };\nexport const x = env.LOCAL_ONLY;\n",
                encoding="utf-8",
            )

            skip_reason, hits = sig.audit_env_sync(root)
            self.assertIsNone(skip_reason)
            targets = {(h["rule"], h["target"]) for h in hits}
            self.assertIn(("missing-env-template", "REDIS_URL"), targets)
            self.assertIn(("missing-env-template", "RESEND_API_KEY"), targets)
            self.assertIn(("missing-env-schema", "REDIS_URL"), targets)
            self.assertNotIn(("missing-env-template", "DATABASE_URL"), targets)
            self.assertNotIn(("missing-env-template", "LOCAL_ONLY"), targets)
            # Ensure .env.example was strictly read-only
            self.assertEqual(
                (root / ".env.example").read_text(encoding="utf-8"), tpl_content
            )

    def test_v2_baseline_multiplicity_line_resilience_and_no_secret_suppression(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            stripe_tok = "sk_live_" + "ABCDEF0123456789abcdef"
            (src / "svc.ts").write_text(
                f'export const K = "{stripe_tok}";\n'
                "export async function run(ids: string[]) {\n"
                "  for (const id of ids) {\n"
                "    await prisma.user.findUnique({ where: { id } });\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

            # Write baseline: must record N+1 (count=1) and NEVER record secrets!
            rep_write = sig.run_ship_integrity_gate(
                root,
                skip_cve=True,
                write_baseline=".shipgate-baseline.json",
                emit_output=False,
            )
            self.assertFalse(rep_write["passed"])  # Secret still fails!
            b_json = json.loads(
                (root / ".shipgate-baseline.json").read_text(encoding="utf-8")
            )
            self.assertEqual(len(b_json["entries"]), 1)

            # Remove secret, shift N+1 query down by 10 lines -> baseline still suppresses it!
            padding = "\n" * 10
            (src / "svc.ts").write_text(
                padding
                + "export async function run(ids: string[]) {\n"
                "  for (const id of ids) {\n"
                "    await prisma.user.findUnique({ where: { id } });\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            rep_clean = sig.run_ship_integrity_gate(
                root,
                skip_cve=True,
                strict=True,
                baseline_file=".shipgate-baseline.json",
                emit_output=False,
            )
            self.assertTrue(rep_clean["passed"])
            self.assertEqual(rep_clean["baseline"]["suppressed_count"], 1)
            self.assertEqual(rep_clean["baseline"]["stale_count"], 0)

            # Add a 2nd identical N+1 query in the same file -> quota=1 catches the 2nd one!
            (src / "svc.ts").write_text(
                "export async function run(ids: string[]) {\n"
                "  for (const id of ids) {\n"
                "    await prisma.user.findUnique({ where: { id } });\n"
                "  }\n"
                "  for (const id of ids) {\n"
                "    await prisma.user.findUnique({ where: { id } });\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            rep_second = sig.run_ship_integrity_gate(
                root,
                skip_cve=True,
                strict=True,
                baseline_file=".shipgate-baseline.json",
                emit_output=False,
            )
            self.assertFalse(rep_second["passed"])
            self.assertEqual(rep_second["checks"]["db_n_plus_one"]["count"], 1)

            # Tampering baseline to add "secrets" must fail with ConfigError
            b_json["entries"]["bad"] = {"check": "secrets", "file": "a.ts", "count": 1}
            (root / ".shipgate-baseline.json").write_text(
                json.dumps(b_json), encoding="utf-8"
            )
            with self.assertRaises(sig.ConfigError):
                sig.run_ship_integrity_gate(
                    root,
                    skip_cve=True,
                    baseline_file=".shipgate-baseline.json",
                    emit_output=False,
                )

    def test_v2_sarif_2_1_0_schema_posix_uris_and_cve_lockfile_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text("{}", encoding="utf-8")
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
            pub = root / "public"
            pub.mkdir()
            (pub / "huge.png").write_bytes(b"x" * (600 * 1024))

            buf = io.StringIO()
            with patch.object(
                sig,
                "run_dependency_cve_audit",
                return_value=("FAIL", "1 critical CVE"),
            ), redirect_stdout(buf):
                code = sig.main(["--cwd", str(root), "--format", "sarif"])
            self.assertEqual(code, 1)

            sarif = json.loads(buf.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")
            run0 = sarif["runs"][0]
            rule_ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
            self.assertEqual(len(rule_ids), 9)
            self.assertGreaterEqual(len(run0["results"]), 2)

            for res in run0["results"]:
                self.assertIn(res["ruleId"], rule_ids)
                loc = res["locations"][0]["physicalLocation"]
                uri = loc["artifactLocation"]["uri"]
                self.assertFalse(uri.startswith(("/", "./")))
                self.assertNotIn("\\", uri)
                self.assertGreaterEqual(loc["region"]["startLine"], 1)
                self.assertNotIn("snippet", loc["region"])

    def test_v2_install_hook_portability_idempotency_and_cli_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            with redirect_stdout(io.StringIO()):
                c1 = sig.main(["--cwd", str(root), "--install-hook"])
                c2 = sig.main(["--cwd", str(root), "--install-hook"])
            self.assertEqual(c1, 0)
            self.assertEqual(c2, 0)

            hook_path = root / ".git" / "hooks" / "pre-commit"
            self.assertTrue(hook_path.is_file())
            raw_bytes = hook_path.read_bytes()
            self.assertNotIn(b"\r\n", raw_bytes)
            hook_txt = raw_bytes.decode("utf-8")
            # Must remain idempotent (1 block only) and contain zero machine-specific paths
            self.assertEqual(hook_txt.count("# >>> ship-integrity-gate >>>"), 1)
            self.assertNotIn(str(root), hook_txt)
            self.assertIn("--staged --skip-cve", hook_txt)

            # Husky support + --pre-push
            (root / ".husky").mkdir()
            with redirect_stdout(io.StringIO()):
                c3 = sig.main(["--cwd", str(root), "--install-hook", "--pre-push"])
            self.assertEqual(c3, 0)
            self.assertTrue((root / ".husky" / "pre-push").is_file())

            # Mutual-exclusivity checks (exit code 2)
            for bad_args in (
                ["--cwd", str(root), "--staged", "--diff-only"],
                ["--cwd", str(root), "--staged", "--base", "HEAD"],
                ["--cwd", str(root), "--init", "--install-hook"],
                ["--cwd", str(root), "--delegate-rsi", "--staged"],
                ["--cwd", str(root), "--force"],
                ["--cwd", str(root), "--pre-push"],
            ):
                with redirect_stderr(io.StringIO()):
                    self.assertEqual(sig.main(bad_args), 2, f"Expected exit 2 for {bad_args}")


class TestShipIntegrityGateV21(unittest.TestCase):
    """Tests for v2.1.0: monorepo workspaces, multiline TS/SQL/comments, API routes & OSV cache."""

    def test_v21_monorepo_auto_discovery_scans_apps_and_packages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            (root / "pnpm-workspace.yaml").write_text(
                "packages:\n  - 'apps/*'\n  - 'packages/*'\n", encoding="utf-8"
            )
            # Oversized asset under apps/web/public
            web_pub = root / "apps" / "web" / "public"
            web_pub.mkdir(parents=True)
            (web_pub / "hero.png").write_bytes(b"x" * (600 * 1024))

            # N+1 loop under apps/web/src
            web_src = root / "apps" / "web" / "src"
            web_src.mkdir(parents=True)
            (web_src / "sync.ts").write_text(
                "export async function run(ids: string[]) {\n"
                "  for (const id of ids) {\n"
                "    await prisma.order.findUnique({ where: { id } });\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

            # Modified UI page under apps/web/app
            web_page = root / "apps" / "web" / "app" / "pricing" / "page.tsx"
            web_page.parent.mkdir(parents=True)
            web_page.write_text(
                'export default function P() { return <img src="/a.png" />; }\n',
                encoding="utf-8",
            )

            # Supabase migration under packages/db/supabase/migrations
            db_mig = root / "packages" / "db" / "supabase" / "migrations"
            db_mig.mkdir(parents=True)
            (db_mig / "001_init.sql").write_text(
                "CREATE TABLE public.tenants (id uuid PRIMARY KEY);\n",
                encoding="utf-8",
            )

            # Env template under apps/web/.env.example
            (root / "apps" / "web" / ".env.example").write_text(
                "DATABASE_URL=\n", encoding="utf-8"
            )
            (web_src / "cfg.ts").write_text(
                "export const K = process.env.UNLISTED_MONOREPO_KEY;\n",
                encoding="utf-8",
            )

            rep = sig.run_ship_integrity_gate(
                root, skip_cve=True, emit_output=False
            )
            self.assertIn("apps/web", rep["workspaces"])
            self.assertIn("packages/db", rep["workspaces"])
            self.assertEqual(rep["checks"]["public_assets"]["count"], 1)
            self.assertEqual(rep["checks"]["db_n_plus_one"]["count"], 1)
            self.assertEqual(
                rep["checks"]["ui_lcp_advisory"]["pages"],
                ["apps/web/app/pricing/page.tsx"],
            )
            self.assertEqual(rep["checks"]["db_migrations"]["count"], 1)
            self.assertEqual(rep["checks"]["env_sync"]["count"], 1)

    def test_v21_multiline_server_actions_and_mutating_api_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Multi-line Prettier-formatted Server Action
            actions = root / "src" / "app" / "actions" / "checkout.ts"
            actions.parent.mkdir(parents=True)
            actions.write_text(
                '"use server";\n'
                "export async function createCheckout(\n"
                "  prevState: { error?: string },\n"
                "  formData: FormData,\n"
                ") {\n"
                "  return { ok: true };\n"
                "}\n",
                encoding="utf-8",
            )

            # Mutating API route without Auth or Zod validation
            api_route = root / "src" / "app" / "api" / "orders" / "route.ts"
            api_route.parent.mkdir(parents=True)
            api_route.write_text(
                "export async function GET() { return Response.json([]); }\n"
                "export async function POST(\n"
                "  req: Request,\n"
                ") {\n"
                "  const body = await req.json();\n"
                "  return Response.json(body);\n"
                "}\n",
                encoding="utf-8",
            )

            # Public health route must be skipped
            health_route = root / "src" / "app" / "api" / "health" / "route.ts"
            health_route.parent.mkdir(parents=True)
            health_route.write_text(
                "export async function POST() { return Response.json({ ok: true }); }\n",
                encoding="utf-8",
            )

            hits = sig.audit_server_security(root)
            rules_targets = {(h["rule"], h["target"]) for h in hits}
            self.assertIn(("server-action-missing-auth", "createCheckout"), rules_targets)
            self.assertIn(
                ("server-action-missing-validation", "createCheckout"), rules_targets
            )
            self.assertIn(
                ("api-route-missing-auth", "src/app/api/orders/route.ts:POST"),
                rules_targets,
            )
            self.assertIn(
                ("api-route-missing-validation", "src/app/api/orders/route.ts:POST"),
                rules_targets,
            )
            self.assertEqual(len(hits), 4)

    def test_v21_multiline_sql_statements_not_null_and_rls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            supa = root / "supabase" / "migrations"
            supa.mkdir(parents=True)
            (supa / "001_multiline.sql").write_text(
                "/* Multi-line block comment with DROP TABLE ignored */\n"
                "CREATE TABLE public.orders (\n"
                "  id uuid PRIMARY KEY\n"
                ");\n"
                "ALTER TABLE public.orders\n"
                "  ENABLE ROW LEVEL SECURITY;\n"
                'ALTER TABLE "public"."orders"\n'
                '  ADD COLUMN "tenant_id" uuid NOT NULL;\n',
                encoding="utf-8",
            )

            hits = sig.audit_db_migrations(root)
            rules = [h["rule"] for h in hits]
            # Multi-line RLS must NOT false-positive; multi-line NOT NULL MUST be caught!
            self.assertNotIn("supabase-missing-rls", rules)
            self.assertNotIn("destructive-sql", rules)
            self.assertEqual(rules, ["add-not-null-without-default"])

    def test_v21_multiline_block_comments_ignored_in_n_plus_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "commented.ts").write_text(
                "/*\n"
                "for (const id of ids) {\n"
                "  await prisma.user.findUnique({ where: { id } });\n"
                "}\n"
                "*/\n"
                "export async function clean() {\n"
                "  return await prisma.user.findMany();\n"
                "}\n",
                encoding="utf-8",
            )
            hits = sig.audit_n_plus_one_queries(root)
            self.assertEqual(hits, [])

    def test_v21_osv_fixed_version_extraction_and_ttl_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package-lock.json").write_text(
                json.dumps(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "demo", "version": "1.0.0"},
                            "node_modules/next": {"version": "15.0.0"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            deps, _ = gate_osv.collect_lockfile_dependencies(root)
            cache_file = gate_osv._get_osv_cache_path(deps)
            if cache_file.exists():
                cache_file.unlink()

            call_count = 0

            def fake_http(url: str, *, payload=None, timeout=10.0):
                nonlocal call_count
                call_count += 1
                if url.endswith("/querybatch"):
                    return {"results": [{"vulns": [{"id": "GHSA-fix-demo"}]}]}
                return {
                    "id": "GHSA-fix-demo",
                    "summary": "Cache poisoning",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {"name": "next", "ecosystem": "npm"},
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [
                                        {"introduced": "15.0.0"},
                                        {"fixed": "15.0.4"},
                                    ],
                                }
                            ],
                        }
                    ],
                }

            try:
                with patch.object(gate_osv, "_http_json", side_effect=fake_http):
                    detail: dict[str, Any] = {}
                    st1, msg1 = sig.run_dependency_cve_audit(
                        root, cve_engine="osv", use_cache=True, detail_out=detail
                    )
                    self.assertEqual(st1, "FAIL")
                    self.assertIn(">=15.0.4", msg1)
                    self.assertEqual(detail["items"][0]["fixed"], "15.0.4")
                    first_calls = call_count

                    # 2nd call with use_cache=True must hit local TTL cache (0 HTTP calls!)
                    st2, msg2 = sig.run_dependency_cve_audit(
                        root, cve_engine="osv", use_cache=True
                    )
                    self.assertEqual(st2, "FAIL")
                    self.assertEqual(call_count, first_calls)
                    self.assertIn(">=15.0.4", msg2)

                    # 3rd call with use_cache=False (--no-cache) must re-query OSV
                    sig.run_dependency_cve_audit(
                        root, cve_engine="osv", use_cache=False
                    )
                    self.assertGreater(call_count, first_calls)
            finally:
                if cache_file.exists():
                    cache_file.unlink()


class TestShipIntegrityGateV22(unittest.TestCase):
    """Tests for v2.2.0: generic <=80-line security ruleset molds, Check 9 hardening & Checks 2/6/7 upgrades."""

    def test_v22_security_ruleset_modules_are_under_80_lines_and_indexed(self) -> None:
        refs_dir = Path(__file__).resolve().parent.parent / "references"
        index_file = refs_dir / "security-ruleset.md"
        rules_dir = refs_dir / "rules"
        self.assertTrue(index_file.is_file(), "Missing references/security-ruleset.md")
        self.assertTrue(rules_dir.is_dir(), "Missing references/rules/ directory")

        index_text = index_file.read_text(encoding="utf-8")
        index_lines = index_text.splitlines()
        self.assertLessEqual(
            len(index_lines), 80, f"security-ruleset.md exceeds 80 lines ({len(index_lines)})"
        )

        expected_modules = {
            "authentication.md",
            "perimeter.md",
            "database.md",
            "api-storage.md",
            "runtime-supply-chain.md",
        }
        actual_modules = {p.name for p in rules_dir.glob("*.md")}
        self.assertTrue(expected_modules.issubset(actual_modules))

        for mod in sorted(rules_dir.glob("*.md")):
            lines = mod.read_text(encoding="utf-8").splitlines()
            self.assertLessEqual(
                len(lines), 80, f"{mod.name} exceeds 80 lines ({len(lines)})"
            )
            self.assertIn(
                f"./rules/{mod.name}",
                index_text,
                f"{mod.name} is not linked from security-ruleset.md",
            )

    def test_v22_public_env_secret_prefixes_vite_and_public(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "cfg.ts").write_text(
                "export const a = import.meta.env.VITE_API_KEY;\n"
                "export const b = process.env.PUBLIC_SERVICE_ROLE;\n",
                encoding="utf-8",
            )
            hits = sig.audit_secrets(root, [])
            self.assertEqual(len(hits), 2)

    def test_v22_open_redirect_sensitive_exposure_s3_webhook_and_broad_sql_grant(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Open redirect (CWE-601) + sensitive data exposure
            login = root / "src" / "app" / "api" / "login-cb" / "route.ts"
            login.parent.mkdir(parents=True)
            login.write_text(
                "export async function GET(req: Request) {\n"
                "  const url = new URL(req.url);\n"
                "  const callbackUrl = url.searchParams.get('callbackUrl') || '/';\n"
                "  const user = await prisma.user.findFirst({ select: { id: true, passwordHash: true } });\n"
                "  return NextResponse.redirect(callbackUrl);\n"
                "}\n",
                encoding="utf-8",
            )

            # 2. Webhook using constant-time HMAC (timingSafeEqual + createHmac) must PASS
            wh = root / "src" / "app" / "api" / "webhooks" / "billing" / "route.ts"
            wh.parent.mkdir(parents=True)
            wh.write_text(
                "import { createHmac, timingSafeEqual } from 'node:crypto';\n"
                "export async function POST(req: Request) {\n"
                "  const sig = req.headers.get('x-signature') || '';\n"
                "  const expected = createHmac('sha512', process.env.WH_KEY!).update(await req.text()).digest();\n"
                "  if (!timingSafeEqual(Buffer.from(sig), expected)) return new Response('401', { status: 401 });\n"
                "  return Response.json({ ok: true });\n"
                "}\n",
                encoding="utf-8",
            )

            # 3. Private S3 streaming route missing traversal guard + private headers
            s3_route = root / "src" / "app" / "api" / "files" / "[id]" / "route.ts"
            s3_route.parent.mkdir(parents=True)
            s3_route.write_text(
                "export async function GET(req: Request) {\n"
                "  const cmd = new GetObjectCommand({ Bucket: 'b', Key: req.url });\n"
                "  return new Response('ok');\n"
                "}\n",
                encoding="utf-8",
            )

            # 4. Supabase migration granting ALL to anon
            supa = root / "supabase" / "migrations"
            supa.mkdir(parents=True)
            (supa / "001_grants.sql").write_text(
                "CREATE TABLE public.items (id uuid PRIMARY KEY);\n"
                "ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;\n"
                "GRANT ALL ON TABLE public.items TO anon;\n",
                encoding="utf-8",
            )

            srv_hits = sig.audit_server_security(root)
            srv_rules = {h["rule"] for h in srv_hits}
            self.assertIn("open-redirect-unsanitized", srv_rules)
            self.assertIn("sensitive-data-exposure", srv_rules)
            self.assertIn("s3-missing-traversal-guard", srv_rules)
            self.assertIn("s3-private-stream-headers", srv_rules)
            self.assertNotIn("webhook-missing-verify", srv_rules)

            mig_hits = sig.audit_db_migrations(root)
            mig_rules = {h["rule"] for h in mig_hits}
            self.assertIn("supabase-broad-grant", mig_rules)
            self.assertNotIn("supabase-missing-rls", mig_rules)

    def test_v22_check9_runtime_hardening_headers_pool_waf_and_sarif_sig009(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            # Runtime anti-patterns ([R-PAT-04])
            src = root / "src"
            src.mkdir()
            (src / "unsafe.tsx").write_text(
                "export function Bad({ html }: { html: string }) {\n"
                "  const x = eval('1 + 1');\n"
                "  const p = 'C:\\\\Users\\\\alice\\\\secret.txt';\n"
                "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
                "}\n",
                encoding="utf-8",
            )

            # next.config.ts missing poweredByHeader: false and security headers
            (root / "next.config.ts").write_text(
                "export default { reactStrictMode: true };\n", encoding="utf-8"
            )

            # prisma.ts missing singleton & pool bounds ([R-DB-02])
            prisma_f = src / "lib" / "prisma.ts"
            prisma_f.parent.mkdir(parents=True)
            prisma_f.write_text(
                "import { Pool } from 'pg';\n"
                "export const pool = new Pool({ connectionString: process.env.DATABASE_URL });\n",
                encoding="utf-8",
            )

            # proxy.ts with WAF logic excluding /api from matcher ([R-SEC-06])
            (src / "proxy.ts").write_text(
                "export function proxy(req: Request) {\n"
                "  if (req.url.includes('/.env')) return new Response('Forbidden', { status: 403 });\n"
                "}\n"
                "export const config = { matcher: ['/((?!api|_next/static).*)'] };\n",
                encoding="utf-8",
            )

            rep = sig.run_ship_integrity_gate(
                root, skip_cve=True, output_format="sarif", emit_output=False
            )
            hard = rep["checks"]["runtime_hardening"]
            self.assertEqual(hard["status"], "WARN")
            hard_rules = {h["rule"] for h in hard["items"]}
            self.assertIn("runtime-eval-function", hard_rules)
            self.assertIn("unsanitized-html-injection", hard_rules)
            self.assertIn("host-path-leak", hard_rules)
            self.assertIn("next-missing-powered-by-false", hard_rules)
            self.assertIn("next-missing-security-headers", hard_rules)
            self.assertIn("prisma-missing-singleton", hard_rules)
            self.assertIn("prisma-unbounded-pool", hard_rules)
            self.assertIn("waf-excludes-api-matcher", hard_rules)

            sarif_obj = json.loads(sig.render_report(rep, "sarif"))
            sig009_results = [
                r for r in sarif_obj["runs"][0]["results"] if r["ruleId"] == "SIG009"
            ]
            self.assertGreaterEqual(len(sig009_results), 8)


if __name__ == "__main__":
    unittest.main()
