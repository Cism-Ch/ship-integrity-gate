# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-04

### Added

- Standalone, zero-dependency Python CLI (`ship_integrity_gate.py`) packaged as an Agent Skill under `.agents/skills/ship-integrity-gate/`.
- **Dependency CVE Audit**: auto-detects `pnpm`, `bun`, `yarn` (v1 Classic & v2+ Berry), and `npm` lockfiles to audit production `high`/`critical` advisories (always runs full-repo).
- **Secret & Tracked `.env` Shield**: detects tracked `.env*` files (excluding `.example`/`.sample`/`.template`) and exposed secrets/credentials; intentionally non-bypassable via inline comments.
- **Public Assets Check**: flags media files in `public/` exceeding the configurable threshold (default `500 KB`).
- **Multi-ORM DB N+1 Guard**: brace-aware static scan of `src/` for awaited DB queries (`prisma.*`, `db.*`, `supabase.from(...)`, Mongoose async calls) inside sequential loops, with `// ship-gate-ignore` support.
- **UI LCP Advisory**: lists modified or untracked `src/app/**/page.{tsx,jsx}` and `app/**/page.{tsx,jsx}` pages via Git.
- Configuration via `.shipgate.json` with strict schema validation and cross-platform POSIX glob support.
- Output formatters: `text`, `json`, `markdown`, and `github` (GitHub Actions annotations).
- `--diff-only`, `--base <ref>`, `--strict`, `--skip-cve`, and `--delegate-rsi` CLI flags.
- Offline unit test suite (`test_ship_integrity_gate.py`) and GitHub Actions CI workflow.
