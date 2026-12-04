# Contributing to Ship Integrity Gate

Thank you for your interest in contributing to **Ship Integrity Gate**!

## Design Principles

- **Zero external dependencies**: All scripts must run using only the Python 3.10+ standard library.
- **Cross-platform compatibility**: Everything must work identically on Linux, macOS, and Windows (including UTF-8 console output and POSIX-style glob matching).
- **Security fail-closed**: Security checks (`cves`, `secrets`) must never be silently bypassable via inline code comments, and dependency CVE audits must always run full-repo.

## Development Setup

1. Clone the repository:
   ```bash
   git clone <repo-url>
   cd ship-integrity-gate
   ```
2. Verify Python 3.10+ is installed:
   ```bash
   python --version
   ```
3. Run the offline unit test suite:
   ```bash
   python .agents/skills/ship-integrity-gate/scripts/test_ship_integrity_gate.py -v
   ```

## Making Changes

1. Create a feature branch from `main`:
   ```bash
   git checkout -b feat/your-feature
   ```
2. Implement your changes and add unit tests in `.agents/skills/ship-integrity-gate/scripts/test_ship_integrity_gate.py`.
3. Update documentation (`SKILL.md`, `references/config-schema.md`, `README.md`, and `CHANGELOG.md`) if CLI flags, checks, or `.shipgate.json` options change.
4. Run the test suite and dogfood the gate before opening a PR:
   ```bash
   python .agents/skills/ship-integrity-gate/scripts/test_ship_integrity_gate.py -v
   python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --skip-cve --strict
   ```

## Pull Request Guidelines

- Keep PRs focused on a single feature or bug fix.
- Follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
- Ensure all CI checks pass across all Python versions and operating systems.
