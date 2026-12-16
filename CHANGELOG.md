# 📜 Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog, and versions follow Semantic Versioning.

## 🚧 [Unreleased]

### Added

- `CONTRIBUTING.md`, `SECURITY.md`, and this changelog.
- GitHub Actions workflow running the full test suite on every push and pull request.
- `examples/` with a fictional agent workspace and a scripted walkthrough: snapshot, silent edit, detection, diff, restore.
- `examples/run_walkthrough.sh`, one-command executable walkthrough asserting every exit code, run in CI across Python 3.9 to 3.13.
- Complete `.gitignore`: Python artifacts, guard vaults and snapshots, secrets, editors, operating systems.
- README table of contents, installation section, and command reference table.

## 🚀 [1.0.0] - 2026-12-16

### Added

- `scripts/guard.py`, Python standard library only, with five commands: `snapshot`, `verify`, `diff`, `restore`, `watch-once`.
- SHA-256 fingerprints with byte size, dated snapshot vault, and `manifest.json` provenance (who, reason, hostname, timestamp).
- Safe restore: snapshot integrity checked before overwrite, current state saved to a `pre-restore` snapshot first, fingerprints re-verified after.
- Exit code contract for cron and hooks: `0` clean, `1` drift, `2` error.
- 17 unit tests covering provenance, drift detection, missing files, corrupted snapshot refusal, diff output, restore safety, and `watch-once` behavior.
- Documentation set: threat model, architecture, runbook, FAQ, plus hero banner, SVG logo, and badges.
- `SKILL.md` so agent harnesses can load the guard as a skill.

### Notes

- Created after a live discussion about a concrete risk: an update or third party quietly modifying an agent memory so it later accepts instructions it should refuse. The first real snapshot was taken and verified the same night. This repository generalizes that mechanism with fictional examples only.
