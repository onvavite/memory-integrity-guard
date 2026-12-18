# 📜 Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog, and versions follow Semantic Versioning.

## 🚧 [Unreleased]

### Security

- Hardening from a multi-model review, with 17 new tests (76 total): `diff` now runs under the vault lock, reads each diffable file once (same buffer for hash and diff), and bounds output by lines, total bytes, and per-line length; hard links (`st_nlink != 1`) are refused inside the vault and read-opened files are never `fchmod`ed; missing `fcntl`/`flock` or `O_NOFOLLOW` is an explicit refusal instead of a degraded mode; `pre-restore.json` is a reserved name; restore rollback failures are reported, orphan temporaries and created empty directories are cleaned up, and a failed pre-restore copy is removed instead of left as misleading evidence; extra files or directories inside a snapshot are refused; C1 control characters (U+0080 to U+009F) are filtered everywhere C0/DEL already were; nested parent directories are fsynced and directory-fsync errors propagate in strict paths (filesystems without directory fsync excepted); snapshot sources are re-checked with `fstat` after copying and refused if they changed mid-copy; a journal write failure after a successful action is a distinct warning that does not change the action's exit code.
- Documented remaining limits honestly in README, threat model, and SKILL.md: unsigned manifest, reference not approved by the program (newest snapshot wins, self-declared provenance), restore not fully transactional.

### Added

- Critical versus routine drift triage in `SKILL.md` and README: scheduled surveillance targets critical injected changes that diminish the agent (any rules or identity file drift, any behavioral instruction added to or removed from `MEMORY.md`, doubt defaults to critical, immediate alert with diff, no restore or snapshot without the principal's order), while exclusively factual `MEMORY.md` updates are logged, snapshotted as routine, verified, and kept silent.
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
