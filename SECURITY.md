# 🔐 Security policy

Memory Integrity Guard protects the rule and memory files of a personal AI agent against silent modification. Its own security posture is part of the product, so it is stated plainly here.

## 📦 Supported versions

| Version | Supported |
| --- | --- |
| Latest release on `main` | ✅ |
| Older snapshots | ❌ |

## 🚨 Reporting a vulnerability

Please report privately, not in a public issue:

1. Use GitHub private vulnerability reporting on this repository (Security tab, then "Report a vulnerability"), when available.
2. Include: what you did, what happened, what you expected, the exact command, and the exit code.
3. Never include real memory files, credentials, tokens, or personal data in a report. Reproduce with the fictional files in `examples/`.

You can expect an acknowledgement, a fix or a documented reason, and credit in `CHANGELOG.md` if you want it.

## 🎯 What counts as a vulnerability here

- A way to modify a protected file without `verify` or `watch-once` reporting drift (exit code `1`).
- A way to make `restore` write a file that does not match the snapshot manifest.
- A corrupted snapshot being restored instead of refused.
- Path traversal: a snapshot, file list, or manifest entry writing outside the root or store directory.
- The guard reading, copying, or printing credential files or secret values.
- Any network access from `scripts/guard.py`.

## 🚫 What is out of scope

- The platform vendor shipping updates that change agent behavior. The guard detects changes to your files; it does not and cannot block the vendor.
- An attacker who already controls the machine, the vault, and the guard script itself. Pair the guard with filesystem permissions, backups kept elsewhere, and least-privilege tooling.
- Social engineering the owner into approving a malicious snapshot. Provenance prompts reduce this risk; they do not remove it.

## 🔒 Design commitments

- Python standard library only, zero dependencies, zero network.
- SHA-256 fingerprints plus byte size in a human readable `manifest.json`.
- Restore verifies snapshot integrity first, snapshots the current state before overwriting, and re-checks fingerprints after.
- Exit codes are a contract: `0` clean, `1` drift, `2` error.
