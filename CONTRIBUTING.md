# 🤝 Contributing

Thanks for helping make personal agents harder to quietly rewrite. This project stays small on purpose: one script, no dependencies, plain text everywhere.

## 📏 Ground rules

- **Zero dependencies.** Python standard library only. A guard that pulls packages from the network becomes part of the attack surface it exists to watch.
- **No network, no secrets.** `scripts/guard.py` must never open a socket, read credential files, or print a secret value.
- **Honest scope.** Never claim the guard blocks a platform vendor, stops a writer with disk access, or replaces encryption, access control, or a sandbox. It detects drift and restores the approved version. That is the whole promise.
- **Generic examples only.** No real memory files, no real names, emails, addresses, or account data in code, tests, docs, or examples. Fictional agents only.
- **Plain language.** Short sentences. No em dash. Say what the code does, with proof.

## 🛠️ Development setup

```bash
git clone https://github.com/onvavite/memory-integrity-guard.git
cd memory-integrity-guard
python3 -m unittest discover -s tests -v
```

Python 3.9 or newer is enough. There is nothing to install.

## ✏️ Making a change

1. Open an issue first for anything beyond a typo: describe the drift scenario you want covered.
2. Add or update a test in `tests/test_guard.py` that fails before your change and passes after.
3. Keep exit codes stable: `0` clean or success, `1` drift detected, `2` usage or state error. Cron jobs and hooks depend on them.
4. Update the docs you touched: `README.md`, `SKILL.md`, and the relevant file in `docs/`.
5. Run the full suite and paste the result in the pull request.

## ✅ Pull request checklist

- [ ] Tests pass: `python3 -m unittest discover -s tests -v`
- [ ] No new dependency, no network call, no secret handling
- [ ] No personal data in code, tests, docs, or examples
- [ ] Docs updated, scope claims still honest
- [ ] `CHANGELOG.md` entry added under Unreleased

## 🚨 Reporting a security problem

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).
