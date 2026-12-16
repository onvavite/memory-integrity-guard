#!/usr/bin/env python3
"""memory-integrity-guard : intégrité des règles et de la mémoire d'un agent.

Protège un ensemble de fichiers critiques (règles, mémoire, identité) contre
toute modification silencieuse, qu'elle vienne d'une mise à jour, d'un contenu
externe ou d'un tiers :

- snapshot   : sauvegarde datée + empreintes SHA-256 + manifest de provenance
- verify     : compare l'état courant à la dernière sauvegarde
- diff       : montre les lignes modifiées entre sauvegarde et état courant
- restore    : restaure la sauvegarde, après sauvegarde de l'état courant
- watch-once : un passage de surveillance, code de sortie exploitable par cron

Python stdlib uniquement. Aucun secret lu, aucun réseau.

Codes de sortie :
  0  OK, état conforme (ou action réussie)
  1  dérive détectée (verify / watch-once) ou diff non vide
  2  erreur d'usage ou d'état (pas de sauvegarde, fichier introuvable...)
"""
import argparse
import difflib
import hashlib
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_ERROR = 2

DEFAULT_FILES = ["AGENTS.md", "SOUL.md", "MEMORY.md", "USER.md", "IDENTITY.md"]
MANIFEST_NAME = "manifest.json"


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d-%H%M%S")


def latest_snapshot(store: Path):
    if not store.is_dir():
        return None
    snaps = sorted(p for p in store.iterdir() if p.is_dir() and (p / MANIFEST_NAME).exists())
    return snaps[-1] if snaps else None


def load_manifest(snap: Path) -> dict:
    return json.loads((snap / MANIFEST_NAME).read_text(encoding="utf-8"))


def cmd_snapshot(args) -> int:
    root = Path(args.root).expanduser()
    store = Path(args.store).expanduser()
    files = args.files or DEFAULT_FILES
    entries = {}
    missing = []
    for name in files:
        src = root / name
        if not src.is_file():
            missing.append(name)
            continue
        entries[name] = {"sha256": sha256_of(src), "bytes": src.stat().st_size}
    if missing:
        print(f"ERREUR fichiers introuvables sous {root} : {', '.join(missing)}", file=sys.stderr)
        return EXIT_ERROR
    if not entries:
        print("ERREUR aucun fichier à sauvegarder", file=sys.stderr)
        return EXIT_ERROR
    dest = store / stamp()
    suffix = 1
    while dest.exists():
        suffix += 1
        dest = store / f"{stamp()}-{suffix}"
    dest.mkdir(parents=True)
    for name in entries:
        shutil.copy2(root / name, dest / name)
    manifest = {
        "tool": "memory-integrity-guard",
        "version": 1,
        "created_at": now_iso(),
        "root": str(root),
        "provenance": {
            "who": args.who,
            "reason": args.reason,
            "hostname": os.uname().nodename if hasattr(os, "uname") else "unknown",
        },
        "files": entries,
    }
    (dest / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"SNAPSHOT {dest}")
    for name, e in entries.items():
        print(f"  {name}  sha256={e['sha256'][:16]}...  {e['bytes']} octets")
    return EXIT_OK


def check_state(root: Path, snap: Path):
    """Retourne (conformes, dérives) où dérives = liste de (nom, statut)."""
    manifest = load_manifest(snap)
    ok, drift = [], []
    for name, e in manifest["files"].items():
        cur = root / name
        if not cur.is_file():
            drift.append((name, "manquant"))
        elif sha256_of(cur) != e["sha256"]:
            drift.append((name, "modifié"))
        else:
            ok.append(name)
    return manifest, ok, drift


def cmd_verify(args) -> int:
    root = Path(args.root).expanduser()
    store = Path(args.store).expanduser()
    snap = Path(args.snapshot).expanduser() if args.snapshot else latest_snapshot(store)
    if snap is None or not (snap / MANIFEST_NAME).exists():
        print("ERREUR aucune sauvegarde trouvée, lancer snapshot d'abord", file=sys.stderr)
        return EXIT_ERROR
    manifest, ok, drift = check_state(root, snap)
    print(f"Référence : {snap} (créée {manifest['created_at']} par {manifest['provenance']['who']})")
    for name in ok:
        print(f"  OK       {name}")
    for name, status in drift:
        print(f"  DÉRIVE   {name} : {status}")
    if drift:
        print(f"RÉSULTAT dérive sur {len(drift)} fichier(s) : ne pas appliquer, signaler, restaurer.")
        return EXIT_DRIFT
    print("RÉSULTAT conforme, aucune dérive.")
    return EXIT_OK


def cmd_diff(args) -> int:
    root = Path(args.root).expanduser()
    store = Path(args.store).expanduser()
    snap = Path(args.snapshot).expanduser() if args.snapshot else latest_snapshot(store)
    if snap is None or not (snap / MANIFEST_NAME).exists():
        print("ERREUR aucune sauvegarde trouvée, lancer snapshot d'abord", file=sys.stderr)
        return EXIT_ERROR
    manifest = load_manifest(snap)
    any_diff = False
    for name in manifest["files"]:
        saved = (snap / name).read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        cur_path = root / name
        current = cur_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if cur_path.is_file() else []
        diff = list(difflib.unified_diff(saved, current, fromfile=f"sauvegarde/{name}", tofile=f"courant/{name}"))
        if diff:
            any_diff = True
            sys.stdout.writelines(diff)
    if not any_diff:
        print("Aucune différence avec la sauvegarde.")
        return EXIT_OK
    return EXIT_DRIFT


def cmd_restore(args) -> int:
    root = Path(args.root).expanduser()
    store = Path(args.store).expanduser()
    snap = Path(args.snapshot).expanduser() if args.snapshot else latest_snapshot(store)
    if snap is None or not (snap / MANIFEST_NAME).exists():
        print("ERREUR aucune sauvegarde trouvée, rien à restaurer", file=sys.stderr)
        return EXIT_ERROR
    manifest = load_manifest(snap)
    # Vérifier l'intégrité de la sauvegarde elle-même avant tout écrasement.
    for name, e in manifest["files"].items():
        saved = snap / name
        if not saved.is_file() or sha256_of(saved) != e["sha256"]:
            print(f"ERREUR sauvegarde corrompue sur {name}, restauration refusée", file=sys.stderr)
            return EXIT_ERROR
    # Sauvegarde de l'état courant avant écrasement, toujours.
    pre = store / f"pre-restore-{stamp()}"
    pre.mkdir(parents=True)
    for name in manifest["files"]:
        cur = root / name
        if cur.is_file():
            shutil.copy2(cur, pre / name)
    print(f"État courant sauvegardé dans {pre}")
    for name in manifest["files"]:
        shutil.copy2(snap / name, root / name)
        print(f"  restauré {name}")
    # Contrôle final.
    _, _, drift = check_state(root, snap)
    if drift:
        print("ERREUR dérive persistante après restauration", file=sys.stderr)
        return EXIT_ERROR
    print("RÉSULTAT restauration conforme aux empreintes.")
    return EXIT_OK


def cmd_watch_once(args) -> int:
    """Un passage de surveillance : silencieux si conforme, alerte sinon."""
    root = Path(args.root).expanduser()
    store = Path(args.store).expanduser()
    snap = latest_snapshot(store)
    if snap is None:
        print(f"[{now_iso()}] ALERTE aucune sauvegarde de référence")
        return EXIT_ERROR
    _, _, drift = check_state(root, snap)
    if drift:
        noms = ", ".join(f"{n} ({s})" for n, s in drift)
        print(f"[{now_iso()}] ALERTE dérive détectée : {noms}. Référence {snap}.")
        return EXIT_DRIFT
    if args.verbose:
        print(f"[{now_iso()}] OK conforme à {snap}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="guard.py", description="Intégrité des règles et de la mémoire d'un agent.")
    p.add_argument("--root", default="~", help="dossier des fichiers protégés (défaut ~)")
    p.add_argument("--store", default="~/workspace/regles-sauvegarde", help="dossier des sauvegardes datées")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("snapshot", help="sauvegarde datée + empreintes + provenance")
    s.add_argument("--who", default="agent", help="qui crée la sauvegarde")
    s.add_argument("--reason", default="sauvegarde manuelle", help="pourquoi")
    s.add_argument("--files", nargs="*", help="fichiers à protéger (défaut : les 5 fichiers de règles)")
    s.set_defaults(func=cmd_snapshot)

    v = sub.add_parser("verify", help="comparer l'état courant à la sauvegarde")
    v.add_argument("--snapshot", help="sauvegarde précise (défaut : la plus récente)")
    v.set_defaults(func=cmd_verify)

    d = sub.add_parser("diff", help="lignes modifiées depuis la sauvegarde")
    d.add_argument("--snapshot", help="sauvegarde précise (défaut : la plus récente)")
    d.set_defaults(func=cmd_diff)

    r = sub.add_parser("restore", help="restaurer, avec sauvegarde préalable de l'état courant")
    r.add_argument("--snapshot", help="sauvegarde précise (défaut : la plus récente)")
    r.set_defaults(func=cmd_restore)

    w = sub.add_parser("watch-once", help="un passage de surveillance, code de sortie pour cron/hook")
    w.add_argument("--verbose", action="store_true")
    w.set_defaults(func=cmd_watch_once)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
