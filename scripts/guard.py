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

Durcissement :
- noms de fichiers confinés sous --root et sous la sauvegarde (aucun chemin
  absolu, aucun "..", aucun caractère de contrôle, noms réservés refusés)
- aucun symlink suivi sous --root, dans le vault ou dans la sauvegarde :
  traversée par descripteurs de dossier (dir_fd) avec O_NOFOLLOW
- copie et empreinte en une seule passe sur le même descripteur ouvert
- restauration par fichiers temporaires vérifiés puis renommage, aucun
  écrasement avant validation complète de la sauvegarde et des cibles
- vault privé : dossiers 0700, fichiers 0600, quelles que soient les
  permissions d'origine et le umask
- manifest validé strictement (schéma, types, empreintes, doublons JSON,
  taille maximale), intégrité de la sauvegarde revérifiée à chaque lecture
- limites de taille pour les fichiers, le manifest et le diff
- verrou exclusif sur le vault pendant snapshot, verify, restore, watch-once

Limites assumées :
- le manifest n'est pas signé. Un attaquant capable d'écrire dans le vault
  peut forger une sauvegarde et un manifest cohérents. Le vault privé réduit
  la surface, il ne remplace pas un ancrage externe (empreinte conservée
  ailleurs, signature avec une clé hors vault) ;
- la référence n'est pas approuvée par le programme : la sauvegarde la plus
  récente fait foi et la provenance est auto-déclarée, sans authentification
  ni flux d'approbation. Approuver un état reste un geste de l'opérateur ;
- restore n'est pas transactionnel au sens complet : chaque renommage est
  atomique, mais un crash au milieu de la séquence peut laisser un mélange
  d'anciens et de nouveaux fichiers. Le retour arrière est best effort et
  la copie pre-restore sert de preuve pour réparer à la main ;
- plateforme POSIX requise : sans fcntl (flock) ou sans O_NOFOLLOW, le
  programme refuse de fonctionner plutôt que de dégrader ses garanties.

Codes de sortie :
  0  OK, état conforme (ou action réussie)
  1  dérive détectée (verify / watch-once) ou diff non vide
  2  erreur d'usage ou d'état (pas de sauvegarde, fichier introuvable...)
"""
import argparse
import difflib
import errno
import hashlib
import json
import os
import re
import secrets
import stat
import sys
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path

try:
    import fcntl
except ImportError:  # plateforme sans flock : refus explicite, voir require_platform
    fcntl = None

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_ERROR = 2

DEFAULT_FILES = ["AGENTS.md", "SOUL.md", "MEMORY.md", "USER.md", "IDENTITY.md"]
MANIFEST_NAME = "manifest.json"
REGISTRY_NAME = "registry.log"
LOCK_NAME = ".guard.lock"
PRE_RESTORE_INFO = "pre-restore.json"
RESERVED_NAMES = {MANIFEST_NAME, REGISTRY_NAME, LOCK_NAME, PRE_RESTORE_INFO}

MAX_FILES = 256
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_DIFF_BYTES = 8 * 1024 * 1024
MAX_DIFF_LINES = 2000
MAX_DIFF_TOTAL_BYTES = 1024 * 1024
MAX_DIFF_LINE_CHARS = 1000
MAX_DIFF_READ_BYTES = 32 * 1024 * 1024
MAX_SNAPSHOT_ENTRIES = 4096
MAX_NAME_BYTES = 1024
MAX_TEXT_CHARS = 200

SNAPSHOT_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}-\d{6})(?:-(\d+))?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DRIVE_RE = re.compile(r"^[A-Za-z]:")

O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


class GuardError(ValueError):
    """Erreur d'état ou d'usage : message propre, code de sortie 2."""


# ---------------------------------------------------------------- validation

def _has_control(text: str) -> bool:
    # C0, DEL et C1 (U+0080..U+009F, dont CSI U+009B) : jamais acceptés.
    return any(ord(c) < 32 or 127 <= ord(c) <= 0x9F
               or 0xD800 <= ord(c) <= 0xDFFF for c in text)


def _text_has_unsafe_controls(text: str) -> bool:
    return any((ord(c) < 32 and c not in "\t\n\r") or 127 <= ord(c) <= 0x9F
               for c in text)


def require_platform() -> None:
    """Refus explicite si les garanties de base sont indisponibles."""
    if fcntl is None:
        raise GuardError("plateforme sans fcntl/flock : verrou du vault "
                         "impossible, refus de fonctionner en mode dégradé")
    if not O_NOFOLLOW:
        raise GuardError("plateforme sans O_NOFOLLOW : traversée sans symlink "
                         "impossible, refus de fonctionner en mode dégradé")


def _require_single_link(st, name: str) -> None:
    if st.st_nlink != 1:
        raise GuardError(f"lien dur refusé dans le vault (st_nlink={st.st_nlink}) : {name}")


def _stat_fingerprint(st) -> tuple:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _check_source_unchanged(fd: int, before, name: str) -> None:
    if _stat_fingerprint(os.fstat(fd)) != _stat_fingerprint(before):
        raise GuardError(f"source modifiée pendant la copie, refusée : {name}")


def _looks_binary(raw: bytes) -> bool:
    """Octets de controle (NUL, ESC...) : jamais imprimes bruts par diff,
    meme si le contenu est par ailleurs de l'UTF-8 valide."""
    return any((b < 32 and b not in (9, 10, 13)) or b == 127 for b in raw)


def validate_rel_name(name, allow_reserved: bool = False) -> list:
    """Valide un nom de fichier relatif confiné. Retourne ses composants."""
    if not isinstance(name, str) or not name:
        raise GuardError(f"nom de fichier invalide : {name!r}")
    if len(name.encode("utf-8", "surrogatepass")) > MAX_NAME_BYTES:
        raise GuardError(f"nom de fichier trop long : {name[:64]}...")
    if _has_control(name) or "\\" in name or name.startswith("/") or DRIVE_RE.match(name):
        raise GuardError(f"nom de fichier refusé : {name!r}")
    parts = name.split("/")
    if len(parts) > 32:
        raise GuardError(f"nom de fichier trop profond : {name!r}")
    for part in parts:
        if part in ("", ".", "..") or part.endswith(".") or part.endswith(" "):
            raise GuardError(f"nom de fichier refusé : {name!r}")
        if len(part.encode("utf-8", "surrogatepass")) > 255:
            raise GuardError(f"composant de nom trop long : {name!r}")
    if len(parts) == 1 and parts[0] in RESERVED_NAMES and not allow_reserved:
        raise GuardError(f"nom réservé au vault, refusé comme fichier protégé : {name}")
    return parts


def validate_text(value, label: str, max_chars: int = MAX_TEXT_CHARS) -> str:
    if not isinstance(value, str) or len(value) > max_chars or _has_control(value):
        raise GuardError(f"champ {label} invalide (texte court, sans caractère de contrôle)")
    return value


def validate_file_list(files) -> list:
    if not files:
        raise GuardError("aucun fichier à protéger (liste vide)")
    if len(files) > MAX_FILES:
        raise GuardError(f"trop de fichiers protégés (maximum {MAX_FILES})")
    seen = {}
    for name in files:
        validate_rel_name(name)
        key = name.casefold()
        if key in seen:
            raise GuardError(f"fichier en double ou en collision de casse : {name} / {seen[key]}")
        seen[key] = name
    return list(files)


def sanitize_log(text: str) -> str:
    cleaned = "".join(c if ord(c) >= 32 and not 127 <= ord(c) <= 0x9F else "?"
                      for c in str(text))
    return cleaned[:2000]


# ------------------------------------------------------------------ dossiers

def _open_dir_path(path: Path, label: str) -> tuple:
    """Ouvre un dossier sans suivre son dernier composant s'il est un symlink.

    Les dossiers parents désignés par l'opérateur peuvent être des symlinks
    légitimes (par exemple /tmp) : ils sont résolus, le dernier composant non.
    """
    absolute = Path(os.path.abspath(path))
    if absolute == Path(absolute.anchor):
        fd = os.open(absolute, os.O_RDONLY | O_DIRECTORY)
        return absolute, fd
    parent_resolved = absolute.parent.resolve()
    parent_fd = os.open(parent_resolved, os.O_RDONLY | O_DIRECTORY)
    try:
        fd = os.open(absolute.name, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW,
                     dir_fd=parent_fd)
    except OSError as exc:
        raise GuardError(f"{label} inaccessible ou lien symbolique refusé : "
                         f"{path} ({exc.strerror or exc})") from exc
    finally:
        os.close(parent_fd)
    if not stat.S_ISDIR(os.fstat(fd).st_mode):
        os.close(fd)
        raise GuardError(f"{label} n'est pas un dossier : {path}")
    return parent_resolved / absolute.name, fd


def command_paths(args) -> tuple:
    for label, value in (("--root", args.root), ("--store", args.store),
                         ("--snapshot", getattr(args, "snapshot", None))):
        if value is not None and (not isinstance(value, str) or not value
                                  or _has_control(value)):
            raise GuardError(f"chemin {label} invalide")
    return Path(args.root).expanduser(), Path(args.store).expanduser()


def ensure_store_not_ancestor(root: Path, store: Path) -> None:
    """Refuse un vault qui contient la racine : chmod et confinement en jeu."""
    root_resolved = root.resolve()
    store_resolved = Path(os.path.abspath(store)).resolve()
    if store_resolved == Path(store_resolved.anchor) or is_within(root_resolved, store_resolved):
        raise GuardError("le vault ne peut pas être la racine ni un de ses ancêtres")


def open_root(root: Path) -> tuple:
    if not root.exists():
        raise GuardError(f"dossier racine introuvable : {root}")
    # La racine peut être un symlink légitime (home) : on résout une fois,
    # puis tout ce qui est dessous est traversé sans suivre de symlink.
    resolved = root.resolve()
    try:
        fd = os.open(resolved, os.O_RDONLY | O_DIRECTORY)
    except OSError as exc:
        raise GuardError(f"dossier racine inaccessible : {root} ({exc.strerror or exc})") from exc
    if not stat.S_ISDIR(os.fstat(fd).st_mode):
        os.close(fd)
        raise GuardError(f"la racine n'est pas un dossier : {root}")
    return resolved, fd


def open_store(store: Path, create: bool = True) -> tuple:
    """Ouvre le vault, le crée en privé si demandé, resserre ses permissions."""
    if store.is_symlink():
        raise GuardError(f"le vault est un lien symbolique, refusé : {store}")
    if not store.exists():
        if not create:
            raise GuardError(f"vault introuvable : {store}")
        try:
            store.mkdir(parents=True, mode=0o700)
        except OSError as exc:
            raise GuardError(f"vault impossible à créer : {store} ({exc.strerror or exc})") from exc
        if store.is_symlink():
            raise GuardError(f"le vault est devenu un lien symbolique, refusé : {store}")
    resolved, fd = _open_dir_path(store, "le vault")
    if resolved == Path(resolved.anchor):
        os.close(fd)
        raise GuardError("le vault ne peut pas être la racine du système de fichiers")
    try:
        os.fchmod(fd, 0o700)
    except OSError as exc:
        os.close(fd)
        raise GuardError(f"permissions du vault impossibles à resserrer : {store}") from exc
    return resolved, fd


def _fsync_dir(fd: int, strict: bool = False) -> None:
    """fsync d'un dossier. En strict, les vraies erreurs remontent ; seuls
    les systèmes de fichiers qui ne savent pas fsync un dossier
    (EINVAL/ENOTSUP/EOPNOTSUPP) sont tolérés, faute de mieux."""
    try:
        os.fsync(fd)
    except OSError as exc:
        if strict and exc.errno not in (errno.EINVAL, errno.ENOTSUP,
                                        getattr(errno, "EOPNOTSUPP", errno.ENOTSUP)):
            raise GuardError(f"fsync de dossier échoué ({exc.strerror or exc})") from exc


@contextmanager
def store_lock(store_fd: int):
    """Verrou exclusif du vault pendant les opérations qui le lisent ou l'écrivent."""
    try:
        fd = os.open(LOCK_NAME, os.O_RDWR | os.O_CREAT | O_NOFOLLOW, 0o600, dir_fd=store_fd)
    except OSError as exc:
        raise GuardError(f"verrou du vault inaccessible ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GuardError("le fichier de verrou du vault n'est pas un fichier régulier")
        _require_single_link(st, LOCK_NAME)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def preflight_registry(store_fd: int) -> None:
    """Refuse tôt si le journal est un symlink ou un type inattendu."""
    try:
        st = os.stat(REGISTRY_NAME, dir_fd=store_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise GuardError("le journal du vault n'est pas un fichier régulier, refusé")
    _require_single_link(st, REGISTRY_NAME)


def registry_at(store_fd: int, event: str, details: str) -> None:
    """Journal append-only : un bloc par événement, jamais réécrit, jamais suivi."""
    line = f"{now_iso()} {sanitize_log(event)}\n  {sanitize_log(details)}\n\n".encode("utf-8")
    fd = os.open(REGISTRY_NAME, os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_NOFOLLOW,
                 0o600, dir_fd=store_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GuardError("le journal du vault n'est pas un fichier régulier, refusé")
        _require_single_link(st, REGISTRY_NAME)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        view = memoryview(line)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


def registry(store: Path, event: str, details: str) -> None:
    _, store_fd = open_store(store, create=True)
    try:
        registry_at(store_fd, event, details)
    finally:
        os.close(store_fd)


def _registry_best_effort(store_fd: int, event: str, details: str) -> bool:
    """Journal après action réussie : un échec d'écriture du journal est
    signalé distinctement et ne change pas le code de sortie de l'action
    (snapshot créé, dérive trouvée, restore terminé restent ce qu'ils sont).
    Le contrôle préalable (preflight_registry) reste, lui, bloquant."""
    try:
        registry_at(store_fd, event, details)
        return True
    except (GuardError, OSError) as exc:
        print(f"AVERTISSEMENT journal non écrit ({event}) : {exc} "
              ": l'action elle-même a abouti, son code de sortie est inchangé.",
              file=sys.stderr)
        return False


# ------------------------------------------------------- accès confiné (fd)

def open_parent_fd(base_fd: int, parts: list, create: bool = False,
                   created_dirs=None) -> int:
    """Traverse les dossiers parents sans suivre aucun symlink.

    Si created_dirs est une liste, chaque dossier créé y est consigné
    (chemin relatif) pour pouvoir retirer ceux restés vides après un échec.
    Chaque niveau créé est fsync dans son parent, en strict.
    """
    fd = os.dup(base_fd)
    try:
        for depth, part in enumerate(parts[:-1]):
            try:
                nxt = os.open(part, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o700, dir_fd=fd)
                if created_dirs is not None:
                    created_dirs.append("/".join(parts[:depth + 1]))
                nxt = os.open(part, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=fd)
                os.fchmod(nxt, 0o700)
                _fsync_dir(fd, strict=True)
                _fsync_dir(nxt, strict=True)
            except OSError as exc:
                raise GuardError(
                    f"dossier parent refusé (lien symbolique ou type inattendu) : {part}"
                ) from exc
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def _remove_empty_dirs(base_fd: int, created_dirs) -> list:
    """Retire les dossiers créés par ce processus s'ils sont restés vides,
    du plus profond au plus superficiel. Retourne les échecs (hors non-vide
    légitime : un dossier qui contient encore quelque chose est conservé)."""
    errors = []
    for rel in sorted(set(created_dirs), key=lambda r: r.count("/"), reverse=True):
        parts = rel.split("/")
        try:
            parent = open_parent_fd(base_fd, parts[:-1] + ["x"])
        except (GuardError, OSError):
            continue
        try:
            os.rmdir(parts[-1], dir_fd=parent)
            _fsync_dir(parent)
        except OSError as exc:
            if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST, errno.ENOENT):
                errors.append(f"{rel} ({exc.strerror or exc})")
        finally:
            os.close(parent)
    return errors


def stat_at(base_fd: int, name: str):
    parts = validate_rel_name(name)
    parent = open_parent_fd(base_fd, parts)
    try:
        return os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
    finally:
        os.close(parent)


def open_file_at(base_fd: int, name: str, single_link: bool = False) -> tuple:
    """Ouvre un fichier régulier confiné, sans suivre de symlink ni bloquer."""
    parts = validate_rel_name(name)
    parent = open_parent_fd(base_fd, parts)
    try:
        fd = os.open(parts[-1], os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK, dir_fd=parent)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise GuardError(f"lien symbolique refusé : {name}") from exc
        raise
    finally:
        os.close(parent)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise GuardError(f"type de fichier inattendu, refusé : {name}")
    if single_link:
        try:
            _require_single_link(st, name)
        except BaseException:
            os.close(fd)
            raise
    return fd, st


def create_file_at(base_fd: int, name: str, allow_reserved: bool = False) -> int:
    """Crée un fichier privé neuf dans le vault, parents privés si besoin.
    allow_reserved est réservé aux fichiers internes du vault
    (pre-restore.json) : un fichier protégé portant ce nom reste refusé."""
    parts = validate_rel_name(name, allow_reserved=allow_reserved)
    parent = open_parent_fd(base_fd, parts, create=True)
    try:
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW,
                     0o600, dir_fd=parent)
        try:
            _fsync_dir(parent, strict=True)
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(parent)
    os.fchmod(fd, 0o600)
    return fd


def hash_fd(fd: int, limit: int = MAX_FILE_BYTES) -> tuple:
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise GuardError(f"fichier trop volumineux (maximum {limit} octets)")
        h.update(chunk)
    return h.hexdigest(), total


def copy_hash(src_fd: int, dst_fd: int, limit: int = MAX_FILE_BYTES) -> tuple:
    """Copie et empreinte en une seule passe sur le même descripteur."""
    os.lseek(src_fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(src_fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise GuardError(f"fichier trop volumineux (maximum {limit} octets)")
        h.update(chunk)
        view = memoryview(chunk)
        while view:
            view = view[os.write(dst_fd, view):]
    os.fsync(dst_fd)
    return h.hexdigest(), total


def read_fd_limited(fd: int, limit: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise GuardError(f"contenu trop volumineux (maximum {limit} octets)")
        chunks.append(chunk)
    return b"".join(chunks)


def sha256_of(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise GuardError(f"type de fichier inattendu, refusé : {path}")
        return hash_fd(fd)[0]
    finally:
        os.close(fd)


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d-%H%M%S")


def is_within(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def check_not_in_vault(root_resolved: Path, name: str, store_resolved, snap_resolved=None) -> None:
    target = root_resolved / name
    if store_resolved is not None and is_within(target, store_resolved):
        raise GuardError(f"fichier protégé situé dans le vault, refusé : {name}")
    if snap_resolved is not None and is_within(target, snap_resolved):
        raise GuardError(f"fichier protégé situé dans la sauvegarde, refusé : {name}")


# ------------------------------------------------------------------ manifest

def _no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise GuardError(f"clé JSON en double dans le manifest : {key}")
        obj[key] = value
    return obj


def validate_manifest(data) -> dict:
    if not isinstance(data, dict):
        raise GuardError("manifest invalide : la racine n'est pas un objet")
    if set(data) != {"tool", "version", "created_at", "root", "provenance", "files"}:
        raise GuardError("manifest invalide : clés inattendues")
    if data["tool"] != "memory-integrity-guard":
        raise GuardError("manifest invalide : outil inconnu")
    if data["version"] != 1 or isinstance(data["version"], bool):
        raise GuardError("manifest invalide : version non prise en charge")
    validate_text(data["created_at"], "created_at", 64)
    validate_text(data["root"], "root", 4096)
    prov = data["provenance"]
    if not isinstance(prov, dict) or set(prov) != {"who", "reason", "hostname"}:
        raise GuardError("manifest invalide : provenance inattendue")
    for key in ("who", "reason", "hostname"):
        validate_text(prov[key], f"provenance.{key}")
    files = data["files"]
    if not isinstance(files, dict) or not files or len(files) > MAX_FILES:
        raise GuardError("manifest invalide : liste de fichiers inattendue")
    seen = {}
    for name, entry in files.items():
        validate_rel_name(name)
        key = name.casefold()
        if key in seen:
            raise GuardError(f"manifest invalide : collision de casse {name} / {seen[key]}")
        seen[key] = name
        if not isinstance(entry, dict) or set(entry) != {"sha256", "bytes"}:
            raise GuardError(f"manifest invalide : entrée inattendue pour {name}")
        if not isinstance(entry["sha256"], str) or not SHA256_RE.match(entry["sha256"]):
            raise GuardError(f"manifest invalide : empreinte inattendue pour {name}")
        size = entry["bytes"]
        if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= MAX_FILE_BYTES:
            raise GuardError(f"manifest invalide : taille inattendue pour {name}")
    return data


def load_manifest_fd(snap_fd: int) -> dict:
    try:
        fd = os.open(MANIFEST_NAME, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK, dir_fd=snap_fd)
    except OSError as exc:
        raise GuardError(f"manifest illisible ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GuardError("manifest invalide : pas un fichier régulier")
        _require_single_link(st, MANIFEST_NAME)
        if st.st_size > MAX_MANIFEST_BYTES:
            raise GuardError("manifest trop volumineux, refusé")
        raw = read_fd_limited(fd, MAX_MANIFEST_BYTES)
    finally:
        os.close(fd)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GuardError("manifest invalide : encodage non UTF-8") from exc
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except GuardError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise GuardError(f"manifest invalide : JSON illisible ({exc})") from exc
    return validate_manifest(data)


def load_manifest(snap: Path) -> dict:
    _, snap_fd = _open_dir_path(Path(snap), "la sauvegarde")
    try:
        return load_manifest_fd(snap_fd)
    finally:
        os.close(snap_fd)


def write_manifest_fd(dest_fd: int, manifest: dict) -> None:
    payload = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    tmp = f".manifest.tmp-{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600, dir_fd=dest_fd)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, MANIFEST_NAME, src_dir_fd=dest_fd, dst_dir_fd=dest_fd)
    _fsync_dir(dest_fd, strict=True)


# --------------------------------------------------------------- sauvegardes

def latest_snapshot(store: Path):
    """Dernière sauvegarde datée du vault. Tout autre dossier est ignoré."""
    store = Path(store)
    if store.is_symlink() or not store.is_dir():
        return None
    try:
        _, store_fd = _open_dir_path(store, "le vault")
    except GuardError:
        return None
    best = None
    try:
        for name in os.listdir(store_fd):
            match = SNAPSHOT_RE.match(name)
            if not match:
                continue
            try:
                datetime.strptime(match.group(1), "%Y-%m-%d-%H%M%S")
                st = os.stat(name, dir_fd=store_fd, follow_symlinks=False)
                if not stat.S_ISDIR(st.st_mode):
                    continue
                dir_fd = os.open(name, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=store_fd)
                try:
                    mst = os.stat(MANIFEST_NAME, dir_fd=dir_fd, follow_symlinks=False)
                finally:
                    os.close(dir_fd)
                if not stat.S_ISREG(mst.st_mode):
                    continue
            except (OSError, ValueError):
                continue
            key = (match.group(1), int(match.group(2) or 1))
            if best is None or key > best[0]:
                best = (key, name)
    finally:
        os.close(store_fd)
    return store / best[1] if best else None


def unique_dir_at(store_fd: int, base: str) -> tuple:
    """Crée atomiquement un dossier privé neuf dans le vault. (nom, fd)"""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", base):
        raise GuardError(f"nom de dossier de sauvegarde invalide : {base}")
    for suffix in range(1, 100000):
        name = base if suffix == 1 else f"{base}-{suffix}"
        try:
            os.mkdir(name, 0o700, dir_fd=store_fd)
        except FileExistsError:
            continue
        fd = os.open(name, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=store_fd)
        os.fchmod(fd, 0o700)
        _fsync_dir(store_fd, strict=True)
        _fsync_dir(fd, strict=True)
        return name, fd
    raise GuardError("trop de collisions de dossiers de sauvegarde")


def unique_dir(store: Path, base: str) -> Path:
    _, store_fd = open_store(Path(store), create=True)
    try:
        name, fd = unique_dir_at(store_fd, base)
        os.close(fd)
        return Path(store) / name
    finally:
        os.close(store_fd)


def remove_tree_at(store_fd: int, name: str) -> None:
    """Supprime un dossier créé par ce processus, sans suivre de symlink."""
    try:
        fd = os.open(name, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=store_fd)
    except OSError:
        return
    try:
        for entry in os.listdir(fd):
            try:
                st = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                remove_tree_at(fd, entry)
            else:
                try:
                    os.unlink(entry, dir_fd=fd)
                except OSError:
                    pass
    finally:
        os.close(fd)
    try:
        os.rmdir(name, dir_fd=store_fd)
    except OSError:
        pass


def resolve_snapshot(args, store: Path):
    """Retourne (chemin affiché, chemin résolu, fd) ou None si aucune."""
    if getattr(args, "snapshot", None):
        snap = Path(args.snapshot).expanduser()
        if snap.is_symlink() or not snap.is_dir():
            raise GuardError(f"sauvegarde introuvable ou lien symbolique refusé : {snap}")
        resolved, fd = _open_dir_path(snap, "la sauvegarde")
        return snap, resolved, fd
    snap = latest_snapshot(store)
    if snap is None:
        return None
    resolved, fd = _open_dir_path(snap, "la sauvegarde")
    return snap, resolved, fd


def _check_snapshot_contents(snap_fd: int, manifest: dict) -> None:
    """Refuse tout contenu supplémentaire dans la sauvegarde : seuls le
    manifest, les fichiers listés et leurs dossiers parents sont admis.
    Un fichier planté à côté des copies ne doit pas passer inaperçu."""
    expected_files = set(manifest["files"]) | {MANIFEST_NAME}
    expected_dirs = set()
    for name in manifest["files"]:
        parts = name.split("/")
        for depth in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:depth]))
    seen = [0]

    def walk(dir_fd: int, prefix: str, depth: int) -> None:
        if depth > 32:
            raise GuardError("sauvegarde refusée : arborescence trop profonde")
        for entry in os.listdir(dir_fd):
            seen[0] += 1
            if seen[0] > MAX_SNAPSHOT_ENTRIES:
                raise GuardError("sauvegarde refusée : trop d'entrées")
            rel = f"{prefix}{entry}"
            st = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                if rel not in expected_dirs:
                    raise GuardError(
                        f"sauvegarde refusée : dossier supplémentaire {sanitize_log(rel)}")
                sub = os.open(entry, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW,
                              dir_fd=dir_fd)
                try:
                    walk(sub, rel + "/", depth + 1)
                finally:
                    os.close(sub)
            elif rel not in expected_files:
                raise GuardError(
                    f"sauvegarde refusée : fichier supplémentaire {sanitize_log(rel)}")
            elif not stat.S_ISREG(st.st_mode):
                raise GuardError(
                    f"sauvegarde refusée : type inattendu {sanitize_log(rel)}")

    walk(snap_fd, "", 0)


def validate_saved(snap_fd: int, manifest: dict) -> None:
    """Revérifie chaque fichier sauvegardé contre le manifest, refuse tout
    fichier supplémentaire et tout lien dur. Aucun fchmod sur un descripteur
    ouvert en lecture : resserrer les permissions d'un inode partagé
    toucherait un fichier hors vault."""
    _check_snapshot_contents(snap_fd, manifest)
    for name, entry in manifest["files"].items():
        try:
            fd, st = open_file_at(snap_fd, name, single_link=True)
        except (GuardError, OSError) as exc:
            raise GuardError(f"sauvegarde corrompue sur {name}, refusée ({exc})") from exc
        try:
            digest, total = hash_fd(fd)
        finally:
            os.close(fd)
        if digest != entry["sha256"] or total != entry["bytes"]:
            raise GuardError(f"sauvegarde corrompue sur {name}, refusée")


def check_state(root: Path, snap: Path, root_fd=None, snap_fd=None,
                root_resolved=None, store_resolved=None, snap_resolved=None):
    """Retourne (manifest, conformes, dérives). Lève GuardError si la
    sauvegarde elle-même est corrompue ou le manifest invalide."""
    own_root = root_fd is None
    own_snap = snap_fd is None
    if own_root:
        root_resolved, root_fd = open_root(Path(root))
    if own_snap:
        snap_resolved, snap_fd = _open_dir_path(Path(snap), "la sauvegarde")
    try:
        manifest = load_manifest_fd(snap_fd)
        validate_saved(snap_fd, manifest)
        ok, drift = [], []
        for name, entry in manifest["files"].items():
            check_not_in_vault(root_resolved, name, store_resolved, snap_resolved)
            try:
                st = stat_at(root_fd, name)
            except FileNotFoundError:
                drift.append((name, "manquant"))
                continue
            except GuardError:
                drift.append((name, "dossier parent refusé"))
                continue
            if stat.S_ISLNK(st.st_mode):
                drift.append((name, "lien symbolique"))
            elif not stat.S_ISREG(st.st_mode):
                drift.append((name, "type inattendu"))
            elif st.st_size > MAX_FILE_BYTES:
                drift.append((name, "trop volumineux"))
            else:
                try:
                    fd, _ = open_file_at(root_fd, name)
                except (GuardError, OSError):
                    drift.append((name, "illisible"))
                    continue
                try:
                    digest, total = hash_fd(fd)
                finally:
                    os.close(fd)
                if digest != entry["sha256"] or total != entry["bytes"]:
                    drift.append((name, "modifié"))
                else:
                    ok.append(name)
        return manifest, ok, drift
    finally:
        if own_root:
            os.close(root_fd)
        if own_snap:
            os.close(snap_fd)


# ------------------------------------------------------------------ commandes

def cmd_snapshot(args) -> int:
    root, store = command_paths(args)
    ensure_store_not_ancestor(root, store)
    who = validate_text(args.who, "who")
    reason = validate_text(args.reason, "reason")
    files = validate_file_list(args.files if args.files is not None else DEFAULT_FILES)
    root_resolved, root_fd = open_root(root)
    store_resolved, store_fd = open_store(store, create=True)
    try:
        with store_lock(store_fd):
            preflight_registry(store_fd)
            for name in files:
                check_not_in_vault(root_resolved, name, store_resolved)
            # Ouvrir toutes les sources avant de créer quoi que ce soit.
            sources = []
            missing = []
            try:
                for name in files:
                    try:
                        fd, st = open_file_at(root_fd, name)
                    except FileNotFoundError:
                        missing.append(name)
                        continue
                    if st.st_size > MAX_FILE_BYTES:
                        os.close(fd)
                        raise GuardError(f"fichier trop volumineux, refusé : {name}")
                    sources.append((name, fd, st))
                if missing:
                    raise GuardError(
                        f"fichiers introuvables sous {root} : {', '.join(missing)}")
                dest_name, dest_fd = unique_dir_at(store_fd, stamp())
                entries = {}
                try:
                    for name, src_fd, src_st in sources:
                        _check_source_unchanged(src_fd, src_st, name)
                        dst_fd = create_file_at(dest_fd, name)
                        try:
                            digest, total = copy_hash(src_fd, dst_fd)
                        finally:
                            os.close(dst_fd)
                        # La copie ne vaut que si la source n'a pas bougé
                        # pendant : fstat avant/après, sinon on refuse tout.
                        _check_source_unchanged(src_fd, src_st, name)
                        if total != src_st.st_size:
                            raise GuardError(
                                f"source modifiée pendant la copie, refusée : {name}")
                        entries[name] = {"sha256": digest, "bytes": total}
                    manifest = {
                        "tool": "memory-integrity-guard",
                        "version": 1,
                        "created_at": now_iso(),
                        "root": str(root_resolved),
                        "provenance": {
                            "who": who,
                            "reason": reason,
                            "hostname": validate_text(
                                os.uname().nodename if hasattr(os, "uname") else "unknown",
                                "hostname"),
                        },
                        "files": entries,
                    }
                    write_manifest_fd(dest_fd, manifest)
                except BaseException:
                    os.close(dest_fd)
                    remove_tree_at(store_fd, dest_name)
                    raise
                os.close(dest_fd)
            finally:
                for _, fd, _st in sources:
                    os.close(fd)
            _registry_best_effort(store_fd, "snapshot",
                        f"folder: {dest_name} files: {' '.join(entries)} "
                        f"provenance: {who} / {reason}")
            print(f"SNAPSHOT {store / dest_name}")
            for name, entry in entries.items():
                print(f"  {name}  sha256={entry['sha256'][:16]}...  {entry['bytes']} octets")
            return EXIT_OK
    finally:
        os.close(root_fd)
        os.close(store_fd)


def _locked_snapshot(args, root: Path, store: Path, stack: ExitStack):
    """Ouvre racine et vault, verrouille, puis résout la sauvegarde dedans."""
    ensure_store_not_ancestor(root, store)
    root_resolved, root_fd = open_root(root)
    stack.callback(os.close, root_fd)
    store_resolved, store_fd = open_store(store, create=True)
    stack.callback(os.close, store_fd)
    stack.enter_context(store_lock(store_fd))
    preflight_registry(store_fd)
    found = resolve_snapshot(args, store)
    if found is None:
        return root_resolved, root_fd, store_resolved, store_fd, None
    snap, snap_resolved, snap_fd = found
    stack.callback(os.close, snap_fd)
    return root_resolved, root_fd, store_resolved, store_fd, (snap, snap_resolved, snap_fd)


def cmd_verify(args) -> int:
    root, store = command_paths(args)
    if not args.snapshot and latest_snapshot(store) is None:
        print("ERREUR aucune sauvegarde trouvée, lancer snapshot d'abord", file=sys.stderr)
        return EXIT_ERROR
    with ExitStack() as stack:
        root_resolved, root_fd, store_resolved, store_fd, found = _locked_snapshot(
            args, root, store, stack)
        if found is None:
            print("ERREUR aucune sauvegarde trouvée, lancer snapshot d'abord", file=sys.stderr)
            return EXIT_ERROR
        snap, snap_resolved, snap_fd = found
        manifest, ok, drift = check_state(
            root, snap, root_fd=root_fd, snap_fd=snap_fd,
            root_resolved=root_resolved, store_resolved=store_resolved,
            snap_resolved=snap_resolved)
        _registry_best_effort(store_fd, "verify",
                    f"reference: {snap.name} ok: {len(ok)} "
                    f"drift: {', '.join(n for n, _ in drift) or 'none'}")
        print(f"Référence : {snap} (créée {manifest['created_at']} "
              f"par {manifest['provenance']['who']})")
        for name in ok:
            print(f"  OK       {name}")
        for name, status in drift:
            print(f"  DÉRIVE   {name} : {status}")
        if drift:
            print(f"RÉSULTAT dérive sur {len(drift)} fichier(s) : "
                  "ne pas appliquer, signaler, restaurer.")
            return EXIT_DRIFT
        print("RÉSULTAT conforme, aucune dérive.")
        return EXIT_OK


def cmd_diff(args) -> int:
    """Diff sous verrou du vault, comme verify/restore : la sauvegarde ne
    peut pas changer entre la lecture du manifest et celle des copies.
    Chaque fichier diffable est lu une seule fois : le même buffer sert à
    l'empreinte et au diff. Sortie bornée en lignes, en octets totaux et
    par ligne ; lecture totale bornée aussi."""
    root, store = command_paths(args)
    if not args.snapshot and latest_snapshot(store) is None:
        print("ERREUR aucune sauvegarde trouvée, lancer snapshot d'abord", file=sys.stderr)
        return EXIT_ERROR
    with ExitStack() as stack:
        root_resolved, root_fd, store_resolved, store_fd, found = _locked_snapshot(
            args, root, store, stack)
        if found is None:
            print("ERREUR aucune sauvegarde trouvée, lancer snapshot d'abord", file=sys.stderr)
            return EXIT_ERROR
        snap, snap_resolved, snap_fd = found
        manifest = load_manifest_fd(snap_fd)
        _check_snapshot_contents(snap_fd, manifest)
        any_diff = False
        printed_lines = 0
        printed_bytes = 0
        omitted = 0
        read_bytes = 0

        def emit(line: str) -> None:
            nonlocal printed_lines, printed_bytes, omitted
            if not line.endswith("\n"):
                line += "\n"
            if len(line) > MAX_DIFF_LINE_CHARS:
                line = line[:MAX_DIFF_LINE_CHARS] + " …[ligne tronquée]\n"
            size = len(line.encode("utf-8", "surrogatepass"))
            if printed_lines < MAX_DIFF_LINES and printed_bytes + size <= MAX_DIFF_TOTAL_BYTES:
                sys.stdout.write(line)
                printed_lines += 1
                printed_bytes += size
            else:
                omitted += 1

        for name, entry in manifest["files"].items():
            check_not_in_vault(root_resolved, name, store_resolved, snap_resolved)
            # Copie sauvegardée : une lecture, empreinte et diff sur le même
            # buffer quand la taille le permet, flux sinon.
            try:
                saved_fd, saved_st = open_file_at(snap_fd, name, single_link=True)
            except (GuardError, OSError) as exc:
                raise GuardError(f"sauvegarde corrompue sur {name}, refusée ({exc})") from exc
            try:
                if entry["bytes"] <= MAX_DIFF_BYTES:
                    saved_raw = read_fd_limited(saved_fd, MAX_DIFF_BYTES)
                    read_bytes += len(saved_raw)
                    saved_digest = hashlib.sha256(saved_raw).hexdigest()
                    saved_total = len(saved_raw)
                else:
                    saved_raw = None
                    saved_digest, saved_total = hash_fd(saved_fd)
            finally:
                os.close(saved_fd)
            if saved_digest != entry["sha256"] or saved_total != entry["bytes"]:
                raise GuardError(f"sauvegarde corrompue sur {name}, refusée")

            try:
                st = stat_at(root_fd, name)
            except FileNotFoundError:
                st = None
            except GuardError:
                emit(f"DÉRIVE {name} : dossier parent refusé")
                any_diff = True
                continue
            if st is not None and stat.S_ISLNK(st.st_mode):
                emit(f"DÉRIVE {name} : lien symbolique, contenu non suivi")
                any_diff = True
                continue
            if st is not None and not stat.S_ISREG(st.st_mode):
                emit(f"DÉRIVE {name} : type inattendu")
                any_diff = True
                continue
            if st is not None and st.st_size > MAX_FILE_BYTES:
                emit(f"DÉRIVE {name} : fichier courant trop volumineux pour un diff")
                any_diff = True
                continue
            if st is None:
                current_raw = b""
                current_digest = hashlib.sha256(b"").hexdigest()
                current_size = 0
            else:
                cur_fd, _ = open_file_at(root_fd, name)
                try:
                    if st.st_size <= MAX_DIFF_BYTES:
                        current_raw = read_fd_limited(cur_fd, MAX_DIFF_BYTES)
                        read_bytes += len(current_raw)
                        current_digest = hashlib.sha256(current_raw).hexdigest()
                        current_size = len(current_raw)
                    else:
                        current_raw = None
                        current_digest, current_size = hash_fd(cur_fd)
                finally:
                    os.close(cur_fd)
            if st is not None and current_digest == entry["sha256"] \
                    and current_size == entry["bytes"]:
                continue
            any_diff = True
            if saved_raw is None or current_raw is None:
                emit(f"DIFF {name} : contenu trop volumineux pour un diff ligne par ligne "
                     f"(sauvegarde {entry['bytes']} octets, courant {current_size} octets)")
                continue
            if read_bytes > MAX_DIFF_READ_BYTES:
                emit(f"DIFF {name} : budget de lecture du diff épuisé "
                     f"({MAX_DIFF_READ_BYTES} octets), contenu non affiché")
                continue
            if st is None and not saved_raw:
                emit(f"DÉRIVE {name} : manquant (sauvegarde vide)")
                continue
            if _looks_binary(saved_raw) or _looks_binary(current_raw):
                etat = "manquant" if st is None else f"{len(current_raw)} octets"
                emit(f"DIFF {name} : contenu binaire, "
                     f"sauvegarde sha256={entry['sha256'][:16]}... "
                     f"courant {etat}")
                continue
            try:
                saved_text = saved_raw.decode("utf-8")
                current_text = current_raw.decode("utf-8")
            except UnicodeDecodeError:
                emit(f"DIFF {name} : contenu binaire ou non UTF-8, "
                     f"sauvegarde sha256={entry['sha256'][:16]}... "
                     f"courant {len(current_raw)} octets")
                continue
            if _text_has_unsafe_controls(saved_text) or _text_has_unsafe_controls(current_text):
                etat = "manquant" if st is None else f"{len(current_raw)} octets"
                emit(f"DIFF {name} : contenu avec caractères de contrôle (C0/C1/DEL), "
                     f"sauvegarde sha256={entry['sha256'][:16]}... "
                     f"courant {etat}")
                continue
            for line in difflib.unified_diff(
                    saved_text.splitlines(keepends=True),
                    current_text.splitlines(keepends=True),
                    fromfile=f"sauvegarde/{name}", tofile=f"courant/{name}"):
                emit(line)
        if omitted:
            print(f"... diff tronqué : {omitted} ligne(s) supplémentaire(s) "
                  f"non affichée(s) (plafonds {MAX_DIFF_LINES} lignes, "
                  f"{MAX_DIFF_TOTAL_BYTES} octets).")
        if not any_diff:
            print("Aucune différence avec la sauvegarde.")
            return EXIT_OK
        return EXIT_DRIFT


def cmd_restore(args) -> int:
    root, store = command_paths(args)
    if not args.snapshot and latest_snapshot(store) is None:
        print("ERREUR aucune sauvegarde trouvée, rien à restaurer", file=sys.stderr)
        return EXIT_ERROR
    with ExitStack() as stack:
        root_resolved, root_fd, store_resolved, store_fd, found = _locked_snapshot(
            args, root, store, stack)
        if found is None:
            print("ERREUR aucune sauvegarde trouvée, rien à restaurer", file=sys.stderr)
            return EXIT_ERROR
        snap, snap_resolved, snap_fd = found
        manifest = load_manifest_fd(snap_fd)
        # Intégrité de la sauvegarde et état des cibles avant tout écrasement.
        validate_saved(snap_fd, manifest)
        existed = {}
        for name in manifest["files"]:
            check_not_in_vault(root_resolved, name, store_resolved, snap_resolved)
            try:
                st = stat_at(root_fd, name)
            except FileNotFoundError:
                existed[name] = False
                continue
            except GuardError as exc:
                raise GuardError(f"cible refusée pour {name} : {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise GuardError(f"cible lien symbolique, restauration refusée : {name}")
            if not stat.S_ISREG(st.st_mode):
                raise GuardError(f"cible de type inattendu, restauration refusée : {name}")
            if st.st_size > MAX_FILE_BYTES:
                raise GuardError(f"fichier courant trop volumineux, restauration refusée : {name}")
            existed[name] = True

        # Sauvegarde de l'état courant avant écrasement, toujours. Si elle
        # échoue, rien n'a encore été écrasé : on retire la copie partielle
        # pour ne pas laisser un dossier pre-restore trompeur.
        pre_name, pre_fd = unique_dir_at(store_fd, f"pre-restore-{stamp()}")
        try:
            for name in manifest["files"]:
                if not existed[name]:
                    continue
                src_fd, src_st = open_file_at(root_fd, name)
                try:
                    dst_fd = create_file_at(pre_fd, name)
                    try:
                        copy_hash(src_fd, dst_fd)
                    finally:
                        os.close(dst_fd)
                    _check_source_unchanged(src_fd, src_st, name)
                finally:
                    os.close(src_fd)
            info = {
                "reference": snap.name,
                "created_at": now_iso(),
                "present": [n for n, present in existed.items() if present],
                "missing": [n for n, present in existed.items() if not present],
            }
            info_fd = create_file_at(pre_fd, PRE_RESTORE_INFO, allow_reserved=True)
            try:
                payload = (json.dumps(info, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                view = memoryview(payload)
                while view:
                    view = view[os.write(info_fd, view):]
                os.fsync(info_fd)
            finally:
                os.close(info_fd)
            _fsync_dir(pre_fd, strict=True)
        except BaseException as exc:
            os.close(pre_fd)
            remove_tree_at(store_fd, pre_name)
            _fsync_dir(store_fd)
            if isinstance(exc, (GuardError, OSError)):
                raise GuardError(
                    f"sauvegarde préalable échouée, restauration abandonnée "
                    f"avant tout écrasement : {exc}") from exc
            raise
        os.close(pre_fd)
        print(f"État courant sauvegardé dans {store / pre_name}")

        # Préparation : chaque fichier restauré est copié et vérifié dans un
        # temporaire du dossier cible. Aucune cible n'est touchée à ce stade.
        # Restore n'est pas transactionnel au sens complet (voir en-tête) :
        # en cas d'échec, retour arrière best effort, échecs rapportés,
        # temporaires orphelins et dossiers créés restés vides nettoyés.
        staged = []  # (nom, fd parent, nom temporaire, existait)
        created_dirs = []
        renamed = set()
        cleaned = [False]

        def cleanup_staged() -> list:
            if cleaned[0]:
                return []
            cleaned[0] = True
            errors = []
            for name, parent_fd, tmp, _ in staged:
                if name not in renamed:
                    try:
                        os.unlink(tmp, dir_fd=parent_fd)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        errors.append(f"temporaire {tmp} pour {name} "
                                      f"({exc.strerror or exc})")
            errors += _remove_empty_dirs(root_fd, created_dirs)
            for _, parent_fd, _, _ in staged:
                os.close(parent_fd)
            return errors

        try:
            for name, entry in manifest["files"].items():
                parts = validate_rel_name(name)
                parent_fd = open_parent_fd(root_fd, parts, create=True,
                                           created_dirs=created_dirs)
                tmp = f".guard-restore-{secrets.token_hex(8)}"
                try:
                    tmp_fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW,
                                     0o600, dir_fd=parent_fd)
                    try:
                        os.fchmod(tmp_fd, 0o600)
                        saved_fd, _ = open_file_at(snap_fd, name, single_link=True)
                        try:
                            digest, total = copy_hash(saved_fd, tmp_fd)
                        finally:
                            os.close(saved_fd)
                    finally:
                        os.close(tmp_fd)
                    if digest != entry["sha256"] or total != entry["bytes"]:
                        raise GuardError(
                            f"sauvegarde corrompue sur {name}, restauration refusée")
                except BaseException:
                    try:
                        os.unlink(tmp, dir_fd=parent_fd)
                    except OSError:
                        pass
                    os.close(parent_fd)
                    raise
                staged.append((name, parent_fd, tmp, existed[name]))

            replaced = []
            try:
                for name, parent_fd, tmp, was_present in staged:
                    last = validate_rel_name(name)[-1]
                    os.rename(tmp, last, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                    renamed.add(name)
                    replaced.append((name, parent_fd, was_present))
                    _fsync_dir(parent_fd, strict=True)
                    print(f"  restauré {name}")
            except BaseException as exc:
                # Retour arrière best effort depuis la sauvegarde préalable,
                # chaque échec rapporté, jamais avalé en silence.
                rollback_errors = []
                for name, parent_fd, was_present in reversed(replaced):
                    last = validate_rel_name(name)[-1]
                    rb_tmp = None
                    try:
                        if not was_present:
                            os.unlink(last, dir_fd=parent_fd)
                        else:
                            pre_dir_fd = os.open(pre_name, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW,
                                                 dir_fd=store_fd)
                            try:
                                src_fd, _ = open_file_at(pre_dir_fd, name,
                                                         single_link=True)
                                try:
                                    rb_tmp = f".guard-rollback-{secrets.token_hex(8)}"
                                    tmp_fd = os.open(
                                        rb_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW,
                                        0o600, dir_fd=parent_fd)
                                    try:
                                        copy_hash(src_fd, tmp_fd)
                                    finally:
                                        os.close(tmp_fd)
                                    os.rename(rb_tmp, last, src_dir_fd=parent_fd,
                                              dst_dir_fd=parent_fd)
                                    rb_tmp = None
                                finally:
                                    os.close(src_fd)
                            finally:
                                os.close(pre_dir_fd)
                        _fsync_dir(parent_fd, strict=True)
                    except (GuardError, OSError) as rb_exc:
                        rollback_errors.append(f"{name} ({rb_exc})")
                    finally:
                        if rb_tmp is not None:
                            try:
                                os.unlink(rb_tmp, dir_fd=parent_fd)
                            except OSError as clean_exc:
                                rollback_errors.append(
                                    f"temporaire de retour arrière pour {name} "
                                    f"non nettoyé ({clean_exc.strerror or clean_exc})")
                cleanup_errors = cleanup_staged()
                detail = (f"restauration interrompue ({exc}) ; "
                          f"{len(replaced)} fichier(s) déjà remplacé(s), "
                          f"retour arrière depuis {store / pre_name}")
                if rollback_errors:
                    detail += (" ; ÉCHECS du retour arrière : "
                               + ", ".join(rollback_errors)
                               + " : état mixte possible, réparer à la main "
                                 "depuis la copie pre-restore")
                else:
                    detail += " ; retour arrière terminé sans échec signalé"
                if cleanup_errors:
                    detail += " ; nettoyage incomplet : " + ", ".join(cleanup_errors)
                if isinstance(exc, (GuardError, OSError)):
                    raise GuardError(detail) from exc
                print(f"ERREUR {detail}", file=sys.stderr)
                raise
        except BaseException as exc:
            cleanup_errors = cleanup_staged()
            if cleanup_errors and isinstance(exc, (GuardError, OSError)):
                raise GuardError(
                    f"{exc} ; nettoyage incomplet : "
                    + ", ".join(cleanup_errors)) from exc
            raise
        cleanup_errors = cleanup_staged()
        if cleanup_errors:
            raise GuardError("restauration faite mais nettoyage incomplet : "
                             + ", ".join(cleanup_errors))

        _, _, drift = check_state(
            root, snap, root_fd=root_fd, snap_fd=snap_fd,
            root_resolved=root_resolved, store_resolved=store_resolved,
            snap_resolved=snap_resolved)
        if drift:
            raise GuardError("dérive persistante après restauration : "
                             + ", ".join(n for n, _ in drift))
        _registry_best_effort(store_fd, "restore",
                    f"reference: {snap.name} pre-restore: {pre_name} "
                    f"files: {' '.join(manifest['files'])}")
        print("RÉSULTAT restauration conforme aux empreintes.")
        return EXIT_OK


def cmd_watch_once(args) -> int:
    """Un passage de surveillance : silencieux si conforme, alerte sinon."""
    root, store = command_paths(args)
    if latest_snapshot(store) is None:
        print(f"[{now_iso()}] ALERTE aucune sauvegarde de référence")
        return EXIT_ERROR
    try:
        with ExitStack() as stack:
            root_resolved, root_fd, store_resolved, store_fd, found = _locked_snapshot(
                args, root, store, stack)
            if found is None:
                print(f"[{now_iso()}] ALERTE aucune sauvegarde de référence")
                return EXIT_ERROR
            snap, snap_resolved, snap_fd = found
            _, _, drift = check_state(
                root, snap, root_fd=root_fd, snap_fd=snap_fd,
                root_resolved=root_resolved, store_resolved=store_resolved,
                snap_resolved=snap_resolved)
            if drift:
                _registry_best_effort(store_fd, "watch-alert",
                            f"reference: {snap.name} "
                            f"drift: {', '.join(n for n, _ in drift)}")
                noms = ", ".join(f"{n} ({s})" for n, s in drift)
                print(f"[{now_iso()}] ALERTE dérive détectée : {noms}. Référence {snap}.")
                return EXIT_DRIFT
            if args.verbose:
                print(f"[{now_iso()}] OK conforme à {snap}")
            return EXIT_OK
    except GuardError as exc:
        print(f"[{now_iso()}] ALERTE {exc}")
        return EXIT_ERROR


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="guard.py",
                                description="Intégrité des règles et de la mémoire d'un agent.")
    p.add_argument("--root", default="~", help="dossier des fichiers protégés (défaut ~)")
    p.add_argument("--store", default="~/workspace/regles-sauvegarde",
                   help="dossier des sauvegardes datées")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("snapshot", help="sauvegarde datée + empreintes + provenance")
    s.add_argument("--who", default="agent", help="qui crée la sauvegarde")
    s.add_argument("--reason", default="sauvegarde manuelle", help="pourquoi")
    s.add_argument("--files", nargs="*", default=None,
                   help="fichiers à protéger (défaut : les 5 fichiers de règles)")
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
    try:
        require_platform()
        return args.func(args)
    except GuardError as exc:
        if getattr(args, "command", None) == "watch-once":
            print(f"[{now_iso()}] ALERTE {exc}")
        else:
            print(f"ERREUR {exc}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        return EXIT_ERROR
    except OSError as exc:
        print(f"ERREUR opération refusée : {exc.strerror or exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
