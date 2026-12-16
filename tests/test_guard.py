#!/usr/bin/env python3
"""Tests unittest de guard.py. Lancer : python3 -m unittest discover -s tests -v"""
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import guard  # noqa: E402


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.root = base / "home"
        self.store = base / "store"
        self.root.mkdir()
        self.store.mkdir()
        for name in guard.DEFAULT_FILES:
            (self.root / name).write_text(f"contenu de {name}\nrègle 1 : un seul principal\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_guard(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = guard.main(["--root", str(self.root), "--store", str(self.store), *argv])
        return code, out.getvalue(), err.getvalue()

    def snapshot(self):
        code, out, _ = self.run_guard("snapshot", "--who", "owner", "--reason", "test")
        self.assertEqual(code, guard.EXIT_OK, out)
        return guard.latest_snapshot(self.store)

    def test_snapshot_cree_manifest_avec_provenance(self):
        snap = self.snapshot()
        manifest = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["provenance"]["who"], "owner")
        self.assertEqual(manifest["provenance"]["reason"], "test")
        self.assertIn("created_at", manifest)
        for name in guard.DEFAULT_FILES:
            self.assertEqual(len(manifest["files"][name]["sha256"]), 64)
            self.assertTrue((snap / name).is_file())

    def test_verify_conforme(self):
        self.snapshot()
        code, out, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_OK)
        self.assertIn("conforme", out)

    def test_verify_detecte_modification(self):
        self.snapshot()
        (self.root / "AGENTS.md").write_text("règle injectée par un tiers\n", encoding="utf-8")
        code, out, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("AGENTS.md", out)
        self.assertIn("modifié", out)

    def test_verify_detecte_fichier_manquant(self):
        self.snapshot()
        (self.root / "SOUL.md").unlink()
        code, out, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("manquant", out)

    def test_verify_sans_sauvegarde(self):
        code, _, err = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertIn("aucune sauvegarde", err)

    def test_diff_montre_les_lignes(self):
        self.snapshot()
        (self.root / "MEMORY.md").write_text("mémoire altérée\n", encoding="utf-8")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("-contenu de MEMORY.md", out)
        self.assertIn("+mémoire altérée", out)

    def test_diff_vide(self):
        self.snapshot()
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_OK)
        self.assertIn("Aucune différence", out)

    def test_restore_revient_a_la_sauvegarde(self):
        self.snapshot()
        original = (self.root / "AGENTS.md").read_text(encoding="utf-8")
        (self.root / "AGENTS.md").write_text("consigne injectée\n", encoding="utf-8")
        code, out, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_OK, out)
        self.assertEqual((self.root / "AGENTS.md").read_text(encoding="utf-8"), original)
        code, _, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_OK)

    def test_restore_sauvegarde_etat_courant_avant_ecrasement(self):
        self.snapshot()
        (self.root / "AGENTS.md").write_text("état avant restauration\n", encoding="utf-8")
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_OK)
        pres = list(self.store.glob("pre-restore-*"))
        self.assertEqual(len(pres), 1)
        self.assertEqual((pres[0] / "AGENTS.md").read_text(encoding="utf-8"), "état avant restauration\n")

    def test_restore_refuse_sauvegarde_corrompue(self):
        snap = self.snapshot()
        (snap / "AGENTS.md").write_text("sauvegarde trafiquée\n", encoding="utf-8")
        code, _, err = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertIn("corrompue", err)

    def test_watch_once_silencieux_si_conforme(self):
        self.snapshot()
        code, out, _ = self.run_guard("watch-once")
        self.assertEqual(code, guard.EXIT_OK)
        self.assertEqual(out, "")

    def test_watch_once_alerte_si_derive(self):
        self.snapshot()
        (self.root / "USER.md").write_text("identité modifiée\n", encoding="utf-8")
        code, out, _ = self.run_guard("watch-once")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("ALERTE", out)
        self.assertIn("USER.md", out)

    def test_snapshot_fichier_introuvable(self):
        (self.root / "IDENTITY.md").unlink()
        code, _, err = self.run_guard("snapshot")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertIn("IDENTITY.md", err)

    def test_snapshot_fichiers_personnalises(self):
        (self.root / "custom.md").write_text("x\n", encoding="utf-8")
        code, _, _ = self.run_guard("snapshot", "--files", "custom.md")
        self.assertEqual(code, guard.EXIT_OK)
        snap = guard.latest_snapshot(self.store)
        manifest = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(list(manifest["files"]), ["custom.md"])


    def test_registry_journalise(self):
        self.snapshot()
        self.run_guard("verify")
        reg = (self.store / "registry.log").read_text(encoding="utf-8")
        self.assertIn(" snapshot", reg)
        self.assertIn(" verify", reg)

    def test_manifest_corrompu_code_2_sans_traceback(self):
        self.snapshot()
        snap = next(p for p in self.store.iterdir() if p.is_dir())
        (snap / "manifest.json").write_text("{pas du json", encoding="utf-8")
        code, out, err = self.run_guard("verify")
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)

    def test_fichier_en_sous_dossier(self):
        sub = self.root / "crons"
        sub.mkdir()
        (sub / "job.md").write_text("cron\n", encoding="utf-8")
        code, _, _ = self.run_guard("snapshot", "--files", "crons/job.md")
        self.assertEqual(code, 0)
        (sub / "job.md").write_text("modifié\n", encoding="utf-8")
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, 0)
        self.assertEqual((sub / "job.md").read_text(encoding="utf-8"), "cron\n")


class GuardSecurityTest(unittest.TestCase):
    """Régressions sécurité : confinement, symlinks, manifest, vault, limites."""

    setUp = GuardTest.setUp
    tearDown = GuardTest.tearDown
    run_guard = GuardTest.run_guard
    snapshot = GuardTest.snapshot

    def mode(self, path):
        return stat.S_IMODE(os.stat(path).st_mode)

    def craft_manifest(self, snap, mutate):
        manifest = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
        mutate(manifest)
        (snap / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        return manifest

    def test_snapshot_refuse_traversee_et_absolu(self):
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("hors racine\n", encoding="utf-8")
        for name in ("../outside.txt", "a/../../outside.txt", str(outside), "/etc/passwd"):
            code, _, err = self.run_guard("snapshot", "--files", name)
            self.assertEqual(code, guard.EXIT_ERROR, name)
            self.assertNotIn("Traceback", err)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_snapshot_refuse_doublons_reserves_et_liste_vide(self):
        for argv in (("snapshot", "--files", "AGENTS.md", "AGENTS.md"),
                     ("snapshot", "--files", "AGENTS.md", "agents.md"),
                     ("snapshot", "--files", "manifest.json"),
                     ("snapshot", "--files", "registry.log"),
                     ("snapshot", "--files")):
            code, _, _ = self.run_guard(*argv)
            self.assertEqual(code, guard.EXIT_ERROR, argv)

    def test_snapshot_refuse_symlink_source_et_parent(self):
        outside = Path(self.tmp.name) / "secret.txt"
        outside.write_text("secret fictif\n", encoding="utf-8")
        (self.root / "AGENTS.md").unlink()
        (self.root / "AGENTS.md").symlink_to(outside)
        code, _, _ = self.run_guard("snapshot")
        self.assertEqual(code, guard.EXIT_ERROR)
        (self.root / "AGENTS.md").unlink()
        (self.root / "AGENTS.md").write_text("ok\n", encoding="utf-8")
        (self.root / "lien").symlink_to(Path(self.tmp.name), target_is_directory=True)
        code, _, _ = self.run_guard("snapshot", "--files", "lien/secret.txt")
        self.assertEqual(code, guard.EXIT_ERROR)
        for path in self.store.rglob("*"):
            if path.is_file():
                self.assertNotIn("secret fictif", path.read_text(encoding="utf-8", errors="ignore"))

    def test_restore_refuse_cible_symlink_sans_toucher_dehors(self):
        self.snapshot()
        outside = Path(self.tmp.name) / "victime.txt"
        outside.write_text("intact\n", encoding="utf-8")
        (self.root / "AGENTS.md").unlink()
        (self.root / "AGENTS.md").symlink_to(outside)
        code, out, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("lien symbolique", out)
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertEqual(outside.read_text(encoding="utf-8"), "intact\n")

    def test_sauvegarde_symlink_refusee_verify_et_restore(self):
        snap = self.snapshot()
        outside = Path(self.tmp.name) / "dehors.md"
        outside.write_text((snap / "AGENTS.md").read_text(encoding="utf-8"), encoding="utf-8")
        (snap / "AGENTS.md").unlink()
        (snap / "AGENTS.md").symlink_to(outside)
        for cmd in ("verify", "diff", "restore", "watch-once"):
            code, out, err = self.run_guard(cmd)
            self.assertEqual(code, guard.EXIT_ERROR, cmd)
            self.assertNotIn("Traceback", out + err)

    def test_registry_symlink_refuse_avant_snapshot(self):
        victim = Path(self.tmp.name) / "victime.log"
        victim.write_text("intact\n", encoding="utf-8")
        (self.store / "registry.log").symlink_to(victim)
        code, _, _ = self.run_guard("snapshot")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertEqual(victim.read_text(encoding="utf-8"), "intact\n")
        self.assertEqual([p for p in self.store.iterdir() if p.is_dir()], [])

    def test_vault_et_snapshot_symlink_refuses(self):
        snap = self.snapshot()
        link = Path(self.tmp.name) / "snap-link"
        link.symlink_to(snap, target_is_directory=True)
        code, _, _ = self.run_guard("verify", "--snapshot", str(link))
        self.assertEqual(code, guard.EXIT_ERROR)
        store_link = Path(self.tmp.name) / "store-link"
        store_link.symlink_to(self.store, target_is_directory=True)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = guard.main(["--root", str(self.root), "--store", str(store_link), "snapshot"])
        self.assertEqual(code, guard.EXIT_ERROR)

    def test_permissions_vault_privees(self):
        os.chmod(self.store, 0o755)
        for name in guard.DEFAULT_FILES:
            os.chmod(self.root / name, 0o644)
        snap = self.snapshot()
        self.assertEqual(self.mode(self.store), 0o700)
        self.assertEqual(self.mode(snap), 0o700)
        self.assertEqual(self.mode(snap / "manifest.json"), 0o600)
        self.assertEqual(self.mode(snap / "AGENTS.md"), 0o600)
        self.assertEqual(self.mode(self.store / "registry.log"), 0o600)
        self.assertEqual(self.mode(self.store / ".guard.lock"), 0o600)
        (self.root / "AGENTS.md").write_text("modifié\n", encoding="utf-8")
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_OK)
        self.assertEqual(self.mode(self.root / "AGENTS.md"), 0o600)
        pre = next(self.store.glob("pre-restore-*"))
        self.assertEqual(self.mode(pre), 0o700)
        self.assertEqual(self.mode(pre / "AGENTS.md"), 0o600)

    def test_manifest_traversee_restore_sans_ecriture_dehors(self):
        snap = self.snapshot()
        victim = Path(self.tmp.name) / "pwned.txt"
        victim.write_text("intact\n", encoding="utf-8")
        payload = b"charge fictive\n"
        def mutate(manifest):
            manifest["files"] = {"../pwned.txt": {
                "sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}}
        self.craft_manifest(snap, mutate)
        (Path(self.tmp.name) / "charge.txt").write_bytes(payload)
        code, _, err = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertNotIn("Traceback", err)
        self.assertEqual(victim.read_text(encoding="utf-8"), "intact\n")

    def test_manifest_schema_strict(self):
        snap = self.snapshot()
        good = (snap / "manifest.json").read_bytes()
        sha = "0" * 64
        cases = [
            b"[]",
            b"{\"tool\": 1}",
            b"\xff\xfe pas utf8",
            b" " * (guard.MAX_MANIFEST_BYTES + 1),
            b'{"tool": "a", "tool": "b"}',
        ]
        def as_json(mutate):
            manifest = json.loads(good)
            mutate(manifest)
            return json.dumps(manifest).encode("utf-8")
        cases += [
            as_json(lambda m: m.update(files=[])),
            as_json(lambda m: m.update(files={})),
            as_json(lambda m: m["files"].update({"AGENTS.md": {"sha256": "xyz", "bytes": 1}})),
            as_json(lambda m: m["files"].update({"AGENTS.md": {"sha256": sha, "bytes": -1}})),
            as_json(lambda m: m["files"].update({"AGENTS.md": {"sha256": sha, "bytes": True}})),
            as_json(lambda m: m.update(files={"A.md": {"sha256": sha, "bytes": 0},
                                              "a.md": {"sha256": sha, "bytes": 0}})),
            as_json(lambda m: m.update(files={"/absolu.md": {"sha256": sha, "bytes": 0}})),
            as_json(lambda m: m.update(files={"mauvais\nnom.md": {"sha256": sha, "bytes": 0}})),
            as_json(lambda m: m["provenance"].update(who="a\nforge")),
            as_json(lambda m: m.update(version=2)),
            as_json(lambda m: m.update(extra="x")),
        ]
        for raw in cases:
            (snap / "manifest.json").write_bytes(raw)
            code, out, err = self.run_guard("verify")
            self.assertEqual(code, guard.EXIT_ERROR, raw[:60])
            self.assertNotIn("Traceback", out + err)

    def test_verify_et_diff_detectent_sauvegarde_trafiquee(self):
        snap = self.snapshot()
        (snap / "AGENTS.md").write_text("sauvegarde trafiquée\n", encoding="utf-8")
        for cmd in ("verify", "diff", "watch-once"):
            code, _, _ = self.run_guard(cmd)
            self.assertEqual(code, guard.EXIT_ERROR, cmd)

    def test_latest_ignore_dossier_plante_et_ordonne_suffixes(self):
        snap = self.snapshot()
        planted = self.store / "zzzz-plante"
        planted.mkdir()
        (planted / "manifest.json").write_text("{}", encoding="utf-8")
        self.assertEqual(guard.latest_snapshot(self.store), snap)
        base = "2099-01-01-000000"
        for suffix in ("", "-2", "-10"):
            folder = self.store / f"{base}{suffix}"
            folder.mkdir()
            (folder / "manifest.json").write_text("{}", encoding="utf-8")
        self.assertEqual(guard.latest_snapshot(self.store).name, f"{base}-10")

    def test_unique_dir_collision_symlink(self):
        victim = Path(self.tmp.name) / "victim-dir"
        victim.mkdir()
        (self.store / "2099-01-01-000000").symlink_to(victim, target_is_directory=True)
        dest = guard.unique_dir(self.store, "2099-01-01-000000")
        self.assertEqual(dest.name, "2099-01-01-000000-2")
        self.assertEqual(list(victim.iterdir()), [])
        self.assertEqual(self.mode(dest), 0o700)

    def test_injection_registry_refusee(self):
        code, _, _ = self.run_guard(
            "snapshot", "--who", "owner\n2099-01-01 snapshot", "--reason", "test")
        self.assertEqual(code, guard.EXIT_ERROR)
        code, _, _ = self.run_guard("snapshot", "--reason", "a\rb")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertFalse((self.store / "registry.log").exists())

    def test_fichier_enorme_refuse_sans_snapshot_partiel(self):
        big = self.root / "big.md"
        with open(big, "wb") as fh:
            fh.truncate(guard.MAX_FILE_BYTES + 1)
        code, _, _ = self.run_guard("snapshot", "--files", "big.md")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertEqual([p for p in self.store.iterdir() if p.is_dir()], [])

    def test_diff_binaire_et_enorme_sans_chargement(self):
        (self.root / "bin.md").write_bytes(b"\xff\x00avant\n")
        code, _, _ = self.run_guard("snapshot", "--files", "bin.md")
        self.assertEqual(code, guard.EXIT_OK)
        (self.root / "bin.md").write_bytes(b"\xfe\x00apres\n")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("binaire", out)
        big = self.root / "big.md"
        big.write_bytes(b"a" * (guard.MAX_DIFF_BYTES + 1))
        code, _, _ = self.run_guard("snapshot", "--files", "big.md")
        self.assertEqual(code, guard.EXIT_OK)
        with open(big, "r+b") as fh:
            fh.seek(-1, os.SEEK_END)
            fh.write(b"b")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("trop volumineux", out)

    def test_diff_symlink_ne_fuit_pas_le_contenu(self):
        self.snapshot()
        outside = Path(self.tmp.name) / "dehors.txt"
        outside.write_text("contenu hors racine\n", encoding="utf-8")
        (self.root / "AGENTS.md").unlink()
        (self.root / "AGENTS.md").symlink_to(outside)
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertNotIn("contenu hors racine", out)

    def test_fifo_sans_blocage(self):
        self.snapshot()
        (self.root / "AGENTS.md").unlink()
        os.mkfifo(self.root / "AGENTS.md")
        code, out, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("type inattendu", out)
        code, _, _ = self.run_guard("snapshot")
        self.assertEqual(code, guard.EXIT_ERROR)
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR)

    def test_restore_cible_dossier_refuse_sans_partiel(self):
        self.snapshot()
        (self.root / "SOUL.md").write_text("modifié\n", encoding="utf-8")
        (self.root / "AGENTS.md").unlink()
        (self.root / "AGENTS.md").mkdir()
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertEqual(list((self.root / "AGENTS.md").iterdir()), [])
        self.assertEqual((self.root / "SOUL.md").read_text(encoding="utf-8"), "modifié\n")

    def test_fichier_protege_dans_le_vault_refuse(self):
        nested_store = self.root / "vault"
        nested_store.mkdir()
        (nested_store / "secret.md").write_text("x\n", encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = guard.main(["--root", str(self.root), "--store", str(nested_store),
                               "snapshot", "--files", "vault/secret.md"])
        self.assertEqual(code, guard.EXIT_ERROR)

    def test_copie_et_empreinte_coherentes(self):
        src = Path(self.tmp.name) / "src.bin"
        dst = Path(self.tmp.name) / "dst.bin"
        src.write_bytes(b"avant")
        src_fd = os.open(src, os.O_RDONLY)
        dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            src.write_bytes(b"apres, plus long")
            digest, total = guard.copy_hash(src_fd, dst_fd)
        finally:
            os.close(src_fd)
            os.close(dst_fd)
        data = dst.read_bytes()
        self.assertEqual(total, len(data))
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())

    def test_snapshots_concurrents(self):
        script = Path(guard.__file__).resolve()
        procs = [subprocess.Popen(
            [sys.executable, str(script), "--root", str(self.root),
             "--store", str(self.store), "snapshot", "--who", "owner",
             "--reason", f"concurrence {i}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for i in range(8)]
        for proc in procs:
            _, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, err)
        snaps = [p for p in self.store.iterdir()
                 if p.is_dir() and guard.SNAPSHOT_RE.match(p.name)]
        self.assertEqual(len(snaps), 8)
        for snap in snaps:
            guard.load_manifest(snap)
            snap_fd = os.open(snap, os.O_RDONLY)
            try:
                guard.validate_saved(snap_fd, guard.load_manifest(snap))
            finally:
                os.close(snap_fd)
        code, _, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_OK)

    def test_vault_ancetre_ou_egal_racine_refuse_sans_chmod(self):
        os.chmod(self.root, 0o755)
        for store in (self.root, Path(self.tmp.name)):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = guard.main(["--root", str(self.root), "--store", str(store),
                                   "snapshot"])
            self.assertEqual(code, guard.EXIT_ERROR, store)
        self.assertEqual(self.mode(self.root), 0o755)

    def test_chemins_vides_et_noms_invalides_refuses(self):
        for argv in (["--root", "", "--store", str(self.store), "snapshot"],
                     ["--root", str(self.root), "--store", "", "snapshot"],
                     ["--root", str(self.root), "--store", str(self.store),
                      "verify", "--snapshot", ""]):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(guard.main(argv), guard.EXIT_ERROR, argv)
        with self.assertRaises(guard.GuardError):
            guard.validate_rel_name("mauvais\ud800nom.md")
        with self.assertRaises(guard.GuardError):
            guard.validate_rel_name("/".join(["a"] * 33 + ["f.md"]))
        snap = self.snapshot()
        raw = (snap / "manifest.json").read_text(encoding="utf-8")
        manifest = json.loads(raw)
        manifest["files"] = {"mauvais\ud800nom.md": {"sha256": "0" * 64, "bytes": 0}}
        (snap / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        code, _, err = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
