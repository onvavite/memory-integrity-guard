#!/usr/bin/env python3
"""Durcissement issu de la revue multi-modèles : verrou diff, lecture
unique, budgets, liens durs, plateforme, rollback rapporté, fichiers
supplémentaires, C1, fsync strict, source modifiée pendant copie,
journal distingué de l'action. Données entièrement fictives.

python3 -m unittest discover -s tests -v
"""
import errno
import fcntl
import io
import os
import stat
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import guard  # noqa: E402


class HardeningTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.root = base / "home"
        self.store = base / "store"
        self.root.mkdir()
        for name in guard.DEFAULT_FILES:
            (self.root / name).write_text(f"contenu fictif de {name}\\n",
                                          encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_guard(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = guard.main(["--root", str(self.root),
                               "--store", str(self.store), *argv])
        return code, out.getvalue(), err.getvalue()

    def snapshot(self, *files):
        argv = ["snapshot", "--who", "owner", "--reason", "test fictif"]
        if files:
            argv += ["--files", *files]
        code, out, err = self.run_guard(*argv)
        self.assertEqual(code, guard.EXIT_OK, out + err)
        return guard.latest_snapshot(self.store)

    # 1) diff : verrou, lecture unique, budgets, lignes longues

    def test_diff_sous_verrou_vault(self):
        self.snapshot()
        (self.root / "AGENTS.md").write_text("dérive\\n", encoding="utf-8")
        lock_fd = os.open(self.store / guard.LOCK_NAME, os.O_RDWR)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        result = {}

        def run():
            result["code"] = self.run_guard("diff")[0]

        thread = threading.Thread(target=run, daemon=True)
        try:
            thread.start()
            thread.join(0.4)
            self.assertTrue(thread.is_alive(),
                            "diff doit attendre le verrou du vault")
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        thread.join(5)
        self.assertEqual(result.get("code"), guard.EXIT_DRIFT)

    def test_diff_lecture_unique_meme_buffer(self):
        self.snapshot()
        (self.root / "AGENTS.md").write_text("dérive\\n", encoding="utf-8")
        # Si diff re-hashait en flux séparé, hash_fd serait appelé.
        with mock.patch.object(guard, "hash_fd",
                               side_effect=AssertionError("relecture")):
            code, out, err = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT, out + err)
        self.assertIn("+dérive", out)

    def test_diff_budget_octets_global_et_ligne_longue(self):
        (self.root / "long.md").write_text("a" * 5000 + "\\n", encoding="utf-8")
        self.snapshot("long.md")
        (self.root / "long.md").write_text("b" * 5000 + "\\n", encoding="utf-8")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("ligne tronquée", out)
        for line in out.splitlines():
            self.assertLessEqual(len(line), guard.MAX_DIFF_LINE_CHARS + 40)
        with mock.patch.object(guard, "MAX_DIFF_TOTAL_BYTES", 300):
            code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("tronqué", out)
        self.assertLess(len(out.encode("utf-8")), 1200)

    # 2) liens durs dans le vault, pas de fchmod en lecture

    def test_lien_dur_dans_snapshot_refuse(self):
        snap = self.snapshot()
        outside = self.root.parent / "dehors.txt"
        try:
            os.link(snap / "AGENTS.md", outside)
        except OSError:
            self.skipTest("liens durs non supportés")
        for argv in [("verify",), ("diff",), ("restore",), ("watch-once",)]:
            code, out, err = self.run_guard(*argv)
            self.assertEqual(code, guard.EXIT_ERROR, (argv, out, err))

    def test_lien_dur_manifest_et_registry_refuses(self):
        snap = self.snapshot()
        try:
            os.link(snap / "manifest.json", self.root.parent / "m.txt")
        except OSError:
            self.skipTest("liens durs non supportés")
        code, _, err = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_ERROR, err)
        (self.root.parent / "m.txt").unlink()
        os.link(self.store / "registry.log", self.root.parent / "r.txt")
        code, _, err = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_ERROR, err)

    def test_pas_de_fchmod_sur_fichier_lu(self):
        snap = self.snapshot()
        target = snap / "AGENTS.md"
        os.chmod(target, 0o644)
        code, out, err = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_OK, out + err)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)

    # 3) plateforme sans fcntl / O_NOFOLLOW : refus explicite

    def test_refus_sans_fcntl_ou_sans_o_nofollow(self):
        with mock.patch.object(guard, "fcntl", None):
            code, _, err = self.run_guard("snapshot")
            self.assertEqual(code, guard.EXIT_ERROR)
            self.assertIn("flock", err)
            code, out, _ = self.run_guard("watch-once")
            self.assertEqual(code, guard.EXIT_ERROR)
            self.assertIn("ALERTE", out)
        with mock.patch.object(guard, "O_NOFOLLOW", 0):
            code, _, err = self.run_guard("snapshot")
            self.assertEqual(code, guard.EXIT_ERROR)
            self.assertIn("O_NOFOLLOW", err)

    # 4) pre-restore.json réservé

    def test_pre_restore_json_reserve(self):
        (self.root / "pre-restore.json").write_text("{}\\n", encoding="utf-8")
        code, _, err = self.run_guard("snapshot", "--files", "pre-restore.json")
        self.assertEqual(code, guard.EXIT_ERROR, err)
        self.assertIsNone(guard.latest_snapshot(self.store))
        # Le restore normal crée toujours son pre-restore.json interne.
        self.snapshot()
        code, _, err = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_OK, err)
        infos = list(self.store.glob("pre-restore-*/pre-restore.json"))
        self.assertEqual(len(infos), 1)

    # 5) rollback rapporté, temporaires et dossiers vides nettoyés

    def test_rollback_rapporte_et_nettoie(self):
        sub = self.root / "sub"
        sub.mkdir()
        (sub / "a.md").write_text("a fictif\\n", encoding="utf-8")
        (self.root / "b.md").write_text("b fictif\\n", encoding="utf-8")
        self.snapshot("sub/a.md", "b.md")
        (sub / "a.md").unlink()
        sub.rmdir()
        (self.root / "b.md").write_text("b dérive\\n", encoding="utf-8")
        real_rename = os.rename
        calls = []

        def flaky_rename(src, dst, **kw):
            calls.append(dst)
            if dst == "b.md":
                raise OSError(errno.EIO, "panne fictive")
            return real_rename(src, dst, **kw)

        with mock.patch.object(guard.os, "rename", flaky_rename):
            code, out, err = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertIn("retour arrière terminé sans échec", err)
        self.assertFalse(sub.exists(), "dossier créé resté vide non nettoyé")
        self.assertEqual((self.root / "b.md").read_text(encoding="utf-8"),
                         "b dérive\\n")
        leftovers = [p.name for p in self.root.iterdir()
                     if p.name.startswith(".guard-")]
        self.assertEqual(leftovers, [])

    def test_echec_rollback_rapporte_explicitement(self):
        sub = self.root / "sub"
        sub.mkdir()
        (sub / "a.md").write_text("a fictif\\n", encoding="utf-8")
        (self.root / "b.md").write_text("b fictif\\n", encoding="utf-8")
        self.snapshot("sub/a.md", "b.md")
        (sub / "a.md").unlink()
        sub.rmdir()
        real_rename, real_unlink = os.rename, os.unlink

        def flaky_rename(src, dst, **kw):
            if dst == "b.md":
                raise OSError(errno.EIO, "panne fictive")
            return real_rename(src, dst, **kw)

        def flaky_unlink(name, **kw):
            if name == "a.md":
                raise OSError(errno.EPERM, "refus fictif")
            return real_unlink(name, **kw)

        with mock.patch.object(guard.os, "rename", flaky_rename), \
                mock.patch.object(guard.os, "unlink", flaky_unlink):
            code, out, err = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertIn("ÉCHECS du retour arrière", err)
        self.assertIn("sub/a.md", err)
        self.assertIn("pre-restore", err)

    def test_echec_staging_nettoie_dossiers_crees_vides(self):
        sub = self.root / "profond" / "sub"
        sub.mkdir(parents=True)
        (sub / "a.md").write_text("a fictif\\n", encoding="utf-8")
        self.snapshot("profond/sub/a.md")
        (sub / "a.md").unlink()
        sub.rmdir()
        (self.root / "profond").rmdir()
        with mock.patch.object(guard, "copy_hash",
                               side_effect=OSError(errno.EIO, "panne fictive")):
            code, out, err = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertFalse((self.root / "profond").exists())

    # 6) fichiers supplémentaires dans la sauvegarde refusés

    def test_fichier_supplementaire_dans_snapshot_refuse(self):
        snap = self.snapshot()
        (snap / "plante.txt").write_text("planté\\n", encoding="utf-8")
        for argv in [("verify",), ("diff",), ("restore",), ("watch-once",)]:
            code, out, err = self.run_guard(*argv)
            self.assertEqual(code, guard.EXIT_ERROR, (argv, out, err))
        (snap / "plante.txt").unlink()
        (snap / "dossier-planté").mkdir()
        code, _, err = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_ERROR, err)
        self.assertIn("supplémentaire", err)

    # 7) caractères C1 filtrés

    def test_c1_filtres_partout(self):
        csi = chr(0x9B)
        (self.root / "note.md").write_text(f"avant{csi}31m\\n", encoding="utf-8")
        self.snapshot("note.md")
        (self.root / "note.md").write_text(f"après{csi}32m\\n", encoding="utf-8")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertNotIn(csi, out)
        self.assertIn("contrôle", out)
        code, _, err = self.run_guard(
            "snapshot", "--who", f"owner{csi}", "--files", "AGENTS.md")
        self.assertEqual(code, guard.EXIT_ERROR, err)
        with self.assertRaises(guard.GuardError):
            guard.validate_rel_name(f"a{chr(0x85)}b.md")
        self.assertNotIn(csi, guard.sanitize_log(f"x{csi}y"))

    # 8) fsync dossiers imbriqués, erreurs propagées en strict

    def test_fsync_strict_propage_les_vraies_erreurs(self):
        fd = os.open(self.root, os.O_RDONLY)
        try:
            with mock.patch.object(guard.os, "fsync",
                                   side_effect=OSError(errno.EIO, "panne")):
                with self.assertRaises(guard.GuardError):
                    guard._fsync_dir(fd, strict=True)
                guard._fsync_dir(fd)  # non strict : toléré
            with mock.patch.object(guard.os, "fsync",
                                   side_effect=OSError(errno.EINVAL, "non supporté")):
                guard._fsync_dir(fd, strict=True)  # FS sans fsync dossier
        finally:
            os.close(fd)

    def test_restore_imbrique_fsync_strict(self):
        sub = self.root / "a" / "b"
        sub.mkdir(parents=True)
        (sub / "note.md").write_text("imbriqué\\n", encoding="utf-8")
        self.snapshot("a/b/note.md")
        (sub / "note.md").unlink()
        sub.rmdir()
        (self.root / "a").rmdir()
        real = guard._fsync_dir
        strict_calls = []

        def counting(fd, strict=False):
            if strict:
                strict_calls.append(fd)
            return real(fd, strict=strict)

        with mock.patch.object(guard, "_fsync_dir", counting):
            code, out, err = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_OK, out + err)
        self.assertGreaterEqual(len(strict_calls), 3)
        self.assertEqual((sub / "note.md").read_text(encoding="utf-8"),
                         "imbriqué\\n")

    # 9) source modifiée pendant la copie du snapshot

    def test_source_modifiee_pendant_copie_refusee(self):
        real_copy = guard.copy_hash
        touched = []

        def tampering_copy(src_fd, dst_fd, limit=guard.MAX_FILE_BYTES):
            result = real_copy(src_fd, dst_fd, limit)
            if not touched:
                touched.append(True)
                with open(self.root / "AGENTS.md", "a", encoding="utf-8") as fh:
                    fh.write("modification concurrente\\n")
            return result

        with mock.patch.object(guard, "copy_hash", tampering_copy):
            code, out, err = self.run_guard("snapshot")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertIn("modifiée pendant la copie", err)
        self.assertIsNone(guard.latest_snapshot(self.store))

    # 10) échec journal après succès distingué du code action

    def test_echec_journal_ne_change_pas_le_code_action(self):
        boom = OSError(errno.ENOSPC, "disque plein fictif")
        with mock.patch.object(guard, "registry_at", side_effect=boom):
            code, out, err = self.run_guard(
                "snapshot", "--who", "owner", "--reason", "test")
            self.assertEqual(code, guard.EXIT_OK, out + err)
            self.assertIn("AVERTISSEMENT journal", err)
            self.assertIsNotNone(guard.latest_snapshot(self.store))
            (self.root / "AGENTS.md").write_text("dérive\\n", encoding="utf-8")
            code, out, err = self.run_guard("verify")
            self.assertEqual(code, guard.EXIT_DRIFT, out + err)
            self.assertIn("AVERTISSEMENT journal", err)
            code, out, err = self.run_guard("watch-once")
            self.assertEqual(code, guard.EXIT_DRIFT, out + err)
            code, out, err = self.run_guard("restore")
            self.assertEqual(code, guard.EXIT_OK, out + err)
            self.assertIn("AVERTISSEMENT journal", err)
        code, _, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_OK)


if __name__ == "__main__":
    unittest.main()
