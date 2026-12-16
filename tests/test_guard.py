#!/usr/bin/env python3
"""Tests unittest de guard.py. Lancer : python3 -m unittest discover -s tests -v"""
import io
import json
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


if __name__ == "__main__":
    unittest.main()
