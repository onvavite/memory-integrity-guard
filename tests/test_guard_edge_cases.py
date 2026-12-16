#!/usr/bin/env python3
"""Cas limites de guard.py : vide, binaire, unicode, noms, vault casse.

Donnees entierement fictives. Lancer :
python3 -m unittest discover -s tests -v
"""
import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import guard  # noqa: E402


class EdgeCasesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.root = base / "home"
        self.store = base / "store"
        self.root.mkdir()
        for name in guard.DEFAULT_FILES:
            (self.root / name).write_text(f"contenu fictif de {name}\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_guard(self, *argv, store=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = guard.main([
                "--root", str(self.root),
                "--store", str(store or self.store),
                *argv,
            ])
        return code, out.getvalue(), err.getvalue()

    def snapshot(self, *files):
        argv = ["snapshot", "--who", "owner", "--reason", "test fictif"]
        if files:
            argv += ["--files", *files]
        code, out, err = self.run_guard(*argv)
        self.assertEqual(code, guard.EXIT_OK, out + err)
        return guard.latest_snapshot(self.store)

    def snapshot_dirs(self):
        if not self.store.is_dir():
            return []
        return [p for p in self.store.iterdir()
                if p.is_dir() and guard.SNAPSHOT_RE.match(p.name)]

    def pre_restore_dirs(self):
        if not self.store.is_dir():
            return []
        return list(self.store.glob("pre-restore-*"))

    # ---------------------------------------------------------- vide/binaire

    def test_fichier_vide_cycle_complet(self):
        (self.root / "vide.md").write_bytes(b"")
        snap = self.snapshot("vide.md")
        manifest = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["files"]["vide.md"]["bytes"], 0)
        self.assertEqual(manifest["files"]["vide.md"]["sha256"],
                         hashlib.sha256(b"").hexdigest())
        code, _, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_OK)
        (self.root / "vide.md").write_text("plus vide\n", encoding="utf-8")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("+plus vide", out)
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_OK)
        self.assertEqual((self.root / "vide.md").read_bytes(), b"")

    def test_diff_fichier_vide_manquant_signale(self):
        (self.root / "vide.md").write_bytes(b"")
        self.snapshot("vide.md")
        (self.root / "vide.md").unlink()
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("vide.md", out)

    def test_binaire_cycle_complet_et_diff_sans_octets_bruts(self):
        payload = bytes(range(256)) * 4
        (self.root / "bin.dat").write_bytes(payload)
        self.snapshot("bin.dat")
        code, _, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_OK)
        (self.root / "bin.dat").write_bytes(b"\x00\x1b[31mrouge\xff\n" * 3)
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("binaire", out)
        self.assertNotIn("\x00", out)
        self.assertNotIn("\x1b", out)
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_OK)
        self.assertEqual((self.root / "bin.dat").read_bytes(), payload)

    def test_diff_binaire_utf8_valide_avec_controles(self):
        (self.root / "bin.dat").write_bytes(b"avant\x00\x1b[31m\n")
        self.snapshot("bin.dat")
        (self.root / "bin.dat").write_bytes(b"apres\x00\x1b[32m\n")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertNotIn("\x00", out)
        self.assertNotIn("\x1b", out)

    def test_diff_sans_saut_de_ligne_final(self):
        (self.root / "note.md").write_text("ancien", encoding="utf-8")
        self.snapshot("note.md")
        (self.root / "note.md").write_text("nouveau", encoding="utf-8")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("-ancien\n", out)
        self.assertIn("+nouveau\n", out)

    # ------------------------------------------------------------ unicode/noms

    def test_unicode_et_espaces_dans_les_noms(self):
        sub = self.root / "dossier été"
        sub.mkdir()
        name = "dossier été/règles finales ✦.md"
        (self.root / name).write_text("café ☕ règle fictive\n", encoding="utf-8")
        code, out, err = self.run_guard(
            "snapshot", "--who", "propriétaire fictif",
            "--reason", "avant mise à jour ☕", "--files", name)
        self.assertEqual(code, guard.EXIT_OK, out + err)
        code, out, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_OK, out)
        (self.root / name).write_text("café modifié\n", encoding="utf-8")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("café modifié", out)
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_OK)
        self.assertEqual((self.root / name).read_text(encoding="utf-8"),
                         "café ☕ règle fictive\n")

    def test_noms_refuses_sans_rien_creer(self):
        outside = self.root.parent / "outside.txt"
        outside.write_text("fictif\n", encoding="utf-8")
        bad_lists = [
            ["../outside.txt"],
            [str(self.root / "AGENTS.md")],
            ["manifest.json"],
            ["./AGENTS.md"],
            ["AGENTS.md", "AGENTS.md"],
            [],
        ]
        for files in bad_lists:
            with self.subTest(files=files):
                code, _, err = self.run_guard("snapshot", "--files", *files)
                self.assertEqual(code, guard.EXIT_ERROR, err)
                self.assertEqual(self.snapshot_dirs(), [])
        self.assertEqual(outside.read_text(encoding="utf-8"), "fictif\n")

    # --------------------------------------------------------------- manquant

    def test_snapshot_fichier_manquant_ne_cree_aucune_sauvegarde(self):
        (self.root / "SOUL.md").unlink()
        code, _, err = self.run_guard("snapshot")
        self.assertEqual(code, guard.EXIT_ERROR)
        self.assertIn("SOUL.md", err)
        self.assertEqual(self.snapshot_dirs(), [])
        self.assertIsNone(guard.latest_snapshot(self.store))

    def test_sans_snapshot_toutes_commandes_code_2(self):
        for argv in [("verify",), ("diff",), ("restore",), ("watch-once",)]:
            with self.subTest(argv=argv):
                code, out, err = self.run_guard(*argv)
                self.assertEqual(code, guard.EXIT_ERROR, out + err)
                self.assertNotIn("Traceback", out + err)

    def test_restore_recree_fichier_manquant(self):
        self.snapshot()
        (self.root / "MEMORY.md").unlink()
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("MEMORY.md", out)
        code, _, _ = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_OK)
        self.assertEqual((self.root / "MEMORY.md").read_text(encoding="utf-8"),
                         "contenu fictif de MEMORY.md\n")

    # ------------------------------------------------------------ vault casse

    def test_vault_corrompu_ou_incomplet_code_2_partout(self):
        for damage in ("contenu", "absent"):
            with self.subTest(damage=damage):
                snap = self.snapshot()
                if damage == "contenu":
                    (snap / "AGENTS.md").write_text("trafiqué\n", encoding="utf-8")
                else:
                    (snap / "AGENTS.md").unlink()
                before = (self.root / "AGENTS.md").read_text(encoding="utf-8")
                pre_before = len(self.pre_restore_dirs())
                for argv in [("verify",), ("diff",), ("restore",), ("watch-once",)]:
                    code, out, err = self.run_guard(*argv)
                    self.assertEqual(code, guard.EXIT_ERROR, (argv, out, err))
                    self.assertNotIn("Traceback", out + err)
                self.assertEqual((self.root / "AGENTS.md").read_text(encoding="utf-8"), before)
                self.assertEqual(len(self.pre_restore_dirs()), pre_before)
                # Repartir propre pour le cas suivant.
                self.store.rename(self.store.with_name(f"store-{damage}"))
                self.store = self.store.with_name(f"store-{damage}-bis")

    def test_manifest_json_invalide_et_formes_invalides(self):
        snap = self.snapshot()
        original = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
        payloads = ["{pas du json", "[]", '"texte"', "{}", '{"a":1,"a":2}']
        variants = []
        for mutate in (
            lambda m: m.update(files=[]),
            lambda m: m.update(files={}),
            lambda m: m["files"].update({"AGENTS.md": "x"}),
            lambda m: m["files"]["AGENTS.md"].update(sha256=123),
            lambda m: m["files"]["AGENTS.md"].update(sha256="A" * 64),
            lambda m: m["files"]["AGENTS.md"].update(bytes=-1),
            lambda m: m.update(version=99),
            lambda m: m.update(provenance={}),
            lambda m: m.update(extra="x"),
            lambda m: m["files"].update(
                {"../victime.txt": {"sha256": "0" * 64, "bytes": 1}}),
        ):
            manifest = copy.deepcopy(original)
            mutate(manifest)
            variants.append(json.dumps(manifest))
        before = (self.root / "AGENTS.md").read_text(encoding="utf-8")
        for payload in payloads + variants:
            with self.subTest(payload=payload[:60]):
                (snap / "manifest.json").write_text(payload, encoding="utf-8")
                pre_before = len(self.pre_restore_dirs())
                for argv in [("verify",), ("diff",), ("restore",), ("watch-once",)]:
                    code, out, err = self.run_guard(*argv)
                    self.assertEqual(code, guard.EXIT_ERROR, (argv, out, err))
                    self.assertNotIn("Traceback", out + err)
                self.assertEqual((self.root / "AGENTS.md").read_text(encoding="utf-8"), before)
                self.assertEqual(len(self.pre_restore_dirs()), pre_before)

    def test_store_est_un_fichier(self):
        store_file = self.root.parent / "store-file"
        store_file.write_text("pas un dossier\n", encoding="utf-8")
        code, out, err = self.run_guard("snapshot", store=store_file)
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertNotIn("Traceback", out + err)

    def test_registry_remplace_par_un_dossier(self):
        self.snapshot()
        registry = self.store / "registry.log"
        registry.unlink()
        registry.mkdir()
        (self.root / "AGENTS.md").write_text("dérive fictive\n", encoding="utf-8")
        code, out, err = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        code, out, err = self.run_guard("watch-once")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertIn("ALERTE", out)
        code, out, err = self.run_guard("snapshot")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertNotIn("Traceback", out + err)

    # ------------------------------------------------------- meme seconde/gros

    def test_snapshots_repetes_meme_seconde_puis_seconde_suivante(self):
        with mock.patch.object(guard, "stamp", return_value="2026-01-01-000000"):
            for i in range(12):
                (self.root / "AGENTS.md").write_text(f"version {i}\n", encoding="utf-8")
                code, out, err = self.run_guard("snapshot", "--files", "AGENTS.md")
                self.assertEqual(code, guard.EXIT_OK, out + err)
            latest = guard.latest_snapshot(self.store)
            self.assertEqual(latest.name, "2026-01-01-000000-12")
            code, out, _ = self.run_guard("verify")
            self.assertEqual(code, guard.EXIT_OK, out)
        with mock.patch.object(guard, "stamp", return_value="2026-01-01-000001"):
            (self.root / "AGENTS.md").write_text("version suivante\n", encoding="utf-8")
            code, out, err = self.run_guard("snapshot", "--files", "AGENTS.md")
            self.assertEqual(code, guard.EXIT_OK, out + err)
            self.assertEqual(guard.latest_snapshot(self.store).name,
                             "2026-01-01-000001")
            code, out, _ = self.run_guard("verify")
            self.assertEqual(code, guard.EXIT_OK, out)

    def test_diff_gros_fichier_borne(self):
        lines = 30000
        (self.root / "big.md").write_text(
            "".join(f"ligne {i}\n" for i in range(lines)), encoding="utf-8")
        self.snapshot("big.md")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_OK, out)
        (self.root / "big.md").write_text(
            "".join(f"autre {i}\n" for i in range(lines)), encoding="utf-8")
        code, out, _ = self.run_guard("diff")
        self.assertEqual(code, guard.EXIT_DRIFT)
        cap = getattr(guard, "MAX_DIFF_LINES", 2000)
        self.assertLessEqual(len(out.splitlines()), cap + 5)
        self.assertIn("tronqu", out)

    # ------------------------------------------------------------ liens/cibles

    def test_symlink_source_refuse_et_derive_sans_suivi(self):
        victim = self.root.parent / "victime.txt"
        victim.write_text("original fictif\n", encoding="utf-8")
        link = self.root / "lien.md"
        try:
            link.symlink_to(victim)
        except OSError:
            self.skipTest("symlinks non supportes")
        code, out, err = self.run_guard("snapshot", "--files", "lien.md")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertEqual(self.snapshot_dirs(), [])

        self.snapshot()
        (self.root / "AGENTS.md").unlink()
        (self.root / "AGENTS.md").symlink_to(victim)
        code, out, _ = self.run_guard("verify")
        self.assertEqual(code, guard.EXIT_DRIFT)
        self.assertIn("lien symbolique", out)
        code, out, err = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertEqual(victim.read_text(encoding="utf-8"), "original fictif\n")

    def test_restore_cible_dossier_refusee_sans_pollution(self):
        self.snapshot()
        (self.root / "AGENTS.md").unlink()
        (self.root / "AGENTS.md").mkdir()
        code, out, err = self.run_guard("restore")
        self.assertEqual(code, guard.EXIT_ERROR, out + err)
        self.assertEqual(list((self.root / "AGENTS.md").iterdir()), [])
        self.assertEqual(self.pre_restore_dirs(), [])


if __name__ == "__main__":
    unittest.main()
