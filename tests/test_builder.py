from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from readroid import builder


class RebuildApkTests(unittest.TestCase):
    """rebuild_apk deve tentar --use-aapt2 e cair para o comando
    padrão só quando o apktool local não conhece a flag (issue #2)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.decoded = base / "app_apktool"
        self.decoded.mkdir()
        self.output = base / "builds" / "app.apk"

    def _fake_run(self, results):
        calls = []

        def fake(cmd, timeout=None):
            calls.append(list(cmd))
            result = results[len(calls) - 1]
            if result["returncode"] == 0:
                Path(cmd[-1]).parent.mkdir(parents=True, exist_ok=True)
                Path(cmd[-1]).write_bytes(b"PK\x03\x04")
            return result

        return fake, calls

    def test_usa_aapt2_quando_suportado(self):
        fake, calls = self._fake_run(
            [{"returncode": 0, "stdout": "ok", "stderr": ""}])
        with patch.object(builder.shutil, "which", return_value="/usr/bin/apktool"), \
                patch.object(builder, "_run", side_effect=fake):
            result = builder.rebuild_apk(self.decoded, self.output)
        self.assertTrue(result["ok"])
        self.assertEqual(len(calls), 1)
        self.assertIn("--use-aapt2", calls[0])

    def test_fallback_sem_flag_quando_desconhecida(self):
        fake, calls = self._fake_run([
            {"returncode": 1, "stdout": "",
             "stderr": "Unknown option: --use-aapt2"},
            {"returncode": 0, "stdout": "ok", "stderr": ""},
        ])
        with patch.object(builder.shutil, "which", return_value="/usr/bin/apktool"), \
                patch.object(builder, "_run", side_effect=fake):
            result = builder.rebuild_apk(self.decoded, self.output)
        self.assertTrue(result["ok"])
        self.assertEqual(len(calls), 2)
        self.assertIn("--use-aapt2", calls[0])
        self.assertNotIn("--use-aapt2", calls[1])

    def test_erro_real_nao_repete_sem_flag(self):
        fake, calls = self._fake_run([
            {"returncode": 1, "stdout": "",
             "stderr": "brut.androlib.AndrolibException: falha qualquer"},
        ])
        with patch.object(builder.shutil, "which", return_value="/usr/bin/apktool"), \
                patch.object(builder, "_run", side_effect=fake):
            result = builder.rebuild_apk(self.decoded, self.output)
        self.assertFalse(result["ok"])
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
