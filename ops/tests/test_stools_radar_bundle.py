import ast
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "stools_radar_bundle.py"
spec = importlib.util.spec_from_file_location("radar_cli", SCRIPT)
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class OperatorTests(unittest.TestCase):
    def test_key_is_local_private_and_reused(self):
        with tempfile.TemporaryDirectory() as work:
            key = Path(work) / "aliases.key"
            first = cli._key(key)
            self.assertEqual(len(first), 32)
            self.assertEqual(cli._key(key), first)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            key.chmod(0o644)
            with self.assertRaises(cli.OperatorError):
                cli._key(key)

    def test_failed_output_is_never_published_or_overwritten(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "out.zip"
            with self.assertRaises(OSError), cli._new_file(path) as output:
                output.write(b"partial")
                raise OSError("synthetic interruption")
            self.assertEqual(os.listdir(work), [])
            path.write_bytes(b"original")
            with self.assertRaises(cli.OperatorError), cli._new_file(path):
                self.fail("original file accepted for overwrite")
            self.assertEqual(path.read_bytes(), b"original")

    def test_pack_runs_without_checkout_or_dependencies(self):
        # The host interpreter may be 3.7, all helper code runs in the API image.
        ast.parse(SCRIPT.read_text(), feature_version=7)
        with tempfile.TemporaryDirectory() as work:
            tool = Path(work) / "stools-radar.pyz"
            subprocess.run([sys.executable, str(SCRIPT), "pack", str(tool)], check=True, capture_output=True)
            with zipfile.ZipFile(tool) as archive:
                self.assertIn("helpers/worker.py", archive.namelist())
                self.assertTrue(all(n == "__main__.py" or n.startswith("helpers/") and n.endswith(".py")
                                    for n in archive.namelist()))
            result = subprocess.run([sys.executable, "-I", str(tool), "export", "--help"], cwd=work,
                                    text=True, check=True, capture_output=True)
            self.assertIn("--key-file", result.stdout)
