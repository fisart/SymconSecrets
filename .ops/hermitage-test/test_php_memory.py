"""No network, Docker daemon, or installed configuration needed."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import php_memory as memory


class MemoryChange(unittest.TestCase):
    original = b"[PHP]\r\n; memory_limit=32M\r\nmemory_limit=64M ; preserve this\r\nother=yes\r\n"
    desired = original.replace(b"=64M", b"=128M")

    def test_only_active_directive_changes(self):
        self.assertEqual(memory.plan(self.original), self.desired)
        self.assertEqual(memory.plan(self.desired), self.desired)
        for raw in [b"", self.original * 2, self.original.replace(b"64M", b"-1"),
                    self.original.replace(b"[PHP]", b"[HOST=example]")]:
            with self.assertRaises(RuntimeError):
                memory.plan(raw)

    def test_target_guards(self):
        test = dict(Type="bind", Destination="/var/lib/symcon", RW=True,
                    Source="/srv/symcon-migration/live-test-fixture/root/Data")
        prod = dict(test, Source="/srv/symcon-migration/production/root/Data")
        with patch("php_memory.socket.gethostname", return_value="wrong-host"):
            with self.assertRaises(RuntimeError):
                memory.locate()
        with patch("php_memory.socket.gethostname", return_value="symcon-hermitage"), \
                patch("php_memory.mounts") as mounts, \
                patch.object(memory.Path, "resolve", lambda p, strict: p):
            mounts.side_effect = [[prod], [test], [test], [test, dict(test, Destination="/var/lib/symcon/php.ini")]]
            for _ in range(3):
                with self.assertRaises(RuntimeError):
                    memory.locate()
            if os.name == "posix":
                mounts.side_effect = [[test], [prod]]
                self.assertEqual(memory.locate(), Path(test["Source"]) / "php.ini")

    @unittest.skipUnless(os.name == "posix", "Linux guest file ownership and fsync")
    def test_private_fixture_apply_and_readback(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "php.ini"
            path.write_bytes(self.original)
            path.chmod(0o640)
            before = path.stat()
            digest = hashlib.sha256(self.original).hexdigest()
            self.assertIn(digest, memory.update(path))
            with self.assertRaises(RuntimeError):
                memory.update(path, "stale")
            self.assertEqual(path.read_bytes(), self.original)
            self.assertEqual(len(list(path.parent.iterdir())), 1)
            memory.update(path, digest)
            self.assertEqual(path.read_bytes(), self.desired)
            self.assertEqual(before.st_mode, path.stat().st_mode)
            self.assertEqual(before.st_uid, path.stat().st_uid)
            backup = path.parent / (".php.ini.before-4mib-" + digest)
            self.assertEqual(backup.read_bytes(), self.original)
            self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
            self.assertIn("already", memory.update(path))
            self.assertEqual(subprocess.check_output(
                ["php", "-c", str(path), "-r", "echo ini_get('memory_limit');"],
                env={**os.environ, "PHP_INI_SCAN_DIR": ""}), b"128M")
            with self.assertRaises(RuntimeError):
                memory.update(path, digest)
            path.unlink()
            path.symlink_to(backup)
            with self.assertRaises(RuntimeError):
                memory.update(path, digest)


if __name__ == "__main__":
    unittest.main()
