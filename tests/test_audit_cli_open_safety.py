import os
import tempfile
import unittest
from pathlib import Path

from netblock_validator import cli


class AuditCliOpenSafetyTests(unittest.TestCase):
    def test_read_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "real.txt"
            target.write_text("example.org\n", encoding="utf-8")
            link = Path(td) / "link.txt"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "symlink"):
                list(cli._read(str(link), "candidate"))

    def test_read_rejects_fifo(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td) / "pipe.txt"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError, "regular"):
                list(cli._read(str(fifo), "candidate"))

    def test_read_accepts_regular_file(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "ok.txt"
            target.write_text("ads.example.org\n", encoding="utf-8")
            self.assertEqual(list(cli._read(str(target), "candidate")), ["ads.example.org\n"])


if __name__ == "__main__":
    unittest.main()
