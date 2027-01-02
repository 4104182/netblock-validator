import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import site_data


class SiteDataBoundedReadsTests(unittest.TestCase):
    def test_render_rejects_oversized_asset(self):
        with mock.patch.object(site_data, "MAX_READ_BYTES", 1024, create=True):
            with self.assertRaisesRegex(ValueError, "exceeds"):
                site_data.render()

    def test_read_bounded_bytes_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            real = pathlib.Path(td) / "real.txt"
            real.write_bytes(b"ok")
            link = pathlib.Path(td) / "link.txt"
            link.symlink_to(real)
            with self.assertRaisesRegex(OSError, "symlink"):
                site_data._read_bounded_bytes(link)


    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and hasattr(os, "symlink"), "requires POSIX symlinks")
    def test_read_bounded_bytes_rejects_symlink_at_open_time(self):
        with tempfile.TemporaryDirectory() as td:
            real = pathlib.Path(td) / "real.txt"
            real.write_bytes(b"secret")
            link = pathlib.Path(td) / "link.txt"
            link.symlink_to(real)
            with mock.patch.object(pathlib.Path, "is_symlink", return_value=False):
                with self.assertRaisesRegex(OSError, "symlink"):
                    site_data._read_bounded_bytes(link)

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "requires POSIX FIFO")
    def test_read_bounded_bytes_rejects_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "pipe.txt"
            os.mkfifo(fifo)
            code = (
                "import pathlib, sys; "
                f"sys.path.insert(0, {str(ROOT)!r}); "
                "from scripts import site_data; "
                f"site_data._read_bounded_bytes(pathlib.Path({str(fifo)!r}))"
            )
            result = subprocess.run(
                [sys.executable, "-B", "-c", code],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("regular file", result.stderr.lower())


if __name__ == "__main__":
    unittest.main()
