import pathlib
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


if __name__ == "__main__":
    unittest.main()
