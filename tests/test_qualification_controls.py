"""Fast synthetic controls; never launch a service."""
import hashlib
from pathlib import Path
import tempfile
import unittest

from qualify_disposable import verify_source, readonly_mounts, no_stage_mounts


class QualificationControls(unittest.TestCase):
    def test_source_identity_and_untracked(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            paths = ("README.md", "LICENSE", "pyproject.toml",
                     "requirements-g1-linux-cp312-x86_64.txt",
                     "src/core.py", "tests/test_core.py")
            rows = []
            for name in paths:
                p = repo/name
                p.parent.mkdir(parents=True, exist_ok=True)
                raw = name.encode()
                p.write_bytes(raw)
                digest = hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
                rows.append(f"100644 blob {digest}\t{name}".encode())
            tree = b"\0".join(rows)+b"\0"
            verify_source(repo, tree)
            extra = repo/"src"/"unexpected.py"
            extra.write_text("unexpected")
            with self.assertRaises(RuntimeError):
                verify_source(repo, tree)
            extra.unlink()
            (repo/"src"/"core.py").write_text("changed")
            with self.assertRaises(RuntimeError):
                verify_source(repo, tree)

    def test_actual_mount_readonly(self):
        row = "1 0 0:1 / /run/ag1/fixture ro - tmpfs tmpfs rw\n"
        readonly_mounts(row, (Path("/run/ag1/fixture"),))
        with self.assertRaises(RuntimeError):
            readonly_mounts(row.replace("fixture ro", "fixture rw"), (Path("/run/ag1/fixture"),))
        with self.assertRaises(RuntimeError):
            readonly_mounts("", (Path("/run/ag1/fixture"),))
        with self.assertRaises(RuntimeError):
            readonly_mounts(row+row, (Path("/run/ag1/fixture"),))

    def test_cleanup_nested_mount_refused(self):
        row = "1 0 0:1 / /run/ag1/fixture ro - tmpfs tmpfs rw\n"
        with self.assertRaises(RuntimeError):
            no_stage_mounts(row, Path("/run/ag1"))
        no_stage_mounts(row, Path("/run/other"))
