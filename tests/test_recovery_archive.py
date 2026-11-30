"""Permanent independent synthetic restore diagnostics."""
import io
import tarfile
import tempfile
from pathlib import Path
import unittest
from recovery_archive import local_capture,verify_archive,restore_data,sha,capture_subset,qualified_capture_subset


def fixture():
    files={"synthetic-data/docs/sample.md":b"old\n",
           "synthetic-data/journal/generation.json":b'{"schema":"synthetic"}',
           "synthetic-data/journal/pending.json":b"damaged but backed up"}
    expected={n:("dir",0o750,45000,45001,0,None) for n in (
        "synthetic-data","synthetic-data/docs","synthetic-data/journal",
        "synthetic-data/journal/receipts")}
    expected.update({n:("file",0o640,45000,45001,len(b),sha(b)) for n,b in files.items()})
    return expected,files


def build(expected,files, *, missing=None, extra=None, duplicate=None, wrong_mode=None):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w:gz") as t:
        for n,(kind,mode,uid,gid,size,digest) in expected.items():
            if n==missing:continue
            m=tarfile.TarInfo(n);m.mode=0o777 if n==wrong_mode else mode;m.uid=uid;m.gid=gid;m.size=size
            m.type=tarfile.DIRTYPE if kind=="dir" else tarfile.REGTYPE
            t.addfile(m,io.BytesIO(files[n]) if kind=="file" else None)
            if n==duplicate:t.addfile(m,io.BytesIO(files[n]) if kind=="file" else None)
        if extra:
            m=tarfile.TarInfo(extra);m.type=tarfile.SYMTYPE;m.linkname="/synthetic/forbidden";t.addfile(m)
    return out.getvalue()


class ArchiveTests(unittest.TestCase):
    def test_independent_restore_preserves_corrupt_pending_bytes(self):
        expected,files=fixture();raw=build(expected,files)
        verified=verify_archive(raw,sha(raw),expected)
        self.assertEqual(verified,files)
        with tempfile.TemporaryDirectory(prefix="g3-restore-") as d:
            path=Path(d)/"restored"
            restore_data(verified,path)
            self.assertEqual((path/"docs/sample.md").read_bytes(),b"old\n")
            self.assertEqual((path/"journal/pending.json").read_bytes(),files["synthetic-data/journal/pending.json"])
            with self.assertRaises(RuntimeError):restore_data(verified,path)

    def test_tampered_missing_duplicate_extra_or_wrong_metadata_refused(self):
        expected,files=fixture();n="synthetic-data/docs/sample.md"
        raw=build(expected,files)
        with self.assertRaises(RuntimeError):verify_archive(raw,"0"*64,expected)
        variants=[build(expected,files,missing=n),build(expected,files,duplicate=n),
                  build(expected,files,extra="synthetic-data/../escape"),
                  build(expected,files,wrong_mode=n),build(expected,{**files,n:b"bad\n"})]
        for raw in variants:
            with self.assertRaises(RuntimeError):verify_archive(raw,sha(raw),expected)

    def test_restore_never_creates_unknown_path(self):
        _,files=fixture()
        with tempfile.TemporaryDirectory(prefix="g3-restore-") as d:
            path=Path(d)/"restored"
            with self.assertRaises(RuntimeError):
                restore_data({**files,"synthetic-data/docs/../../escape":b"bad"},path)
            self.assertFalse(path.exists())

    def test_external_capture_loader_only_selected_nodes_and_hash(self):
        # Synthetic control; does not qualify the actual external Backup source.
        source=b"""LIMIT=1
BAD=None
RESERVED=set()
def must(ok,message):
    if not ok:raise RuntimeError(message)
def sha(f):
    return "synthetic"
def manifest():
    return ROOT.name
def make_archive(archive):
    return manifest(),LIMIT,archive
raise RuntimeError("top level must not execute")
"""
        root=Path("/synthetic/synthetic-data")
        subset=capture_subset(source,sha(source))
        self.assertNotIn(b"top level must not execute",subset)
        self.assertEqual(capture_subset(subset,sha(subset)),subset)
        capture=local_capture(source,sha(source),root)
        self.assertEqual(capture("test"),("synthetic-data",1,"test"))
        with self.assertRaises(RuntimeError):local_capture(source,"0"*64,root)
        with self.assertRaises(RuntimeError):local_capture(source,sha(source),Path("/"))
        missing=source.replace(b"def manifest():",b"def different():")
        with self.assertRaises(RuntimeError):local_capture(missing,sha(missing),root)

    def test_different_correctly_hashed_capture_source_is_not_qualified(self):
        source=b"""LIMIT=1
BAD=None
RESERVED=set()
def must(ok,message):pass
def sha(f):return "synthetic"
def manifest():return {}
def make_archive(archive):return "synthetic"
"""
        with self.assertRaisesRegex(RuntimeError,"unqualified local capture revision"):
            qualified_capture_subset(source,sha(source))
