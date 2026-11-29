"""Permanent synthetic-only core regressions; no real data or network."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from keelaryn_access.read_core import (
    AccessError, Scope, MAX_DOCUMENT, MAX_SEARCH_BYTES,
    list_documents, read_document, search_documents,
)


class SyntheticRead(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="access-g1-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "docs"
        self.root.mkdir(mode=0o700)
        self.a = self.root / "a.md"
        self.b = self.root / "b.json"
        self.write(self.a, "abc😀é needle".encode())
        self.write(self.b, b'{"text":"needle"}')
        self.scope = self.make_scope("a.md", "b.json")

    def write(self, path, raw):
        path.write_bytes(raw)
        path.chmod(0o600)

    def make_scope(self, *names):
        return Scope(str(self.root), names, os.geteuid(), os.getegid(),
                     0o700, 0o600)

    def test_positive_and_sha(self):
        self.assertEqual([d["path"] for d in list_documents(self.scope)["documents"]],
                         ["a.md", "b.json"])
        r = read_document(self.scope, "a.md")
        self.assertEqual(r["content"], "abc😀é needle")
        self.assertEqual(r["sha256"], hashlib.sha256(self.a.read_bytes()).hexdigest())
        self.assertTrue(r["eof"])
        self.assertEqual(len(search_documents(self.scope, "needle")["matches"]), 2)
        self.assertTrue(search_documents(self.scope, "needle", limit=1)["truncated"])
        self.assertEqual(search_documents(self.scope, "absent")["matches"], [])

    def test_utf8_paging_and_stale_hash(self):
        first = read_document(self.scope, "a.md", max_bytes=4)
        self.assertEqual(first["content"], "abc")
        self.assertEqual(first["next_offset"], 3)
        rest = read_document(self.scope, "a.md", offset=3,
                             expected_sha256=first["sha256"])
        self.assertEqual(rest["content"], "😀é needle")
        with self.assertRaises(AccessError):
            read_document(self.scope, "a.md", offset=4, expected_sha256=first["sha256"])
        with self.assertRaises(AccessError):
            read_document(self.scope, "a.md", offset=3)
        self.write(self.a, b"new")
        with self.assertRaisesRegex(AccessError, "^CHANGED$"):
            read_document(self.scope, "a.md", offset=3, expected_sha256=first["sha256"])

    def test_exact_allow_and_no_discovery(self):
        self.write(self.root / "hidden.md", b"needle")
        for name in ("hidden.md", "../a.md", "/a.md", "x/../a.md", "./a.md"):
            with self.subTest(name=name), self.assertRaises(AccessError):
                read_document(self.scope, name)
        self.assertEqual(len(list_documents(self.scope)["documents"]), 2)
        self.assertEqual(len(search_documents(self.scope, "needle")["matches"]), 2)

    def test_symlink_hardlink_fifo(self):
        for kind in ("symlink", "hardlink", "fifo"):
            with self.subTest(kind=kind):
                self.a.unlink()
                if kind == "symlink":
                    self.a.symlink_to(self.b)
                elif kind == "hardlink":
                    os.link(self.b, self.a)
                else:
                    os.mkfifo(self.a, 0o600)
                for action in (lambda: read_document(self.scope, "a.md"),
                               lambda: list_documents(self.scope),
                               lambda: search_documents(self.scope, "needle")):
                    with self.assertRaises(AccessError):
                        action()
                self.a.unlink()
                self.write(self.a, b"normal")

    def test_symlink_directory_and_root(self):
        nested = self.root / "nested"
        nested.mkdir(mode=0o700)
        self.write(nested / "c.md", b"ok")
        scope = self.make_scope("nested/c.md")
        self.assertEqual(read_document(scope, "nested/c.md")["content"], "ok")
        nested.rename(self.root / "saved")
        nested.symlink_to(self.root / "saved", target_is_directory=True)
        with self.assertRaises(AccessError):
            read_document(scope, "nested/c.md")
        moved = self.root.with_name("moved")
        self.root.rename(moved)
        self.root.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(AccessError):
            read_document(self.scope, "a.md")

    def test_metadata_and_encoding(self):
        self.a.chmod(0o666)
        with self.assertRaisesRegex(AccessError, "^UNSAFE$"):
            read_document(self.scope, "a.md")
        self.a.chmod(0o600)
        self.root.chmod(0o777)
        try:
            with self.assertRaises(AccessError):
                list_documents(self.scope)
        finally:
            self.root.chmod(0o700)
        self.write(self.a, b"\xff")
        with self.assertRaisesRegex(AccessError, "^INVALID_ENCODING$"):
            search_documents(self.scope, "needle")

    def test_size_and_aggregate_limit(self):
        self.write(self.a, b"x" * (MAX_DOCUMENT + 1))
        with self.assertRaisesRegex(AccessError, "^LIMIT$"):
            read_document(self.scope, "a.md")
        self.write(self.a, b"x" * MAX_DOCUMENT)
        self.write(self.b, b"x" * MAX_DOCUMENT)
        c = self.root / "c.md"
        self.write(c, b"x")
        self.assertEqual(MAX_SEARCH_BYTES, 2 * MAX_DOCUMENT)
        with self.assertRaisesRegex(AccessError, "^LIMIT$"):
            search_documents(self.make_scope("a.md", "b.json", "c.md"), "absent")

    def test_invalid_arguments_and_config(self):
        for names in (("a.md", "a.md"), ("nested/",), ("../a.md",), ()):
            with self.subTest(names=names), self.assertRaises(AccessError):
                self.make_scope(*names)
        for kwargs in ({"offset": True}, {"max_bytes": 3}, {"max_bytes": True},
                       {"expected_sha256": "bad"}, {"offset": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(AccessError):
                read_document(self.scope, "a.md", **kwargs)
        for q in ("", "x" * 257, "\ud800"):
            with self.subTest(query=q), self.assertRaises(AccessError):
                search_documents(self.scope, q)

    def test_replacement_between_inspection_and_reopen(self):
        real_open = os.open
        swapped = False
        saved = self.root / "saved.md"

        def swap(name, flags, *args, **kwargs):
            nonlocal swapped
            if isinstance(name, str) and name.startswith("/proc/self/fd/") and not swapped:
                swapped = True
                self.a.rename(saved)
                self.a.symlink_to(self.b)
            return real_open(name, flags, *args, **kwargs)

        with patch("os.open", side_effect=swap):
            with self.assertRaises(AccessError):
                read_document(self.scope, "a.md")
        self.assertTrue(swapped)

    def test_missing_file_not_false_no_match(self):
        self.a.unlink()
        with self.assertRaisesRegex(AccessError, "^UNAVAILABLE$"):
            search_documents(self.scope, "absent")

    def test_read_only_bytes_unchanged(self):
        before = (self.a.read_bytes(), self.b.read_bytes())
        list_documents(self.scope)
        read_document(self.scope, "a.md")
        search_documents(self.scope, "needle")
        self.assertEqual(before, (self.a.read_bytes(), self.b.read_bytes()))
