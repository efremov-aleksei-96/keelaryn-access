"""Permanent stdlib synthetic regressions for configuration and CLI."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from keelaryn_access.cli import main as cli_main
from keelaryn_access.interface import (
    MAX_FRAME, MAX_CONFIG, SCHEMA, check_mcp_frame, execute, load_scope,
    read_frame, strict_json,
)
from keelaryn_access.read_core import AccessError, MAX_PAGE

SRC = Path(__file__).resolve().parents[1] / "src"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="access-g1-interface-")
        self.addCleanup(self.tmp.cleanup)
        self.top = Path(self.tmp.name)
        self.root = self.top / "docs"
        self.root.mkdir(mode=0o700)
        self.sample = self.root / "sample.md"
        self.sample.write_bytes("synthetic 😀 needle".encode())
        self.sample.chmod(0o600)
        self.hidden = self.root / "hidden.md"
        self.hidden.write_bytes(b"not allowed")
        self.hidden.chmod(0o600)
        self.config = self.top / "config.json"
        self.settings = dict(schema=SCHEMA, root=str(self.root), allow=["sample.md"],
                             uid=os.geteuid(), gid=os.getegid(),
                             dir_mode="0700", file_mode="0600")
        self.save()

    def save(self, value=None, raw=None):
        self.config.write_bytes(raw if raw is not None else json.dumps(
            self.settings if value is None else value).encode())
        self.config.chmod(0o600)

    def command(self, module):
        return [sys.executable, "-B", "-m", module, "--config", str(self.config)]

    def child_env(self):
        return {"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONPATH": str(SRC),
                "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"}

    def cli(self, tool, arguments):
        request = json.dumps(dict(tool=tool, arguments=arguments)).encode() + b"\n"
        r = subprocess.run(self.command("keelaryn_access.cli"), input=request,
                           capture_output=True, env=self.child_env(), cwd=self.top, timeout=8)
        self.assertEqual(r.stderr, b"")
        value = json.loads(r.stdout)
        self.assertEqual(r.returncode, 0 if value["ok"] else 1)
        return value


class TrustedConfig(Fixture):
    def test_positive_and_cli(self):
        scope = load_scope(str(self.config))
        ok, text = execute(scope, "read_document", {"path": "sample.md"})
        self.assertTrue(ok)
        self.assertEqual(json.loads(text), self.cli("read_document", {"path": "sample.md"}))
        result = json.loads(text)["result"]
        self.assertEqual(result["sha256"], hashlib.sha256(self.sample.read_bytes()).hexdigest())
        self.assertEqual(result["content"], "synthetic 😀 needle")
        self.assertEqual(self.cli("list_documents", {})["result"]["documents"][0]["path"], "sample.md")
        self.assertEqual(len(self.cli("search_documents", {"query": "needle"})["result"]["matches"]), 1)

    def test_wrong_schema_fields_and_identity(self):
        for update in ({"schema": "other"}, {"extra": True}, {"allow": "sample.md"},
                       {"allow": ["sample.md", "sample.md"]}, {"uid": True},
                       {"uid": 2**32-1}, {"dir_mode": 448}, {"file_mode": []},
                       {"root": "/"}, {"root": str(self.root)+"/.."},
                       {"uid": os.geteuid()+1}, {"gid": os.getegid()+1}, {"dir_mode":"0755"}):
            with self.subTest(update=update):
                self.save({**self.settings, **update})
                with self.assertRaises(AccessError):
                    load_scope(str(self.config))

    def test_config_unsafe_types_and_mode(self):
        other = self.top / "other.json"
        other.write_bytes(self.config.read_bytes())
        other.chmod(0o600)
        for kind in ("link", "hardlink", "fifo", "dir"):
            self.config.unlink()
            if kind == "link":
                self.config.symlink_to(other)
            elif kind == "hardlink":
                os.link(other, self.config)
            elif kind == "fifo":
                os.mkfifo(self.config, 0o600)
            else:
                self.config.mkdir()
            with self.subTest(kind=kind), self.assertRaises(AccessError):
                load_scope(str(self.config))
            if kind == "dir":
                self.config.rmdir()
            else:
                self.config.unlink()
            self.save()
        self.config.chmod(0o666)
        with self.assertRaises(AccessError):
            load_scope(str(self.config))

    def test_config_unsafe_ancestor(self):
        directory = self.top / "real"
        directory.mkdir(mode=0o700)
        config = directory / "config.json"
        config.write_bytes(self.config.read_bytes())
        config.chmod(0o600)
        link = self.top / "link"
        link.symlink_to(directory, target_is_directory=True)
        with self.assertRaises(AccessError):
            load_scope(str(link / "config.json"))
        directory.chmod(0o777)
        with self.assertRaises(AccessError):
            load_scope(str(config))

    def test_config_replacement_during_read(self):
        real_open = os.open
        saved = self.top / "saved.json"
        alternate = self.top / "alternate.json"
        alternate.write_bytes(b'{}')
        alternate.chmod(0o600)
        swapped = False
        def swap(path, flags, *args, **kwargs):
            nonlocal swapped
            if isinstance(path, str) and path.startswith("/proc/self/fd/") and not swapped:
                swapped = True
                self.config.rename(saved)
                self.config.symlink_to(alternate)
            return real_open(path, flags, *args, **kwargs)
        with patch("os.open", side_effect=swap), self.assertRaises(AccessError):
            load_scope(str(self.config))
        self.assertTrue(swapped)

    def test_config_limits_and_ambiguity(self):
        for raw in (b"x"*(MAX_CONFIG+1), b'{"schema":"one","schema":"two"}', b"\xff", b"[]"):
            self.save(raw=raw)
            with self.assertRaises(AccessError):
                load_scope(str(self.config))

    def test_dispatch_denies_authority_and_invalid_fields(self):
        scope = load_scope(str(self.config))
        for name, args in (
            ("replace_document", {"path": "sample.md", "content": "changed"}),
            ("list_documents", {"root": str(self.root)}),
            ("read_document", {"path": "sample.md", "scope": "other"}),
            ("read_document", {"path": "hidden.md"}),
            ("read_document", {"path": "../sample.md"}),
            ("read_document", {"path": "sample.md", "offset": True}),
            ("search_documents", {"query": ""}),
            ("search_documents", {"query": "needle", "limit": True}),
            ("read_document", {}), ([], {}),
        ):
            with self.subTest(name=name, args=args):
                ok, text = execute(scope, name, args)
                self.assertFalse(ok)
                self.assertEqual(set(json.loads(text)), {"ok", "error"})
                self.assertNotIn(str(self.top), text)
        self.assertEqual(self.sample.read_bytes(), "synthetic 😀 needle".encode())

    def test_cli_one_request_only(self):
        request = b'{"tool":"list_documents","arguments":{}}\n'
        for raw in (b"", request[:-1], request+request,
                    b'{"tool":"list_documents","tool":"read_document","arguments":{}}\n',
                    b"x"*(MAX_FRAME+1)+b"\n"):
            stdout = io.BytesIO()
            code = cli_main(["--config", str(self.config)], io.BytesIO(raw), stdout)
            self.assertEqual(code, 1)
            self.assertFalse(json.loads(stdout.getvalue())["ok"])

    def test_response_worst_case_control_chars(self):
        self.sample.write_bytes(b"\x00"*MAX_PAGE)
        value = self.cli("read_document", {"path":"sample.md"})
        self.assertTrue(value["ok"])
        self.assertEqual(value["result"]["content"], "\x00"*MAX_PAGE)


class Framing(unittest.TestCase):
    def test_predecode_bound(self):
        class Tracking(io.BytesIO):
            def readline(self, size=-1):
                if size != MAX_FRAME+1:
                    raise AssertionError("unbounded read")
                return super().readline(size)
        with patch("json.loads", side_effect=AssertionError("parsed oversized frame")):
            with self.assertRaisesRegex(AccessError, "^LIMIT$"):
                read_frame(Tracking(b"x"*(MAX_FRAME+1)))
        self.assertEqual(read_frame(io.BytesIO(b"{}\n")), b"{}\n")
        self.assertIsNone(read_frame(io.BytesIO()))
        with self.assertRaises(AccessError):
            read_frame(io.BytesIO(b"{}"))

    def test_strict_json_negative(self):
        for raw in (b'{"a":{"x":1,"x":2}}', b'{"a":NaN}', b'{"a":1e999}',
                    b'{"a":"\\ud800"}', b'{"a":'+b"["*20+b"0"+b"]"*20+b"}",
                    b"[]", b"\xff", b""):
            with self.subTest(raw=raw[:50]), self.assertRaises(AccessError):
                strict_json(raw)

    def test_mcp_guard_not_protocol_engine(self):
        raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_documents","arguments":{}}}\n'
        self.assertEqual(check_mcp_frame(raw), raw.decode())
        for params in ({"name":"list_documents","root":"/synthetic"},
                       {"name":"list_documents","arguments":[]},
                       {"name":"list_documents","task":{}},{"name":3}):
            value = json.dumps({"method":"tools/call","params":params}).encode()+b"\n"
            with self.assertRaises(AccessError):
                check_mcp_frame(value)
        with self.assertRaises(AccessError):
            check_mcp_frame(b'{"method":"tools/list","params":{"cursor":"unexpected"}}\n')
        self.assertEqual(check_mcp_frame(b'{"method":"unknown"}\n'), '{"method":"unknown"}\n')
