import ast
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

from f02_cli import normalize_public_package, response_diagnostics


class ResponseDiagnostics(unittest.TestCase):
    def test_success_has_no_diagnostic(self):
        for code in (0,1):
            proc=SimpleNamespace(stdout=object(),stderr=object(),returncode=code)
            with self.subTest(code=code), redirect_stdout(io.StringIO()) as log:
                with response_diagnostics("synthetic",proc,code) as buffers:
                    buffers[proc.stdout].extend(b'{}')
                self.assertEqual(log.getvalue(),"")

    def test_failure_preserves_collected_bytes_and_exception(self):
        cases=(
            (1,0,b'{"unix":false}',b"",RuntimeError("exit/stderr")),
            (0,0,b"{}",b"warning\n",RuntimeError("exit/stderr")),
            (None,0,b"partial",b"\xff",subprocess.TimeoutExpired("synthetic",3)),
            (None,0,b"x"*106497,b"",RuntimeError("output bound")),
            (0,0,b"{",b"",json.JSONDecodeError("invalid","{",0)),
        )
        for actual,expected,out,err,error in cases:
            proc=SimpleNamespace(stdout=object(),stderr=object(),returncode=actual)
            with self.subTest(actual=actual,error=type(error)), redirect_stdout(io.StringIO()) as log:
                with self.assertRaises(type(error)) as caught:
                    with response_diagnostics("synthetic",proc,expected) as buffers:
                        buffers[proc.stdout].extend(out)
                        buffers[proc.stderr].extend(err)
                        raise error
                self.assertIs(caught.exception,error)
                record=json.loads(log.getvalue())
                self.assertEqual(record["F02_response_failure"],"synthetic")
                self.assertEqual(record["actual_exit"],actual)
                self.assertEqual(record["expected_exit"],expected)
                self.assertEqual(record["error"],type(error).__name__)
                self.assertEqual(ast.literal_eval(record["stdout_repr"]),out)
                self.assertEqual(ast.literal_eval(record["stderr_repr"]),err)

class PublicFixtureMode(unittest.TestCase):
    def test_public_package_is_independent_of_umask(self):
        for mask in (0o022, 0o077):
            with self.subTest(mask=mask), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                src = root / "src"
                src.mkdir()
                private = root / "private"
                private.mkdir(mode=0o700)
                package = src / "keelaryn_access"
                old = os.umask(mask)
                try:
                    package.mkdir(parents=True, exist_ok=True)
                    file = package / "cli.py"
                    file.write_bytes(b"public synthetic")
                    file.chmod(0o644)
                    normalize_public_package(src, {"keelaryn_access/cli.py": ""})
                    self.assertEqual(stat.S_IMODE(package.stat().st_mode), 0o755)
                    self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o644)
                    self.assertEqual(file.read_bytes(), b"public synthetic")
                    self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o700)
                    probe = root / "mask-probe"
                    probe.mkdir()
                    self.assertEqual(stat.S_IMODE(probe.stat().st_mode),
                                     0o777 & ~mask)
                finally:
                    os.umask(old)

    def test_rejects_symlink_and_unexpected_layout(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src = root / "src"
            src.mkdir()
            private = root / "private"
            private.mkdir(mode=0o700)
            package = src / "keelaryn_access"
            package.symlink_to(private, target_is_directory=True)
            with self.assertRaises(RuntimeError):
                normalize_public_package(src, {"keelaryn_access/cli.py": ""})
            self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o700)
            package.unlink()
            package.mkdir(mode=0o700)
            with self.assertRaises(RuntimeError):
                normalize_public_package(src, {"unexpected/cli.py": ""})
            self.assertEqual(stat.S_IMODE(package.stat().st_mode), 0o700)
