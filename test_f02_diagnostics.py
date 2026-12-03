import ast
from contextlib import redirect_stdout
import io
import json
import subprocess
from types import SimpleNamespace
import unittest

from f02_cli import response_diagnostics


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
