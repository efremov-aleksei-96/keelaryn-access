"""Actual SDK wire tests; required on disposable Linux, not mocked."""
import hashlib
import json
import os
import select
import subprocess
import tempfile
import time

from keelaryn_access.interface import MAX_FRAME, MAX_WIRE_RESPONSE
from test_interface import Fixture
import qualification_diagnostics as diag


class WireClient:
    def __init__(self, command, env, cwd):
        self.err = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(command, env=env, cwd=cwd, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=self.err, bufsize=0)
        self.pending = b""
        self.counter = 0
        self.closed = False

    def close(self, require_success=False):
        if self.closed:
            return
        self.closed = True
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
            try:
                code = self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
                if require_success:
                    raise AssertionError("MCP process did not stop on EOF")
                return
            if require_success and code != 0:
                raise AssertionError("MCP shutdown failed")
            if require_success and (self.pending or not select.select([self.proc.stdout], [], [], 2)[0]
                                    or os.read(self.proc.stdout.fileno(), 1)):
                raise AssertionError("unexpected output after shutdown")
        except Exception as exc:
            context=getattr(self,"diagnostic_context",None)
            if diag.ACTIVE and context:diag.ACTIVE.capture(exc,context,"CLIENT_CLEANUP")
            raise
        finally:
            context=getattr(self,"diagnostic_context",None)
            if context:
                # Preserve the existing sequence; any exception remains a refusal.
                with diag.guard(context,"CLIENT_CLEANUP"):
                    if self.proc.stdout:self.proc.stdout.close()
                    self.err.close()
            else:
                if self.proc.stdout:self.proc.stdout.close()
                self.err.close()

    def send(self, message):
        raw = json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode()+b"\n"
        if self.proc.stdin.write(raw) != len(raw):
            raise AssertionError("short request write")
        self.proc.stdin.flush()

    def receive(self):
        deadline = time.monotonic()+8
        while b"\n" not in self.pending:
            remaining = deadline-time.monotonic()
            if remaining <= 0 or not select.select([self.proc.stdout], [], [], remaining)[0]:
                raise AssertionError("wire timeout")
            part = os.read(self.proc.stdout.fileno(), 4096)
            if not part:
                raise AssertionError("unexpected wire EOF")
            self.pending += part
            if len(self.pending) > MAX_WIRE_RESPONSE+4096:
                raise AssertionError("oversized wire response")
        line, self.pending = self.pending.split(b"\n", 1)
        if len(line)+1 > MAX_WIRE_RESPONSE:
            raise AssertionError("oversized frame")
        return json.loads(line)

    def request(self, method, params):
        self.counter += 1
        self.send({"jsonrpc":"2.0","id":self.counter,"method":method,"params":params})
        answer = self.receive()
        if answer.get("id") != self.counter or answer.get("jsonrpc") != "2.0":
            raise AssertionError("unexpected response identity")
        return answer

    def initialize(self):
        answer = self.request("initialize", {
            "protocolVersion":"2025-11-25","capabilities":{},
            "clientInfo":{"name":"g1-synthetic-test","version":"0.0.0"},
        })
        if answer.get("result",{}).get("protocolVersion") != "2025-11-25":
            raise AssertionError("legacy handshake not established")
        self.send({"jsonrpc":"2.0","method":"notifications/initialized"})

    def tool(self, name, arguments):
        return self.request("tools/call", {"name":name,"arguments":arguments})


class MCPWire(Fixture):
    def client(self):
        c = WireClient(self.command("keelaryn_access.mcp_stdio"), self.child_env(), self.top)
        self.addCleanup(c.close)
        c.initialize()
        return c

    def decode_tool(self, answer):
        result = answer["result"]
        self.assertEqual(len(result["content"]), 1)
        self.assertEqual(result["content"][0]["type"], "text")
        value = json.loads(result["content"][0]["text"])
        self.assertEqual(result.get("isError", False), not value["ok"])
        return value

    def test_discovery_and_cli_equivalence(self):
        c = self.client()
        tools = c.request("tools/list", {})["result"]["tools"]
        self.assertEqual({t["name"] for t in tools},
                         {"list_documents","read_document","search_documents"})
        self.assertEqual(len(tools), 3)
        for name, args, expected in (
            ("list_documents", {}, True),
            ("read_document", {"path":"sample.md","max_bytes":4}, True),
            ("search_documents", {"query":"needle"}, True),
            ("read_document", {"path":"hidden.md"}, False),
            ("list_documents", {"root":str(self.root)}, False),
            ("read_document", {"path":"sample.md","offset":True}, False),
        ):
            value = self.decode_tool(c.tool(name,args))
            self.assertIs(value["ok"], expected)
            self.assertEqual(value, self.cli(name,args))
        expected = hashlib.sha256(self.sample.read_bytes()).hexdigest()
        value = self.decode_tool(c.tool("read_document", {"path":"sample.md"}))
        self.assertEqual(value["result"]["sha256"], expected)
        self.assertEqual(value["result"]["content"], "synthetic 😀 needle")
        self.assertEqual(self.sample.read_bytes(), "synthetic 😀 needle".encode())
        c.close(require_success=True)

    def test_unknown_action_and_protocol_method(self):
        c = self.client()
        answer = c.tool("replace_document", {"path":"sample.md","content":"changed"})
        if "result" in answer:
            self.assertFalse(self.decode_tool(answer)["ok"])
        else:
            self.assertIn("error", answer)
        self.assertEqual(c.request("unknown/method", {})["error"]["code"], -32601)
        self.assertTrue(self.decode_tool(c.tool("list_documents", {}))["ok"])
        self.assertEqual(self.sample.read_bytes(), "synthetic 😀 needle".encode())
        c.close(require_success=True)

    def test_malformed_and_oversized_input_fail_closed(self):
        for raw in (b"x"*(MAX_FRAME+1)+b"\n", b"\xff\n",
                    b'{"jsonrpc":"2.0","method":"x","method":"y"}\n',
                    b'{"jsonrpc":"2.0"'):
            with self.subTest(size=len(raw)):
                # Establish a real session first; startup failure cannot pass.
                c = self.client()
                self.assertEqual(c.proc.stdin.write(raw), len(raw))
                c.proc.stdin.close()
                code = c.proc.wait(timeout=12)
                self.assertNotEqual(code, 0)
                self.assertFalse(c.pending)
                self.assertTrue(select.select([c.proc.stdout], [], [], 2)[0])
                self.assertEqual(os.read(c.proc.stdout.fileno(), 1), b"")
                c.err.seek(0)
                self.assertEqual(c.err.read(4096), b"ACCESS_STDIO_REJECTED\n")
                c.close()

    def test_maximum_escaped_page(self):
        self.sample.write_bytes(b"\x00"*(12*1024))
        c = self.client()
        value = self.decode_tool(c.tool("read_document", {"path":"sample.md"}))
        self.assertTrue(value["ok"])
        self.assertEqual(value["result"]["content"], "\x00"*(12*1024))
        c.close(require_success=True)

    def test_reused_request_id_rejected(self):
        c=self.client()
        c.request("tools/list",{})
        c.send({"jsonrpc":"2.0","method":"tools/list","id":str(c.counter),"params":{}})
        c.proc.stdin.close()
        self.assertNotEqual(c.proc.wait(timeout=12),0)
        self.assertFalse(c.pending)
        self.assertTrue(select.select([c.proc.stdout],[],[],2)[0])
        self.assertEqual(os.read(c.proc.stdout.fileno(),1),b"")
        c.err.seek(0)
        self.assertEqual(c.err.read(4096),b"ACCESS_STDIO_REJECTED\n")
        c.close()
