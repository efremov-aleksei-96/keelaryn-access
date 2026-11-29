"""SDK-independent stream regressions; real MCP tests are in test_mcp_wire."""
import io
import json
import unittest
from unittest.mock import patch

from keelaryn_access.interface import MAX_FRAME, MAX_MESSAGES, MAX_WIRE_RESPONSE
from keelaryn_access.mcp_stdio import BoundedInput, BoundedOutput
from keelaryn_access.read_core import AccessError


async def sync(func, *args):
    return func(*args)


class BoundedStreams(unittest.IsolatedAsyncioTestCase):
    async def test_input_limits_before_decode(self):
        with patch("keelaryn_access.mcp_stdio.check_mcp_frame",
                   side_effect=AssertionError("decoded oversized frame")):
            with self.assertRaisesRegex(AccessError, "^LIMIT$"):
                await BoundedInput(io.BytesIO(b"x"*(MAX_FRAME+1)), sync).__anext__()
        stream = BoundedInput(io.BytesIO(b"{}\n"*(MAX_MESSAGES+1)), sync)
        for _ in range(MAX_MESSAGES):
            self.assertEqual(await stream.__anext__(), "{}\n")
        with self.assertRaisesRegex(AccessError, "^LIMIT$"):
            await stream.__anext__()

    async def test_input_invalid_and_eof(self):
        for raw in (b"\xff\n", b"{}", b'{"a":1,"a":2}\n'):
            with self.subTest(raw=raw), self.assertRaises(AccessError):
                await BoundedInput(io.BytesIO(raw), sync).__anext__()
        with self.assertRaises(StopAsyncIteration):
            await BoundedInput(io.BytesIO(), sync).__anext__()

    async def test_output_bound_no_partial_frame(self):
        binary = io.BytesIO()
        stream = BoundedOutput(binary, sync)
        await stream.write("{}\n")
        for text in ("x"*MAX_WIRE_RESPONSE+"\n", "{}\n{}\n", "{}"):
            with self.subTest(length=len(text)), self.assertRaises(AccessError):
                await stream.write(text)
        self.assertEqual(binary.getvalue(), b"{}\n")
        await stream.flush()

    async def test_short_write_is_error(self):
        class Short(io.BytesIO):
            def write(self, raw):
                return len(raw)-1
        with self.assertRaisesRegex(AccessError, "^UNAVAILABLE$"):
            await BoundedOutput(Short(), sync).write("{}\n")

    async def test_duplicate_request_id_collision_and_type(self):
        def msg(rid):
            return json.dumps({"jsonrpc":"2.0","method":"ping","id":rid}).encode()+b"\n"
        for other in (7,"7","007","+7"):
            stream=BoundedInput(io.BytesIO(msg(7)+msg(other)),sync)
            await stream.__anext__()
            with self.assertRaisesRegex(AccessError,"^INVALID$"):
                await stream.__anext__()
        for rid in (True,None,1.5,[]):
            with self.assertRaises(AccessError):
                await BoundedInput(io.BytesIO(msg(rid)),sync).__anext__()
        stream=BoundedInput(io.BytesIO(msg("alpha")+msg(8)),sync)
        self.assertEqual(json.loads(await stream.__anext__())["id"],"alpha")
        self.assertEqual(json.loads(await stream.__anext__())["id"],8)

    async def test_sdk_error_diagnostic_redaction(self):
        output=io.BytesIO()
        stream=BoundedOutput(output,sync)
        for code in (0,-32601):
            text=json.dumps({"jsonrpc":"2.0","id":7,
                             "error":{"code":code,"message":"/synthetic/private",
                                      "data":{"trace":"synthetic secret"}}})+"\n"
            await stream.write(text)
        lines=[json.loads(x) for x in output.getvalue().splitlines()]
        self.assertEqual([x["error"]["code"] for x in lines],[-32603,-32601])
        self.assertTrue(all(x["id"]==7 and set(x["error"])=={"code","message"}
                            for x in lines))
        self.assertNotIn(b"synthetic",output.getvalue())
