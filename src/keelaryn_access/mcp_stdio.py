"""Official SDK stdio adapter; G1 synthetic candidate, not a service installer."""
import contextlib
import importlib.metadata
import json
import logging
import os
import sys

from .interface import (
    tools_for, MAX_MESSAGES, MAX_WIRE_RESPONSE, check_mcp_frame, execute,
    load_scope, read_frame, startup_path, strict_json,
)
from .read_core import AccessError


class BoundedInput:
    def __init__(self, binary, run_sync):
        self.binary = binary
        self.run_sync = run_sync
        self.count = 0
        self.request_ids = set()

    def __aiter__(self):
        return self

    async def __anext__(self):
        raw = await self.run_sync(read_frame, self.binary)
        if raw is None:
            raise StopAsyncIteration
        self.count += 1
        if self.count > MAX_MESSAGES:
            raise AccessError("LIMIT")
        return check_mcp_frame(raw, self.request_ids)


class BoundedOutput:
    def __init__(self, binary, run_sync):
        self.binary = binary
        self.run_sync = run_sync

    async def write(self, text):
        raw = text.encode("utf-8", errors="strict")
        if (len(raw) > MAX_WIRE_RESPONSE or not raw.endswith(b"\n")
                or raw.count(b"\n") != 1):
            raise AccessError("LIMIT")
        message = strict_json(raw, MAX_WIRE_RESPONSE)
        if "error" in message:
            # The SDK legacy dispatcher can serialize str(exception).
            # Preserve correlation and standard codes, never raw diagnostics.
            error = message["error"]
            if type(error) is not dict or type(error.get("code")) is not int:
                raise AccessError("INVALID")
            code = error["code"]
            public = {-32700: "Parse error", -32600: "Invalid request",
                      -32601: "Method not found", -32602: "Invalid params"}
            if code not in public:
                code = -32603
            safe = {"jsonrpc":"2.0", "error":{"code":code,
                    "message":public.get(code, "Internal error")}}
            if "id" in message:
                safe["id"] = message["id"]
            raw = json.dumps(safe, ensure_ascii=True, separators=(",",":")).encode()+b"\n"
            if len(raw) > MAX_WIRE_RESPONSE:
                raise AccessError("LIMIT")
        written = await self.run_sync(self.binary.write, raw)
        if written != len(raw):
            raise AccessError("UNAVAILABLE")
        return len(text)

    async def flush(self):
        await self.run_sync(self.binary.flush)


async def serve(scope, wire_in, wire_out):
    # Public APIs reviewed at the exact SDK publishing commit. The SDK,
    # not this wrapper, implements handshake, dispatch and serialization.
    import anyio
    import mcp_types as types
    from mcp.server.lowlevel.server import Server
    from mcp.server.stdio import stdio_server

    async def list_tools(_ctx, _params):
        return types.ListToolsResult(tools=[
            types.Tool(name=name, description=description, input_schema=schema)
            for name, (description, schema, _) in tools_for(scope).items()
        ])

    async def call_tool(_ctx, params):
        arguments = {} if params.arguments is None else params.arguments
        ok, text = execute(scope, params.name, arguments)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=text)], is_error=not ok)

    server = Server("keelaryn-access", version="0.0.0",
                    on_list_tools=list_tools, on_call_tool=call_tool)
    inp = BoundedInput(wire_in, anyio.to_thread.run_sync)
    out = BoundedOutput(wire_out, anyio.to_thread.run_sync)
    async with stdio_server(stdin=inp, stdout=out) as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main(argv=None):
    """Standalone process only; no application or SDK output on raw stdout."""
    argv = sys.argv[1:] if argv is None else argv
    wire_in = wire_out = diagnostic = None
    try:
        scope = load_scope(startup_path(argv))
        if (importlib.metadata.version("mcp") != "2.3.0"
                or importlib.metadata.version("mcp-types") != "2.3.0"
                or importlib.metadata.version("anyio") != "4.16.0"):
            raise AccessError("UNAVAILABLE")
        # Explicit SDK streams skip its default fd diversion. No third-party
        # stdout/stderr can leak a request or document onto either public stream.
        diagnostic = os.fdopen(os.dup(2), "wb", buffering=0)
        wire_in = os.fdopen(os.dup(0), "rb")
        wire_out = os.fdopen(os.dup(1), "wb", buffering=0)
        with open(os.devnull, "rb") as null_in, open(os.devnull, "wb") as null_out:
            os.dup2(null_in.fileno(), 0)
            os.dup2(null_out.fileno(), 1)
            os.dup2(null_out.fileno(), 2)
        logging.disable(logging.CRITICAL)
        import anyio
        anyio.run(serve, scope, wire_in, wire_out)
        return 0
    except Exception:
        with contextlib.suppress(OSError):
            if diagnostic is None:
                os.write(2, b"ACCESS_STDIO_REJECTED\n")
            else:
                diagnostic.write(b"ACCESS_STDIO_REJECTED\n")
        return 1
    finally:
        for stream in (wire_in, wire_out, diagnostic):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()


if __name__ == "__main__":
    raise SystemExit(main())
