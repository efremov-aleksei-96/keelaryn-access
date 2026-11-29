"""One bounded JSON request followed by EOF; one JSON result."""
import sys

from .interface import execute, load_scope, read_frame, response, startup_path, strict_json
from .read_core import AccessError


def main(argv=None, stdin=None, stdout=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    try:
        scope = load_scope(startup_path(argv))
        raw = read_frame(stdin)
        if raw is None or stdin.read(1):
            raise AccessError("INVALID")
        request = strict_json(raw)
        if set(request) != {"tool", "arguments"}:
            raise AccessError("INVALID")
        ok, text = execute(scope, request["tool"], request["arguments"], maintenance=True)
    except AccessError as exc:
        ok, text = response(False, str(exc))
    except Exception:
        ok, text = response(False, "INTERNAL")
    try:
        stdout.write(text.encode("utf-8") + b"\n")
        stdout.flush()
    except OSError:
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
