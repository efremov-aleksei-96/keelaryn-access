# Keelaryn Access

Minimal independent Linux file-access layer for people and AI.

## G1 development checkpoint — core and CLI

This branch adds a standard-library Python 3.12+ read-only core, trusted configuration, CLI and permanent
synthetic regressions. It is not a release or a deployable service. G0 design
approved; G1 remains incomplete. G2–G4 and production are locked.

A trusted operator constructs an exact file Scope with expected UID, GID and
modes. The core exposes list, SHA-bound UTF-8 paged read and bounded literal
document search. It never enumerates unallowlisted names. Missing/invalid files
or an exhausted search budget fail explicitly. Results are not an atomic
multi-document snapshot. Linux procfs and descriptor-relative opens are
required. A trusted local data owner/host is assumed; application validation
does not provide OS isolation. Do not point this candidate at real data.

Reproducible local regression (non-root Linux, Python 3.12+, procfs available):
```sh
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
```

All fixtures are generated in temporary directories. No additional runtime
dependencies for this core. CLI and shared bounded JSON are present; the MCP adapter, installation and
OS qualification are pending. No CI workflow, service or network transport. G1 still requires official MCP SDK and
its exact dependency/license lock, CLI/MCP equivalence, OS read-only isolation,
clean Linux installation and qualification on a pinned revision. No production
access or release is implied.

## Origin

Design patterns reviewed from public Keelaryn source at
[cbb90f5](https://github.com/efremov-aleksei-96/keelaryn/tree/cbb90f548598a177cb141baf690a91c1b6381781/mcp):
`local_ro.py`, `file_scopes.py`, `owner_large.py`, `owner_cli.py`,
`test_local_ro.py`, `test_system_ro.py`. New core implementation; no legacy
scope registry, runtime configuration, write paths or benchmark tools copied.
Original MIT notice retained in LICENSE.

## CLI checkpoint

Operator-selected absolute config file; exact schema and non-symlinked regular file. Same-UID config is for trusted synthetic local use only. Root-owned configuration and read-only OS isolation remain qualification requirements.

Config keys: schema `keelaryn-access.read.v1`, root, allow, uid, gid, dir_mode (octal string), file_mode (octal string). CLI: `PYTHONPATH=src python3 -B -m keelaryn_access.cli --config /tmp/synthetic-config.json`. Send one newline-delimited JSON object with keys `tool` and `arguments`, then EOF. Only the three read operations; 16 KiB frame before JSON decode; duplicate keys and unknown fields rejected. Run `PYTHONPATH=src python3 -B -m unittest discover -s tests -v` under non-root Linux. No real data.
