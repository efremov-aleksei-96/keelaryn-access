# Keelaryn Access

A planned minimal, independent file-access layer for people and AI on Linux.

## Status

Design approved (G0). Repository bootstrap only. Implementation (G1–G3) has not started. Production admission (G4) and software releases remain locked. There is no working software to install or run yet.

## Planned scope

- MVP-R: authorized, bounded list, read and search operations over ordinary files, through a CLI and an MCP stdio adapter sharing one core.
- MVP-W: controlled replacement of existing files with SHA-256 preconditions, cooperative locking, a minimal durable file journal and independent recovery.

Ordinary files remain authoritative. No database, custom network transport or separate backup service is required. The design does not claim protection against compromised privileged hosts or uncoordinated writers.

## Development and privacy

Initial qualification will use synthetic data only. No personal data, operational configuration, credentials or private knowledge bases belong in this repository. Historical source reuse requires a focused review and preservation of applicable notices. The public repository is not an authorization to deploy or release unqualified code.

Next: begin G1 only after explicit approval.

## License

MIT; see [LICENSE](LICENSE).
