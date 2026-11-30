# Keelaryn Access

Minimal independent Linux file-access layer for people and AI.

## G3 development candidate — synthetic only

G0 approved. G1 and G2 were qualified on separate exact revisions; this branch is a G3 synthetic development candidate, not a release or production-qualified system. G3 main qualification NOT RUN; G4 locked. No HTTP/SSE, OAuth or network transport. Do not point at real data.

Core and CLI are Python 3.12+ stdlib only; Linux procfs required. MCP uses official SDK 2.3.0 and the exact target-specific wheel lock. SDK-required HTTP/crypto dependencies are not enabled as Access functions.

## Trusted configuration and interface

Trusted operator supplies an absolute config path at startup. All ancestors are checked descriptor-relatively, without symlinks; config is regular, single-linked, root- or invoking-UID-owned, mode 0600/0640/0644. Same-UID config is for trusted synthetic local use, not OS separation. Root-owned read-only config is required for OS qualification.

Example synthetic config shape (substitute actual disposable fixture path and IDs):

```json
{"schema":"keelaryn-access.read.v1","root":"/tmp/synthetic-docs","allow":["sample.md"],"uid":1000,"gid":1000,"dir_mode":"0700","file_mode":"0600"}
```

One exact allowlist; no wildcards or client-provided root/scope/config. Root/subdirectories/files must match expected UID/GID/modes. The data owner and privileged host are trusted. Application checks do not replace OS isolation.

CLI: one newline JSON request, then EOF; one JSON result.

```sh
printf '%s\n' '{"tool":"list_documents","arguments":{}}' | PYTHONPATH=src python3 -B -m keelaryn_access.cli --config /tmp/synthetic-config.json
```

MCP: launch under the same trusted operator config using the locked disposable venv:

```sh
PYTHONPATH=src .venv/bin/python -B -m keelaryn_access.mcp_stdio --config /tmp/synthetic-config.json
```

With read-only configuration both adapters expose only list_documents, read_document and search_documents. G2 adds opt-in synthetic replacement and uses the same dispatch and result envelope. MCP wraps the result as one TextContent with isError on failure. SDK owns protocol dispatch. Raw newline frames <=16 KiB before decoding; duplicate keys, invalid UTF-8, invalid/oversize/incomplete frames fail closed. Well-framed unknown protocol methods are handled by SDK. Limit 256 frames per MCP process; restart session after exhaustion. Reused request IDs (including integer-equivalent strings) are rejected. SDK protocol error responses retain correlation but use fixed public diagnostics. Wire response <=128 KiB; result JSON <=96 KiB; config <=16 KiB. File <=2 MiB; page 4..12288 bytes; continuations require exact prior SHA-256. <=40 configured files; search reads <=4 MiB, literal query <=256 characters. No silent partial search. No global atomic snapshot. OS-enforced memory/time/network limits are necessary for stalled pipes/filesystems.

## Reproduction

Under non-root Linux, run fast stdlib diagnostics without SDK:

```sh
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_read_core.py -v
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_interface.py -v
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_stream_bounds.py -v
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_qualification_controls.py -v
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_write_core.py -v
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_recovery_core.py -v
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_recovery_archive.py -v
```

Main qualification only after static admission, in disposable Linux x86_64 CPython 3.12 (glibc >=2.34), using approved environment bootstrap:

```sh
git diff --exit-code HEAD --
test -z "$(git status --porcelain --untracked-files=all -- src tests)"
python3.12 -m venv .venv
.venv/bin/python -B -m pip --isolated --no-cache-dir download --require-hashes --only-binary=:all: --index-url https://pypi.org/simple -d .wheelhouse -r requirements-g1-linux-cp312-x86_64.txt
.venv/bin/python -B -m pip --isolated --no-cache-dir install --no-index --find-links .wheelhouse --no-compile --require-hashes --only-binary=:all: -r requirements-g1-linux-cp312-x86_64.txt
.venv/bin/python -B -m pip check
```

Do not install third-party packages on the operational host. Source execution only, no build-system dependencies. Wheel notices remain in installed dependencies. Use a fresh checkout, venv and wheelhouse. Qualification checks the exact wheel archive hashes, every installed payload byte (except pip bootstrap and generated distribution metadata), and the exact staged payload before and after isolation. Changes require requalification. SDK runtime tests must not be skipped. Current wire tests target the 2025-11-25 handshake; real external transport and other protocol versions are not qualified.

## OS isolation and qualification boundary

Before G1 PASS, qualify both adapters using the same fixed launcher on a disposable Linux VM with root-owned synthetic data/config bound read-only outside hidden home, non-root UID, empty capabilities, NoNewPrivileges=yes, ProtectHome=yes, ProtectSystem=strict, PrivateTmp/PrivateDevices/PrivateNetwork=yes, AF_UNIX-only sockets, bounded memory/tasks/lifetime and clean environment. Independently observe actual UID/capabilities/NoNewPrivs, read-only mount, failed data write and read of separate protected fixture, failed AF_INET/AF_INET6 creation, process timeout/cleanup and unchanged data. Compare actual CLI and MCP results and errors. No production data, credentials, persistent unit or B2 changes. The candidate launcher and independent qualification harness are in tests/qualify_disposable.py. It refuses non-hosted or non-explicit execution and uses only uniquely named temporary fixture directories and transient units on a disposable GitHub-hosted VM. Do not run it on the operational host. No main qualification has been executed.

After clean installation and static admission, run the main qualification on the disposable hosted runner. The harness verifies installed/source identity, requires all 90 regression tests to run successfully with no skips or expected failures, rechecks identity, then runs the isolation checks:

```sh
PYTHONPATH=src .venv/bin/python -B tests/qualify_disposable.py --disposable
```

The test requires a real independent probe plus actual CLI/MCP operations under the same launcher, checks explicit timeout and fixture identity, and reports PASS only after cleanup. Its guard is not independent host attestation; the runner must genuinely be disposable. No automatic CI workflow is enabled.

## Origin

Design patterns reviewed from public Keelaryn source at https://github.com/efremov-aleksei-96/keelaryn/tree/cbb90f548598a177cb141baf690a91c1b6381781/mcp (local_ro.py, file_scopes.py, owner_large.py, owner_cli.py, test_local_ro.py, test_system_ro.py). New implementation; no legacy configuration, scope registry, write paths or benchmark tools copied. Original MIT notice retained in LICENSE.

## Historical G2 design (the earlier exact revision was qualified)

The separate G2 branch adds a provisional single-owner flat, dedicated Markdown-only write scope (0750 directories, 0640 files; no xattrs, ACLs or special bits). Read-only G1 configuration stays the default. No actual write configuration is shipped. The trusted synthetic-write config extends the read config with schema `keelaryn-access.synthetic-write.v1`, owner, journal (sibling directory named journal), lock (outside the common data parent), lock_dev and lock_ino. It must be root-owned 0644 through root-trusted ancestors; the non-root writer UID/GID are exact. A trusted operator pre-provisions the stable root-owned empty lock, journal/generation.json and receipts directory; no automatic journal creation or generation changes. The journal stores only technical metadata. The sole new MCP operation is replace_document; transaction_status and recover_transaction are CLI-only. Request keys: generation, request_id (32 lowercase hex each), owner, path, expected_sha256, content. Provisional limits: 8 KiB UTF-8 new content within the existing 16 KiB wire frame; 256 receipts; 2 s lock acquisition; pre-intent free-space/inode check. No create/delete/rename of documents. CAS protects cooperating writers only. A durable pending permits retry or explicit finish/cancel; unknown staging files lock writes. No automatic deletion of unknown files. The current G2 core and diagnostics do NOT qualify real filesystem crash durability, lock identity, backup group, OS isolation or the CLI/MCP write wire. G1 qualification remains tied to its earlier exact commit. No production usage.

The write data and journal roots are distinct same-filesystem children of one root-owned non-writable parent, pinned by descriptor. Fault diagnostics cover publication cuts, ENOSPC staging, stale generations, conflicts, capacity and orphan refusal. An orphan before durable intent is deliberately a manual LOCKED case, not automatically deleted. The journal cannot detect deletion of a single old receipt by a trusted administrator without independent restore evidence; G3 owns restore fencing and backup reconciliation. The provisional G2 test inventory must not be passed through the G1-only 41-test admission gate unchanged.

The earlier G2 branch extended the existing disposable qualification entry point (no new workflow). The planned complete suite is 71 tests (41 G1 + 27 G2 + 3 qualification controls); the harness first repeats G1 read-only isolation, then provisions two uniquely named temporary non-login accounts with unused fixed UID/GID and a distinct Backup-reader UID in transient units. It checks exact process privileges and common lock inode, CLI/MCP write equivalence, real process death at four publication boundaries, explicit cancel/no-change, protected scope, and independent backup visibility. Run only after static admission on a genuine disposable hosted Linux VM. These planned system checks have not been run. Process death is not a physical power-loss test; simulated ENOSPC is not a full-device durability guarantee.

G2 qualification requires ext4/xfs under a uniquely created directory on the disposable VM, not tmpfs. The controller reads closed test metadata through its existing narrowly scoped synthetic sudo path; the distinct unprivileged Backup reader must independently read document, generation and all receipts and be unable to write them. No production filesystem test or power-loss claim.

Missing/unsafe lock or journal before admission of a transaction is LOCKED; contention is BUSY. Once admitted, an I/O failure is reconciled through status/recovery before retry. A successful independent backup-reader check compares every terminal receipt to independently computed expectations.

CLI transaction_status accepts no request ID to discover a single pending transaction after the original request is lost. It does not mutate data; cancellation remains explicit and bound to generation, request ID and fingerprint. The 256-receipt limit and pre-intent free-block/inode refusal have permanent regression coverage. Other write formats and nested scopes require separate owner contracts and qualification; read-only G1 supports its original formats.

Permanent failure injection enumerates the successful transaction's mutating syscall trace and checks both sides of every observed boundary. Known pending states must reconcile without rewriting an already published document or receipt; orphan intent remains manually LOCKED. The independent Backup probe acquires the same lock while reading. The writer and reader must also be unable to open an otherwise world-writable synthetic sibling outside the allowed writable mounts.

The disposable runner's account database is modified only to create two temporary synthetic non-login identities and their group after absence checks. The test controller verifies exact NSS identity, and cleanup removes only those verified accounts after all transient services and the fixture are removed. The actual VPS and its accounts are never modified by this harness.

## G3 synthetic recovery development candidate

The G2-qualified revision is preserved separately. G3 adds a generation-bound root-trusted config `keelaryn-access.synthetic-recovery.v1` with exact `expected_generation` and boolean `maintenance`. Legacy G2 write configuration is rejected by the G3 loader. Historical direct state-machine tests remain, and the hosted G2 regression uses generation-bound configuration and separate maintenance config. A trusted operator must prove old-instance exclusion at the OS/host boundary before restoring or admitting a writer; a request-generation check is not that proof. No root or service installer is added. Maintenance configuration denies replacement even at the journal entry point; only CLI can reconcile pending or inspect/rotate generation. After independent archive and state comparison, explicit CLI `rotate_generation` with `expected_state_sha256` publishes a random generation atomically under the existing lock, preserves documents and receipts, and leaves the old configuration locked. Interrupted rotation is manual reconciliation, never blind retry; unknown temp remains. A separate trusted configuration change is required to admit the new generation. No automatic restore or content reconstruction. Backup adapter `capture_under_lock` shares the exact lock primitive; the existing Backup caller must already hold its run.lock and invoke only its unchanged local make_archive callback. No real backup integration or deployment. G3 still requires actual process fencing, independently restored fixtures with remapped roles, unchanged make_archive qualification with its actual source supplied privately, clean installation, lock/no inheritance evidence and final A/B. Never publish the private backup script or use real data in the public CI. Main qualification NOT RUN.

The hosted harness at present repeats G1/G2 isolation with the generation-bound configuration; its final G2 marker is not G3 qualification. No G3 hosted admission until the dedicated recovery scenario is completed. The maintenance file in the synthetic G2 regression exists only inside its disposable fixture; an actual operator must not admit a maintenance launcher or configuration to the normal writer/client. Old G2 binary and other writers must be fenced outside the application.

Test-only recovery_archive.py accepts an explicitly supplied, hash-pinned private Backup source, selects exactly the local capture functions and necessary constants, and uses only a synthetic-data root. It does not import the full operational module or invoke its main. An independent archive inventory verifier checks exact member set, types, metadata, sizes and hashes; clean synthetic restore writes only the predefined docs/journal layout without Access. These are diagnostics, not a replacement Backup or production restore implementation. The full G3 system qualification still needs an externally authorized exact source input and a disposable runner scenario that checks run.lock/common-lock order, FD inheritance, actual old-writer fence, restored UID/GID/roles and separate generation admission. Until then no G3 qualification marker is emitted.

The dedicated G3 scenario uses two fresh disposable labs with different synthetic UID/GID roles. It observes the Backup process under the sandbox, takes its pre-provisioned run.lock before the common lock, checks non-inheritable descriptors and bounded nested-acquisition refusal, calls the verified local capture functions, checks exact archive inventory including intact/damaged pending and refuses unknown temporary files. Old writer stop and old lab/account cleanup precede independent clean restore. The new maintenance config reconciles pending, checks the independently computed inventory, rotates generation and becomes stale. Newly provisioned writer config rejects old requests and admits a fresh request; the remapped Backup reader verifies receipts. Actual qualification requires an authorized external source outside checkout: `PYTHONPATH=src .venv/bin/python -B tests/qualify_disposable.py --disposable --backup-source /absolute/private/input.py --backup-sha <approved-sha256>`. No G3 marker without this input. Never publish the private input or pass operational data. Main qualification NOT RUN.

Only the exact seven selected source segments are staged in the Backup unit, with AST equality and independently pinned input/subset SHA; the whole private script is never staged in the sandbox. The G3 harness checks that lock descriptors are not inherited across an actual exec with close_fds=False, verifies the old cgroup is empty after stopping, and checks metadata for all remapped data files/directories. Runtime public write/recovery functions deny unbound legacy scopes. Historical direct Journal regression fixtures remain internal diagnostics.

G3 uses the externally reviewed capture subset SHA-256 `bb00299fc045e4d262cb63ccd7699b0671e7c18b8f4a604a55e18b32a099d063` (only a fingerprint, no private contents). A different correctly hashed source is rejected unless its selected seven nodes exactly match this reviewed subset. A future change needs new qualification. Current test inventory: 90 total, including 5 actual SDK wire tests. A plain `--disposable` run is only G1/G2 regression, not G3 qualification. No private input has been transferred to any runner.
