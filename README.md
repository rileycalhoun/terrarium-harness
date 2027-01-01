# Terrarium Harness

The service core for Terrarium, written in [Blood](https://github.com/) (pinned
v0.0.28). It implements the decided Terrarium design documents `schema.md` and
`api-contract.md`: accounts, agents, runs, the event stream, feature flags,
the VM lifecycle, and the agent-to-agent gateway.

## What is here

- `api.blood` — the twenty-two contract endpoints as a transport-agnostic core (the original eleven, plus the nine connection endpoints, plus the two account lifecycle endpoints):
  request in, response out, the settled shapes and error codes.
- `server.blood` — a small HTTP transport on Blood's std sockets, plus the
  held-open SSE stream for run events (replay via `Last-Event-ID`,
  heartbeats, run-end coalescing).
- `engine.blood` — agents, sessions, runs: one run at a time per agent,
  send-order queueing, send idempotency, the one-retry model-call rule,
  account concurrency limits, derived agent statuses.
- `gateway.blood` — the A2A gateway: per-context ordered log with
  gateway-stamped sequence numbers, dedupe, atomic start, supersede
  handling, delivery positions, audit log, and cross-account connections
  (30-day request expiry, blocks, the hard cut on removal).
- `store.blood` — the persistence layer behind an internal interface.
- `crypto.blood` — the thin wrapper over the Rust bridge: password
  hashing (argon2id, PHC format), token hashing, cohort bucketing. All
  cryptography runs in the bridge, not Blood std (see `bridge/`).
- `bridge/` — the Rust bridge: a small static library with a narrow
  C ABI. It carries all cryptography (argon2id, BLAKE3, OS entropy),
  vetted and approved as five crate cases, and the SQLite store
  (rusqlite with the bundled amalgamation, candidate B1, approved
  2026-12-30). Its README carries the ABI, the build order, and the
  audit conditions for both halves.
- `stubs.blood` — the model-call boundary. No real model router yet;
  the stub drives every model-call state transition the API and
  statuses depend on.
- `driver.blood` — the VM driver: the harness side of the Firecracker
  VM layer (design section 04). In real mode (main sets it when
  TERRARIUM_VM_ROOT is configured) it fills each VM's host paths,
  asks the narrow host-side helper to perform the jailer's
  privileged setup, configures and starts the VM over its API
  socket, polls the boot to completion, tears VMs down on agent
  deletion, and reconciles records against live processes at
  startup. Its scripted mode reproduces the old VM stub's boot
  outcomes for the engine tests and is never selected implicitly.
  The guest channel (vsock, V2), snapshots and resume (V3), and
  egress rules (V4) are later steps of the VM layer plan.
- `migrations/0001_init.sql` — the canonical SQLite schema from
  `schema.md`, table for table.

## Persistence today

The store is SQLite, inside the Rust bridge (candidate B1 in
`~/workspace/terrarium/sqlite-vetting-case.md`, audited in
`security-review-sqlite-case-2026-12-30.md`, approved by Riley
2026-12-30). `store.blood`'s interface is unchanged: the engine,
gateway, and API still work on the in-memory row vectors, `open_db`
loads every table from SQLite at startup, and `persist_db` writes the
changes since the last commit back in one bridge transaction at the
server's commit points (after each request's pumps, and inside the
events-stream loop): it diffs the vectors against a shadow of the
last persisted state (primary-key hex -> encoded row, built by
`open_db` from the rows it loads), puts new and changed rows through
the bridge's upsert, and deletes vanished rows by key. Unchanged rows
are not written at all; the shadow swaps only after a commit lands,
so a failed persist replays the same diff next time. No SQL text crosses the FFI; the bridge exports the store's own
operations with fixed parameterised statements. The database file is
named by `TERRARIUM_DB_PATH` (default `data/harness.db`), created with
directory 0700 and file 0600 permissions and checked on every open;
WAL journal mode, synchronous FULL, a 5,000 ms busy timeout, foreign
keys on, and an integrity check at open are all set and verified in
the bridge. The schema's closed state, kind, and outcome columns carry
CHECK constraints with schema.md's exact value sets, so an out-of-set
value is rejected by the database itself. Invite codes are stored only
as hashes, like device tokens. A failed open is a hard startup
failure: there is no fallback to the in-memory store (which remains
only as the tests' store, behind a zero handle). Backups go through
`backup_db`, which uses SQLite's own backup mechanism, never a raw
copy of a live WAL pair, and they now run: the harness takes one copy
per calendar day into a `backups/` directory beside the database file,
verifies each copy by opening it through the bridge before calling it
a backup, appends one line per run to `backups/run-record.log`, and
removes copies past the 7-day rotation (sections 14 and 39). A failed
backup is recorded as failed and never blocks serving. The migration
in `migrations/` runs at first open. TLS is still a later phase: the
server speaks plain HTTP locally for now, and the
core stays transport-agnostic until then.

## Build and test

```sh
cd bridge && cargo build --release && cargo test --release && cd ..
blood test    # the contract test suites
blood check
blood lint
blood build
```

The bridge builds first: the Blood package links
`bridge/target/release/libterrarium_bridge.a`.

Run it locally with `PORT=8080 TERRARIUM_INVITE=<code> ./harness` after a
build. Nothing here deploys anywhere yet. The invite code is stored only
as its hash, and the hash gives a leaked database no resistance beyond
the code's own entropy: a human-chosen code is fine for a throwaway local
instance, but any instance that leaves the operator's own machine must
seed a generated code, token-strength (32 random bytes or the equivalent
in a generated string), never a human-chosen one.

## Working in this repo

All changes land through pull requests; `main` is protected and merges
come only through PRs. CI (`.github/workflows/ci.yml`) runs the full
verification above on every PR and is a required check. CI installs the
Blood toolchain pinned in this repo's `blood-version` file from the
upstream Blood project's release archive (anomalyco/blood), verified
against the SHA-256 sums published in the same release. The daily
toolchain watch moves that pin only after a new version passes
verification against the Oxide tests and this repo's tests; CI follows
the pin. In CI the lint step fails only on error-severity findings; the
advisory backlog (warnings and advice, currently zero errors) is
reported in the step log.
