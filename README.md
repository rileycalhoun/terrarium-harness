# Terrarium Harness

The service core for Terrarium, written in [Blood](https://github.com/) (pinned
v0.0.28). It implements the decided Terrarium design documents `schema.md` and
`api-contract.md`: accounts, agents, runs, the event stream, feature flags,
the VM lifecycle, and the agent-to-agent gateway.

## What is here

- `api.blood` — the eleven contract endpoints as a transport-agnostic core:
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
- `bridge/` — the Rust crypto bridge: a small static library with a
  narrow C ABI (argon2id, BLAKE3, OS entropy), vetted and approved as
  five crate cases. Its README carries the ABI, the build order, and
  the audit conditions.
- `stubs.blood` — the model-call and VM boundaries. No real model router
  or Firecracker integration yet; the stubs drive every state transition
  the API and statuses depend on.
- `migrations/0001_init.sql` — the canonical SQLite schema from
  `schema.md`, table for table.

## Persistence today

The store is in-memory behind the interface in `store.blood`; rows live as
long as the process does. The SQLite schema is ready in `migrations/`, but
the SQLite binding itself is external code, and under the project's
Blood-first rule no external dependency is implemented until it has been
vetted and approved. The same rule is why the server speaks plain HTTP
locally for now: TLS arrives with a vetted package, and the core stays
transport-agnostic until then.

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
build. Nothing here deploys anywhere yet.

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
