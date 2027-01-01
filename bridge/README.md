# Rust bridge (crypto + SQLite store)

Summary: all cryptography for the Terrarium harness runs in this small
Rust static library, not in Blood. Riley directed this on 2026-12-30
because Blood's standard-library crypto is unaudited. The design is
`~/workspace/terrarium/rust-bridge-design.md`; the security audit is
`~/workspace/terrarium/security-review-rust-bridge-2026-12-30.md`; Riley
approved the five crate cases in that audit. The harness calls this
library through Blood's FFI; `harness.crypto` (crypto.blood) is the
thin Blood-side wrapper, and no code path falls back to Blood
std.crypto for any bridged operation (there is no std.crypto or
std.hash use left in the harness sources).

The same library also hosts the harness's SQLite store (candidate B1:
rusqlite with the bundled SQLite amalgamation, compiled in). That case
is `~/workspace/terrarium/sqlite-vetting-case.md`, its audit is
`security-review-sqlite-case-2026-12-30.md` in the same directory, and
Riley approved B1 on 2026-12-30 under the audit's conditions, which the
store section below records as built. Approving B1 was approving C
code (the amalgamation) with the best provenance available: SQLite's
own release, pinned in the lockfile like everything else here.

## Build order

The bridge builds first; the Blood package links
`bridge/target/release/libterrarium_bridge.a` (see the `ffi:` block in
`../package.blood`).

```sh
cd bridge && cargo build --release && cargo test --release
cd .. && blood test && blood check && blood build
```

Rust toolchain used for the first build: 1.99.1
(`RUSTUP_TOOLCHAIN=1.99.1`, toolchain at `~/.cargo/bin`).

## ABI

Four exports, all `extern "C"`, all taking byte slices as
(pointer, length) pairs with explicit lengths, all returning a status
code. Buffers are caller-provided; a too-small output buffer is an
error, never a truncation, and nothing is written in that case.

| Export | Inputs | Output | Statuses |
|---|---|---|---|
| `tb_blake3` | data | 32-byte digest in caller buffer | 0 ok, -1 buffer too small, -2 invalid input |
| `tb_random` | caller buffer to fill (at most 1,024 bytes) | OS random bytes | 0 ok, -2 over the cap, -4 entropy source failed |
| `tb_password_hash` | password, salt, m (KiB), t, p, output length | PHC string bytes + written count | 0 ok, -1 buffer, -2 invalid, -3 over ceiling, -6 internal |
| `tb_password_verify` | password, stored PHC string | none | 1 match, 0 no match (including malformed or over-ceiling stored strings), -2 invalid input |

Any export can also return -5: a Rust panic was caught at the boundary
(`panic = "unwind"` plus `catch_unwind` at every export). Panic
payloads are discarded and never logged; the bridge installs a silent
panic hook. The crypto half holds no state, opens no handles, and does
no dynamic loading. Rust-side copies of the password and salt are held
in `zeroize` containers and wiped on every path; Blood-side copies are
Blood's garbage-collected memory, an accepted residual risk recorded
in the design (the password already exists in the HTTP request body).
The store half below holds exactly one kind of state: open database
connections, behind opaque random handles.

## Operations and conditions

- Password hashing is argon2id, version 0x13, PHC string output
  (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`). The harness's
  parameter set is m=16384 KiB, t=3, p=4, 32-byte output (RFC 9106
  second recommended set).
- Salt condition (from the audit, Riley-approved form): the harness
  draws the salt through `tb_random` and passes it in, fresh on every
  password-hash call, 16 bytes, never reused or derived. The bridge
  never generates a salt and never enables argon2's own random salt
  generation: the argon2 crate is built without its `getrandom` feature
  (see Cargo.toml), so the salt-generation code path is not in the
  build; hashing goes through `hash_password_with_salt` with the
  caller's salt bytes only.
- Parameter ceilings, checked before any computation on both the hash
  and the verify paths: memory at most 262,144 KiB (256 MiB),
  iterations at most 10, parallelism at most 16. A stored PHC string
  over a ceiling verifies as no match; the harness cannot mint one.
- Secure random is capped at 1,024 bytes per call.
- Password length cap 1,024 bytes; stored-string cap 1,024 bytes;
  salt accepted 8 to 48 bytes (the harness always passes 16);
  hash output length accepted 4 to 64 bytes (the harness passes 32).

## The store (SQLite, candidate B1)

The store exports are the store's own operations, nothing more. No SQL
text crosses the FFI boundary in either direction: each table's INSERT,
SELECT and DELETE statements are fixed inside `src/store.rs`, built only
from static column definitions that mirror `migrations/0001_init.sql`
(the definitions carry each table's primary-key columns too, and a
cargo test compares them against the migration itself, column for
column and key for key), and every value travels as a bound parameter.
Eighteen exports in total: four crypto, twelve store, two host
operations (below). There is no
extension-loading surface reachable from the bridge: rusqlite is
built without the `load_extension` feature and no export can load
one. (The bundled amalgamation is compiled with the capability
present at the C level, libsqlite3-sys's default; it stays
unreachable because the feature is off, no export exposes it, and
no SQL text crosses the FFI.)

## The host operations (the VM driver's transports)

Two std-only exports in `src/host.rs`, added for the VM layer
(driver.blood). No new crates enter the tree for them.

| Export | Meaning | Statuses beyond the shared set |
|---|---|---|
| `tb_run_command` | run a host command (argument blob: u32 count, then per argument a u32 length and its UTF-8 bytes; the first argument is the program, executed directly, never through a shell) and capture its exit code or signal and its stdout/stderr, each reported with its true length under the usual buffer rules and a 1 MiB capture ceiling; a `timeout_ms` bound kills the command past it (0 or an over-ceiling value means the bridge's 300-second ceiling) | -9 IO (including spawn failure), -3 ceiling, -11 timeout |
| `tb_unix_http` | one HTTP request over a Unix domain socket (the Firecracker API shape): method, path, and body in; the HTTP status and the response body out under the usual buffer rules; 5-second IO timeouts; method and path are validated as single tokens so no second request can be smuggled into the head | -9 IO, -10 connection (nothing listening at the socket; polling callers read this as pending, not failure) |

| Export | Meaning | Statuses beyond the shared set |
|---|---|---|
| `tb_store_open` | open or create the database at a path; out slots `[handle, fresh, id_counter]` | -7 permissions, -8 corrupt |
| `tb_store_close` | close the connection for a handle | |
| `tb_store_begin` / `tb_store_commit` / `tb_store_rollback` | the persist transaction; rollback with none open is a no-op success | |
| `tb_store_put_counter` | store the harness's id counter (bridge meta table) | |
| `tb_store_clear` | delete every row of one table (the snapshot wipe) | |
| `tb_store_put` | insert one encoded row into one table, updating the row in place when its primary key already exists (an upsert; never a delete-and-reinsert, so ON DELETE CASCADE children are untouched) | |
| `tb_store_delete` | delete one row by primary key; the key blob is the row encoding restricted to the key columns, in key order; a key that does not exist is a successful no-op | |
| `tb_store_count` | count one table's rows | |
| `tb_store_get` | read one row by position (rowid order), encoded; two-phase buffer like `tb_password_hash` | -1 with the needed size reported |
| `tb_store_backup` | snapshot the whole database to a destination path | -7 permissions |

Two statuses are new with the store: **-7 (`TB_ERR_PERM`)**, the
database directory or file has wider permissions than allowed (below);
**-8 (`TB_ERR_CORRUPT`)**, the integrity check failed or the database
is not at the expected schema version. SQL errors map to -6, malformed
row encodings and unknown handles or table ids to -2.

**Handles.** The connection lives in a bridge-side registry keyed by a
random nonzero u64 token (drawn through getrandom). Blood holds only
the token; it cannot fabricate one, and a closed or unknown handle is
an error, never a new connection.

**Row encoding.** Rows cross the FFI as one blob per row, fields in
DDL column order, one tag byte per field: 0 = NULL, 1 = text (u32
little-endian length + UTF-8 bytes), 2 = integer (i64 little-endian;
bools as 0/1), 3 = real (f64 bits as u64 little-endian). The bridge
validates each tag against the table's static column types and rejects
short or trailing data. Table ids 0 to 31 are the migration's tables
in DDL order (accounts = 0 through loop_state = 31); `store.blood`
carries the same ids as constants.

**Open sequence, in order.** The parent directory is created 0700 if
missing and must be exactly 0700 if present; the file is created 0600
if missing and must be exactly 0600 if present (wider is a hard error,
-7: the database file is credential material). Then, on the
connection: busy timeout **5,000 ms** (named, not defaulted: the
harness is one writer, so contention is only a backup or checkpoint
overlapping a write); `PRAGMA foreign_keys = ON`, verified by readback
(enforcement is per-connection and off by default, so the bridge sets
and proves it on every open); `PRAGMA synchronous = FULL`;
`PRAGMA journal_mode = WAL`, verified to have taken. A database with
no application tables is fresh: the migration (embedded from
`migrations/0001_init.sql` at build time, so the repo file stays the
single source) executes and `user_version` is set to 1. An existing
database with `user_version` other than 1 is refused as corrupt.
Finally `PRAGMA integrity_check` must return exactly "ok", or the
open fails with -8. A failed open is a hard error in the harness:
there is no fallback to the in-memory store on any path.

**Foreign keys and the snapshot shape.** The Blood side keeps the
store interface it already had (row vectors behind store.blood's
functions), so persistence is load-at-open plus a whole-state snapshot
at commit points: one transaction that stores the id counter, clears
each table, and re-inserts every row. Inside that transaction the
bridge sets `PRAGMA defer_foreign_keys = ON`, so wipe and re-insert
order does not matter; constraints are fully checked at commit, and
the committed state satisfies every constraint, cascades included. A
cargo test proves a schema cascade actually fires (clearing an
account removes its agent and the agent's session).

**Backup method, as chosen: SQLite's own backup mechanism.** The
audit required a named method, and this is it: `tb_store_backup` runs
rusqlite's `Backup` (the SQLite Online Backup API) from the live
connection to the destination file, so a backup is a consistent
snapshot produced by SQLite itself, never a raw copy of a live WAL
pair. The destination gets the same credential-material handling as
the database (directory 0700, file 0600, checked the same way), and a
backup opens through `tb_store_open` as an already-migrated database.

**What the file holds.** Hashes and references only: password hashes,
token hashes, and `secret_ref` / `credential_secret_ref` pointers into
the secret store. Router key values and MCP credentials in usable form
are never in the database (schema.md). Encryption at rest is
deliberately not part of this approval: protection is the 0700/0600
permissions, checked at open, plus the host and per-agent VM boundary.

**Bridge bookkeeping.** The id counter lives in a bridge-owned table,
`terrarium_meta` (key/value), created by the bridge outside the
application schema and excluded from the fresh-database test. It is
not an application table and schema.md does not describe it.

## The subtle question, settled on source evidence

The design allowed subtle 2.6.1 only if the bridge needed its own
constant-time comparison. It does not, and subtle is not used. At the
pinned versions, verify runs through the `password-hash` crate's
blanket `PasswordVerifier` implementation for PHC strings, which
computes the candidate hash and compares outputs with
`expected_output == computed_output`, where both sides are
`phc::Output`. In phc 0.6.1, `Output`'s `PartialEq` implementation is
`self.ct_eq(other).into()` (the `CtEq` trait from ctutils), and the
type's own documentation states the `PartialEq`/`Eq` implementations
use `CtEq` for constant-time comparison. So the comparison inside the
bridge is constant-time via ctutils in argon2's audited tree, with no
bridge-side comparison and no subtle dependency. Sources:
`password-hash-0.6.1/src/lib.rs` (verify_password blanket impl) and
`phc-0.6.1/src/output.rs` (PartialEq for Output), read from the local
cargo registry source at the pinned versions.

## Dependency tree as implemented (Cargo.lock)

```
terrarium-bridge 0.1.0
├── argon2 0.6.0  (default features off; features: alloc, password-hash, zeroize)
│   ├── base64ct 1.8.3
│   ├── blake2 0.11.0 → digest 0.11.3 → block-buffer 0.12.3, crypto-common 0.2.2,
│   │   ctutils 0.4.9 → cmov 0.5.4; hybrid-array 0.4.16 → typenum 1.20.1
│   ├── cpufeatures 0.3.2
│   ├── password-hash 0.6.1 → phc 0.6.1 (base64ct, ctutils)
│   └── zeroize 1.9.2
├── blake3 1.8.9  (default features off; feature: pure)
│   ├── arrayvec 0.7.9, cfg-if 1.0.5, constant_time_eq 0.6.2, cpufeatures 0.3.2
│   └── build-only: cc 1.16.0 (find-msvc-tools, shlex), rustversion 1.0.23
├── getrandom 0.4.4 → cfg-if 1.0.5, libc 0.2.192
├── rusqlite 0.44.0  (features: bundled, backup; load_extension never enabled)
│   ├── bitflags 2.13.3, fallible-iterator 0.3.0,
│   │   fallible-streaming-iterator 0.1.9, smallvec 1.16.7
│   ├── hashlink 0.12.3 → hashbrown 0.17.2 → foldhash 0.2.0
│   └── libsqlite3-sys 0.41.0 (bundled: the SQLite amalgamation, C,
│       compiled into the library — the deliberate C approval in B1)
│       └── build-only: cc 1.16.0, pkg-config 0.3.34, vcpkg 0.2.15
└── zeroize 1.9.2  (pinned to the exact version argon2's tree carries)
```

Notes on the tree, stated plainly:

- No rand or rand_core anywhere in the tree.
- blake3's `pure` mode: its build script selects the pure-Rust path and
  compiles no C in this build (verified: no object files produced; the
  Rust backend and the portable SIMD code paths behind `pure`). The
  `cc` crate still appears as a build-dependency in the lockfile, and
  `cpufeatures` as a target dependency on x86_64 (blake3 uses it for
  feature detection in its portable paths). Neither puts C code in the
  produced library in pure mode; both are recorded here because the
  lockfile carries them.
- zeroize is pinned with `=1.9.2`, the exact version argon2 0.6.0's
  tree resolved, per the approved case ("zeroize at the version
  argon2's tree carries").

## Tests

`cargo test --release`: 25 tests, all passing (9 crypto, 16 store).

Store tests: the static column definitions match the migration column
for column, primary keys included; fresh open migrates (user_version 1, WAL confirmed from a
second connection) and reopen does not re-migrate; put/get roundtrips
are byte-exact, including REAL and NULL fields; a put of an existing
key updates the row in place, and re-putting a parent row leaves its
ON DELETE CASCADE children standing; delete removes exactly
one row by a single-column key and by gateway_dedupe's four-column
composite key, a delete of a nonexistent key is a successful no-op, and
malformed key blobs (wrong tag, trailing bytes) are rejected; a hostile username
(`x'); DROP TABLE accounts;--`) roundtrips verbatim as a bound value
and the table survives; the foreign-key cascade proof (account clear
removes agent and session); durability of rows and the id counter
across close and reopen; transaction rollback; a damaged database
fails closed (page damage gives the corrupt status from the integrity
check, a destroyed header magic gives a hard error, never a silent
open); wider permissions are refused (directory 0755 and file 0644
both give -7); a backup produced through the backup mechanism opens as
an already-migrated database with its rows intact; bad handles, bad
table ids, and malformed rows are rejected.

- BLAKE3 known answers: the official test vectors for the empty input
  and "abc", plus "hello". (My first draft of the "abc" and "hello"
  constants was wrong from memory; the values in the test were verified
  against two independent implementations, the Rust crate and Blood's
  std blake3, which agree byte-for-byte, and the empty-input value is
  the published official vector.)
- Argon2id known answer: the PHC test vector from the reference
  implementation's PHC string suite, as shipped in the argon2 crate's
  own tests (password "password", salt "somesalt", m=65536, t=2, p=1,
  32-byte output), checked in both the hash and verify directions, plus
  wrong-password and over-ceiling-parameter rejections. Deviation,
  recorded: the RFC 9106 section 5.3 test vector needs a secret key and
  associated data inputs, which the bridge deliberately does not
  expose, so the reference implementation's published PHC vectors are
  the bridge-level known answers instead.
- Ceilings rejected before computing; small buffers error without
  writing; random cap enforced and outputs differ across calls; the
  panic guard returns the panic status (in-process test).

## FFI spike (step 1, passed before the bridge was built)

The spike that proved Blood v0.0.22's FFI can carry this surface is in
`spike/` (Rust staticlib + Blood package; build the Rust side, copy
`libspikelib.a` into `spike/bloodpkg/lib/`, then
`blood build spike.main` there). Result, run 2026-12-30:

- Byte slice in, caller buffer out, status return: reversed "hello" to
  "olleh", status 0.
- Too-small caller buffer: status -1, nothing written.
- Forced panic inside `catch_unwind` (panic = "unwind"): Blood
  received status -2 and the process stayed alive, exit 0. The spike's
  default panic hook printed the panic message to stderr; the real
  bridge installs a silent hook so payloads are never logged.

Mechanics the spike established: the package's `ffi:` block lists
symbols and a per-OS `Link` (libs, lib_dirs inside the package);
extern services are declared with `= "c_symbol"` per operation; an
entry cannot list an extern service in its own `needs` — roots
(main, tests) `provide` it and every other function threads it in its
`needs` row; mutable out-parameters are passed as
`mut vec.view_of_mut()`.
