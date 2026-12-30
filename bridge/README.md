# Rust crypto bridge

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
panic hook. The bridge holds no state, opens no handles, and does no
dynamic loading. Rust-side copies of the password and salt are held in
`zeroize` containers and wiped on every path; Blood-side copies are
Blood's garbage-collected memory, an accepted residual risk recorded in
the design (the password already exists in the HTTP request body).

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

`cargo test --release`: 9 tests, all passing.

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
