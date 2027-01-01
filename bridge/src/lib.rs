//! Terrarium harness crypto bridge.
//!
//! A small static library exposing the harness's crypto, store, and
//! host operations over a C ABI, called
//! from the Blood harness through Blood's FFI (`extern service`). The full
//! design and audit trail live in `~/workspace/terrarium/
//! rust-bridge-design.md` and `security-review-rust-bridge-2026-12-30.md`;
//! the ABI contract and implementation notes live in this crate's
//! README.md.
//!
//! Rules held here:
//! - No state, no callbacks into Blood, no dynamic loading.
//! - Caller-provided output buffers; a too-small buffer is an error,
//!   never a truncation.
//! - Every export runs inside `catch_unwind` (the crate is built with
//!   `panic = "unwind"`); a panic becomes `TB_ERR_PANIC` and its payload
//!   is discarded. A silent panic hook is installed so panic payloads are
//!   never logged anywhere in the process.
//! - Secret bytes copied in are zeroed on every path (`zeroize`).
//! - The bridge never generates a salt: operation 1's salt is drawn by
//!   the harness through operation 5 and passed in. The argon2 crate's
//!   own random salt generation is not enabled (its `getrandom` /
//!   `rand_core` features are off; see README.md).

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use std::sync::Once;

use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Algorithm, Argon2, Params, Version,
};
use zeroize::Zeroizing;

// Status codes returned by every export. `TB_VERIFY_MATCH` is only used
// by `tb_password_verify`, where 0 means "no match" (including malformed
// or over-ceiling stored hashes) and negative values are bridge errors.
pub const TB_OK: i32 = 0;
pub const TB_VERIFY_MATCH: i32 = 1;
pub const TB_ERR_BUFFER: i32 = -1;
pub const TB_ERR_INVALID: i32 = -2;
pub const TB_ERR_CEILING: i32 = -3;
pub const TB_ERR_RANDOM: i32 = -4;
pub const TB_ERR_PANIC: i32 = -5;
pub const TB_ERR_INTERNAL: i32 = -6;
// Store statuses (see store.rs).
pub const TB_ERR_PERM: i32 = -7;
pub const TB_ERR_CORRUPT: i32 = -8;

mod host;
mod store;

pub use host::{TB_ERR_CONN, TB_ERR_IO};

// Parameter ceilings (design item 3): rejected before computing, on the
// hash and verify operations alike. Headroom above the RFC 9106 second
// recommended set the harness uses (16 MiB, 3 iterations, 4 lanes).
pub const MAX_MEM_KIB: u32 = 256 * 1024;
pub const MAX_ITER: u32 = 10;
pub const MAX_PAR: u32 = 16;

// Per-operation maximum sizes (part of the ABI; see README.md).
pub const MAX_PASSWORD_LEN: usize = 1024;
pub const MAX_RANDOM_LEN: usize = 1024;
pub const MAX_STORED_LEN: usize = 1024;
pub const BLAKE3_OUT_LEN: usize = 32;
// Salt bounds are the PHC salt bounds the argon2 stack itself enforces
// (phc `Salt::MIN_LENGTH`/`MAX_LENGTH`). The harness always passes
// exactly 16 bytes, drawn fresh per hash call through `tb_random`.
pub const MIN_SALT_LEN: usize = 8;
pub const MAX_SALT_LEN: usize = 48;
pub const MIN_HASH_LEN: u32 = 4;
pub const MAX_HASH_LEN: u32 = 64;

/// Install the silent panic hook once, then run `f` inside
/// `catch_unwind`. Panic payloads are discarded, never logged.
pub(crate) fn guard(f: impl FnOnce() -> i32) -> i32 {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|_| {}));
    });
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(_) => TB_ERR_PANIC,
    }
}

/// Borrow an input slice. A null pointer is only acceptable with a zero
/// length (Blood passes `(NULL, 0)` for an empty slice).
pub(crate) fn input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        if len == 0 {
            Some(&[])
        } else {
            None
        }
    } else {
        Some(unsafe { slice::from_raw_parts(ptr, len) })
    }
}

/// Borrow an output slice. Same null rule as `input`.
pub(crate) fn output<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]> {
    if ptr.is_null() {
        if len == 0 {
            Some(&mut [])
        } else {
            None
        }
    } else {
        Some(unsafe { slice::from_raw_parts_mut(ptr, len) })
    }
}

/// Operation 4: BLAKE3 of `input` into `out` (exactly 32 bytes).
///
/// C ABI: `tb_blake3(input, input_len, out, out_cap) -> status`
#[no_mangle]
pub extern "C" fn tb_blake3(
    input_ptr: *const u8,
    input_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    guard(|| {
        let Some(bytes) = input(input_ptr, input_len) else {
            return TB_ERR_INVALID;
        };
        if out_cap < BLAKE3_OUT_LEN {
            return TB_ERR_BUFFER;
        }
        let Some(out) = output(out_ptr, out_cap) else {
            return TB_ERR_INVALID;
        };
        let digest = blake3::hash(bytes);
        out[..BLAKE3_OUT_LEN].copy_from_slice(digest.as_bytes());
        TB_OK
    })
}

/// Operation 5: `out_len` bytes from the operating system's random
/// source (getrandom). Capped at 1,024 bytes per call.
///
/// C ABI: `tb_random(out, out_len) -> status`
#[no_mangle]
pub extern "C" fn tb_random(out_ptr: *mut u8, out_len: usize) -> i32 {
    guard(|| {
        if out_len > MAX_RANDOM_LEN {
            return TB_ERR_INVALID;
        }
        let Some(out) = output(out_ptr, out_len) else {
            return TB_ERR_INVALID;
        };
        match getrandom::fill(out) {
            Ok(()) => TB_OK,
            Err(_) => TB_ERR_RANDOM,
        }
    })
}

/// Operation 1: argon2id password hash, PHC string out.
///
/// The salt is passed in (drawn by the harness through `tb_random`,
/// fresh on every call); the bridge never generates one. Parameters are
/// checked against the ceilings before computing.
///
/// C ABI: `tb_password_hash(pw, pw_len, salt, salt_len, mem_kib, iter,
/// par, hash_len, out, out_cap, out_written) -> status`
#[no_mangle]
pub extern "C" fn tb_password_hash(
    pw_ptr: *const u8,
    pw_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    mem_kib: u32,
    iter: u32,
    par: u32,
    hash_len: u32,
    out_ptr: *mut u8,
    out_cap: usize,
    out_written: *mut usize,
) -> i32 {
    guard(|| {
        if mem_kib > MAX_MEM_KIB || iter > MAX_ITER || par > MAX_PAR {
            return TB_ERR_CEILING;
        }
        if pw_len > MAX_PASSWORD_LEN
            || !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt_len)
            || !(MIN_HASH_LEN..=MAX_HASH_LEN).contains(&hash_len)
        {
            return TB_ERR_INVALID;
        }
        let (Some(pw), Some(salt)) = (input(pw_ptr, pw_len), input(salt_ptr, salt_len)) else {
            return TB_ERR_INVALID;
        };
        // Own the secret bytes so the copies are zeroed on every path.
        let pw = Zeroizing::new(pw.to_vec());
        let salt = Zeroizing::new(salt.to_vec());

        let Ok(params) = Params::new(mem_kib, iter, par, Some(hash_len as usize)) else {
            return TB_ERR_INVALID;
        };
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let Ok(hash) = argon.hash_password_with_salt(&pw, &salt) else {
            return TB_ERR_INTERNAL;
        };
        let phc = hash.to_string();
        if phc.len() > out_cap {
            return TB_ERR_BUFFER;
        }
        let Some(out) = output(out_ptr, out_cap) else {
            return TB_ERR_INVALID;
        };
        out[..phc.len()].copy_from_slice(phc.as_bytes());
        if !out_written.is_null() {
            unsafe { *out_written = phc.len() };
        }
        TB_OK
    })
}

/// Operation 2: verify a password against a stored PHC string.
///
/// Returns `TB_VERIFY_MATCH` (1) on match, `TB_OK` (0) on no match —
/// including a malformed stored string or one whose parameters exceed
/// the ceilings, which is rejected before computing. Negative values
/// are bridge errors; the harness treats anything but 1 as no match.
///
/// C ABI: `tb_password_verify(pw, pw_len, stored, stored_len) -> status`
#[no_mangle]
pub extern "C" fn tb_password_verify(
    pw_ptr: *const u8,
    pw_len: usize,
    stored_ptr: *const u8,
    stored_len: usize,
) -> i32 {
    guard(|| {
        if pw_len > MAX_PASSWORD_LEN || stored_len > MAX_STORED_LEN {
            return TB_OK; // no match; do not even parse oversized input
        }
        let (Some(pw), Some(stored)) = (input(pw_ptr, pw_len), input(stored_ptr, stored_len))
        else {
            return TB_ERR_INVALID;
        };
        let Ok(stored_str) = core::str::from_utf8(stored) else {
            return TB_OK; // malformed stored hash: no match
        };
        let Ok(parsed) = PasswordHash::new(stored_str) else {
            return TB_OK; // malformed stored hash: no match
        };
        // Only bridge-minted argon2id strings are legitimate stored
        // values (Security Auditor low note, PR #2 review): a stored
        // string naming another algorithm (argon2d, argon2i) is no
        // match, never computed as that algorithm.
        if parsed.algorithm.as_str() != "argon2id" {
            return TB_OK;
        }
        // Ceilings before computing (design item 3): a corrupt or
        // hostile stored string must not make this process allocate or
        // run beyond them. Missing parameters fall back to the argon2
        // defaults, which are inside the ceilings.
        let params = &parsed.params;
        let over = |name: &str, max: u32| params.get_decimal(name).map(|v| v > max).unwrap_or(false);
        if over("m", MAX_MEM_KIB) || over("t", MAX_ITER) || over("p", MAX_PAR) {
            return TB_OK; // over ceiling: verify failure, no computing
        }
        let pw = Zeroizing::new(pw.to_vec());
        match Argon2::default().verify_password(&pw, stored_str) {
            Ok(()) => TB_VERIFY_MATCH,
            Err(_) => TB_OK,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn blake3_of(bytes: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let status = tb_blake3(bytes.as_ptr(), bytes.len(), out.as_mut_ptr(), out.len());
        assert_eq!(status, TB_OK);
        out
    }

    #[test]
    fn blake3_known_answers() {
        // Official BLAKE3 test vectors (test_vectors.json): the empty
        // input and "abc". The patterned-input vectors are exercised by
        // the blake3 crate's own suite; these two pin the FFI path.
        assert_eq!(
            hex(&blake3_of(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex(&blake3_of(b"abc")),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        assert_eq!(
            hex(&blake3_of(b"hello")),
            "ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f"
        );
    }

    #[test]
    fn blake3_small_buffer_is_an_error() {
        let mut out = [0u8; 16];
        let status = tb_blake3(b"x".as_ptr(), 1, out.as_mut_ptr(), out.len());
        assert_eq!(status, TB_ERR_BUFFER);
    }

    #[test]
    fn random_cap_and_uniqueness() {
        let mut buf = vec![0u8; MAX_RANDOM_LEN + 1];
        assert_eq!(tb_random(buf.as_mut_ptr(), buf.len()), TB_ERR_INVALID);
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        assert_eq!(tb_random(a.as_mut_ptr(), a.len()), TB_OK);
        assert_eq!(tb_random(b.as_mut_ptr(), b.len()), TB_OK);
        assert_ne!(a, b);
        assert_eq!(tb_random(std::ptr::null_mut(), 0), TB_OK);
    }

    // Published known-answer vector from the Argon2 reference
    // implementation's PHC test suite (the same strings shipped in the
    // argon2 crate's tests/phc_strings.rs): password "password", salt
    // "somesalt", m=65536, t=2, p=1, 32-byte output.
    const KAT_PHC: &str =
        "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";

    fn hash_with(pw: &[u8], salt: &[u8], mem: u32, iter: u32, par: u32) -> (i32, String) {
        let mut out = vec![0u8; 256];
        let mut written: usize = 0;
        let status = tb_password_hash(
            pw.as_ptr(),
            pw.len(),
            salt.as_ptr(),
            salt.len(),
            mem,
            iter,
            par,
            32,
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        );
        out.truncate(written);
        (status, String::from_utf8(out).unwrap_or_default())
    }

    #[test]
    fn password_hash_known_answer() {
        let (status, phc) = hash_with(b"password", b"somesalt", 65536, 2, 1);
        assert_eq!(status, TB_OK);
        assert_eq!(phc, KAT_PHC);
    }

    #[test]
    fn password_verify_known_answers() {
        let stored = KAT_PHC.as_bytes();
        assert_eq!(
            tb_password_verify(b"password".as_ptr(), 8, stored.as_ptr(), stored.len()),
            TB_VERIFY_MATCH
        );
        assert_eq!(
            tb_password_verify(b"passw0rd".as_ptr(), 8, stored.as_ptr(), stored.len()),
            TB_OK
        );
        // Malformed stored strings are no match, never a match or error.
        assert_eq!(
            tb_password_verify(b"password".as_ptr(), 8, b"garbage".as_ptr(), 7),
            TB_OK
        );
        assert_eq!(
            tb_password_verify(b"password".as_ptr(), 8, std::ptr::null(), 0),
            TB_OK
        );
    }

    #[test]
    fn password_roundtrip_harness_params() {
        // The harness's own parameter set (RFC 9106 second set) with a
        // fresh 16-byte salt, as crypto.blood drives it.
        let mut salt = [0u8; 16];
        assert_eq!(tb_random(salt.as_mut_ptr(), salt.len()), TB_OK);
        let (status, phc) = hash_with(b"correct horse", &salt, 16384, 3, 4);
        assert_eq!(status, TB_OK);
        assert!(phc.starts_with("$argon2id$v=19$m=16384,t=3,p=4$"));
        let stored = phc.as_bytes();
        assert_eq!(
            tb_password_verify(b"correct horse".as_ptr(), 13, stored.as_ptr(), stored.len()),
            TB_VERIFY_MATCH
        );
        assert_eq!(
            tb_password_verify(b"wrong horse".as_ptr(), 11, stored.as_ptr(), stored.len()),
            TB_OK
        );
    }

    #[test]
    fn ceilings_rejected_before_computing() {
        // Hash side: each parameter just over its ceiling.
        assert_eq!(
            hash_with(b"pw", &[7u8; 16], MAX_MEM_KIB + 1, 3, 4).0,
            TB_ERR_CEILING
        );
        assert_eq!(
            hash_with(b"pw", &[7u8; 16], 16384, MAX_ITER + 1, 4).0,
            TB_ERR_CEILING
        );
        assert_eq!(
            hash_with(b"pw", &[7u8; 16], 16384, 3, MAX_PAR + 1).0,
            TB_ERR_CEILING
        );
        // Verify side: a stored string demanding over-ceiling memory is
        // a no-match answer, returned without computing (this test
        // finishing at all is the evidence: honouring m=999999999
        // would try to allocate about a terabyte).
        let hostile =
            "$argon2id$v=19$m=999999999,t=3,p=4$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
        let stored = hostile.as_bytes();
        assert_eq!(
            tb_password_verify(b"password".as_ptr(), 8, stored.as_ptr(), stored.len()),
            TB_OK
        );
    }

    #[test]
    fn hash_small_buffer_is_an_error_never_truncation() {
        let mut out = vec![0u8; 16];
        let mut written: usize = 12345;
        let status = tb_password_hash(
            b"password".as_ptr(),
            8,
            b"somesalt".as_ptr(),
            8,
            65536,
            2,
            1,
            32,
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        );
        assert_eq!(status, TB_ERR_BUFFER);
        assert_eq!(written, 12345); // untouched on the error path
    }

    #[test]
    fn guard_turns_panics_into_status() {
        // The FFI-level forced-panic proof lives in the spike (see
        // README.md); this pins the same mechanism inside the bridge.
        let status = guard(|| -> i32 { panic!("bridge test panic") });
        assert_eq!(status, TB_ERR_PANIC);
    }
}
