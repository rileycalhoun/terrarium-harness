use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

// Status codes: 0 ok, negative = error.
pub const SPIKE_OK: i32 = 0;
pub const SPIKE_ERR_BUFFER: i32 = -1;
pub const SPIKE_ERR_PANIC: i32 = -2;

/// Reverse `input` into `out`. Returns 0 on success, -1 if out is too small
/// (never truncates).
#[no_mangle]
pub extern "C" fn spike_reverse(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| {
        let input = if input_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(input, input_len) }
        };
        if out_cap < input.len() {
            return SPIKE_ERR_BUFFER;
        }
        let out_slice = if out_cap == 0 {
            &mut [][..]
        } else {
            unsafe { slice::from_raw_parts_mut(out, out_cap) }
        };
        for (i, b) in input.iter().enumerate() {
            out_slice[input.len() - 1 - i] = *b;
        }
        if !out_len.is_null() {
            unsafe { *out_len = input.len() };
        }
        SPIKE_OK
    })) {
        Ok(code) => code,
        Err(_) => SPIKE_ERR_PANIC,
    }
}

/// Deliberately panics inside catch_unwind; must return SPIKE_ERR_PANIC and
/// leave the process alive.
#[no_mangle]
pub extern "C" fn spike_panic() -> i32 {
    match catch_unwind(|| -> i32 { panic!("spike forced panic") }) {
        Ok(code) => code,
        Err(_) => SPIKE_ERR_PANIC,
    }
}
