//! Host operations for the VM driver: running a host command with
//! captured output, and an HTTP request over a Unix domain socket.
//!
//! These are the two transports the harness's VM driver (driver.blood)
//! is built on: the command runner invokes the narrow host-side helper
//! that performs the jailer's privileged setup, and the Unix-socket
//! HTTP client talks to a Firecracker API socket. Both are std-only;
//! no new crates enter the tree for them.
//!
//! The bridge discipline holds: caller-provided buffers, a too-small
//! buffer is `TB_ERR_BUFFER` with the needed length reported (never a
//! truncation), sizes are capped (`TB_ERR_CEILING` past the cap), and
//! every export runs inside the panic guard.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::{guard, input, output, TB_ERR_BUFFER, TB_ERR_CEILING, TB_ERR_INTERNAL, TB_ERR_INVALID, TB_OK};

/// Transport failure that is not "not there yet" (spawn failure, IO
/// error mid-request, timeout).
pub const TB_ERR_IO: i32 = -9;
/// The Unix socket could not be connected: nothing is listening there
/// (yet, or any more). Polling callers treat this as "pending", not as
/// a failure.
pub const TB_ERR_CONN: i32 = -10;
/// The command ran past its time bound and was killed.
pub const TB_ERR_TIMEOUT: i32 = -11;
/// The bridge's own ceiling on a command's time bound (5 minutes);
/// a caller asking for more gets this, and 0 asks for the ceiling.
pub const MAX_TIMEOUT_MS: u64 = 300_000;

const MAX_ARGS: usize = 64;
const MAX_ARG_LEN: usize = 8192;
/// Capture/response ceiling per stream or body: 1 MiB.
const MAX_CAPTURE: usize = 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

fn read_u32le(bytes: &[u8], at: usize) -> Option<usize> {
    let b = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
}

/// Decode the argument blob: u32 count, then per argument a u32 length
/// and that many UTF-8 bytes. Trailing bytes are invalid.
fn decode_args(blob: &[u8]) -> Option<Vec<String>> {
    let count = read_u32le(blob, 0)?;
    if count == 0 || count > MAX_ARGS {
        return None;
    }
    let mut at = 4;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let len = read_u32le(blob, at)?;
        at += 4;
        if len > MAX_ARG_LEN {
            return None;
        }
        let raw = blob.get(at..at + len)?;
        at += len;
        args.push(std::str::from_utf8(raw).ok()?.to_string());
    }
    if at != blob.len() {
        return None;
    }
    Some(args)
}

/// Read a stream to EOF on a thread, storing up to MAX_CAPTURE bytes
/// and reporting the true total (which may exceed what was stored).
fn drain(mut stream: impl Read + Send + 'static) -> std::thread::JoinHandle<(Vec<u8>, usize)> {
    std::thread::spawn(move || {
        let mut stored = Vec::new();
        let mut total = 0usize;
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total += n;
                    if stored.len() < MAX_CAPTURE {
                        let take = n.min(MAX_CAPTURE - stored.len());
                        stored.extend_from_slice(&buf[..take]);
                    }
                }
                Err(_) => break,
            }
        }
        (stored, total)
    })
}

fn write_out(bytes: &[u8], total: usize, out_ptr: *mut u8, out_cap: usize, written_ptr: *mut u64) -> i32 {
    if total > MAX_CAPTURE {
        return TB_ERR_CEILING;
    }
    let Some(written) = output(written_ptr as *mut u8, 8) else {
        return TB_ERR_INVALID;
    };
    written[..8].copy_from_slice(&(total as u64).to_le_bytes());
    if out_cap < total {
        return TB_ERR_BUFFER;
    }
    let Some(out) = output(out_ptr, out_cap) else {
        return TB_ERR_INVALID;
    };
    out[..total].copy_from_slice(&bytes[..total]);
    TB_OK
}

/// Run a host command and capture its output. The argument blob's
/// first argument is the program. `code_out` receives two i64 values:
/// the exit code (or -1 when the process died by signal) and the
/// signal number (or 0). `timeout_ms` bounds the run: past it the
/// command is killed and the status is `TB_ERR_TIMEOUT`; 0 (or a
/// value past the bridge ceiling) means the ceiling.
///
/// C ABI: `tb_run_command(args, args_len, code_out, stdout, stdout_cap,
/// stdout_written, stderr, stderr_cap, stderr_written, timeout_ms)
/// -> status`
#[no_mangle]
pub extern "C" fn tb_run_command(
    args_ptr: *const u8,
    args_len: usize,
    code_out_ptr: *mut u8,
    _code_out_len: usize,
    stdout_ptr: *mut u8,
    stdout_cap: usize,
    stdout_written_ptr: *mut u64,
    _stdout_written_len: usize,
    stderr_ptr: *mut u8,
    stderr_cap: usize,
    stderr_written_ptr: *mut u64,
    _stderr_written_len: usize,
    timeout_ms: u64,
) -> i32 {
    guard(|| {
        let Some(blob) = input(args_ptr, args_len) else {
            return TB_ERR_INVALID;
        };
        let Some(args) = decode_args(blob) else {
            return TB_ERR_INVALID;
        };
        let Some(code_out) = output(code_out_ptr, 16) else {
            return TB_ERR_INVALID;
        };
        let mut cmd = Command::new(&args[0]);
        cmd.args(&args[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => return TB_ERR_IO,
        };
        let out_thread = drain(child.stdout.take().expect("piped stdout"));
        let err_thread = drain(child.stderr.take().expect("piped stderr"));
        // A bounded wait: a wedged helper must fail, not wedge the
        // caller (the harness's pump is serial). On expiry the child
        // is killed and reaped, and the drains end with its pipes.
        let bound = if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
            MAX_TIMEOUT_MS
        } else {
            timeout_ms
        };
        let deadline = std::time::Instant::now() + Duration::from_millis(bound);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return TB_ERR_TIMEOUT;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => return TB_ERR_IO,
            }
        };
        let (out_bytes, out_total) = out_thread.join().unwrap_or_default();
        let (err_bytes, err_total) = err_thread.join().unwrap_or_default();
        let (code, signal) = match status.code() {
            Some(c) => (c as i64, 0i64),
            None => {
                use std::os::unix::process::ExitStatusExt;
                (-1i64, status.signal().map(|s| s as i64).unwrap_or(0))
            }
        };
        code_out[..8].copy_from_slice(&code.to_le_bytes());
        code_out[8..16].copy_from_slice(&signal.to_le_bytes());
        let rc = write_out(&out_bytes, out_total, stdout_ptr, stdout_cap, stdout_written_ptr);
        if rc != TB_OK {
            return rc;
        }
        write_out(&err_bytes, err_total, stderr_ptr, stderr_cap, stderr_written_ptr)
    })
}

/// One HTTP request over a Unix domain socket (the Firecracker API
/// shape: request in, one response out, connection close). The HTTP
/// status goes to `status_out`; the response body goes to the caller's
/// buffer under the usual rules.
///
/// C ABI: `tb_unix_http(socket, socket_len, method, method_len, path,
/// path_len, body, body_len, status_out, out, out_cap, out_written)
/// -> status`
#[no_mangle]
pub extern "C" fn tb_unix_http(
    socket_ptr: *const u8,
    socket_len: usize,
    method_ptr: *const u8,
    method_len: usize,
    path_ptr: *const u8,
    path_len: usize,
    body_ptr: *const u8,
    body_len: usize,
    status_out_ptr: *mut u8,
    _status_out_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
    out_written_ptr: *mut u64,
    _out_written_len: usize,
) -> i32 {
    guard(|| {
        let (Some(socket), Some(method), Some(path), Some(body)) = (
            input(socket_ptr, socket_len),
            input(method_ptr, method_len),
            input(path_ptr, path_len),
            input(body_ptr, body_len),
        ) else {
            return TB_ERR_INVALID;
        };
        let (Ok(socket), Ok(method), Ok(path)) = (
            std::str::from_utf8(socket),
            std::str::from_utf8(method),
            std::str::from_utf8(path),
        ) else {
            return TB_ERR_INVALID;
        };
        // No request smuggling: method and path are single tokens.
        let token_ok = |t: &str| {
            !t.is_empty()
                && t.len() <= 64
                && t.bytes().all(|b| b.is_ascii_graphic() && b != b' ')
        };
        if !token_ok(method) || !token_ok(path) || !path.starts_with('/') || body.len() > MAX_CAPTURE {
            return TB_ERR_INVALID;
        }
        let mut stream = match UnixStream::connect(socket) {
            Ok(s) => s,
            Err(e) => {
                return match e.kind() {
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => TB_ERR_CONN,
                    _ => TB_ERR_IO,
                }
            }
        };
        let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));
        let head = format!(
            "{method} {path} HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        if stream.write_all(head.as_bytes()).is_err() || stream.write_all(body).is_err() {
            return TB_ERR_IO;
        }
        // Read the response by its own framing, not by
        // connection close: Firecracker's API server keeps the
        // connection alive even when asked to close, so a
        // read-to-EOF loop blocked until the read timeout on the
        // proof's 204 No Content and reported TB_ERR_IO for a
        // call the daemon had executed successfully. Read the
        // head, then exactly the body the framing declares: none
        // for 1xx, 204, and 304; the declared length for
        // content-length; chunk-decoded for chunked; to EOF only
        // when no framing is declared.
        let mut raw: Vec<u8> = Vec::new();
        let mut buf = [0u8; 8192];
        let head_end = loop {
            if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            match stream.read(&mut buf) {
                Ok(0) => return TB_ERR_IO,
                Ok(n) => {
                    if raw.len() + n > MAX_CAPTURE + 65536 {
                        return TB_ERR_CEILING;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(_) => return TB_ERR_IO,
            }
        };
        let head_owned = match std::str::from_utf8(&raw[..head_end - 4]) {
            Ok(t) => t.to_string(),
            Err(_) => return TB_ERR_INTERNAL,
        };
        let mut status: Option<i64> = None;
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        for (i, line) in head_owned.split("\r\n").enumerate() {
            if i == 0 {
                let mut parts = line.splitn(3, ' ');
                let _http = parts.next();
                status = parts.next().and_then(|p| p.parse::<i64>().ok());
            } else {
                let lower = line.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    content_length = v.trim().parse::<usize>().ok();
                }
                if let Some(v) = lower.strip_prefix("transfer-encoding:") {
                    if v.contains("chunked") {
                        chunked = true;
                    }
                }
            }
        }
        let Some(status) = status else {
            return TB_ERR_INTERNAL;
        };
        let no_body = (100..200).contains(&status) || status == 204 || status == 304;
        if no_body {
            raw.truncate(head_end);
        } else if chunked {
            let mut decoded: Vec<u8> = Vec::new();
            let mut pos = head_end;
            let mut failed = false;
            'chunks: loop {
                let line_end = loop {
                    if let Some(p) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                        break pos + p;
                    }
                    match stream.read(&mut buf) {
                        Ok(0) => {
                            failed = true;
                            break 'chunks;
                        }
                        Ok(n) => {
                            if raw.len() + n > MAX_CAPTURE + 65536 {
                                return TB_ERR_CEILING;
                            }
                            raw.extend_from_slice(&buf[..n]);
                        }
                        Err(_) => return TB_ERR_IO,
                    }
                };
                let size_text = match std::str::from_utf8(&raw[pos..line_end]) {
                    Ok(t) => t.trim().split(';').next().unwrap_or("").to_string(),
                    Err(_) => return TB_ERR_INTERNAL,
                };
                let Ok(size) = usize::from_str_radix(&size_text, 16) else {
                    return TB_ERR_INTERNAL;
                };
                pos = line_end + 2;
                if size == 0 {
                    loop {
                        if raw.len() >= pos + 2 && &raw[pos..pos + 2] == b"\r\n" {
                            break;
                        }
                        if let Some(p) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                            if p > 0 {
                                pos += p + 2;
                                continue;
                            }
                        }
                        match stream.read(&mut buf) {
                            Ok(0) => {
                                failed = true;
                                break;
                            }
                            Ok(n) => {
                                if raw.len() + n > MAX_CAPTURE + 65536 {
                                    return TB_ERR_CEILING;
                                }
                                raw.extend_from_slice(&buf[..n]);
                            }
                            Err(_) => return TB_ERR_IO,
                        }
                    }
                    break 'chunks;
                }
                while raw.len() < pos + size + 2 && !failed {
                    match stream.read(&mut buf) {
                        Ok(0) => {
                            failed = true;
                        }
                        Ok(n) => {
                            if raw.len() + n > MAX_CAPTURE + 65536 {
                                return TB_ERR_CEILING;
                            }
                            raw.extend_from_slice(&buf[..n]);
                        }
                        Err(_) => return TB_ERR_IO,
                    }
                }
                if failed {
                    break 'chunks;
                }
                decoded.extend_from_slice(&raw[pos..pos + size]);
                pos += size + 2;
            }
            if failed {
                return TB_ERR_IO;
            }
            raw.truncate(head_end);
            raw.extend_from_slice(&decoded);
        } else if let Some(n) = content_length {
            while raw.len() - head_end < n {
                match stream.read(&mut buf) {
                    Ok(0) => return TB_ERR_IO,
                    Ok(m) => {
                        if raw.len() + m > MAX_CAPTURE + 65536 {
                            return TB_ERR_CEILING;
                        }
                        raw.extend_from_slice(&buf[..m]);
                    }
                    Err(_) => return TB_ERR_IO,
                }
            }
            raw.truncate(head_end + n);
        } else {
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(m) => {
                        if raw.len() + m > MAX_CAPTURE + 65536 {
                            return TB_ERR_CEILING;
                        }
                        raw.extend_from_slice(&buf[..m]);
                    }
                    Err(_) => return TB_ERR_IO,
                }
            }
        }
        // Split status line, headers, body.
        let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return TB_ERR_INTERNAL;
        };
        let head_text = match std::str::from_utf8(&raw[..split]) {
            Ok(t) => t,
            Err(_) => return TB_ERR_INTERNAL,
        };
        let mut lines = head_text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let mut parts = status_line.splitn(3, ' ');
        let _http = parts.next();
        let Some(status) = parts.next().and_then(|p| p.parse::<i64>().ok()) else {
            return TB_ERR_INTERNAL;
        };
        let mut resp_body = &raw[split + 4..];
        for line in lines {
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                if let Ok(n) = v.trim().parse::<usize>() {
                    if resp_body.len() > n {
                        resp_body = &resp_body[..n];
                    }
                }
            }
        }
        let Some(status_out) = output(status_out_ptr, 8) else {
            return TB_ERR_INVALID;
        };
        status_out[..8].copy_from_slice(&status.to_le_bytes());
        write_out(resp_body, resp_body.len(), out_ptr, out_cap, out_written_ptr)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::net::UnixListener;

    fn args_blob(args: &[&str]) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&(args.len() as u32).to_le_bytes());
        for a in args {
            blob.extend_from_slice(&(a.len() as u32).to_le_bytes());
            blob.extend_from_slice(a.as_bytes());
        }
        blob
    }

    fn run(args: &[&str], out_cap: usize) -> (i32, i64, i64, String, String) {
        let blob = args_blob(args);
        let mut code_out = [0u8; 16];
        let mut out = vec![0u8; out_cap];
        let mut err = vec![0u8; out_cap];
        let mut out_w: u64 = 0;
        let mut err_w: u64 = 0;
        let status = tb_run_command(
            blob.as_ptr(),
            blob.len(),
            code_out.as_mut_ptr(),
            code_out.len(),
            out.as_mut_ptr(),
            out_cap,
            &mut out_w,
            1,
            err.as_mut_ptr(),
            out_cap,
            &mut err_w,
            1,
            0,
        );
        (
            status,
            i64::from_le_bytes(code_out[..8].try_into().unwrap()),
            i64::from_le_bytes(code_out[8..].try_into().unwrap()),
            String::from_utf8_lossy(&out[..out_w as usize]).to_string(),
            String::from_utf8_lossy(&err[..err_w as usize]).to_string(),
        )
    }

    #[test]
    fn run_command_captures_output_and_exit_code() {
        let (status, code, signal, out, _) = run(&["/bin/echo", "hello driver"], 4096);
        assert_eq!(status, TB_OK);
        assert_eq!(code, 0);
        assert_eq!(signal, 0);
        assert_eq!(out, "hello driver\n");
        let (status, code, _, _, _) = run(&["/bin/false"], 4096);
        assert_eq!(status, TB_OK);
        assert_eq!(code, 1);
    }

    #[test]
    fn run_command_missing_program_is_io_error() {
        let (status, ..) = run(&["/nonexistent/terrarium-helper"], 4096);
        assert_eq!(status, TB_ERR_IO);
    }

    #[test]
    fn run_command_small_buffer_reports_needed() {
        let blob = args_blob(&["/bin/echo", "a longer line of output"]);
        let mut code_out = [0u8; 16];
        let mut out = vec![0u8; 4];
        let mut err = vec![0u8; 4096];
        let mut out_w: u64 = 0;
        let mut err_w: u64 = 0;
        let status = tb_run_command(
            blob.as_ptr(),
            blob.len(),
            code_out.as_mut_ptr(),
            code_out.len(),
            out.as_mut_ptr(),
            4,
            &mut out_w,
            1,
            err.as_mut_ptr(),
            4096,
            &mut err_w,
            1,
            0,
        );
        assert_eq!(status, TB_ERR_BUFFER);
        assert!(out_w > 4);
    }

    #[test]
    fn run_command_rejects_bad_blobs() {
        let mut code_out = [0u8; 16];
        let mut out = vec![0u8; 64];
        let mut err = vec![0u8; 64];
        let mut out_w: u64 = 0;
        let mut err_w: u64 = 0;
        // Trailing garbage after a well-formed blob.
        let mut blob = args_blob(&["/bin/true"]);
        blob.push(9);
        let status = tb_run_command(
            blob.as_ptr(),
            blob.len(),
            code_out.as_mut_ptr(),
            code_out.len(),
            out.as_mut_ptr(),
            64,
            &mut out_w,
            1,
            err.as_mut_ptr(),
            64,
            &mut err_w,
            1,
            0,
        );
        assert_eq!(status, TB_ERR_INVALID);
        // Zero arguments.
        let blob = 0u32.to_le_bytes().to_vec();
        let status = tb_run_command(
            blob.as_ptr(),
            blob.len(),
            code_out.as_mut_ptr(),
            code_out.len(),
            out.as_mut_ptr(),
            64,
            &mut out_w,
            1,
            err.as_mut_ptr(),
            64,
            &mut err_w,
            1,
            0,
        );
        assert_eq!(status, TB_ERR_INVALID);
    }

    #[test]
    fn run_command_timeout_kills_and_reports() {
        let blob = args_blob(&["/bin/sleep", "5"]);
        let mut code_out = [0u8; 16];
        let mut out = vec![0u8; 64];
        let mut err = vec![0u8; 64];
        let mut out_w: u64 = 0;
        let mut err_w: u64 = 0;
        let started = std::time::Instant::now();
        let status = tb_run_command(
            blob.as_ptr(),
            blob.len(),
            code_out.as_mut_ptr(),
            code_out.len(),
            out.as_mut_ptr(),
            64,
            &mut out_w,
            1,
            err.as_mut_ptr(),
            64,
            &mut err_w,
            1,
            100,
        );
        assert_eq!(status, TB_ERR_TIMEOUT);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    fn serve_once(path: &std::path::Path, response: &'static [u8]) {
        let listener = UnixListener::bind(path).expect("bind test socket");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req = [0u8; 4096];
            let _ = stream.read(&mut req);
            stream.write_all(response).expect("write response");
        });
    }

    #[test]
    fn unix_http_roundtrip() {
        let dir = std::env::temp_dir().join(format!("tb-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        serve_once(&sock, b"HTTP/1.1 200 OK\r\ncontent-length: 15\r\n\r\n{\"state\":\"Run\"}");
        let mut status_out = [0u8; 8];
        let mut out = vec![0u8; 4096];
        let mut out_w: u64 = 0;
        let status = tb_unix_http(
            sock.to_str().unwrap().as_ptr(),
            sock.to_str().unwrap().len(),
            b"GET".as_ptr(),
            3,
            b"/vm".as_ptr(),
            3,
            b"".as_ptr(),
            0,
            status_out.as_mut_ptr(),
            status_out.len(),
            out.as_mut_ptr(),
            4096,
            &mut out_w,
            1,
        );
        assert_eq!(status, TB_OK);
        assert_eq!(i64::from_le_bytes(status_out), 200);
        assert_eq!(&out[..out_w as usize], b"{\"state\":\"Run\"}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unix_http_put_with_body_roundtrip() {
        // The driver's configuration calls are PUTs with JSON
        // bodies; the GET roundtrip above does not exercise the
        // body path. The fake server echoes what it received so
        // the test can pin the request shape as well.
        let dir = std::env::temp_dir().join(format!("tb-test-put-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind test socket");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            // Read the head, then exactly content-length bytes.
            let mut head_end = None;
            while head_end.is_none() {
                let n = stream.read(&mut buf).expect("read head");
                req.extend_from_slice(&buf[..n]);
                head_end = req.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
            }
            let head = String::from_utf8_lossy(&req[..head_end.unwrap()]).to_string();
            let want: usize = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_string()))
                .and_then(|v| v.parse().ok())
                .expect("content-length present");
            while req.len() - head_end.unwrap() < want {
                let n = stream.read(&mut buf).expect("read body");
                if n == 0 { break; }
                req.extend_from_slice(&buf[..n]);
            }
            let body = &req[head_end.unwrap()..head_end.unwrap() + want];
            assert!(head.starts_with("PUT /boot-source HTTP/1.1"), "head: {head}");
            assert_eq!(body, b"{\"kernel_image_path\":\"/kernel\"}");
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                .expect("write response");
        });
        let body = b"{\"kernel_image_path\":\"/kernel\"}";
        let mut status_out = [0u8; 8];
        let mut out = vec![0u8; 4096];
        let mut out_w: u64 = 0;
        let status = tb_unix_http(
            sock.to_str().unwrap().as_ptr(),
            sock.to_str().unwrap().len(),
            b"PUT".as_ptr(),
            3,
            b"/boot-source".as_ptr(),
            12,
            body.as_ptr(),
            body.len(),
            status_out.as_mut_ptr(),
            status_out.len(),
            out.as_mut_ptr(),
            4096,
            &mut out_w,
            1,
        );
        assert_eq!(status, TB_OK);
        assert_eq!(i64::from_le_bytes(status_out), 204);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unix_http_no_content_on_kept_alive_connection() {
        // Firecracker's shape: a 204 with no body on a
        // connection the server keeps alive. The bridge must
        // finish from the framing, not wait for a close that
        // is not coming (the read-to-EOF loop turned this into
        // TB_ERR_IO after the read timeout in the V1b proof).
        let dir = std::env::temp_dir().join(format!("tb-test-204-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind test socket");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req = [0u8; 4096];
            let _ = stream.read(&mut req);
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                .expect("write response");
            std::thread::sleep(std::time::Duration::from_secs(8));
        });
        let mut status_out = [0u8; 8];
        let mut out = vec![0u8; 4096];
        let mut out_w: u64 = 0;
        let started = std::time::Instant::now();
        let status = tb_unix_http(
            sock.to_str().unwrap().as_ptr(),
            sock.to_str().unwrap().len(),
            b"PUT".as_ptr(),
            3,
            b"/boot-source".as_ptr(),
            12,
            b"{}".as_ptr(),
            2,
            status_out.as_mut_ptr(),
            status_out.len(),
            out.as_mut_ptr(),
            4096,
            &mut out_w,
            1,
        );
        assert_eq!(status, TB_OK);
        assert_eq!(i64::from_le_bytes(status_out), 204);
        assert_eq!(out_w, 0);
        assert!(started.elapsed() < std::time::Duration::from_secs(4), "must not wait for close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unix_http_body_on_kept_alive_connection() {
        // The same keep-alive shape with a declared body: the
        // bridge returns once the body is complete.
        let dir = std::env::temp_dir().join(format!("tb-test-200-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("api.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind test socket");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req = [0u8; 4096];
            let _ = stream.read(&mut req);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 15\r\n\r\n{\"state\":\"Run\"}")
                .expect("write response");
            std::thread::sleep(std::time::Duration::from_secs(8));
        });
        let mut status_out = [0u8; 8];
        let mut out = vec![0u8; 4096];
        let mut out_w: u64 = 0;
        let status = tb_unix_http(
            sock.to_str().unwrap().as_ptr(),
            sock.to_str().unwrap().len(),
            b"GET".as_ptr(),
            3,
            b"/vm".as_ptr(),
            3,
            b"".as_ptr(),
            0,
            status_out.as_mut_ptr(),
            status_out.len(),
            out.as_mut_ptr(),
            4096,
            &mut out_w,
            1,
        );
        assert_eq!(status, TB_OK);
        assert_eq!(i64::from_le_bytes(status_out), 200);
        assert_eq!(&out[..out_w as usize], b"{\"state\":\"Run\"}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unix_http_missing_socket_is_conn() {
        let mut status_out = [0u8; 8];
        let mut out = vec![0u8; 64];
        let mut out_w: u64 = 0;
        let status = tb_unix_http(
            b"/nonexistent/api.sock".as_ptr(),
            21,
            b"GET".as_ptr(),
            3,
            b"/vm".as_ptr(),
            3,
            b"".as_ptr(),
            0,
            status_out.as_mut_ptr(),
            status_out.len(),
            out.as_mut_ptr(),
            64,
            &mut out_w,
            1,
        );
        assert_eq!(status, TB_ERR_CONN);
    }
}
