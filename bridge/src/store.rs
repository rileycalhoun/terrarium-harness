//! SQLite store for the harness (candidate B1, approved 2026-12-30;
//! case and audit in `~/workspace/terrarium/sqlite-vetting-case.md` and
//! `security-review-sqlite-case-2026-12-30.md`).
//!
//! The bridge holds the harness's one SQLite connection (rusqlite with
//! the bundled amalgamation — the deliberate C approval in that
//! decision) and exports the store's own operations: open, close,
//! transaction control, and per-table clear / put-row / delete-row /
//! count / get-row.
//! No SQL text crosses the FFI boundary: each table's upsert and SELECT
//! statements are fixed inside this module, built only from the static
//! column definitions below, and every value travels as a bound
//! parameter. Rows cross the boundary in the small typed encoding
//! documented in README.md (tag byte per field: 0 null, 1 text, 2 int,
//! 3 real).
//!
//! Failure discipline is the crypto bridge's: every export runs inside
//! `catch_unwind` via `guard`, errors are statuses, and a failed open or
//! a failed integrity check is a hard error — there is no partial store
//! and no fallback. The connection handle is a random token the Blood
//! side cannot fabricate; the registry holds the real connection.

use std::collections::HashMap;
use std::fs::{create_dir_all, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use rusqlite::backup::Backup;
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension};

use crate::{
    guard, input, output, TB_ERR_BUFFER, TB_ERR_CORRUPT, TB_ERR_INTERNAL, TB_ERR_INVALID,
    TB_ERR_PERM, TB_OK,
};

/// The migration, embedded at build time so the file in the repo stays
/// the single source and no SQL text crosses the FFI at runtime.
const MIGRATION: &str = include_str!("../../migrations/0001_init.sql");

/// Busy timeout on the store connection: the harness is one writer, so
/// contention is only a backup or a checkpoint overlapping a write;
/// five seconds is generous headroom, named here rather than defaulted.
pub const BUSY_TIMEOUT_MS: u32 = 5000;

const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const MAX_PATH_LEN: usize = 4096;

// ---------------------------------------------------------------------------
// The static schema: table ids and column definitions, in the migration
// DDL's order. The Blood side uses the same ids (store.blood). A cargo
// test below checks these definitions against the migration itself.

#[derive(Clone, Copy, PartialEq)]
enum Col {
    Text,
    Int,
    Real,
}

struct TableDef {
    name: &'static str,
    cols: &'static [(&'static str, Col)],
    /// Indices into `cols` of the primary-key columns, in key order.
    pk: &'static [usize],
}

const T: Col = Col::Text;
const I: Col = Col::Int;
const R: Col = Col::Real;

const TABLES: &[TableDef] = &[
    TableDef { name: "accounts", cols: &[("id", T), ("username", T), ("password_hash", T), ("concurrency_limit", I), ("in_first_stage", I), ("created_at", T)], pk: &[0] },
    TableDef { name: "invites", cols: &[("id", T), ("code", T), ("created_at", T), ("redeemed_by_account_id", T), ("redeemed_at", T)], pk: &[0] },
    TableDef { name: "device_tokens", cols: &[("id", T), ("account_id", T), ("token_hash", T), ("device_label", T), ("push_token", T), ("created_at", T), ("revoked_at", T)], pk: &[0] },
    TableDef { name: "router_keys", cols: &[("account_id", T), ("label", T), ("secret_ref", T), ("created_at", T), ("revoked_at", T)], pk: &[0] },
    TableDef { name: "agents", cols: &[("id", T), ("account_id", T), ("name", T), ("role_prompt", T), ("is_host_agent", I), ("gateway_token_hash", T), ("catalog_build_error", T), ("created_at", T)], pk: &[0] },
    TableDef { name: "vms", cols: &[("agent_id", T), ("state", T), ("deleting", I), ("failure_reason", T), ("vcpu", I), ("ram_mib", I), ("disk_gib", I), ("image_hash", T), ("tap_name", T), ("socket_path", T), ("chroot_path", T), ("workspace_disk_path", T), ("root_disk_path", T), ("created_at", T), ("updated_at", T)], pk: &[0] },
    TableDef { name: "vm_lifecycle_events", cols: &[("id", T), ("agent_id", T), ("event", T), ("detail", T), ("duration_ms", I), ("fc_memory_bytes", I), ("created_at", T)], pk: &[0] },
    TableDef { name: "snapshots", cols: &[("id", T), ("agent_id", T), ("chain_id", T), ("seq_in_chain", I), ("kind", T), ("file_path", T), ("hash", T), ("created_at", T)], pk: &[0] },
    TableDef { name: "sessions", cols: &[("id", T), ("agent_id", T), ("last_read_at", T), ("needs_you_dismissed_at", T), ("created_at", T)], pk: &[0] },
    TableDef { name: "messages", cols: &[("id", T), ("session_id", T), ("seq", I), ("kind", T), ("from_agent_id", T), ("run_id", T), ("body", T), ("client_key", T), ("client_key_body_hash", T), ("created_at", T)], pk: &[0] },
    TableDef { name: "runs", cols: &[("id", T), ("agent_id", T), ("session_id", T), ("kind", T), ("parent_run_id", T), ("brief", T), ("gateway_task_id", T), ("state", T), ("error_code", T), ("started_at", T), ("ended_at", T), ("total_calls", I), ("total_input_tokens", I), ("total_output_tokens", I), ("total_cache_read_tokens", I), ("wall_seconds", R), ("created_at", T)], pk: &[0] },
    TableDef { name: "run_events", cols: &[("run_id", T), ("seq", I), ("type", T), ("data", T), ("created_at", T)], pk: &[0, 1] },
    TableDef { name: "tool_calls", cols: &[("id", T), ("run_id", T), ("seq", I), ("command", T), ("outcome", T), ("exit_code", I), ("output", T), ("spill_path", T), ("started_at", T), ("ended_at", T)], pk: &[0] },
    TableDef { name: "gateway_contexts", cols: &[("context_id", T), ("agent_a_id", T), ("agent_b_id", T), ("last_seq", I), ("created_at", T)], pk: &[0] },
    TableDef { name: "gateway_log", cols: &[("id", T), ("context_id", T), ("seq", I), ("sender_agent_id", T), ("message_id", T), ("task_id", T), ("supersedes_message_id", T), ("supersedes_task_id", T), ("body", T), ("created_at", T)], pk: &[0] },
    TableDef { name: "gateway_tasks", cols: &[("task_id", T), ("context_id", T), ("sender_agent_id", T), ("receiver_agent_id", T), ("state", T), ("rejection_reason", T), ("run_id", T), ("started_as_of_seq", I), ("completed_under_superseded", I), ("result", T), ("created_at", T), ("updated_at", T)], pk: &[0] },
    TableDef { name: "gateway_outbox", cols: &[("id", T), ("context_id", T), ("sender_agent_id", T), ("message_id", T), ("task_id", T), ("created_at", T)], pk: &[0] },
    TableDef { name: "gateway_dedupe", cols: &[("sender_agent_id", T), ("receiver_agent_id", T), ("context_id", T), ("message_id", T), ("task_id", T), ("body_hash", T), ("created_at", T)], pk: &[0, 1, 2, 3] },
    TableDef { name: "gateway_delivery_positions", cols: &[("context_id", T), ("agent_id", T), ("delivered_seq", I)], pk: &[0, 1] },
    TableDef { name: "gateway_audit_log", cols: &[("id", T), ("context_id", T), ("sender_agent_id", T), ("receiver_agent_id", T), ("account_a_id", T), ("account_b_id", T), ("seq", I), ("message_id", T), ("task_id", T), ("outcome", T), ("rejection_reason", T), ("created_at", T)], pk: &[0] },
    TableDef { name: "connection_requests", cols: &[("id", T), ("from_agent_id", T), ("to_agent_id", T), ("note", T), ("state", T), ("created_at", T), ("expires_at", T), ("decided_at", T)], pk: &[0] },
    TableDef { name: "connections", cols: &[("id", T), ("agent_a_id", T), ("agent_b_id", T), ("created_at", T)], pk: &[0] },
    TableDef { name: "connection_blocks", cols: &[("id", T), ("blocking_agent_id", T), ("blocked_agent_id", T), ("created_at", T)], pk: &[0] },
    TableDef { name: "feature_flags", cols: &[("name", T), ("enabled", I), ("rollout_percent", I), ("updated_at", T), ("updated_by", T)], pk: &[0] },
    TableDef { name: "feature_flag_changes", cols: &[("id", T), ("flag_name", T), ("old_value", T), ("new_value", T), ("changed_by", T), ("changed_at", T)], pk: &[0] },
    TableDef { name: "harness_config", cols: &[("key", T), ("value", T), ("updated_at", T), ("updated_by", T)], pk: &[0] },
    TableDef { name: "model_calls", cols: &[("id", T), ("run_id", T), ("agent_id", T), ("account_id", T), ("is_retry", I), ("model", T), ("input_tokens", I), ("output_tokens", I), ("cache_read_tokens", I), ("cache_miss_tokens", I), ("cache_reported", I), ("latency_ms", I), ("created_at", T)], pk: &[0] },
    TableDef { name: "agent_mcp_servers", cols: &[("agent_id", T), ("server_name", T), ("pinned_version", T), ("tool_list_hash", T), ("enabled_toolsets", T), ("state", T), ("credential_secret_ref", T), ("credential_rotated_at", T), ("updated_at", T)], pk: &[0, 1] },
    TableDef { name: "skill_audit_records", cols: &[("id", T), ("skill_name", T), ("source_repo", T), ("path_in_repo", T), ("pinned_sha", T), ("auditor", T), ("audited_at", T), ("outcome", T), ("license", T), ("notes_and_strips", T), ("verification_notes", T)], pk: &[0] },
    TableDef { name: "imported_skills", cols: &[("id", T), ("agent_id", T), ("skill_name", T), ("audit_record_id", T), ("files_hash", T), ("imported_at", T)], pk: &[0] },
    TableDef { name: "host_agent_grants", cols: &[("id", T), ("agent_id", T), ("host_account", T), ("key_fingerprint", T), ("granted_at", T), ("revoked_at", T)], pk: &[0] },
    TableDef { name: "loop_state", cols: &[("agent_id", T), ("dirty", I), ("last_after_run_pass_at", T), ("last_memory_pass_at", T), ("last_dreaming_pass_at", T)], pk: &[0] },
];

fn table_def(id: u64) -> Option<&'static TableDef> {
    TABLES.get(id as usize)
}

/// Put is an upsert: a row whose primary key already exists is
/// updated in place, never deleted and reinserted. The distinction
/// matters because most tables carry ON DELETE CASCADE children —
/// INSERT OR REPLACE (or a delete-then-insert) would fire those
/// cascades and wipe unchanged child rows mid-transaction. GL-03
/// stage 2's diff persist puts changed rows into populated tables;
/// under the old clear-then-insert snapshot flow this never came up.
fn insert_sql(def: &TableDef) -> String {
    let cols: Vec<&str> = def.cols.iter().map(|(n, _)| *n).collect();
    let marks: Vec<&str> = def.cols.iter().map(|_| "?").collect();
    let pk: Vec<&str> = def.pk.iter().map(|&i| def.cols[i].0).collect();
    let sets: Vec<String> = def
        .cols
        .iter()
        .enumerate()
        .filter(|(i, _)| !def.pk.contains(i))
        .map(|(_, (n, _))| format!("{n} = excluded.{n}"))
        .collect();
    format!(
        "INSERT INTO {} ({}) VALUES ({}) ON CONFLICT({}) DO UPDATE SET {}",
        def.name,
        cols.join(", "),
        marks.join(", "),
        pk.join(", "),
        sets.join(", ")
    )
}

fn select_sql(def: &TableDef) -> String {
    let cols: Vec<&str> = def.cols.iter().map(|(n, _)| *n).collect();
    format!(
        "SELECT {} FROM {} ORDER BY rowid LIMIT 1 OFFSET ?1",
        cols.join(", "),
        def.name
    )
}

fn delete_sql(def: &TableDef) -> String {
    let conds: Vec<String> = def
        .pk
        .iter()
        .map(|&i| format!("{} = ?", def.cols[i].0))
        .collect();
    format!("DELETE FROM {} WHERE {}", def.name, conds.join(" AND "))
}

// ---------------------------------------------------------------------------
// Row encoding: one tag byte per field (0 null, 1 text, 2 int, 3 real),
// then the payload (text: u32 LE length + bytes; int: i64 LE; real:
// f64 bits as u64 LE). The Blood side encodes and decodes the same way.

fn decode_field(bytes: &[u8], pos: &mut usize, ty: &Col) -> Result<Value, i32> {
    let tag = *bytes.get(*pos).ok_or(TB_ERR_INVALID)?;
    *pos += 1;
    match (tag, ty) {
        (0, _) => Ok(Value::Null),
        (1, Col::Text) => {
            let len_bytes = bytes.get(*pos..*pos + 4).ok_or(TB_ERR_INVALID)?;
            let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
            *pos += 4;
            let raw = bytes.get(*pos..*pos + len).ok_or(TB_ERR_INVALID)?;
            *pos += len;
            let text = String::from_utf8(raw.to_vec()).map_err(|_| TB_ERR_INVALID)?;
            Ok(Value::Text(text))
        }
        (2, Col::Int) => {
            let raw = bytes.get(*pos..*pos + 8).ok_or(TB_ERR_INVALID)?;
            *pos += 8;
            Ok(Value::Integer(i64::from_le_bytes(raw.try_into().unwrap())))
        }
        (3, Col::Real) => {
            let raw = bytes.get(*pos..*pos + 8).ok_or(TB_ERR_INVALID)?;
            *pos += 8;
            Ok(Value::Real(f64::from_bits(u64::from_le_bytes(
                raw.try_into().unwrap(),
            ))))
        }
        _ => Err(TB_ERR_INVALID),
    }
}

fn decode_row(def: &TableDef, bytes: &[u8]) -> Result<Vec<Value>, i32> {
    let mut pos = 0usize;
    let mut vals = Vec::with_capacity(def.cols.len());
    for (_, ty) in def.cols {
        vals.push(decode_field(bytes, &mut pos, ty)?);
    }
    if pos != bytes.len() {
        return Err(TB_ERR_INVALID);
    }
    Ok(vals)
}

/// Decode a delete key: the row encoding restricted to the table's
/// primary-key columns, in key order, nothing else in the blob.
fn decode_key(def: &TableDef, bytes: &[u8]) -> Result<Vec<Value>, i32> {
    let mut pos = 0usize;
    let mut vals = Vec::with_capacity(def.pk.len());
    for &i in def.pk {
        // A primary-key column is never null; a null tag in a key is
        // a malformed key, not a key that matches nothing (WHERE col
        // = NULL would silently delete zero rows and report success).
        if bytes.get(pos) == Some(&0) {
            return Err(TB_ERR_INVALID);
        }
        vals.push(decode_field(bytes, &mut pos, &def.cols[i].1)?);
    }
    if pos != bytes.len() {
        return Err(TB_ERR_INVALID);
    }
    Ok(vals)
}

fn encode_row(row: &rusqlite::Row<'_>, def: &TableDef) -> Result<Vec<u8>, rusqlite::Error> {
    use rusqlite::types::ValueRef;
    let mut buf = Vec::new();
    for i in 0..def.cols.len() {
        match row.get_ref(i)? {
            ValueRef::Null => buf.push(0),
            ValueRef::Text(t) => {
                buf.push(1);
                buf.extend_from_slice(&(t.len() as u32).to_le_bytes());
                buf.extend_from_slice(t);
            }
            ValueRef::Integer(v) => {
                buf.push(2);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ValueRef::Real(v) => {
                buf.push(3);
                buf.extend_from_slice(&v.to_bits().to_le_bytes());
            }
            ValueRef::Blob(_) => {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    i,
                    rusqlite::types::Type::Blob,
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "blob column in a text/int/real schema",
                    )),
                ));
            }
        }
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Connection registry: handle token -> the one connection.

fn registry() -> &'static Mutex<HashMap<u64, Mutex<Connection>>> {
    static REG: OnceLock<Mutex<HashMap<u64, Mutex<Connection>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn with_conn<R>(handle: u64, f: impl FnOnce(&mut Connection) -> Result<R, i32>) -> Result<R, i32> {
    let reg = registry().lock().map_err(|_| TB_ERR_INTERNAL)?;
    let entry = reg.get(&handle).ok_or(TB_ERR_INVALID)?;
    let mut conn = entry.lock().map_err(|_| TB_ERR_INTERNAL)?;
    f(&mut conn)
}

fn sql_err(_: rusqlite::Error) -> i32 {
    TB_ERR_INTERNAL
}

// ---------------------------------------------------------------------------
// File handling: the database file is credential material. Directory
// 0700, file 0600, set at creation and checked at open; anything wider
// found at open is a hard error.

fn check_mode(path: &Path, want: u32) -> Result<(), i32> {
    let meta = std::fs::metadata(path).map_err(|_| TB_ERR_INTERNAL)?;
    if meta.permissions().mode() & 0o777 != want {
        return Err(TB_ERR_PERM);
    }
    Ok(())
}

fn prepare_parent(path: &Path) -> Result<(), i32> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    if parent.exists() {
        check_mode(parent, DIR_MODE)
    } else {
        create_dir_all(parent).map_err(|_| TB_ERR_INTERNAL)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(DIR_MODE))
            .map_err(|_| TB_ERR_INTERNAL)?;
        Ok(())
    }
}

fn prepare_file(path: &Path) -> Result<(), i32> {
    if path.exists() {
        check_mode(path, FILE_MODE)
    } else {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(path)
            .map_err(|_| TB_ERR_INTERNAL)?;
        Ok(())
    }
}

fn open_connection(path: &Path) -> Result<(Connection, bool, u64), i32> {
    prepare_parent(path)?;
    prepare_file(path)?;
    let conn = Connection::open(path).map_err(sql_err)?;
    conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS as u64))
        .map_err(sql_err)?;
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL;")
        .map_err(sql_err)?;
    let fk: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .map_err(sql_err)?;
    if fk != 1 {
        return Err(TB_ERR_INTERNAL);
    }
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .map_err(sql_err)?;
    if mode != "wal" {
        return Err(TB_ERR_INTERNAL);
    }
    // Fresh means: no application tables yet. The migration runs once,
    // at first open; an already-migrated database is recognised by its
    // tables plus user_version, never re-migrated.
    let tables: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' \
             AND name NOT LIKE 'sqlite_%' AND name <> 'terrarium_meta'",
            [],
            |r| r.get(0),
        )
        .map_err(sql_err)?;
    let fresh = tables == 0;
    if fresh {
        conn.execute_batch(MIGRATION).map_err(sql_err)?;
        conn.pragma_update(None, "user_version", 1).map_err(sql_err)?;
    } else {
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(sql_err)?;
        if version != 1 {
            return Err(TB_ERR_CORRUPT);
        }
    }
    // Bridge bookkeeping (the id counter), outside the application
    // schema: one key in a table of the bridge's own.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS terrarium_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    )
    .map_err(sql_err)?;
    // Corruption is detected at open and fails closed.
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|_| TB_ERR_CORRUPT)?;
    if integrity != "ok" {
        return Err(TB_ERR_CORRUPT);
    }
    let counter: u64 = conn
        .query_row("SELECT value FROM terrarium_meta WHERE key = 'id_counter'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .map_err(sql_err)?
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    Ok((conn, fresh, counter))
}

fn new_handle() -> u64 {
    loop {
        let mut bytes = [0u8; 8];
        if getrandom::fill(&mut bytes).is_err() {
            return 0;
        }
        let token = u64::from_le_bytes(bytes);
        if token != 0 {
            return token;
        }
    }
}

/// Borrow a u64 out array (the crypto helpers are byte-typed). Same
/// null rule as `output`.
fn output_u64<'a>(ptr: *mut u64, len: usize) -> Option<&'a mut [u64]> {
    if ptr.is_null() {
        if len == 0 {
            Some(&mut [])
        } else {
            None
        }
    } else {
        Some(unsafe { std::slice::from_raw_parts_mut(ptr, len) })
    }
}

fn path_from_bytes(bytes: &[u8]) -> Result<PathBuf, i32> {
    if bytes.is_empty() || bytes.len() > MAX_PATH_LEN {
        return Err(TB_ERR_INVALID);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| TB_ERR_INVALID)?;
    Ok(PathBuf::from(text))
}

// ---------------------------------------------------------------------------
// Exports. C ABI: byte slices as (pointer, length), caller-provided out
// buffers, status returns — the crypto bridge's conventions.

/// Open (or create and migrate) the store database.
/// Out slots: `[handle, fresh (1/0), id_counter]`.
///
/// C ABI: `tb_store_open(path, path_len, out, out_len) -> status`
#[no_mangle]
pub extern "C" fn tb_store_open(
    path_ptr: *const u8,
    path_len: usize,
    out_ptr: *mut u64,
    out_len: usize,
) -> i32 {
    guard(|| {
        if out_len < 3 {
            return TB_ERR_BUFFER;
        }
        let (Some(bytes), Some(out)) = (input(path_ptr, path_len), output_u64(out_ptr, out_len)) else {
            return TB_ERR_INVALID;
        };
        let Ok(path) = path_from_bytes(bytes) else {
            return TB_ERR_INVALID;
        };
        let (conn, fresh, counter) = match open_connection(&path) {
            Ok(v) => v,
            Err(status) => return status,
        };
        let handle = new_handle();
        if handle == 0 {
            return TB_ERR_INTERNAL;
        }
        let Ok(mut reg) = registry().lock() else {
            return TB_ERR_INTERNAL;
        };
        if reg.contains_key(&handle) {
            return TB_ERR_INTERNAL;
        }
        reg.insert(handle, Mutex::new(conn));
        out[0] = handle;
        out[1] = if fresh { 1 } else { 0 };
        out[2] = counter;
        TB_OK
    })
}

/// Close the store connection for `handle`.
///
/// C ABI: `tb_store_close(handle) -> status`
#[no_mangle]
pub extern "C" fn tb_store_close(handle: u64) -> i32 {
    guard(|| {
        let Ok(mut reg) = registry().lock() else {
            return TB_ERR_INTERNAL;
        };
        match reg.remove(&handle) {
            Some(_) => TB_OK,
            None => TB_ERR_INVALID,
        }
    })
}

/// Begin the persist transaction. Foreign-key checks are deferred to
/// commit inside it, so the snapshot wipe and re-insert may run in any
/// table order; the committed state must satisfy every constraint.
///
/// C ABI: `tb_store_begin(handle) -> status`
#[no_mangle]
pub extern "C" fn tb_store_begin(handle: u64) -> i32 {
    guard(|| match with_conn(handle, |conn| {
        if !conn.is_autocommit() {
            return Err(TB_ERR_INVALID);
        }
        conn.execute_batch("BEGIN IMMEDIATE; PRAGMA defer_foreign_keys = ON;")
            .map_err(sql_err)
    }) {
        Ok(()) => TB_OK,
        Err(s) => s,
    })
}

/// Commit the persist transaction.
///
/// C ABI: `tb_store_commit(handle) -> status`
#[no_mangle]
pub extern "C" fn tb_store_commit(handle: u64) -> i32 {
    guard(|| match with_conn(handle, |conn| {
        if conn.is_autocommit() {
            return Err(TB_ERR_INVALID);
        }
        conn.execute_batch("COMMIT").map_err(sql_err)
    }) {
        Ok(()) => TB_OK,
        Err(s) => s,
    })
}

/// Roll back any open persist transaction. Safe to call with none open
/// (it is the error path of every failed persist).
///
/// C ABI: `tb_store_rollback(handle) -> status`
#[no_mangle]
pub extern "C" fn tb_store_rollback(handle: u64) -> i32 {
    guard(|| match with_conn(handle, |conn| {
        if conn.is_autocommit() {
            return Ok(());
        }
        conn.execute_batch("ROLLBACK").map_err(sql_err)
    }) {
        Ok(()) => TB_OK,
        Err(s) => s,
    })
}

/// Store the harness's id counter with the snapshot (bridge meta table,
/// never an application row).
///
/// C ABI: `tb_store_put_counter(handle, counter) -> status`
#[no_mangle]
pub extern "C" fn tb_store_put_counter(handle: u64, counter: u64) -> i32 {
    guard(|| match with_conn(handle, |conn| {
        conn.execute(
            "INSERT INTO terrarium_meta (key, value) VALUES ('id_counter', ?1) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [counter.to_string()],
        )
        .map_err(sql_err)?;
        Ok(())
    }) {
        Ok(()) => TB_OK,
        Err(s) => s,
    })
}

/// Delete every row of one table (the snapshot wipe, inside begin/commit).
///
/// C ABI: `tb_store_clear(handle, table) -> status`
#[no_mangle]
pub extern "C" fn tb_store_clear(handle: u64, table: u64) -> i32 {
    guard(|| {
        let Some(def) = table_def(table) else {
            return TB_ERR_INVALID;
        };
        match with_conn(handle, |conn| {
            conn.execute(&format!("DELETE FROM {}", def.name), [])
                .map_err(sql_err)?;
            Ok(())
        }) {
            Ok(()) => TB_OK,
            Err(s) => s,
        }
    })
}

/// Insert one encoded row into one table, with the table's fixed
/// parameterised statement. No SQL text arrives from the caller.
///
/// C ABI: `tb_store_put(handle, table, row, row_len) -> status`
#[no_mangle]
pub extern "C" fn tb_store_put(
    handle: u64,
    table: u64,
    row_ptr: *const u8,
    row_len: usize,
) -> i32 {
    guard(|| {
        let Some(def) = table_def(table) else {
            return TB_ERR_INVALID;
        };
        let Some(bytes) = input(row_ptr, row_len) else {
            return TB_ERR_INVALID;
        };
        let vals = match decode_row(def, bytes) {
            Ok(v) => v,
            Err(s) => return s,
        };
        match with_conn(handle, |conn| {
            conn.execute(&insert_sql(def), rusqlite::params_from_iter(vals.iter()))
                .map_err(sql_err)?;
            Ok(())
        }) {
            Ok(()) => TB_OK,
            Err(s) => s,
        }
    })
}

/// Delete one row of one table by its primary key. The key blob is
/// the row encoding restricted to the key columns, in key order.
/// Deleting a key that does not exist is a successful no-op: the
/// caller asked for the row to be gone, and it is.
///
/// C ABI: `tb_store_delete(handle, table, key, key_len) -> status`
#[no_mangle]
pub extern "C" fn tb_store_delete(
    handle: u64,
    table: u64,
    key_ptr: *const u8,
    key_len: usize,
) -> i32 {
    guard(|| {
        let Some(def) = table_def(table) else {
            return TB_ERR_INVALID;
        };
        let Some(bytes) = input(key_ptr, key_len) else {
            return TB_ERR_INVALID;
        };
        let vals = match decode_key(def, bytes) {
            Ok(v) => v,
            Err(s) => return s,
        };
        match with_conn(handle, |conn| {
            conn.execute(&delete_sql(def), rusqlite::params_from_iter(vals.iter()))
                .map_err(sql_err)?;
            Ok(())
        }) {
            Ok(()) => TB_OK,
            Err(s) => s,
        }
    })
}

/// Count one table's rows. Out slot: `[count]`.
///
/// C ABI: `tb_store_count(handle, table, out, out_len) -> status`
#[no_mangle]
pub extern "C" fn tb_store_count(
    handle: u64,
    table: u64,
    out_ptr: *mut u64,
    out_len: usize,
) -> i32 {
    guard(|| {
        let Some(def) = table_def(table) else {
            return TB_ERR_INVALID;
        };
        if out_len < 1 {
            return TB_ERR_BUFFER;
        }
        let Some(out) = output_u64(out_ptr, out_len) else {
            return TB_ERR_INVALID;
        };
        match with_conn(handle, |conn| {
            let n: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {}", def.name), [], |r| r.get(0))
                .map_err(sql_err)?;
            Ok(n as u64)
        }) {
            Ok(n) => {
                out[0] = n;
                TB_OK
            }
            Err(s) => s,
        }
    })
}

/// Read one row of one table by position (rowid order, which is the
/// order rows were put in), encoded into the caller's buffer. A
/// too-small buffer is an error and reports the needed size through
/// `out_written`, never a truncation.
///
/// C ABI: `tb_store_get(handle, table, index, out, out_cap, out_written) -> status`
#[no_mangle]
pub extern "C" fn tb_store_get(
    handle: u64,
    table: u64,
    index: u64,
    out_ptr: *mut u8,
    out_cap: usize,
    out_written: *mut usize,
) -> i32 {
    guard(|| {
        let Some(def) = table_def(table) else {
            return TB_ERR_INVALID;
        };
        let blob = match with_conn(handle, |conn| {
            let mut stmt = conn.prepare(&select_sql(def)).map_err(sql_err)?;
            let blob = stmt
                .query_row([index as i64], |row| encode_row(row, def))
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => TB_ERR_INVALID,
                    _ => sql_err(e),
                })?;
            Ok(blob)
        }) {
            Ok(b) => b,
            Err(s) => return s,
        };
        if blob.len() > out_cap {
            if !out_written.is_null() {
                unsafe { *out_written = blob.len() };
            }
            return TB_ERR_BUFFER;
        }
        let Some(out) = output(out_ptr, out_cap) else {
            return TB_ERR_INVALID;
        };
        out[..blob.len()].copy_from_slice(&blob);
        if !out_written.is_null() {
            unsafe { *out_written = blob.len() };
        }
        TB_OK
    })
}

/// Write a consistent snapshot of the whole database to `dest` through
/// SQLite's own backup mechanism (the named backup copy method: a
/// backup never copies a live WAL pair raw). The destination file gets
/// the same credential-material handling as the database itself.
///
/// C ABI: `tb_store_backup(handle, dest, dest_len) -> status`
#[no_mangle]
pub extern "C" fn tb_store_backup(handle: u64, dest_ptr: *const u8, dest_len: usize) -> i32 {
    guard(|| {
        let Some(bytes) = input(dest_ptr, dest_len) else {
            return TB_ERR_INVALID;
        };
        let Ok(dest) = path_from_bytes(bytes) else {
            return TB_ERR_INVALID;
        };
        if prepare_parent(&dest).is_err() || prepare_file(&dest).is_err() {
            return TB_ERR_PERM;
        }
        match with_conn(handle, |conn| {
            let mut target = Connection::open(&dest).map_err(sql_err)?;
            let backup = Backup::new(&*conn, &mut target).map_err(sql_err)?;
            backup
                .run_to_completion(100, Duration::from_millis(0), None)
                .map_err(sql_err)?;
            Ok(())
        }) {
            Ok(()) => TB_OK,
            Err(s) => s,
        }
    })
}

// ---------------------------------------------------------------------------
// Tests. Each test uses its own temporary directory (created 0700, as
// the bridge requires of the database's parent).

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn test_dir(tag: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "terrarium-store-test-{}-{tag}-{n}",
            std::process::id()
        ));
        create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(DIR_MODE)).unwrap();
        dir
    }

    fn tid(name: &str) -> u64 {
        TABLES.iter().position(|t| t.name == name).unwrap() as u64
    }

    fn open(path: &Path) -> (i32, [u64; 3]) {
        let mut out = [0u64; 3];
        let p = path.to_str().unwrap();
        let status = tb_store_open(p.as_ptr(), p.len(), out.as_mut_ptr(), out.len());
        (status, out)
    }

    fn count(handle: u64, table: u64) -> u64 {
        let mut out = [0u64; 1];
        assert_eq!(tb_store_count(handle, table, out.as_mut_ptr(), out.len()), TB_OK);
        out[0]
    }

    fn get(handle: u64, table: u64, index: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 65536];
        let mut written: usize = 0;
        let status = tb_store_get(
            handle,
            table,
            index,
            buf.as_mut_ptr(),
            buf.len(),
            &mut written,
        );
        assert_eq!(status, TB_OK);
        buf.truncate(written);
        buf
    }

    fn put(handle: u64, table: u64, row: &[u8]) {
        assert_eq!(tb_store_put(handle, table, row.as_ptr(), row.len()), TB_OK);
    }

    // Row-blob builders mirroring the encoding.
    fn n(b: &mut Vec<u8>) {
        b.push(0);
    }
    fn t(b: &mut Vec<u8>, s: &str) {
        b.push(1);
        b.extend_from_slice(&(s.len() as u32).to_le_bytes());
        b.extend_from_slice(s.as_bytes());
    }
    fn i(b: &mut Vec<u8>, v: i64) {
        b.push(2);
        b.extend_from_slice(&v.to_le_bytes());
    }
    fn r(b: &mut Vec<u8>, v: f64) {
        b.push(3);
        b.extend_from_slice(&v.to_bits().to_le_bytes());
    }

    fn account_row(id: &str, username: &str, hash: &str) -> Vec<u8> {
        let mut b = Vec::new();
        t(&mut b, id);
        t(&mut b, username);
        t(&mut b, hash);
        i(&mut b, 2);
        i(&mut b, 0);
        t(&mut b, "2026-12-30T00:00:00Z");
        b
    }

    fn agent_row(id: &str, account_id: &str, name: &str) -> Vec<u8> {
        let mut b = Vec::new();
        t(&mut b, id);
        t(&mut b, account_id);
        t(&mut b, name);
        t(&mut b, "role");
        i(&mut b, 0);
        n(&mut b);
        n(&mut b);
        t(&mut b, "2026-12-30T00:00:00Z");
        b
    }

    fn session_row(id: &str, agent_id: &str) -> Vec<u8> {
        let mut b = Vec::new();
        t(&mut b, id);
        t(&mut b, agent_id);
        n(&mut b);
        n(&mut b);
        t(&mut b, "2026-12-30T00:00:00Z");
        b
    }

    #[test]
    fn table_defs_match_the_migration() {
        // The bridge's static column definitions must be the migration's
        // tables, column for column, in order — the migration file is
        // the single source and this test is what keeps them together.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATION).unwrap();
        assert_eq!(TABLES.len(), 32);
        for def in TABLES {
            // The upsert's DO UPDATE SET list is the non-PK columns;
            // an all-PK table would generate an empty SET. Pin the
            // assumption here, where the definitions are verified.
            assert!(
                def.pk.len() < def.cols.len(),
                "table {} is all primary key; the upsert has nothing to update",
                def.name
            );
            let mut stmt = conn
                .prepare(&format!("PRAGMA table_info({})", def.name))
                .unwrap();
            let cols: Vec<(String, String, i64)> = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(5)?,
                    ))
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(cols.len(), def.cols.len(), "table {}", def.name);
            for ((name, ty, _), (want_name, want_ty)) in cols.iter().zip(def.cols.iter()) {
                assert_eq!(name, want_name, "table {}", def.name);
                let want = match want_ty {
                    Col::Text => "TEXT",
                    Col::Int => "INTEGER",
                    Col::Real => "REAL",
                };
                assert_eq!(ty, want, "table {}.{}", def.name, want_name);
            }
            // The pk column of table_info is the 1-based position of
            // the column within the primary key, 0 when not in it.
            let mut keyed: Vec<(i64, usize)> = cols
                .iter()
                .enumerate()
                .filter(|(_, (_, _, pk))| *pk > 0)
                .map(|(idx, (_, _, pk))| (*pk, idx))
                .collect();
            keyed.sort();
            let want_pk: Vec<usize> = keyed.iter().map(|(_, idx)| *idx).collect();
            assert_eq!(want_pk, def.pk, "table {} primary key", def.name);
        }
    }

    #[test]
    fn check_constraints_reject_out_of_set_states() {
        // GL-04: every TEXT column whose value set schema.md closes
        // carries a CHECK in the migration. An out-of-set insert must
        // fail at the database, not merely be avoided by the callers.
        // The migration's own PRAGMA turns foreign keys on for this
        // connection too, so the parent rows go in first.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATION).unwrap();
        let now = "2026-12-30T00:00:00Z";
        conn.execute(
            "INSERT INTO accounts (id, username, password_hash, created_at) VALUES ('acct', 'u', 'h', ?1)",
            [now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO agents (id, account_id, name, role_prompt, created_at) VALUES ('a', 'acct', 'rex', 'r', ?1), ('b', 'acct', 'max', 'r', ?1)",
            [now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sessions (id, agent_id, created_at) VALUES ('s', 'a', ?1)",
            [now],
        )
        .unwrap();
        // runs.state: in-set accepted, out-of-set rejected.
        conn.execute(
            "INSERT INTO runs (id, agent_id, session_id, kind, state, created_at) VALUES ('r1', 'a', 's', 'user', 'queued', ?1)",
            [now],
        )
        .unwrap();
        assert!(conn
            .execute(
                "INSERT INTO runs (id, agent_id, session_id, kind, state, created_at) VALUES ('r2', 'a', 's', 'user', 'bogus', ?1)",
                [now],
            )
            .is_err());
        // runs.error_code: NULL and a closed-list code pass, others fail.
        conn.execute(
            "INSERT INTO runs (id, agent_id, session_id, kind, state, error_code, created_at) VALUES ('r3', 'a', 's', 'user', 'failed', 'unavailable', ?1)",
            [now],
        )
        .unwrap();
        assert!(conn
            .execute(
                "INSERT INTO runs (id, agent_id, session_id, kind, state, error_code, created_at) VALUES ('r4', 'a', 's', 'user', 'failed', 'made_up', ?1)",
                [now],
            )
            .is_err());
        // tool_calls.outcome and connection_requests.state, same shape.
        conn.execute(
            "INSERT INTO tool_calls (id, run_id, seq, command, outcome, started_at) VALUES ('t1', 'r1', 1, 'ls', 'ok', ?1)",
            [now],
        )
        .unwrap();
        assert!(conn
            .execute(
                "INSERT INTO tool_calls (id, run_id, seq, command, outcome, started_at) VALUES ('t2', 'r1', 2, 'ls', 'bogus', ?1)",
                [now],
            )
            .is_err());
        conn.execute(
            "INSERT INTO connection_requests (id, from_agent_id, to_agent_id, state, created_at, expires_at) VALUES ('c1', 'a', 'b', 'pending', ?1, ?1)",
            [now],
        )
        .unwrap();
        assert!(conn
            .execute(
                "INSERT INTO connection_requests (id, from_agent_id, to_agent_id, state, created_at, expires_at) VALUES ('c2', 'a', 'b', 'bogus', ?1, ?1)",
                [now],
            )
            .is_err());
    }

    #[test]
    fn open_fresh_then_reopen() {
        let dir = test_dir("fresh");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        assert_eq!(out[1], 1, "first open must report fresh");
        assert_eq!(out[2], 0);
        // The migration ran and the file is in WAL mode.
        let check = Connection::open(&path).unwrap();
        let version: i64 = check.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(version, 1);
        let mode: String = check.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal");
        drop(check);
        assert_eq!(tb_store_close(out[0]), TB_OK);
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        assert_eq!(out[1], 0, "second open must not re-migrate");
        assert_eq!(tb_store_close(out[0]), TB_OK);
    }

    #[test]
    fn put_get_roundtrip_is_byte_exact() {
        let dir = test_dir("roundtrip");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        let accounts = tid("accounts");
        let row = account_row("a1", "riley", "$argon2id$placeholder");
        put(h, accounts, &row);
        assert_eq!(count(h, accounts), 1);
        assert_eq!(get(h, accounts, 0), row);
        // A runs row exercises REAL and NULL integer fields. Its
        // foreign keys need the parent rows first (enforcement is on).
        put(h, tid("agents"), &agent_row("ag1", "a1", "rex"));
        put(h, tid("sessions"), &session_row("s1", "ag1"));
        let runs = tid("runs");
        let mut rb = Vec::new();
        t(&mut rb, "r1");
        t(&mut rb, "ag1");
        t(&mut rb, "s1");
        t(&mut rb, "user");
        n(&mut rb);
        n(&mut rb);
        n(&mut rb);
        t(&mut rb, "completed");
        n(&mut rb);
        t(&mut rb, "2026-12-30T00:00:00Z");
        t(&mut rb, "2026-12-30T00:01:00Z");
        i(&mut rb, 3);
        i(&mut rb, 100);
        i(&mut rb, 50);
        i(&mut rb, 10);
        r(&mut rb, 61.5);
        t(&mut rb, "2026-12-30T00:00:00Z");
        put(h, runs, &rb);
        assert_eq!(get(h, runs, 0), rb);
        assert_eq!(tb_store_close(h), TB_OK);
    }

    #[test]
    fn values_are_bound_not_interpolated() {
        let dir = test_dir("bound");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        let accounts = tid("accounts");
        let hostile = "x'); DROP TABLE accounts;--";
        put(h, accounts, &account_row("a1", hostile, "h"));
        assert_eq!(count(h, accounts), 1);
        assert_eq!(get(h, accounts, 0), account_row("a1", hostile, "h"));
        assert_eq!(tb_store_clear(h, accounts), TB_OK);
        assert_eq!(count(h, accounts), 0);
        assert_eq!(tb_store_close(h), TB_OK);
    }

    #[test]
    fn foreign_keys_cascade_on_clear() {
        // The audit's cascade proof: enforcement is per-connection and
        // off by default, so this test fails if the bridge forgets to
        // turn it on — clearing the account must take its agent and the
        // agent's session with it, through the schema's cascades.
        let dir = test_dir("cascade");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        put(h, tid("accounts"), &account_row("a1", "riley", "h"));
        put(h, tid("agents"), &agent_row("ag1", "a1", "rex"));
        put(h, tid("sessions"), &session_row("s1", "ag1"));
        assert_eq!(tb_store_clear(h, tid("accounts")), TB_OK);
        assert_eq!(count(h, tid("agents")), 0, "agent must cascade with its account");
        assert_eq!(count(h, tid("sessions")), 0, "session must cascade with its agent");
        assert_eq!(tb_store_close(h), TB_OK);
    }

    #[test]
    fn durability_across_close_and_reopen() {
        let dir = test_dir("durable");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        assert_eq!(tb_store_begin(h), TB_OK);
        assert_eq!(tb_store_put_counter(h, 41), TB_OK);
        put(h, tid("accounts"), &account_row("a1", "riley", "h"));
        assert_eq!(tb_store_commit(h), TB_OK);
        assert_eq!(tb_store_close(h), TB_OK);
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        assert_eq!(out[1], 0);
        assert_eq!(out[2], 41, "the id counter must survive the reopen");
        assert_eq!(get(out[0], tid("accounts"), 0), account_row("a1", "riley", "h"));
        assert_eq!(tb_store_close(out[0]), TB_OK);
    }

    #[test]
    fn rollback_discards_the_transaction() {
        let dir = test_dir("rollback");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        assert_eq!(tb_store_begin(h), TB_OK);
        put(h, tid("accounts"), &account_row("a1", "riley", "h"));
        assert_eq!(tb_store_rollback(h), TB_OK);
        assert_eq!(count(h, tid("accounts")), 0);
        // Rollback with nothing open is a no-op success (error paths
        // call it unconditionally).
        assert_eq!(tb_store_rollback(h), TB_OK);
        assert_eq!(tb_store_close(h), TB_OK);
    }

    #[test]
    fn corrupt_database_fails_closed() {
        let dir = test_dir("corrupt");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        assert_eq!(tb_store_close(out[0]), TB_OK);
        let orig = std::fs::read(&path).unwrap();
        assert!(orig.len() > 8192, "the migrated database spans many pages");
        // Damage the file's last page: the integrity check at open must
        // catch it and refuse with the corrupt status.
        let mut damaged = orig.clone();
        let page_start = damaged.len() - 4096;
        for b in &mut damaged[page_start..page_start + 2048] {
            *b = 0xFF;
        }
        std::fs::write(&path, &damaged).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(FILE_MODE)).unwrap();
        let (status, _) = open(&path);
        assert_eq!(status, TB_ERR_CORRUPT, "integrity_check must fail the open");
        // A destroyed header magic fails closed too (some earlier error,
        // never a silent success).
        let mut damaged = orig.clone();
        damaged[0..16].copy_from_slice(b"not a database!!");
        std::fs::write(&path, &damaged).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(FILE_MODE)).unwrap();
        let (status, _) = open(&path);
        assert_ne!(status, TB_OK);
        // Control: an undamaged database in a twin directory opens fine.
        let dir2 = test_dir("sound");
        let path2 = dir2.join("harness.db");
        let (status, out) = open(&path2);
        assert_eq!(status, TB_OK);
        assert_eq!(tb_store_close(out[0]), TB_OK);
    }

    #[test]
    fn wider_permissions_are_refused() {
        // Directory wider than 0700.
        let dir = test_dir("perms-dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (status, _) = open(&dir.join("harness.db"));
        assert_eq!(status, TB_ERR_PERM);
        // File wider than 0600 inside a correct directory.
        let dir = test_dir("perms-file");
        let path = dir.join("harness.db");
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (status, _) = open(&path);
        assert_eq!(status, TB_ERR_PERM);
    }

    #[test]
    fn backup_produces_an_openable_snapshot() {
        let dir = test_dir("backup-src");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        put(h, tid("accounts"), &account_row("a1", "riley", "h"));
        let dest_dir = test_dir("backup-dst");
        let dest = dest_dir.join("snapshot.db");
        let d = dest.to_str().unwrap();
        assert_eq!(tb_store_backup(h, d.as_ptr(), d.len()), TB_OK);
        assert_eq!(tb_store_close(h), TB_OK);
        let (status, out) = open(&dest);
        assert_eq!(status, TB_OK);
        assert_eq!(out[1], 0, "a backup is already migrated");
        assert_eq!(get(out[0], tid("accounts"), 0), account_row("a1", "riley", "h"));
        assert_eq!(tb_store_close(out[0]), TB_OK);
    }

    fn dedupe_row(sender: &str, receiver: &str, context: &str, message: &str) -> Vec<u8> {
        let mut b = Vec::new();
        t(&mut b, sender);
        t(&mut b, receiver);
        t(&mut b, context);
        t(&mut b, message);
        n(&mut b);
        t(&mut b, "hash");
        t(&mut b, "2026-12-30T00:00:00Z");
        b
    }

    fn dedupe_key(sender: &str, receiver: &str, context: &str, message: &str) -> Vec<u8> {
        let mut b = Vec::new();
        t(&mut b, sender);
        t(&mut b, receiver);
        t(&mut b, context);
        t(&mut b, message);
        b
    }

    fn delete(handle: u64, table: u64, key: &[u8]) -> i32 {
        tb_store_delete(handle, table, key.as_ptr(), key.len())
    }

    #[test]
    fn delete_removes_one_row_by_key() {
        let dir = test_dir("delete-one");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        let accounts = tid("accounts");
        put(h, accounts, &account_row("a1", "riley", "h"));
        put(h, accounts, &account_row("a2", "max", "h"));
        let mut key = Vec::new();
        t(&mut key, "a1");
        assert_eq!(delete(h, accounts, &key), TB_OK);
        assert_eq!(count(h, accounts), 1);
        assert_eq!(get(h, accounts, 0), account_row("a2", "max", "h"));
        // A composite key: gateway_dedupe is keyed by sender,
        // receiver, context, message. Deleting one entry must leave
        // an entry that shares three of the four key fields alone.
        put(h, tid("agents"), &agent_row("ag1", "a2", "rex"));
        put(h, tid("agents"), &agent_row("ag2", "a2", "max"));
        put(h, tid("gateway_contexts"), &{
            let mut b = Vec::new();
            t(&mut b, "ctx1");
            t(&mut b, "ag1");
            t(&mut b, "ag2");
            i(&mut b, 0);
            t(&mut b, "2026-12-30T00:00:00Z");
            b
        });
        let dedupe = tid("gateway_dedupe");
        put(h, dedupe, &dedupe_row("ag1", "ag2", "ctx1", "m1"));
        put(h, dedupe, &dedupe_row("ag1", "ag2", "ctx1", "m2"));
        assert_eq!(delete(h, dedupe, &dedupe_key("ag1", "ag2", "ctx1", "m1")), TB_OK);
        assert_eq!(count(h, dedupe), 1);
        assert_eq!(get(h, dedupe, 0), dedupe_row("ag1", "ag2", "ctx1", "m2"));
        assert_eq!(tb_store_close(h), TB_OK);
    }

    #[test]
    fn put_with_an_existing_key_updates_the_row_in_place() {
        // GL-03 stage 2's diff persist puts changed rows into
        // populated tables, so put is an upsert: the second put of a
        // key replaces the row's values and the count does not move.
        let dir = test_dir("put-upsert");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        let accounts = tid("accounts");
        put(h, accounts, &account_row("a1", "riley", "h"));
        put(h, accounts, &account_row("a1", "riley-renamed", "h2"));
        assert_eq!(count(h, accounts), 1);
        assert_eq!(get(h, accounts, 0), account_row("a1", "riley-renamed", "h2"));
        assert_eq!(tb_store_close(h), TB_OK);
    }

    #[test]
    fn put_upsert_of_a_parent_row_keeps_its_cascade_children() {
        // The upsert must not delete the row on its way in: accounts
        // have ON DELETE CASCADE children, and a delete-and-reinsert
        // put (INSERT OR REPLACE included) would wipe them. Rewriting
        // the account must leave its agent standing.
        let dir = test_dir("put-upsert-cascade");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        put(h, tid("accounts"), &account_row("a1", "riley", "h"));
        put(h, tid("agents"), &agent_row("ag1", "a1", "rex"));
        put(h, tid("accounts"), &account_row("a1", "riley", "new-hash"));
        assert_eq!(count(h, tid("accounts")), 1);
        assert_eq!(count(h, tid("agents")), 1);
        assert_eq!(get(h, tid("agents"), 0), agent_row("ag1", "a1", "rex"));
        assert_eq!(tb_store_close(h), TB_OK);
    }

    #[test]
    fn delete_missing_key_is_a_noop_and_bad_keys_are_invalid() {
        let dir = test_dir("delete-missing");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        let accounts = tid("accounts");
        put(h, accounts, &account_row("a1", "riley", "h"));
        // Nonexistent key: success, nothing changes.
        let mut key = Vec::new();
        t(&mut key, "nobody");
        assert_eq!(delete(h, accounts, &key), TB_OK);
        assert_eq!(count(h, accounts), 1);
        // Wrong tag for the key column's type (integer for a text id).
        let mut bad = Vec::new();
        i(&mut bad, 7);
        assert_eq!(delete(h, accounts, &bad), TB_ERR_INVALID);
        // Trailing bytes after a well-formed key.
        let mut long = Vec::new();
        t(&mut long, "a1");
        long.push(0);
        assert_eq!(delete(h, accounts, &long), TB_ERR_INVALID);
        // A null tag in a key field: primary keys are never null, so
        // this is a malformed key, not a silent no-match.
        let null_key = vec![0u8];
        assert_eq!(delete(h, accounts, &null_key), TB_ERR_INVALID);
        // Unknown table.
        assert_eq!(delete(h, 10_000, &key), TB_ERR_INVALID);
        assert_eq!(count(h, accounts), 1);
        assert_eq!(tb_store_close(h), TB_OK);
    }

    #[test]
    fn bad_handles_and_tables_are_invalid() {
        let dir = test_dir("invalid");
        let path = dir.join("harness.db");
        let (status, out) = open(&path);
        assert_eq!(status, TB_OK);
        let h = out[0];
        assert_eq!(tb_store_count(999_999, tid("accounts"), [0u64; 1].as_mut_ptr(), 1), TB_ERR_INVALID);
        assert_eq!(tb_store_clear(h, 10_000), TB_ERR_INVALID);
        // A row with the wrong field count is rejected, not stored.
        let mut bad = Vec::new();
        t(&mut bad, "only-one-field");
        assert_eq!(
            tb_store_put(h, tid("accounts"), bad.as_ptr(), bad.len()),
            TB_ERR_INVALID
        );
        assert_eq!(count(h, tid("accounts")), 0);
        assert_eq!(tb_store_close(h), TB_OK);
        assert_eq!(tb_store_close(h), TB_ERR_INVALID);
    }
}
