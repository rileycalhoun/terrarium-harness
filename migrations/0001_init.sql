-- Terrarium harness database, migration 0001: the full schema from
-- ~/workspace/terrarium/schema.md, transcribed as SQLite DDL.
--
-- STATUS (2026-12-30): this file is the canonical schema, and it is
-- live: the Rust bridge (bridge/src/store.rs, rusqlite with the bundled
-- amalgamation, candidate B1 approved by Riley after the vetting case
-- and audit in ~/workspace/terrarium/) embeds it and executes it at
-- first open of the store database, then sets user_version = 1. The
-- bridge's static column definitions mirror these tables column for
-- column, and a bridge cargo test fails if the two ever drift. The
-- Blood store's row types (store.blood) mirror the same columns.
--
-- Conventions: IDs are opaque TEXT minted by the harness; times are UTC
-- ISO 8601 TEXT; delete really deletes, so foreign keys cascade from the
-- owner down and there are no soft-delete flags.
--
-- AMENDED IN PLACE (2026-12-30, GL-04): CHECK constraints were added to
-- every TEXT column whose value set schema.md closes (state fields, and
-- the closed kind/type/outcome enumerations). This file was amended
-- rather than superseded by a table-rebuild migration because every
-- database that exists today is a disposable development fixture and no
-- database yet exists that must survive an upgrade; user_version stays
-- 1, existing fixture databases are recreated, and the first true
-- migration starts when a database must be preserved. This is the last
-- free in-place amendment: a version-1 database created before an
-- amendment passes the bridge's version check without the amendment's
-- constraints, so once any database matters, changes ship as numbered
-- migrations only (Security Auditor note on PR #10).

PRAGMA foreign_keys = ON;

CREATE TABLE accounts (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    concurrency_limit INTEGER NOT NULL DEFAULT 2,
    in_first_stage INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE invites (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    redeemed_by_account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE,
    redeemed_at TEXT
);

CREATE TABLE device_tokens (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    device_label TEXT,
    push_token TEXT,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE router_keys (
    account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    secret_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE agents (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    role_prompt TEXT NOT NULL,
    is_host_agent INTEGER NOT NULL DEFAULT 0,
    gateway_token_hash TEXT,
    catalog_build_error TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (account_id, name)
);

CREATE TABLE vms (
    agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('absent', 'stopped', 'running', 'suspended', 'failed')),
    deleting INTEGER NOT NULL DEFAULT 0,
    failure_reason TEXT,
    vcpu INTEGER NOT NULL,
    ram_mib INTEGER NOT NULL,
    disk_gib INTEGER NOT NULL,
    image_hash TEXT NOT NULL,
    tap_name TEXT,
    socket_path TEXT,
    chroot_path TEXT,
    workspace_disk_path TEXT,
    root_disk_path TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE vm_lifecycle_events (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    event TEXT NOT NULL CHECK (event IN ('created', 'started', 'stopped', 'suspended', 'resumed', 'failed', 'deleted', 'rebase', 'forced_stop', 'egress_denial')),
    detail TEXT,
    duration_ms INTEGER,
    fc_memory_bytes INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE snapshots (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    chain_id TEXT NOT NULL,
    seq_in_chain INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('base', 'diff')),
    file_path TEXT NOT NULL,
    hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (agent_id, chain_id, seq_in_chain)
);
CREATE INDEX snapshots_chain ON snapshots (agent_id, chain_id, seq_in_chain);

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL UNIQUE REFERENCES agents(id) ON DELETE CASCADE,
    last_read_at TEXT,
    needs_you_dismissed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE messages (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'agent', 'agent_task', 'loop_note')),
    from_agent_id TEXT REFERENCES agents(id) ON DELETE CASCADE,
    run_id TEXT REFERENCES runs(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    client_key TEXT,
    client_key_body_hash TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (session_id, seq),
    UNIQUE (session_id, client_key)
);

CREATE TABLE runs (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'loop_after_run', 'loop_memory', 'loop_dreaming', 'subagent')),
    parent_run_id TEXT REFERENCES runs(id) ON DELETE CASCADE,
    brief TEXT,
    gateway_task_id TEXT REFERENCES gateway_tasks(task_id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'stopping', 'completed', 'stopped', 'failed', 'interrupted')),
    error_code TEXT CHECK (error_code IS NULL OR error_code IN ('unauthorized', 'forbidden', 'update_required', 'not_found', 'invalid', 'conflict', 'rate_limited', 'maintenance', 'unavailable', 'internal')),
    started_at TEXT,
    ended_at TEXT,
    total_calls INTEGER,
    total_input_tokens INTEGER,
    total_output_tokens INTEGER,
    total_cache_read_tokens INTEGER,
    wall_seconds REAL,
    created_at TEXT NOT NULL
);
CREATE INDEX runs_agent_state ON runs (agent_id, state);
CREATE INDEX runs_session_created ON runs (session_id, created_at);

CREATE TABLE run_events (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('run_started', 'text_delta', 'activity', 'run_finished', 'run_failed', 'run_stopped')),
    data TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE tool_calls (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    command TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'failed', 'timeout', 'outcome_unknown')),
    exit_code INTEGER,
    output TEXT,
    spill_path TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    UNIQUE (run_id, seq)
);

CREATE TABLE gateway_contexts (
    context_id TEXT PRIMARY KEY,
    agent_a_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    agent_b_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    last_seq INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE gateway_log (
    id TEXT PRIMARY KEY,
    context_id TEXT NOT NULL REFERENCES gateway_contexts(context_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    sender_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    task_id TEXT REFERENCES gateway_tasks(task_id) ON DELETE CASCADE,
    supersedes_message_id TEXT,
    supersedes_task_id TEXT,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (context_id, seq)
);
CREATE INDEX gateway_log_dedupe ON gateway_log (context_id, sender_agent_id, message_id);

CREATE TABLE gateway_tasks (
    task_id TEXT PRIMARY KEY,
    context_id TEXT NOT NULL REFERENCES gateway_contexts(context_id) ON DELETE CASCADE,
    sender_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    receiver_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('submitted', 'working', 'input-required', 'completed', 'failed', 'canceled', 'rejected')),
    rejection_reason TEXT,
    run_id TEXT REFERENCES runs(id) ON DELETE CASCADE,
    started_as_of_seq INTEGER,
    completed_under_superseded INTEGER NOT NULL DEFAULT 0,
    result TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE gateway_outbox (
    id TEXT PRIMARY KEY,
    context_id TEXT NOT NULL REFERENCES gateway_contexts(context_id) ON DELETE CASCADE,
    sender_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    task_id TEXT REFERENCES gateway_tasks(task_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);

CREATE TABLE gateway_dedupe (
    sender_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    receiver_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    context_id TEXT NOT NULL REFERENCES gateway_contexts(context_id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    task_id TEXT REFERENCES gateway_tasks(task_id) ON DELETE CASCADE,
    body_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (sender_agent_id, receiver_agent_id, context_id, message_id)
);

CREATE TABLE gateway_delivery_positions (
    context_id TEXT NOT NULL REFERENCES gateway_contexts(context_id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    delivered_seq INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (context_id, agent_id)
);

-- The gateway audit log deliberately has no foreign keys: rejections can be
-- recorded before either side is trusted, and rows can name accounts or
-- agents that do not exist. Rows belonging to a deleted agent's contexts
-- are removed by the harness when the agent is deleted (section 14).
CREATE TABLE gateway_audit_log (
    id TEXT PRIMARY KEY,
    context_id TEXT,
    sender_agent_id TEXT,
    receiver_agent_id TEXT,
    account_a_id TEXT,
    account_b_id TEXT,
    seq INTEGER,
    message_id TEXT,
    task_id TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('accepted', 'rejected')),
    rejection_reason TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE connection_requests (
    id TEXT PRIMARY KEY,
    from_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    to_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    note TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending', 'accepted', 'declined', 'withdrawn', 'expired')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE UNIQUE INDEX connection_requests_one_pending
    ON connection_requests (from_agent_id, to_agent_id) WHERE state = 'pending';

CREATE TABLE connections (
    id TEXT PRIMARY KEY,
    agent_a_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    agent_b_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    UNIQUE (agent_a_id, agent_b_id)
);

CREATE TABLE connection_blocks (
    id TEXT PRIMARY KEY,
    blocking_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    blocked_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    UNIQUE (blocking_agent_id, blocked_agent_id)
);

CREATE TABLE feature_flags (
    name TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    rollout_percent INTEGER NOT NULL DEFAULT 100,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);

CREATE TABLE feature_flag_changes (
    id TEXT PRIMARY KEY,
    flag_name TEXT NOT NULL REFERENCES feature_flags(name) ON DELETE CASCADE,
    old_value TEXT NOT NULL,
    new_value TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    changed_at TEXT NOT NULL
);

CREATE TABLE harness_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);

CREATE TABLE model_calls (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    is_retry INTEGER NOT NULL DEFAULT 0,
    model TEXT NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cache_read_tokens INTEGER NOT NULL,
    cache_miss_tokens INTEGER NOT NULL,
    cache_reported INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX model_calls_agent ON model_calls (agent_id, created_at);
CREATE INDEX model_calls_account ON model_calls (account_id, created_at);

CREATE TABLE agent_mcp_servers (
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    server_name TEXT NOT NULL,
    pinned_version TEXT NOT NULL,
    tool_list_hash TEXT NOT NULL,
    enabled_toolsets TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('ok', 'failed')),
    credential_secret_ref TEXT,
    credential_rotated_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, server_name)
);

CREATE TABLE skill_audit_records (
    id TEXT PRIMARY KEY,
    skill_name TEXT NOT NULL,
    source_repo TEXT NOT NULL,
    path_in_repo TEXT NOT NULL,
    pinned_sha TEXT NOT NULL,
    auditor TEXT NOT NULL,
    audited_at TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('accept', 'accept_with_strips', 'reject')),
    license TEXT NOT NULL,
    notes_and_strips TEXT NOT NULL,
    verification_notes TEXT NOT NULL,
    UNIQUE (source_repo, path_in_repo, pinned_sha)
);

CREATE TABLE imported_skills (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    skill_name TEXT NOT NULL,
    audit_record_id TEXT NOT NULL REFERENCES skill_audit_records(id) ON DELETE CASCADE,
    files_hash TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    UNIQUE (agent_id, skill_name)
);

CREATE TABLE host_agent_grants (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    host_account TEXT NOT NULL,
    key_fingerprint TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE loop_state (
    agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    dirty INTEGER NOT NULL DEFAULT 0,
    last_after_run_pass_at TEXT,
    last_memory_pass_at TEXT,
    last_dreaming_pass_at TEXT
);
