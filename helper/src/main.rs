//! terrarium-vm-helper: the narrow privileged helper for Terrarium
//! VM lifecycle on the host (VM layer V1b; design section 04 and
//! ~/workspace/terrarium/vm-layer-scoping.md).
//!
//! The harness (running as the unprivileged service account) asks
//! this binary for exactly two operations, as a direct child
//! process, never through a shell:
//!
//!   setup    <agent_id> <chroot> <tap> <image_dir> <workspace_disk> <root_disk>
//!   teardown <agent_id> <chroot> <tap>
//!
//! Setup's socket-accept wait is part of setup itself, not a
//! third operation: the helper makes no other contact with the
//! VM. The binary is installed setuid root, mode 4750, group of
//! the service account, and it re-checks its real uid against
//! that account before doing anything. It trusts no argument: every
//! path it touches is recomputed from the agent ID and the fixed
//! host layout below, and an argument that differs from the
//! recomputed value is refused. It validates the agent ID's shape
//! itself. Anything the helper launches (the jailer) has its
//! output redirected to a log file in the VM's directory, never
//! the helper's own pipes, so the helper's exit is the call's
//! completion.
//!
//! Exit codes: 0 success; 2 a validation refusal (the caller is
//! not the service account, the agent ID is malformed, or an
//! argument does not match the recomputed layout); 1 an
//! operational failure, with the reason on stderr (the harness
//! surfaces it as the boot failure reason).

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// The fixed host layout (terrarium-01, settled with Ops in the
// V1b planning pass). These are part of the helper's contract:
// the driver's arguments must agree with them exactly.
const VM_ROOT: &str = "/var/lib/terrarium/vms";
const IMAGE_DIR: &str = "/var/lib/terrarium/images";
const CALLER_USER: &str = "debian";
const GUEST_USER: &str = "terrarium-vm";
const FIRECRACKER_SRC: &str = "/var/lib/phi-firecracker/bin/firecracker";
const JAILER_BIN: &str = "/var/lib/phi-firecracker/bin/jailer";
const KERNEL_NAME: &str = "vmlinux";
const ROOTFS_TEMPLATE: &str = "rootfs-template.ext4";
/// Directory holding the short alias symlink for each VM's API
/// socket. The socket's real host path is 124 characters, over
/// the 107 usable bytes of a Unix socket address, so no host-side
/// connect to it can ever succeed (Firecracker binds the short
/// in-chroot path and reports listening, which is exactly the
/// third proof run's failure). The alias path is 50 characters.
const API_SOCK_DIR: &str = "/var/lib/terrarium/api-socks";
const IP_BIN: &str = "/usr/sbin/ip";
const MOUNT_BIN: &str = "/usr/bin/mount";
const UMOUNT_BIN: &str = "/usr/bin/umount";
const CP_BIN: &str = "/usr/bin/cp";
const WORKSPACE_BYTES: u64 = 20 * 1024 * 1024 * 1024;
const SOCKET_WAIT: Duration = Duration::from_secs(15);

fn fail(code: i32, msg: &str) -> ! {
    eprintln!("terrarium-vm-helper: {msg}");
    std::process::exit(code);
}

/// The account database entry for a user name: (uid, gid), read
/// from /etc/passwd directly (no NSS, no external calls).
fn passwd_entry(name: &str) -> Option<(u32, u32)> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let mut parts = line.split(':');
        if parts.next() == Some(name) {
            let _pw = parts.next()?;
            let uid: u32 = parts.next()?.parse().ok()?;
            let gid: u32 = parts.next()?.parse().ok()?;
            return Some((uid, gid));
        }
    }
    None
}

/// This process's real uid, from /proc/self/status.
fn real_uid() -> Option<u32> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Server-minted agent IDs are 32 lowercase hex characters.
fn valid_agent_id(id: &str) -> bool {
    id.len() == 32
        && id.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Every path the helper touches, recomputed from the agent ID.
struct Layout {
    dir: PathBuf,
    chroot: PathBuf,
    tap: String,
    workspace_disk: PathBuf,
    root_disk: PathBuf,
    socket: PathBuf,
    jailer_log: PathBuf,
    api_alias: PathBuf,
    caller_gid: u32,
}

fn layout(agent_id: &str, caller_gid: u32) -> Layout {
    let dir = Path::new(VM_ROOT).join(agent_id);
    let chroot = dir.join("firecracker").join(agent_id).join("root");
    Layout {
        tap: format!("tap-{}", &agent_id[..8]),
        workspace_disk: dir.join("workspace.ext4"),
        root_disk: chroot.join("rootfs.ext4"),
        socket: chroot.join("firecracker.socket"),
        jailer_log: dir.join("jailer.log"),
        api_alias: Path::new(API_SOCK_DIR).join(format!("{}.sock", &agent_id[..16])),
        caller_gid,
        dir,
        chroot,
    }
}

/// The caller gate and argument cross-check shared by both
/// operations. Returns the layout on success; exits 2 on any
/// refusal.
fn gate(agent_id: &str, chroot: &str, tap: &str) -> Layout {
    let Some((caller_uid, caller_gid)) = passwd_entry(CALLER_USER) else {
        fail(2, "caller account not found");
    };
    if real_uid() != Some(caller_uid) {
        fail(2, "caller is not the harness service account");
    }
    if !valid_agent_id(agent_id) {
        fail(2, "malformed agent id");
    }
    let lay = layout(agent_id, caller_gid);
    if Path::new(chroot) != lay.chroot.as_path() {
        fail(2, "chroot argument does not match the layout");
    }
    if tap != lay.tap {
        fail(2, "tap argument does not match the layout");
    }
    lay
}

/// Run a fixed host command with a cleared environment and no
/// inherited output; on failure, exit 1 with the command's own
/// stderr as the reason.
fn run_fixed(program: &str, args: &[&str]) {
    let out = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => fail(
            1,
            &format!(
                "{} {} failed: {}",
                program,
                args.join(" "),
                String::from_utf8_lossy(&o.stderr).trim()
            ),
        ),
        Err(e) => fail(1, &format!("{program} could not start: {e}")),
    }
}

/// A write destination inside the per-agent tree is not trusted
/// across boots: the guest owns that tree while it runs, so a
/// destination left as a symlink would make a root copy or create
/// write through to a host file at the next setup. Remove any
/// destination that is a symlink (or anything but a plain file)
/// before writing; remove_file does not follow symlinks.
fn clear_write_dest(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            if let Err(e) = fs::remove_file(path) {
                fail(1, &format!("cannot clear {}: {e}", path.display()));
            }
        }
    }
}

/// After the caller gate has verified the real uid, take full
/// root identity. Several host tools the helper must use check
/// the caller's real uid as a matter of policy (util-linux mount
/// refuses a caller whose real uid is not root, even with an
/// effective uid of 0, which is how the first live setup failed),
/// and a setuid-root process may set its real uid to 0. The gate
/// runs first, on the real uid the process started with; nothing
/// before this call acts with privilege beyond the effective
/// uid the setuid bit already grants.
fn become_root() {
    let rc = unsafe { setuid(0) };
    if rc != 0 || real_uid() != Some(0) {
        fail(1, "could not take root identity for the host tools");
    }
}

fn setup(args: &[String]) {
    if args.len() != 8 {
        fail(2, "setup takes agent_id, chroot, tap, image_dir, workspace_disk, root_disk");
    }
    let (agent_id, chroot, tap) = (&args[2], &args[3], &args[4]);
    let lay = gate(agent_id, chroot, tap);
    become_root();
    if args[5] != IMAGE_DIR {
        fail(2, "image_dir argument does not match the layout");
    }
    if Path::new(&args[6]) != lay.workspace_disk.as_path() {
        fail(2, "workspace_disk argument does not match the layout");
    }
    if Path::new(&args[7]) != lay.root_disk.as_path() {
        fail(2, "root_disk argument does not match the layout");
    }
    let Some((guest_uid, guest_gid)) = passwd_entry(GUEST_USER) else {
        fail(1, "guest account not found");
    };

    // The VM's directory tree, including the chroot root the
    // jailer will adopt.
    for d in [
        &lay.dir,
        &lay.dir.join("firecracker"),
        &lay.dir.join("firecracker").join(agent_id),
        &lay.chroot,
    ] {
        if let Err(e) = fs::create_dir_all(d) {
            fail(1, &format!("cannot create {}: {e}", d.display()));
        }
        // The tree is guest-owned between runs, so a directory
        // standing here could be a guest-planted symlink to a
        // host directory; everything after this point writes or
        // grants through these paths as root. Verify each is a
        // real directory, in the helper's no-follow discipline,
        // before any of that.
        match fs::symlink_metadata(d) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            _ => fail(1, &format!("{} is not a real directory; refusing to proceed", d.display())),
        }
    }

    // The firecracker binary copy inside the chroot (the jailer's
    // --exec-file is this copy's host path, canonicalized by the
    // jailer before the chroot), the kernel, and the root disk
    // (a reflink copy of the template where the filesystem
    // supports it, a plain copy otherwise; timed on its own line
    // so the setup measurement is honest about what it includes).
    let fc_dest = lay.chroot.join("firecracker");
    let kernel_dest = lay.chroot.join("kernel");
    clear_write_dest(&fc_dest);
    clear_write_dest(&kernel_dest);
    clear_write_dest(&lay.root_disk);
    run_fixed(CP_BIN, &[FIRECRACKER_SRC, fc_dest.to_str().unwrap()]);
    run_fixed(CP_BIN, &[Path::new(IMAGE_DIR).join(KERNEL_NAME).to_str().unwrap(), kernel_dest.to_str().unwrap()]);
    let copy_start = Instant::now();
    run_fixed(CP_BIN, &["--reflink=auto", Path::new(IMAGE_DIR).join(ROOTFS_TEMPLATE).to_str().unwrap(), lay.root_disk.to_str().unwrap()]);
    println!("rootfs copy: {} ms", copy_start.elapsed().as_millis());

    // The workspace disk: a sparse 20 GiB file, bind-mounted into
    // the chroot at the path the driver configures.
    clear_write_dest(&lay.workspace_disk);
    let ws = fs::File::create(&lay.workspace_disk)
        .unwrap_or_else(|e| fail(1, &format!("cannot create workspace disk: {e}")));
    if let Err(e) = ws.set_len(WORKSPACE_BYTES) {
        fail(1, &format!("cannot size workspace disk: {e}"));
    }
    drop(ws);
    let mountpoint = lay.chroot.join("workspace.ext4");
    clear_write_dest(&mountpoint);
    if let Err(e) = fs::File::create(&mountpoint) {
        fail(1, &format!("cannot create workspace mountpoint: {e}"));
    }
    run_fixed(MOUNT_BIN, &["--bind", lay.workspace_disk.to_str().unwrap(), mountpoint.to_str().unwrap()]);

    // Everything the helper created is root-owned at this point,
    // and the daemon reads the kernel and rootfs and writes its
    // own files as the guest account after the jailer drops
    // privileges (Ops' checklist run chowned the tree to the
    // jailer account for the same reason). Hand the whole tree to
    // the guest account before launching anything.
    if let Err(e) = chown_tree(&lay.dir, guest_uid, guest_gid) {
        fail(1, &format!("cannot hand the VM tree to the guest account: {e}"));
    }

    // Reachability for the harness process, which runs as the
    // service account and must connect to the API socket itself.
    // The path directories get the caller's group with
    // traverse-only access (no listing, no read), the alias
    // directory the same group, and the socket file itself gets
    // the group after the daemon creates it (below). Nothing else
    // in the tree changes hands.
    {
        use std::os::unix::fs::{chown, PermissionsExt};
        // The VM root itself is the first directory on the
        // socket's path; it was operator-created in the guest
        // account's group, which the caller cannot traverse, so
        // the harness's own first configuration call failed on
        // exactly this in the proof's harness-driven pass (the
        // helper's root wait and a root curl both passed, which
        // is why the manual cycle never saw it). Grant the same
        // traverse-only access here, after the same real-
        // directory verification.
        match fs::symlink_metadata(VM_ROOT) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            _ => fail(1, "the VM root is not a real directory; refusing to proceed"),
        }
        if let Err(e) = chown(VM_ROOT, None, Some(lay.caller_gid)) {
            fail(1, &format!("cannot grant traversal on {VM_ROOT}: {e}"));
        }
        if let Err(e) = fs::set_permissions(VM_ROOT, fs::Permissions::from_mode(0o710)) {
            fail(1, &format!("cannot set traversal mode on {VM_ROOT}: {e}"));
        }
        let jailer_dir = lay.dir.join("firecracker").join(agent_id);
        // The chroot root is deliberately not in this loop: the
        // jailer resets that directory to the guest account at
        // mode 700 as part of building the jail, which undid the
        // pre-launch grant in the proof's harness-driven pass and
        // left the harness unable to traverse to the socket (the
        // helper's own root wait and a root curl both passed, so
        // the manual cycle never saw it). It is granted after the
        // daemon is up, beside the socket grant below.
        for d in [&lay.dir, &lay.dir.join("firecracker"), &jailer_dir] {
            if let Err(e) = chown(d, None, Some(lay.caller_gid)) {
                fail(1, &format!("cannot grant traversal on {}: {e}", d.display()));
            }
            if let Err(e) = fs::set_permissions(d, fs::Permissions::from_mode(0o710)) {
                fail(1, &format!("cannot set traversal mode on {}: {e}", d.display()));
            }
        }
        if let Err(e) = fs::create_dir_all(API_SOCK_DIR) {
            fail(1, &format!("cannot create {API_SOCK_DIR}: {e}"));
        }
        if let Err(e) = chown(API_SOCK_DIR, Some(0), Some(lay.caller_gid)) {
            fail(1, &format!("cannot set ownership on {API_SOCK_DIR}: {e}"));
        }
        if let Err(e) = fs::set_permissions(API_SOCK_DIR, fs::Permissions::from_mode(0o750)) {
            fail(1, &format!("cannot set mode on {API_SOCK_DIR}: {e}"));
        }
        clear_write_dest(&lay.api_alias);
        if let Err(e) = std::os::unix::fs::symlink(&lay.socket, &lay.api_alias) {
            fail(1, &format!("cannot create the API socket alias: {e}"));
        }
    }

    // The tap device, owned by the guest account. No bridge, no
    // uplink, no egress rules in V1b: the guest's network reaches
    // the tap and no further (egress is V4).
    run_fixed(IP_BIN, &["tuntap", "add", "dev", &lay.tap, "mode", "tap", "user", GUEST_USER]);
    run_fixed(IP_BIN, &["link", "set", "dev", &lay.tap, "up"]);

    // The jailer, daemonized, its streams redirected to the log
    // file in the VM's directory (never the helper's pipes). The
    // shape is the checklist run's, minus the config file: the
    // driver configures the VM through the API, so Firecracker
    // gets only its API socket path, plus a log path inside the
    // chroot so the daemon's own errors land in a file (a
    // daemonized child's streams otherwise go nowhere, which is
    // how the duplicate-argument failure in the second proof run
    // hid). The jailer passes the VM's id itself; Firecracker
    // must not be given a second --id, which it rejects outright
    // (also found in the second proof run).
    clear_write_dest(&lay.jailer_log);
    let log = fs::File::create(&lay.jailer_log)
        .unwrap_or_else(|e| fail(1, &format!("cannot open jailer log: {e}")));
    let log_err = log
        .try_clone()
        .unwrap_or_else(|e| fail(1, &format!("cannot clone jailer log: {e}")));
    let exec_file = lay.chroot.join("firecracker");
    let child = Command::new(JAILER_BIN)
        .args([
            "--id",
            agent_id,
            "--exec-file",
            exec_file.to_str().unwrap(),
            "--uid",
            &guest_uid.to_string(),
            "--gid",
            &guest_gid.to_string(),
            "--chroot-base-dir",
            lay.dir.to_str().unwrap(),
            "--daemonize",
            "--",
            "--api-sock",
            "/firecracker.socket",
            "--log-path",
            "/firecracker.log",
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn();
    if let Err(e) = child {
        fail(1, &format!("jailer could not start: {e}"));
    }

    // The contract: setup returns only once the API socket is
    // accepting connections. The loop breaks rather than
    // returning: the socket grant below must run on the success
    // path (an earlier version returned here and the grant was
    // unreachable, which the security review caught).
    let deadline = Instant::now() + SOCKET_WAIT;
    loop {
        if std::os::unix::net::UnixStream::connect(&lay.api_alias).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            fail(1, "firecracker API socket did not start accepting in time");
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // The daemon has created the socket file as the guest
    // account; give the service account's group write access to
    // it (a Unix connect needs write on the socket file), keeping
    // the guest account as owner, so the harness process can use
    // the alias itself after setup returns. The chroot root gets
    // its traversal grant here for the same reason: the jailer
    // has finished resetting it by now, so the grant sticks.
    {
        use std::os::unix::fs::{chown, PermissionsExt};
        if let Err(e) = chown(&lay.chroot, None, Some(lay.caller_gid)) {
            fail(1, &format!("cannot grant traversal on the chroot root: {e}"));
        }
        if let Err(e) = fs::set_permissions(&lay.chroot, fs::Permissions::from_mode(0o710)) {
            fail(1, "cannot set traversal mode on the chroot root");
        }
        if let Err(e) = chown(&lay.socket, None, Some(lay.caller_gid)) {
            fail(1, &format!("cannot grant the API socket to the caller group: {e}"));
        }
        if let Err(e) = fs::set_permissions(&lay.socket, fs::Permissions::from_mode(0o660)) {
            fail(1, &format!("cannot set the API socket mode: {e}"));
        }
    }
}

fn teardown(args: &[String]) {
    if args.len() != 5 {
        fail(2, "teardown takes agent_id, chroot, tap");
    }
    let (agent_id, chroot, tap) = (&args[2], &args[3], &args[4]);
    let lay = gate(agent_id, chroot, tap);
    become_root();

    // Stop the VM process: the jailer records its pid inside the
    // chroot root. That file is not trusted on its own: the chroot
    // root is writable by the jailed guest account, so a pid read
    // from it is only signalled after the process behind it is
    // verified to be this VM's firecracker (its executable is the
    // chroot's own copy and it runs as the guest account). An
    // unverified pid is never signalled. Teardown is idempotent:
    // a missing pid file or an already-dead process is not an
    // error.
    let guest_uid = passwd_entry(GUEST_USER).map(|(u, _)| u);
    if let Ok(pid_text) = fs::read_to_string(lay.chroot.join("firecracker.pid")) {
        if let Ok(pid) = pid_text.trim().parse::<i32>() {
            if pid > 1 && !is_vm_process(pid, &lay, guest_uid) && rooted_in_chroot(pid, &lay) {
                // A live process is rooted in this chroot but
                // does not verify as the VM process. Never remove
                // a tree out from under a live process rooted in
                // it; the third proof run's teardown did exactly
                // that when the identity check misread its own
                // daemon, and the orphan had to be killed by hand.
                fail(1, "a live process is rooted in this chroot but is not verified as the VM process; tree not removed");
            }
            if pid <= 1 || !is_vm_process(pid, &lay, guest_uid) {
                eprintln!("terrarium-vm-helper: pid {pid} is not this VM's firecracker; not signalling it");
            } else {
                unsafe {
                    libc_kill(pid, 15);
                }
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline && Path::new(&format!("/proc/{pid}")).exists() {
                    std::thread::sleep(Duration::from_millis(50));
                }
                // Re-verify before the KILL: the pid could have
                // been reused inside the TERM window, and only
                // this VM's firecracker may be signalled.
                if Path::new(&format!("/proc/{pid}")).exists() && is_vm_process(pid, &lay, guest_uid) {
                    unsafe {
                        libc_kill(pid, 9);
                    }
                }
            }
        }
    }

    // Unmount the workspace bind mount before removing the tree:
    // deleting through a live mount would reach the mounted
    // file's contents, so a mount that will not come down fails
    // the teardown instead of being ignored. Absence is fine; a
    // mount still listed afterwards is not.
    let mountpoint = lay.chroot.join("workspace.ext4");
    let _ = Command::new(UMOUNT_BIN)
        .args([mountpoint.to_str().unwrap()])
        .env_clear()
        .stdin(Stdio::null())
        .output();
    if let Ok(mounts) = fs::read_to_string("/proc/self/mounts") {
        let mp = mountpoint.to_string_lossy().replace(' ', "\\040");
        if mounts.lines().any(|l| l.split_whitespace().nth(1) == Some(mp.as_ref())) {
            fail(1, "workspace bind mount is still live; tree not removed");
        }
    }
    let _ = Command::new(IP_BIN)
        .args(["link", "delete", &lay.tap])
        .env_clear()
        .stdin(Stdio::null())
        .output();

    // Remove the API socket alias (the link only; remove_file
    // does not follow it).
    if fs::symlink_metadata(&lay.api_alias).is_ok() {
        let _ = fs::remove_file(&lay.api_alias);
    }

    // Remove the whole per-agent tree. The path was recomputed
    // from the validated agent ID, so it cannot point outside the
    // VM root; and if the directory itself was replaced by a
    // symlink, only the link is removed, never its target's tree.
    if let Ok(meta) = fs::symlink_metadata(&lay.dir) {
        if meta.file_type().is_symlink() {
            if let Err(e) = fs::remove_file(&lay.dir) {
                fail(1, &format!("cannot remove {}: {e}", lay.dir.display()));
            }
        } else if let Err(e) = fs::remove_dir_all(&lay.dir) {
            fail(1, &format!("cannot remove {}: {e}", lay.dir.display()));
        }
    }
}

/// Recursively set ownership on a directory tree, with the
/// no-follow discipline the rest of the helper uses: entries are
/// examined with symlink_metadata, ownership is set with lchown
/// (the link itself, never its target), and the walk descends
/// only into real directories. A guest-planted symlink inside
/// the tree therefore gets its own ownership changed and nothing
/// outside the tree is touched.
fn chown_tree(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::lchown;
    let meta = fs::symlink_metadata(path)?;
    lchown(path, Some(uid), Some(gid))?;
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            chown_tree(&entry.path(), uid, gid)?;
        }
    }
    Ok(())
}

/// The pure identity predicate, separated for its tests. A
/// chrooted process's executable link reads as the path inside
/// its own root ("/firecracker"), never the host-side path, so
/// the first version of this check compared against the host
/// path and could never match its own daemon: the third proof
/// run's teardown refused to signal a pid that was in fact this
/// VM's firecracker. Identity is the three facts together: the
/// guest account owns the process, its root directory is this
/// agent's chroot, and its executable is the firecracker binary
/// at that root.
fn identity_matches(uid_ok: bool, root_ok: bool, exe: &str) -> bool {
    uid_ok && root_ok && (exe == "/firecracker" || exe == "/firecracker (deleted)")
}

/// Whether two paths name the same directory object, by device
/// and inode. The root comparison uses this rather than path
/// strings: the canonical path of the jailed daemon's root, as
/// reconstructed in the helper's namespace, does not equal the
/// helper's computed chroot path on the proof host (the fourth
/// proof run: both the identity check and the rooted guard came
/// out false for the genuine daemon), while the directory
/// object is the same whatever namespace it is viewed from.
fn same_dir(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    ma.dev() == mb.dev() && ma.ino() == mb.ino()
}

fn rooted_in_chroot(pid: i32, lay: &Layout) -> bool {
    same_dir(Path::new(&format!("/proc/{pid}/root")), &lay.chroot)
}

/// Verify that a pid is this VM's firecracker process, per
/// identity_matches.
fn is_vm_process(pid: i32, lay: &Layout, guest_uid: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let proc_dir = format!("/proc/{pid}");
    let Ok(meta) = fs::metadata(&proc_dir) else {
        return false;
    };
    let Ok(exe) = fs::read_link(format!("{proc_dir}/exe")) else {
        return false;
    };
    identity_matches(
        guest_uid == Some(meta.uid()),
        rooted_in_chroot(pid, lay),
        &exe.to_string_lossy(),
    )
}

// The one libc call the standard library does not expose; the
// declaration is the platform ABI, not a dependency.
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn setuid(uid: u32) -> i32;
}

unsafe fn libc_kill(pid: i32, sig: i32) {
    kill(pid, sig);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        fail(2, "usage: terrarium-vm-helper <setup|teardown> ...");
    }
    match args[1].as_str() {
        "setup" => setup(&args),
        "teardown" => teardown(&args),
        _ => fail(2, "unknown operation"),
    }
    // Keep stdout's buffered timing line from being lost on the
    // success path.
    let _ = std::io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_id_shape() {
        assert!(valid_agent_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_agent_id("agent-1234567890abcdef"));
        assert!(!valid_agent_id("0123456789ABCDEF0123456789abcdef"));
        assert!(!valid_agent_id("0123456789abcdef0123456789abcde"));
        assert!(!valid_agent_id("0123456789abcdef0123456789abcdef00"));
        assert!(!valid_agent_id("../../etc/passwd000000000000"));
    }

    #[test]
    fn chown_tree_never_follows_a_symlink_out_of_the_tree() {
        // Runs as root in the build environment, so ownership can
        // be set to an arbitrary uid and the outside file's
        // unchanged ownership is observable.
        if real_uid() != Some(0) {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        let base = std::env::temp_dir().join(format!("helper-chown-link-test-{}", std::process::id()));
        let tree = base.join("tree");
        let outside = base.join("outside");
        fs::create_dir_all(&tree).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("host-file");
        fs::write(&outside_file, b"host").unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("planted")).unwrap();
        chown_tree(&tree, 65534, 65534).unwrap();
        // The outside tree is untouched; the link itself changed.
        assert_eq!(fs::metadata(&outside_file).unwrap().uid(), 0);
        assert_eq!(fs::metadata(&outside).unwrap().uid(), 0);
        assert_eq!(fs::symlink_metadata(tree.join("planted")).unwrap().uid(), 65534);
        assert_eq!(fs::metadata(&tree).unwrap().uid(), 65534);
        // Restore ownership so cleanup works for any runner.
        chown_tree(&base, 0, 0).unwrap();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn chown_tree_covers_nested_entries() {
        let base = std::env::temp_dir().join(format!("helper-chown-test-{}", std::process::id()));
        let nested = base.join("a/b");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("f"), b"x").unwrap();
        let uid = real_uid().unwrap();
        chown_tree(&base, uid, uid).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(nested.join("f")).unwrap().uid(), uid);
        assert_eq!(fs::metadata(&nested).unwrap().uid(), uid);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn clear_write_dest_removes_a_symlink_not_its_target() {
        let base = std::env::temp_dir().join(format!("helper-symlink-test-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let target = base.join("target");
        fs::write(&target, b"host data").unwrap();
        let dest = base.join("rootfs.ext4");
        std::os::unix::fs::symlink(&target, &dest).unwrap();
        clear_write_dest(&dest);
        assert!(fs::symlink_metadata(&dest).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"host data");
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn identity_matching() {
        assert!(identity_matches(true, true, "/firecracker"));
        assert!(identity_matches(true, true, "/firecracker (deleted)"));
        assert!(!identity_matches(false, true, "/firecracker"));
        assert!(!identity_matches(true, false, "/firecracker"));
        assert!(!identity_matches(true, true, "/usr/bin/firecracker"));
        // The pre-fix comparison: the host-side path never matches.
        assert!(!identity_matches(true, true, "/vms/abc/firecracker/abc/root/firecracker"));
    }

    #[test]
    fn same_dir_compares_objects_not_paths() {
        let base = std::env::temp_dir().join(format!("tb-helper-dir-{}", std::process::id()));
        let a = base.join("a");
        let b = base.join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        assert!(same_dir(&a, &a));
        assert!(!same_dir(&a, &b));
        assert!(!same_dir(&a, &base.join("missing")));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn layout_is_derived_from_the_id() {
        let lay = layout("0123456789abcdef0123456789abcdef", 0);
        assert_eq!(lay.tap, "tap-01234567");
        assert_eq!(
            lay.chroot,
            Path::new("/var/lib/terrarium/vms/0123456789abcdef0123456789abcdef/firecracker/0123456789abcdef0123456789abcdef/root")
        );
        assert_eq!(lay.socket, lay.chroot.join("firecracker.socket"));
        assert_eq!(lay.api_alias, Path::new("/var/lib/terrarium/api-socks/0123456789abcdef.sock"));
        assert!(lay.api_alias.to_string_lossy().len() <= 107);
        assert_eq!(lay.root_disk, lay.chroot.join("rootfs.ext4"));
        assert_eq!(
            lay.workspace_disk,
            Path::new("/var/lib/terrarium/vms/0123456789abcdef0123456789abcdef/workspace.ext4")
        );
    }
}
