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
}

fn layout(agent_id: &str) -> Layout {
    let dir = Path::new(VM_ROOT).join(agent_id);
    let chroot = dir.join("firecracker").join(agent_id).join("root");
    Layout {
        tap: format!("tap-{}", &agent_id[..8]),
        workspace_disk: dir.join("workspace.ext4"),
        root_disk: chroot.join("rootfs.ext4"),
        socket: chroot.join("firecracker.socket"),
        jailer_log: dir.join("jailer.log"),
        dir,
        chroot,
    }
}

/// The caller gate and argument cross-check shared by both
/// operations. Returns the layout on success; exits 2 on any
/// refusal.
fn gate(agent_id: &str, chroot: &str, tap: &str) -> Layout {
    let Some((caller_uid, _)) = passwd_entry(CALLER_USER) else {
        fail(2, "caller account not found");
    };
    if real_uid() != Some(caller_uid) {
        fail(2, "caller is not the harness service account");
    }
    if !valid_agent_id(agent_id) {
        fail(2, "malformed agent id");
    }
    let lay = layout(agent_id);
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
    // accepting connections.
    let deadline = Instant::now() + SOCKET_WAIT;
    loop {
        if std::os::unix::net::UnixStream::connect(&lay.socket).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            fail(1, "firecracker API socket did not start accepting in time");
        }
        std::thread::sleep(Duration::from_millis(100));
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

/// Verify that a pid is this VM's firecracker process: owned by
/// the guest account, with the chroot's own firecracker copy as
/// its executable.
fn is_vm_process(pid: i32, lay: &Layout, guest_uid: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let proc_dir = format!("/proc/{pid}");
    let Ok(meta) = fs::metadata(&proc_dir) else {
        return false;
    };
    if guest_uid != Some(meta.uid()) {
        return false;
    }
    let Ok(exe) = fs::read_link(format!("{proc_dir}/exe")) else {
        return false;
    };
    exe == lay.chroot.join("firecracker")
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
    fn layout_is_derived_from_the_id() {
        let lay = layout("0123456789abcdef0123456789abcdef");
        assert_eq!(lay.tap, "tap-01234567");
        assert_eq!(
            lay.chroot,
            Path::new("/var/lib/terrarium/vms/0123456789abcdef0123456789abcdef/firecracker/0123456789abcdef0123456789abcdef/root")
        );
        assert_eq!(lay.socket, lay.chroot.join("firecracker.socket"));
        assert_eq!(lay.root_disk, lay.chroot.join("rootfs.ext4"));
        assert_eq!(
            lay.workspace_disk,
            Path::new("/var/lib/terrarium/vms/0123456789abcdef0123456789abcdef/workspace.ext4")
        );
    }
}
