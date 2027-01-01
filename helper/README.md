# terrarium-vm-helper

The narrow privileged helper for Terrarium VM lifecycle on the
host (VM layer V1b). The harness service, running as the
unprivileged `debian` account, invokes this binary directly (never
through a shell) for exactly two operations:

```
terrarium-vm-helper setup    <agent_id> <chroot> <tap> <image_dir> <workspace_disk> <root_disk>
terrarium-vm-helper teardown <agent_id> <chroot> <tap>
```

## Deployment shape

- Installed setuid root, mode 4750, group `debian`, at an absolute
  path configured on the harness as `TERRARIUM_VM_HELPER`. The
  binary is root-owned and not writable by the service account.
- The binary re-checks its real uid against the `debian` account
  before doing anything, recomputes every path it touches from
  the agent ID and the fixed host layout in `src/main.rs`, and
  refuses any argument that differs. Agent IDs are validated as
  32 lowercase hex characters.
- It has no dependencies beyond the Rust standard library, and
  every host command it runs is a fixed absolute path with a
  cleared environment.

## What setup does

Creates the per-agent tree in the jailer's own layout
(`<vm root>/<id>/firecracker/<id>/root`), copies the firecracker
binary and the pinned kernel into the chroot, reflink-copies the
rootfs template as the VM's root disk (timing printed on its own
line), creates the sparse 20 GiB workspace disk and bind-mounts
it into the chroot, hands the whole tree to the guest account
(the daemon reads it as that account after the jailer drops
privileges), creates the tap device owned by the
`terrarium-vm` guest account (no bridge, no uplink, no egress
rules in V1b; egress is V4), and launches the jailer daemonized
with the guest account's uid/gid, its streams redirected to
`jailer.log` in the VM's directory. Firecracker receives only
`--api-sock /firecracker.socket` and its id; the harness
configures the VM through the API. Setup returns only once the
API socket accepts a connection.

## What teardown does

Stops the VM process (pid recorded by the jailer in the chroot;
signalled only after the process verifies as this VM's
firecracker: owned by the guest account, rooted at this chroot
(compared as the directory object, by device and inode, not by
path string), running the firecracker binary at that root,
checked again before the SIGKILL), unmounts the workspace, deletes the
tap, removes the API socket alias, and removes the whole
per-agent tree. A live process rooted in the chroot that does
not verify fails the teardown rather than losing its tree. It
is idempotent: already-absent pieces are not an error.

Exit codes: 0 success, 2 validation refusal, 1 operational
failure with the reason on stderr.
