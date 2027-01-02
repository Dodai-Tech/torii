# Separate-UID status snapshot handoff lab

This is a **disposable, manually dispatched, GitHub-hosted Linux** measurement of
one question: with two distinct unprivileged numeric UIDs, what can a status
reader read of a published snapshot, and what can it not do? It creates fixture
users and groups **on the throwaway runner only**. It does not change the
publisher, install a unit, alter a permission, or recommend a mode for a real
host, and it runs on GitHub only so that the owner's Gitea runners never create
local accounts.

The offline comparison in [`status_handoff`](status-snapshot-handoff.md) says what
a *proposal* would have to satisfy. This lab measures the parts a filesystem can
answer, and nothing else.

## How to run it

Dispatch [the workflow](../.github/workflows/status-handoff-lab.yml) by hand; it
runs `nu scripts/ci/status_handoff_lab.nu`. Any other invocation, including a
local one, stops at the environment guard. The script builds the fixture and the
publisher as the normal runner, then re-enters itself under `sudo` for the
privileged phase. Environment checks prevent accidents; they are not runner
attestation and do not stop a privileged user.

## What it measures

The fixture binary is
[`crates/torii/examples/status_handoff_fixture.rs`](../crates/torii/examples/status_handoff_fixture.rs);
it is an example, never shipped and never wired to the CLI. Its
`publish-handoff-descriptor` operation calls the real
[descriptor-backed prototype](status-descriptor-handoff.md) rather than modelling
a mode matrix, and the script runs that module's Linux-only unit tests before the
privileged phase.

1. **Identities.** Three fixed, otherwise unused identities are created: a
   publisher whose primary group is a shared handoff group, a reader holding that
   group only as a supplementary group, and an outsider holding neither. The lab
   refuses to start if any fixed ID is already taken, and verifies the group
   membership it created instead of assuming it.
2. **Fixed mode matrix.** For each case the directory is owned
   `publisher:shared`, the fixture writer creates the replacement with an
   explicit mode at creation (temporary file, `sync`, `rename`, directory
   `sync`), and `stat` must report exactly the expected directory and file mode.
   The lab predicts group access from the mode bits alone (a directory needs
   search, a file needs read), then runs the *actual* reader and outsider and
   requires the kernel's answer to match. The file is decoded by the reader, so
   a readable file must also be a valid bounded Protobuf snapshot.
   The cases are: the accepted group handoff (`0750`/`0640`), an owner-only
   replacement (`0750`/`0600`), a private directory (`0700`/`0640`), a
   world-readable pair (`0755`/`0644`), and a group-writable directory
   (`0770`/`0640`). Exactly one case may be group-readable with no write and no
   world access; a changed matrix that recommends a broadening stops the lab
   before it runs.
3. **Least privilege.** On the accepted handoff the reader reads the snapshot,
   then must fail to create a file, replace the snapshot by rename, or change its
   mode. The snapshot must still read identically afterwards.
4. **The descriptor-backed prototype.** `publish-handoff-descriptor` calls the
   real [`status_handoff_publish`](status-descriptor-handoff.md) library as the
   publisher: it publishes `0750`/`0640` from a verified descriptor, and the lab
   requires the directory and file modes and the numeric owner and group to be
   exactly that, the reader to decode the snapshot, the outsider to be denied, and
   the reader's create/replace/`chmod` attempts to fail. A second publication must
   change the inode and the reader must still read it, which is what distinguishes
   "the old inode was readable" from "each replacement is readable". The refusals
   are measured too: a `0755` directory, a directory owned by another group, a
   `0077` umask (`umask 077; exec …`, refused rather than `chmod`ed), a symlinked
   configured path, and — only when `setfacl` really applied an ACL here — an ACL
   on the directory. The unit tests of the module run before the privileged phase.
   Markers: `status_handoff_lab_descriptor_handoff`,
   `status_handoff_lab_descriptor_replacement`,
   `status_handoff_lab_descriptor_refuses_mode`,
   `status_handoff_lab_descriptor_refuses_identity`,
   `status_handoff_lab_descriptor_refuses_umask`,
   `status_handoff_lab_descriptor_refuses_symlink`, and
   `status_handoff_lab_descriptor_acl` (`=unavailable` when this filesystem has no
   ACL support, which is reported rather than skipped silently).
5. **The real service, as the reader identity.** The unchanged
   `torii-status --sigterm` runs under the reader UID on loopback with mandatory
   fixture mutual TLS, reading the snapshot published in phase 4. A throwaway
   authority and its leaf certificates are minted in the VM and belong to the
   reader inside a `0700` directory; nothing is a credential for a real endpoint.
   Measured: a valid snapshot is served with a non-empty body; a client without a
   certificate is not served; a snapshot whose observation is older than the
   configured age returns `503`; republication restores `200` while the service
   keeps running, which shows it re-reads the file instead of caching at startup;
   and `SIGTERM` ends the process within the fixture bound. Markers:
   `status_handoff_lab_service_start`,
   `status_handoff_lab_service_requires_client_cert`,
   `status_handoff_lab_service_stale`, `status_handoff_lab_service_refresh` and
   `status_handoff_lab_service_sigterm`.
6. **The current publisher, unchanged.** `torii status-publish` publishes into a
   private `0700` directory and reports `0600`; the separate reader is then denied
   with `PermissionDenied`. The same publisher **refuses** a `0750` directory with
   `snapshot directory must be private`. That is the negative result that matters:
   a group-readable replacement is not reachable today without changing the
   publisher, and this lab does not change it.

Passing markers are `status_handoff_lab_identities`,
`status_handoff_lab_case_<name>`, `status_handoff_lab_matrix`,
`status_handoff_lab_least_privilege`,
`status_handoff_lab_publisher_private`,
`status_handoff_lab_publisher_refuses_group`, the five
`status_handoff_lab_service_*` markers and `status_handoff_lab`.

## What it does not establish

- **The mode-matrix writer is not the publisher.** `publish-handoff` has no
  producer serialization, no trusted-path or symlink checks of its own beyond the
  directory it is given, no umask policy, and no durable-publication claim; a
  rename that succeeds says nothing about power loss or a failed `sync`. Only
  `publish-handoff-descriptor` exercises the real library, and that library is
  itself an unshipped prototype.
- **One host, one filesystem.** ACLs, setgid inheritance, SELinux or AppArmor
  labels, network filesystems, mount options and `nosuid` behaviour are not
  tested; no case sets a special mode bit.
- **The umask hazard is measured twice.** The owner-only matrix case shows the
  denial a restrictive umask would cause for the model writer, and the prototype
  case runs under `umask 077` to prove the real library refuses the resulting
  `0600` instead of `chmod`ing it. Neither proves what an arbitrary service umask
  would produce beyond these two values, and the prototype deliberately has no
  umask policy of its own.
- **Group membership is itself a broadening.** The reader's supplementary group
  would also read any other file created with that group and mode; the lab shows
  the mechanism, not a minimal privilege set for a real deployment.
- **A foreground fixture, not a deployment.** Phase 5 starts `torii-status`
  directly under `setpriv`; there is no unit, no service manager, no timeout
  escalation, no restart, and no supervisor retaining stdin. It proves the opt-in
  mode survives closed stdin, serves a replaced file, refuses a stale one and
  exits on `SIGTERM` in this VM only. The certificates are disposable and grant
  nothing on any real host.
- **No noncooperating writer.** Both writers are the only writers in the lab. A
  hostile or racing process, a shared directory, and a replaced ancestor are out
  of scope, as in the publisher's own documentation.
- **Cleanup is best effort.** Users, the group and the scratch directory are
  removed at the end, but an interrupted job can leave them; the disposable VM is
  the real boundary.

[Hosted run 53198387076](https://github.com/Dodai-Tech/torii/actions/runs/53198387076) passed the identity and permission matrix, reader read-only access, and both negative checks for the current publisher. The result is evidence about one disposable Linux filesystem and the tested identities. It
does **not** authorize switching the current publisher, adding ACLs, sharing a
snapshot directory, or declaring the status service deployable. Those remain open
decisions with their own review.
