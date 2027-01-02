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
4. **Inert child supervision.** Run as the *reader* UID in its own `0700`
   directory, `supervise-inert` spawns its immediate `Child` twice from the same
   executable: an inert "primary" and a decoy. Each child must report readiness
   within a bounded window, and the report must say `stdin=eof`, which is what
   makes a supervisor that keeps stdin open fail here instead of looking green.
   The parent records pid, `/proc` start time and executable before signalling,
   refuses to signal if that identity changed, sends `SIGTERM` to that pid only,
   reaps with a bounded wait (one escalation, then bounded again), and requires
   the decoy — same executable, same name — to still be alive afterwards. A kill
   by name or by process group fails the phase. The primary failure is always
   reported before any cleanup failure. Markers:
   `status_handoff_lab_supervision`, and the example's own bounded negative tests
   (stale identity is never signalled, readiness and reaping deadlines) run in
   the build phase above the privileged one.
5. **The descriptor-backed prototype.** `publish-handoff-descriptor` calls the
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
6. **The current publisher, unchanged.** `torii status-publish` publishes into a
   private `0700` directory and reports `0600`; the separate reader is then denied
   with `PermissionDenied`. The same publisher **refuses** a `0750` directory with
   `snapshot directory must be private`. That is the negative result that matters:
   a group-readable replacement is not reachable today without changing the
   publisher, and this lab does not change it.

Passing markers are `status_handoff_lab_identities`,
`status_handoff_lab_supervision`,
`status_handoff_lab_case_<name>`, `status_handoff_lab_matrix`,
`status_handoff_lab_least_privilege`,
`status_handoff_lab_publisher_private`,
`status_handoff_lab_publisher_refuses_group`,
`status_handoff_lab_reader_mtls`, `status_handoff_lab_service_handoff`,
`status_handoff_lab_service_stale` and
`status_handoff_lab`.

6. **The real service under the reader identity.** The
   `status_reader_smoke` example runs as the reader UID in a directory that
   identity owns. It generates throwaway fixture certificates, writes one fresh
   snapshot and a config, spawns `torii-status --sigterm` with stdin closed, waits
   for the bounded `listening on` readiness line, performs exactly one mutual-TLS
   `GET /v1/status`, requires the fixture gateway id, then `SIGTERM`s only the
   child it spawned and requires a clean exit. The example refuses to run as root
   or in a directory owned by someone else, prints one strict `key=value` marker,
   and treats any write to the service's stderr as a failure. Marker:
   `status_handoff_lab_reader_mtls`.

7. **Publisher-owned snapshot, served and refreshed.** The same service runs as
   the reader UID over a snapshot **the publisher wrote** through the descriptor
   prototype: the file stays `0640` and owned by the publisher, the reader only
   reads it, and the smoke refuses a snapshot its own identity owns, one that is
   group or world writable, or one it cannot decode. The lab publishes
   `handoff-a`, starts the smoke as the reader, and waits for the smoke's marker
   file, which is written only after the first mutual-TLS response. Only then
   does the publisher replace the file with `handoff-b`; a second response from
   the **same running service** must return it, because the service re-reads the
   snapshot once per authenticated request. Both responses must be `200` with
   distinct gateway ids, the service must still run as the reader, and the
   replaced file must keep `0640`. The wait for the marker and for the service
   exit are both bounded; a service that never finishes is killed by job id.
   [Hosted run 53292438542](https://github.com/Dodai-Tech/torii/actions/runs/53292438542)
   passed `status_handoff_lab_service_handoff`: the same non-root reader service
   returned both publisher-owned snapshots over loopback mTLS, in order.

8. **A stale replacement is refused, then recovered.** The same service, still
   running as the reader UID, serves a valid publisher-owned snapshot with `200`.
   The publisher then atomically replaces it with a snapshot whose observation
   time is 900 s old while the service was configured with a 300 s bound, and the
   next authenticated request must return `503` with `Content-Length: 0` and an
   empty body. The smoke also fails if either gateway id appears in the refusal's
   body or headers, so a stale answer cannot quietly be the previous snapshot.
   A second marker is written only after that refusal was observed; the publisher
   then replaces the file again with a fresh observation, and the same process
   must answer `200` with the new id. Each phase's evidence therefore precedes
   the next publication, and the outcome depends on the published timestamps
   rather than on how long the run waits. Marker:
   `status_handoff_lab_service_stale`.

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
- **Supervision here is inert.** [Hosted run 53278501001](https://github.com/Dodai-Tech/torii/actions/runs/53278501001) passed `status_handoff_lab_supervision` and the Linux checks for changed identity and bounded readiness/reaping. The children are this fixture, not
  `torii-status`: no TLS, no listener, no drain, no worker thread and no service
  manager are involved. `SIGTERM` is observed through the default disposition, so
  this does not prove that a real service drains in-flight work, that a blocked
  write is interruptible, or that a supervisor enforces its own timeout. It also
  proves nothing about signalling *another* UID's process, which needs privilege.
- **Refresh is not staleness or drain.** Phase 7 moves the served snapshot's
  *provenance* across a UID boundary and proves one running service re-reads a
  replaced file, but the replacement is made by the same fixture publisher in an
  orderly rename, the observation time is chosen by the lab, and the age limit is
  widened to 300 s for the phase. Phase 8 does measure the refusal: see the
  limits below, which still exclude a rotation under load, worker drain with a
  request in flight, and a supervisor that enforces its own timeout. A cooperative
  publisher is not a racing or hostile one.
- **A refused stale snapshot is not a drain test.** [Hosted run 53304087913](https://github.com/Dodai-Tech/torii/actions/runs/53304087913) passed `status_handoff_lab_service_stale`. Phase 8 shows `503` with an
  empty body for one aged-out snapshot and recovery on the next fresh one, from
  the same process. It does not test a removed, truncated or unreadable file, a
  request in flight during the replacement, capacity or worker limits, or a
  service manager's timeout. The publisher is the cooperative fixture, so a
  racing or hostile writer remains out of scope.
- **One response, not a service contract.** [Hosted run 53289266820](https://github.com/Dodai-Tech/torii/actions/runs/53289266820) passed phase 6. It proves that the real service
  can start under a separate unprivileged identity with stdin closed, answer one
  mutual-TLS request from one fresh snapshot, and exit cleanly on `SIGTERM`. It
  does not test snapshot age, 503 behaviour, worker drain or
  in-flight requests, capacity limits, a stale or rotated certificate, or any
  service manager. The certificates and snapshot are fixture throwaways written
  by the same identity that serves them; the group-readable handoff is measured
  by the earlier phases, not by this one. An earlier service-under-reader attempt
  was reverted from `main`.
  Hosted attempts failed during [certificate setup](https://github.com/Dodai-Tech/torii/actions/runs/53271365274),
  [identity cleanup](https://github.com/Dodai-Tech/torii/actions/runs/53271601728),
  and [signal/error handling](https://github.com/Dodai-Tech/torii/actions/runs/53271791960).
  None verified service access under a separate identity. Phase 4 now covers the
  prerequisite the reverted attempt lacked — child startup, bounded readiness
  with closed stdin, identity-checked signalling and reaping — and the cleanup
  path reports the primary failure before any cleanup diagnosis instead of
  letting a non-string or signal error replace it. The local, unprivileged
  observation
  stands: with fixture mTLS the unchanged service answered `503` for a stale
  fixture snapshot and refused a client without a certificate, while stdin EOF
  ended it immediately — which is exactly the stdin blocker that `--sigterm`
  exists to remove.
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
