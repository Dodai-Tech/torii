# Descriptor-backed group-readable snapshot handoff (Linux prototype)

`torii::status_handoff_publish` is an **experimental Linux-only library** for the
one handoff shape that a separate unprivileged reader can use: a directory the
publisher owns with mode `0750`, and a replacement file the publisher owns with
mode `0640`, both in the reader's group. It is not wired to the CLI, not used by
`torii-status`, and changes no service, unit or permission. The default
[`status_publish`](status-snapshot-handoff.md) contract (private directory,
`0600`) is unchanged and remains the only publisher the binaries call.

## What the prototype does

`Publisher::open` opens the configured directory with `O_DIRECTORY | O_NOFOLLOW`
and keeps the descriptor. Every later operation is descriptor-relative, so a
later move, replacement or symlink at the same path cannot redirect publication.
`Publisher::from_descriptor` accepts a descriptor a supervisor opened instead; the
same checks apply, and possession is not authorization.

On adoption it verifies, from the descriptor's own metadata:

- the object is a directory;
- owner and group are the caller's asserted numeric identity;
- the mode is **exactly** `0750`, including no setuid, setgid or sticky bit;
- no extended attribute of any kind exists.

`Publisher::publish` re-verifies that contract, then: rejects an unsafe name or a
payload over 64 KiB; creates `.torii-status-<pid>-<counter>` with mode `0640` **at
creation** (no readable window with a broader mode, and no `chmod` or `chown`
anywhere in the path); verifies the new file is a singly linked regular file with
exactly the asserted owner, group and mode and no extended attributes; writes and
syncs it; renames it over the destination **inside the same directory
descriptor**; syncs the directory; then verifies the destination's metadata without
following symlinks and compares its device and inode with the still-open staged
file. The configured destination name is the only reader interface: temporary
entries are group-readable during staging and may contain incomplete bytes.
A failure before the rename unlinks the temporary file and leaves the previous
snapshot in place. A failure after a successful rename can leave the new file
visible even though the call returned an error: that is reported uncertainty, not
a durability claim.

[Hosted Linux run 53242401438](https://github.com/Dodai-Tech/torii/actions/runs/53242401438) passed the descriptor handoff, inode replacement with retained reader access, and refusal checks for directory mode, identity, restrictive umask, final symlink, and an actual ACL. This is disposable lab evidence, not a deployed service or a crash-durability test.

Refusals are deliberate and fail closed:

| Condition | Result |
| --- | --- |
| Relative path, empty or dotted name, `a/b`, over 255 bytes | `InvalidInput`, nothing written |
| Payload over 65536 bytes | `InvalidData`, nothing written |
| Final path component is a symlink | refused by `O_NOFOLLOW` |
| Descriptor is not a directory | `NotADirectory` |
| Owner or group differs from the asserted identity | `PermissionDenied` |
| Directory mode is not exactly `0750` | `PermissionDenied` |
| Any extended attribute, including a POSIX ACL | `PermissionDenied` |
| Created mode is not exactly `0640` (for example a `0077` umask) | `PermissionDenied`, temporary removed |
| Destination is a directory, so the rename fails | error, temporary removed, previous snapshot intact |
| Result is multiply linked, a non-regular file, or the wrong size | `PermissionDenied`/`InvalidData` |

Because the prototype rejects *every* extended attribute, a system that labels
files (`security.selinux`) or that uses a default ACL on the directory is
explicitly unsupported rather than assumed safe. Access-control lists are the
reason: a mode string does not describe what an inherited ACL grants.

## What it does not do

- It does not authenticate the snapshot, its producer or its freshness, and it
  grants no reader, role or permission.
- It does not establish the reader's identity, group membership, supplementary
  groups, mount options or filesystem semantics. Those must be verified in the
  target environment; the prototype refuses what it can see, not what it cannot.
- It does not fence a noncooperating writer. The reader is denied create, replace
  and `chmod` by ordinary mode bits (measured in the
  [lab](status-handoff-lab.md)), but the mode bits do not describe every
  mechanism, and only one publisher must ever write here.
- It cannot see an ancestor directory that moves while the path is being opened;
  the descriptor stops the redirect *after* it is held, not before.
- It has no restart, retry, serialization, staleness, TLS, `--sigterm` or service
  integration; a supervisor still needs its own timeout and escalation.
- It does not replace the offline [`status_handoff`](status-snapshot-handoff.md)
  comparison, which still reports unconditional independent-evidence and
  deployment blockers.

## Evidence

The Linux-only module tests run in the disposable
[handoff lab](status-handoff-lab.md) (`cargo test -p torii --lib
status_handoff_publish`), which also measures the real binary path with two
distinct UIDs: publication, reader read, outsider denial, reader write denial,
atomic replacement, and the mode, identity, umask, symlink and ACL refusals.
Passing there is evidence about one disposable Linux filesystem and one filesystem
type. It is not a deployment approval, and it does not move the default
publisher.

The prototype depends on the already locked `rustix` 1.1.7 (`fs` and `std`
features) on Linux only; the headless, macOS and Console graphs do not link it.
