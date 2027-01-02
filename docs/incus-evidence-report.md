# Incus evidence report

`torii_apps::incus::report::summarize` is a pure projection over an optional
[audit](incus.md) finding and an optional typed `OperationObservation`. It is
available on Linux and macOS, like the inputs. It opens no files or sockets,
issues no commands, and is not wired to the CLI, Console, or lifecycle backend.

The caller classifies each input independently:

| Evidence | Meaning |
|---|---|
| `NotCollected` | The caller did not request this observation. |
| `Unavailable` | Collection did not yield a usable result, for example after an I/O error. |
| `Reported` | The supplied result; `Reported(OperationState::Unknown)` is distinct from either of the above. |

The report borrows the audit's fixed field and issue categories and copies the
operation's typed status. It does not expose raw daemon values, identifiers, or
errors. An empty audit issue list means only that the strict comparison did not
produce an issue. A successful operation status describes a reported result for
an observed operation, not a current instance state, app health, or permission
to perform another operation. The inputs do not carry enough common identity or
time information for the report to verify that they describe the same instance,
project, or instant; it does not combine them into an overall status.

The report always lists unresolved prerequisites: observation binding, profiles
and project policy, image provenance and architecture, application identity and
health, host/kernel/network assessment, quiescence, an atomic state precondition,
and effective isolation. This list cannot be cleared by a caller-constructed
input or by a clean audit and reported success. There is no `ready`, `approved`,
or mutation result. A renderer should display these findings as evidence only,
without using them to enable lifecycle actions.

Deterministic tests use fabricated typed inputs to check availability, all five
operation statuses, preservation of audit categories, and the unconditional
prerequisites. No live Incus report was run in this slice.
