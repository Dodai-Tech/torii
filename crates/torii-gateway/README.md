# torii-gateway

Transactional apply coordination and recovery journal. Unix builds provide an optional nonblocking advisory lock for cooperating writers; the caller must secure the lock directory and quiesce prior operations. No production executor, durable confirmation, or independent watchdog.

The unprivileged Unix `process_restart` test kills the whole apply process after a file-backed executor has written a candidate, then starts a new guarded coordinator against the same journal and verifies restoration of the file-backed baseline. It also checks lock contention in both processes. This ran on macOS; it does not exercise a live namespace, nftables, power loss, orphaned executor operations, or an independent watchdog. The existing Linux lab retains its namespace executor in a live parent and separately tests worker death.

See the workspace README for current status and verification.

The coordinator also offers opt-in file-journal confirmation and recovery; see [transaction limits](../../docs/transactions.md). This is not SQLx-backed state, a watchdog, or production apply.

`uncertain` offers a bounded offline evidence classifier for uncertain submissions; it does not establish quiescence or change coordinator recovery. See [the contract](../../docs/uncertain-submission.md).

`recovery_decision` turns a validated pending journal, its attempt, a classification and an optional verified restoration into a finding and a suggested step. It never executes, authorizes or records anything; see [the decision contract](../../docs/firewall-recovery-decision.md).
