# torii-gateway

Transactional apply coordination and recovery journal. Unix builds provide an optional nonblocking advisory lock for cooperating writers; the caller must secure the lock directory and quiesce prior operations. No production executor, durable confirmation, or independent watchdog.

See the workspace README for current status and verification.
