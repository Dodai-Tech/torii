# torii-dhcp

Experimental DHCPv4 pool allocation, packet codec with explicit validated LAN and DNS options, in-memory bound-lease renewal, explicit validated fixed reservations, bounded datagram bridge, and an opt-in Linux interface-bound UDP adapter. Initial acquisition passed in the live Linux namespace fixture; and direct unicast renewal passed in the live Linux namespace fixture. Synthetic metadata tests cover limited-broadcast rebinding; its new namespace fixture phase has not been run on Linux. Operator TOML can explicitly construct configured sessions without opening a socket. Reservation and TOML bridge tests are offline only. Leases are not persistent. Do not use as a production lease authority. See `docs/dhcp.md` for the precise transport and safety limitations.

See the workspace README for current status and verification.

The explicitly invoked experimental `torii-lan-dhcp` foreground binary validates operator TOML before opening its Linux LAN socket; it is not installed or started automatically and is not production-ready. See `docs/dhcp.md` for shutdown, rate and verification limits.

Experimental WAN acquisition can explicitly opt into an interface-bound Linux link receiver; see [the WAN DHCP notes](../../docs/wan-dhcp.md) for its CAP_NET_RAW requirement, strict checksum policy and verification limits.

The optional single-use in-process session handoff retains active leases without extending deadlines and is not persistent across process death or reboot. Its caller must ensure exclusive writers and a continuous clock; see `docs/dhcp.md`.

`restart_quarantine::RestartQuarantine` provides an offline whole-pool rejection contract when prior lease state is unknown. It has no release or persistence and is **not wired into service startup**; see `docs/dhcp.md` for the write-before-ACK and clock blockers.

An optional Unix-only `fenced_sessions` library experiment writes and synchronizes a bounded dirty marker before returning replies; restart always quarantines. The foreground LAN service can opt into a fresh fenced pool; it does not persist or restore leases, and every restart is refused. See `docs/dhcp.md` for prerequisites and limits.

The offline `wan_reconcile` seam validates typed scoped address, route and DNS intent and drives an injected executor; it does not apply or persist network configuration. See the WAN DHCP notes for producer liveness, ownership and failure limits.

The offline `wan_record_envelope` codec frames WAN records with an injected epoch, contiguous sequence and sampling time for the admission gate, and sequences them on the sender side; it is not wired into the producer and authenticates nothing. See `docs/wan-record-envelope.md`.

The Linux-only `same_boot_store` provides opt-in bounded synchronized snapshots and conservative same-boot recovery for explicit foreground modes. Reopen failures provide typed diagnostics, not authority to repair or reset state. See `docs/dhcp.md` for lock, clock, crash and filesystem assumptions.
