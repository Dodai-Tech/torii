# torii-dhcp

Experimental DHCPv4 pool allocation, packet codec with explicit validated LAN and DNS options, in-memory bound-lease renewal, bounded datagram bridge, and an opt-in Linux interface-bound UDP adapter. Initial acquisition passed in the live Linux namespace fixture; the new unicast renewal phase remains unverified. Leases are not persistent. Do not use as a production lease authority. See `docs/dhcp.md` for the precise transport and safety limitations.

See the workspace README for current status and verification.
