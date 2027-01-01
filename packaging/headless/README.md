# Torii experimental headless bundle

This opt-in bundle contains `bin/torii`, `bin/torii-lan-dhcp`, and
`bin/torii-status`. It is staged offline from locally built binaries: it is not
an installer, service definition, boot image or production gateway. It contains
no configuration, credentials or automatically started service.

`torii` is a CLI. The DHCP binary is experimental, requires explicitly supplied
operator TOML and a suitable isolated Linux network; it loses all leases on exit.
Never run it on a real LAN. The status binary requires an explicit TOML file,
DER server certificate and private key, client trust anchors and a Protobuf
snapshot; it listens only on loopback with mutual TLS. Both processes stop on
stdin byte or EOF, including under a supervisor with closed stdin. Protect the
controller private key and all parent directories; no credentials are included.

Choose trusted absolute paths for configuration and state, for example
`/etc/torii/gateway.toml`, `/etc/torii/status.toml`, and a private local
`/var/lib/torii` directory. These are operator examples, not paths created or
read automatically by the bundle. Configuration and interface setup are separate
operator responsibilities. Do not assign production capabilities or install units
based on this staging experiment. See the checkout's `docs/dhcp.md`,
`docs/controller-status.md` and `docs/deployment.md` for prerequisites and
verification limits.
