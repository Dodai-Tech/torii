# Offline IPv6 rollover fixture

The `ipv6_ra_intent` integration suite exercises two adjacent LAN `/64`s across
aggregate rollover. It checks that projection refuses the other LAN's scope and
prior revision, deprecates each original assignment, and withdraws each at
expiry without withdrawing the replacements. The default IPv6 block renderer
returns the same preview before and after the sequence.

This fixture sends no router advertisements and changes no addresses, routes,
or firewall state. It is not proof of delivery or client address withdrawal.
