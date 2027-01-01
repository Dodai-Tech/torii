//! Explicit construction of experimental DHCP sessions from operator settings.

use crate::Config;
use crate::dhcp::Pool;
use crate::dhcp_session::{Reservation, ReservationIdentity, SessionError, Sessions, Settings};
use crate::dhcp_wire::NetworkOptions;

/// Construct sessions if LAN DHCP was explicitly configured, without opening a socket.
///
/// Returns `None` when the optional section is absent. Leases remain in memory;
/// resolver reachability, collision detection and fallback are not established.
///
/// # Errors
/// Returns an error if validated configuration and DHCP implementation invariants disagree.
pub fn sessions(config: &Config) -> Result<Option<Sessions>, SessionError> {
    let Some(raw) = config.lan_dhcp() else {
        return Ok(None);
    };
    let pool = Pool::from_gateway(config, raw.pool_start, raw.pool_end)?;
    let options = NetworkOptions::from_gateway(config, &raw.dns)?;
    let settings = Settings {
        server: config
            .lan_address()
            .parse()
            .map_err(|_| SessionError::InvalidSettings)?,
        capacity: raw.capacity,
        offer_seconds: raw.offer_seconds,
        lease_seconds: raw.lease_seconds,
    };
    let reservations = raw
        .reservations
        .iter()
        .map(|item| Reservation {
            identity: match &item.identity {
                torii_config::lan_dhcp::ReservationIdentity::Mac(mac) => {
                    ReservationIdentity::Mac(*mac)
                }
                torii_config::lan_dhcp::ReservationIdentity::ClientIdentifier(id) => {
                    ReservationIdentity::ClientIdentifier(id.clone())
                }
            },
            address: item.address,
        })
        .collect();
    Ok(Some(
        Sessions::with_network(pool, settings, options)?.with_reservations(reservations)?,
    ))
}
