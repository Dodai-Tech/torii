//! Ingress and scheduling tests do not open a privileged socket.
use std::net::{Ipv4Addr, SocketAddrV4};
use torii_dhcp::wan_dhcp::Event;
use torii_dhcp::wan_transport::{Adapter, Ingress};

const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];
const XID: [u8; 4] = [1, 2, 3, 4];
fn packet(kind: u8, xid: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0; 240];
    p[..4].copy_from_slice(&[2, 1, 6, 0]);
    p[4..8].copy_from_slice(&xid);
    p[16..20].copy_from_slice(&[192, 0, 2, 10]);
    p[28..34].copy_from_slice(&MAC);
    p[236..].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, kind, 54, 4, 192, 0, 2, 1]);
    if kind == 5 {
        p.extend_from_slice(&[51, 4, 0, 0, 0, 80, 1, 4, 255, 255, 255, 0]);
    }
    p.push(255);
    p
}
fn ingress() -> Ingress {
    Ingress {
        peer: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 67),
        interface_index: 5,
        destination: Ipv4Addr::BROADCAST,
        local: Ipv4Addr::UNSPECIFIED,
        truncated: false,
    }
}
#[test]
fn preaddress_broadcast_acquires_and_retries_with_backoff() -> Result<(), Box<dyn std::error::Error>>
{
    let mut a = Adapter::new(MAC, 5)?;
    assert!(matches!(a.start(0, XID)?, Event::Send { .. }));
    assert_eq!(a.tick(0, XID)?, None);
    assert!(matches!(a.tick(1, XID)?, Some(Event::Send { .. })));
    assert_eq!(a.tick(2, XID)?, None);
    assert!(matches!(a.tick(3, XID)?, Some(Event::Send { .. })));
    assert!(matches!(
        a.receive(4, &packet(2, XID), ingress())?,
        Some(Event::Send { .. })
    ));
    assert!(matches!(
        a.receive(5, &packet(5, XID), ingress())?,
        Some(Event::Lease(_))
    ));
    assert!(matches!(
        a.tick(45, [5, 6, 7, 8])?,
        Some(Event::Send { .. })
    ));
    let mut unicast = ingress();
    unicast.destination = Ipv4Addr::new(192, 0, 2, 10);
    unicast.local = unicast.destination;
    assert!(matches!(
        a.receive(46, &packet(5, [5, 6, 7, 8]), unicast)?,
        Some(Event::Lease(_))
    ));
    Ok(())
}
#[test]
fn rejects_spoofed_metadata_and_preserves_pending_transaction()
-> Result<(), Box<dyn std::error::Error>> {
    let mut a = Adapter::new(MAC, 5)?;
    a.start(1, XID)?;
    let offer = packet(2, XID);
    let mut cases = Vec::new();
    let mut bad = ingress();
    bad.interface_index = 6;
    cases.push(bad);
    let mut bad = ingress();
    bad.peer.set_port(68);
    cases.push(bad);
    let mut bad = ingress();
    bad.peer.set_ip(Ipv4Addr::UNSPECIFIED);
    cases.push(bad);
    let mut bad = ingress();
    bad.truncated = true;
    cases.push(bad);
    let mut bad = ingress();
    bad.destination = Ipv4Addr::new(192, 0, 2, 10);
    bad.local = bad.destination;
    cases.push(bad);
    let mut bad = ingress();
    bad.local = Ipv4Addr::new(192, 0, 2, 10);
    cases.push(bad);
    for meta in cases {
        assert_eq!(a.receive(2, &offer, meta)?, None);
    }
    assert_eq!(a.receive(2, &[0; 1501], ingress())?, None);
    assert!(matches!(
        a.receive(2, &offer, ingress())?,
        Some(Event::Send { .. })
    ));
    Ok(())
}
#[test]
fn expiry_is_not_hidden_by_retry_backoff() -> Result<(), Box<dyn std::error::Error>> {
    let mut a = Adapter::new(MAC, 5)?;
    a.start(1, XID)?;
    a.receive(2, &packet(2, XID), ingress())?;
    a.receive(3, &packet(5, XID), ingress())?;
    assert!(matches!(a.tick(83, [5, 6, 7, 8])?, Some(Event::Expired)));
    Ok(())
}

#[test]
fn lost_discover_and_selecting_request_can_be_retransmitted()
-> Result<(), Box<dyn std::error::Error>> {
    let mut adapter = Adapter::new(MAC, 5)?;
    let first = adapter.start(0, XID)?;
    // The first outbound DISCOVER is lost. Polling emits the same transaction.
    assert_eq!(adapter.tick(1, XID)?, Some(first));
    let request = adapter.receive(2, &packet(2, XID), ingress())?;
    assert!(matches!(request, Some(Event::Send { .. })));
    // A lost selecting REQUEST is likewise retried; the ACK remains valid.
    assert_eq!(adapter.tick(3, XID)?, request);
    assert!(matches!(
        adapter.receive(4, &packet(5, XID), ingress())?,
        Some(Event::Lease(_))
    ));
    Ok(())
}
