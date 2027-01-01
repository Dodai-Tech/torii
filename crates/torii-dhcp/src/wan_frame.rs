//! Strict Ethernet/IPv4/UDP decoder for pre-address DHCP broadcasts.
use std::net::Ipv4Addr;

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for part in parts {
        let (words, remainder) = part.as_chunks::<2>();
        for word in words {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        if let [last] = remainder {
            sum += u32::from(*last) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Returns the source IPv4 address and DHCP payload for a strictly valid,
/// unfragmented Ethernet broadcast. Zero UDP checksum is deliberately rejected.
pub(crate) fn decode(frame: &[u8]) -> Option<(Ipv4Addr, &[u8])> {
    if !(42..=1514).contains(&frame.len())
        || frame.get(..6)? != [0xff; 6]
        || frame.get(12..14)? != [0x08, 0x00]
        || frame[6] & 1 != 0
        || frame[6..12] == [0; 6]
    {
        return None;
    }
    let ip = frame.get(14..)?;
    if ip[0] != 0x45 || ip[9] != 17 || checksum(&[&ip[..20]]) != 0 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    let flags = u16::from_be_bytes([ip[6], ip[7]]);
    if !(28..=1500).contains(&total)
        || total > ip.len()
        || flags & 0xbfff != 0
        || ip[16..20] != [255; 4]
    {
        return None;
    }
    let udp = &ip[20..total];
    let length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp[..4] != [0, 67, 0, 68] || length != udp.len() || udp[6..8] == [0, 0] {
        return None;
    }
    let pseudo = [0, 17, udp[4], udp[5]];
    if checksum(&[&ip[12..20], &pseudo, udp]) != 0 {
        return None;
    }
    Some((Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]), &udp[8..]))
}

#[cfg(test)]
mod tests {
    use super::{checksum, decode};
    fn frame() -> Vec<u8> {
        let mut f = vec![0; 14 + 20 + 8 + 5];
        f[..6].fill(255);
        f[6..12].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        f[12..14].copy_from_slice(&[8, 0]);
        let ip = &mut f[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&33u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[198, 18, 0, 1]);
        ip[16..20].fill(255);
        let c = checksum(&[&ip[..20]]);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        ip[20..24].copy_from_slice(&[0, 67, 0, 68]);
        ip[24..26].copy_from_slice(&13u16.to_be_bytes());
        ip[28..].copy_from_slice(b"hello");
        let c = checksum(&[&ip[12..20], &[0, 17, 0, 13], &ip[20..]]);
        ip[26..28].copy_from_slice(&c.to_be_bytes());
        f
    }
    #[test]
    fn validates_broadcast_and_checksums() {
        let f = frame();
        assert_eq!(decode(&f).map(|(_, p)| p), Some(b"hello".as_slice()));
        for index in [0, 12, 14, 16, 20, 23, 26, 34, 36, 38, 40, 42] {
            let mut bad = f.clone();
            bad[index] ^= 1;
            assert!(decode(&bad).is_none(), "{index}");
        }
        for n in 0..f.len() {
            assert!(decode(&f[..n]).is_none());
        }
        // Reject fragmentation even when its IPv4 checksum is correct.
        for flags in [0x2000u16, 1, 0x8000] {
            let mut fragment = f.clone();
            fragment[20..22].copy_from_slice(&flags.to_be_bytes());
            fragment[24..26].fill(0);
            let c = checksum(&[&fragment[14..34]]);
            fragment[24..26].copy_from_slice(&c.to_be_bytes());
            assert!(decode(&fragment).is_none());
        }
        // DF is allowed and does not constitute fragmentation.
        let mut df = f.clone();
        df[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
        df[24..26].fill(0);
        let c = checksum(&[&df[14..34]]);
        df[24..26].copy_from_slice(&c.to_be_bytes());
        assert!(decode(&df).is_some());
        let mut zero = f.clone();
        zero[40..42].fill(0);
        assert!(decode(&zero).is_none());
        let mut jumbo = f;
        jumbo.resize(1515, 0);
        assert!(decode(&jumbo).is_none());
    }
}
