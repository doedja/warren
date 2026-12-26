//! Just enough IPv4 to tell packets apart and to answer them. TCP is left to
//! the real implementation in `tcp`.

use std::net::{Ipv4Addr, SocketAddrV4};

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

const IP_HEADER: usize = 20;

/// The parts of a packet that decide what to do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: u8,
    /// Everything after the IP header.
    pub payload: &'a [u8],
}

impl<'a> Packet<'a> {
    /// None for anything but a whole, well-formed IPv4 packet. Fragments are
    /// not reassembled: programs avoid them, and TCP never makes any here.
    pub fn parse(bytes: &'a [u8]) -> Option<Packet<'a>> {
        let first = *bytes.first()?;
        let header = usize::from(first & 0x0F) * 4;
        let total = usize::from(be16(bytes, 2)?);
        let fragment = be16(bytes, 6)? & 0x3FFF; // more-fragments flag and offset
        if first >> 4 != 4 || header < IP_HEADER || total < header || fragment != 0 {
            return None;
        }
        Some(Packet {
            src: ip_at(bytes, 12)?,
            dst: ip_at(bytes, 16)?,
            protocol: *bytes.get(9)?,
            payload: bytes.get(header..total)?,
        })
    }

    /// Source and destination ports of a TCP or UDP packet.
    fn ports(&self) -> Option<(u16, u16)> {
        Some((be16(self.payload, 0)?, be16(self.payload, 2)?))
    }

    pub fn flow(&self) -> Option<Flow> {
        let (from, to) = self.ports()?;
        Some(Flow {
            src: SocketAddrV4::new(self.src, from),
            dst: SocketAddrV4::new(self.dst, to),
        })
    }

    /// Is this the first packet of a TCP connection?
    pub fn opens_tcp(&self) -> bool {
        const SYN: u8 = 0x02;
        const ACK: u8 = 0x10;
        self.payload
            .get(13)
            .is_some_and(|flags| flags & (SYN | ACK) == SYN)
    }

    pub fn udp_data(&self) -> Option<&'a [u8]> {
        self.payload.get(8..usize::from(be16(self.payload, 4)?))
    }
}

/// Both ends of a connection, as seen by the program on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn ip_at(bytes: &[u8], at: usize) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(octets.into())
}

/// The Internet checksum over several pieces, each but the last of even length.
fn checksum(pieces: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for piece in pieces {
        for pair in piece.chunks(2) {
            sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
        }
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn ip_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[&[u8]]) -> Vec<u8> {
    let total = IP_HEADER + payload.iter().map(|p| p.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&[0x45, 0]);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]); // don't fragment, TTL 64
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    let sum = checksum(&[&out]);
    out[10..12].copy_from_slice(&sum.to_be_bytes());
    for piece in payload {
        out.extend_from_slice(piece);
    }
    out
}

/// A UDP packet. None if the data doesn't fit in one.
pub fn udp(src: SocketAddrV4, dst: SocketAddrV4, data: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(data.len() + 8)
        .ok()
        .filter(|l| usize::from(*l) + IP_HEADER <= usize::from(u16::MAX))?;
    let mut header = [0u8; 8];
    header[0..2].copy_from_slice(&src.port().to_be_bytes());
    header[2..4].copy_from_slice(&dst.port().to_be_bytes());
    header[4..6].copy_from_slice(&length.to_be_bytes());
    let [hi, lo] = length.to_be_bytes();
    let pseudo = [0, UDP, hi, lo];
    let (from, to) = (src.ip().octets(), dst.ip().octets());
    // Zero would mean "no checksum"; its other spelling is all ones.
    let sum = match checksum(&[&from, &to, &pseudo, &header, data]) {
        0 => 0xFFFF,
        sum => sum,
    };
    header[6..8].copy_from_slice(&sum.to_be_bytes());
    Some(ip_packet(*src.ip(), *dst.ip(), UDP, &[&header, data]))
}

/// Tell the sender of `original` that nothing answers there, so it can give up
/// or try another way at once.
pub fn unreachable(original: &[u8]) -> Option<Vec<u8>> {
    const PORT_UNREACHABLE: [u8; 2] = [3, 3];
    let packet = Packet::parse(original)?;
    // The headers and the first bytes of data, which identify the sender.
    let quoted = &original[..original.len().min(IP_HEADER + 8 + 20)];
    let quoted = &quoted[..quoted.len() & !1];
    Some(icmp(
        packet.dst,
        packet.src,
        PORT_UNREACHABLE,
        &[0; 4],
        quoted,
    ))
}

/// The answer to a ping, if `packet` is one.
pub fn pong(packet: &Packet) -> Option<Vec<u8>> {
    const ECHO: u8 = 8;
    let (header, data) = packet.payload.split_at_checked(8)?;
    if packet.protocol != ICMP || header[0] != ECHO {
        return None;
    }
    let id = header[4..8].try_into().ok()?;
    Some(icmp(packet.dst, packet.src, [0, 0], &id, data))
}

fn icmp(src: Ipv4Addr, dst: Ipv4Addr, kind: [u8; 2], rest: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut header = [kind[0], kind[1], 0, 0, rest[0], rest[1], rest[2], rest[3]];
    let sum = checksum(&[&header, data]);
    header[2..4].copy_from_slice(&sum.to_be_bytes());
    ip_packet(src, dst, ICMP, &[&header, data])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(last: u8, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new([198, 19, 0, last].into(), port)
    }

    /// A packet's own checksums make the sum over it come out as zero.
    fn assert_sums(bytes: &[u8]) {
        assert_eq!(checksum(&[&bytes[..20]]), 0, "IP header");
        let packet = Packet::parse(bytes).unwrap();
        if packet.protocol == UDP {
            let length = (packet.payload.len() as u16).to_be_bytes();
            let pseudo = [0, UDP, length[0], length[1]];
            let (src, dst) = (packet.src.octets(), packet.dst.octets());
            assert_eq!(checksum(&[&src, &dst, &pseudo, packet.payload]), 0, "UDP");
        } else {
            assert_eq!(checksum(&[packet.payload]), 0, "ICMP");
        }
    }

    #[test]
    fn udp_round_trip() {
        for data in [&b"hello"[..], b"", b"even"] {
            let bytes = udp(addr(2, 1234), addr(3, 53), data).unwrap();
            assert_sums(&bytes);
            let packet = Packet::parse(&bytes).unwrap();
            assert_eq!(packet.udp_data(), Some(data));
            let flow = packet.flow().unwrap();
            assert_eq!((flow.src, flow.dst), (addr(2, 1234), addr(3, 53)));
        }
        assert!(udp(addr(2, 1), addr(3, 1), &[0; 65508]).is_none());
        assert!(udp(addr(2, 1), addr(3, 1), &[0; 65507]).is_some());
    }

    #[test]
    fn answers_go_back_to_the_sender() {
        let question = udp(addr(2, 1234), addr(3, 53), b"hello").unwrap();
        let answer = unreachable(&question).unwrap();
        assert_sums(&answer);
        let packet = Packet::parse(&answer).unwrap();
        assert_eq!(
            (packet.src, packet.dst),
            (*addr(3, 0).ip(), *addr(2, 0).ip())
        );

        let ping = icmp(
            *addr(2, 0).ip(),
            *addr(3, 0).ip(),
            [8, 0],
            &[1, 2, 0, 7],
            b"abc",
        );
        assert_sums(&ping);
        let answer = pong(&Packet::parse(&ping).unwrap()).unwrap();
        assert_sums(&answer);
        let packet = Packet::parse(&answer).unwrap();
        assert_eq!(packet.dst, *addr(2, 0).ip());
        assert_eq!(packet.payload[0], 0);
        assert_eq!(&packet.payload[4..], b"\x01\x02\x00\x07abc");
        // Not every ICMP packet is a ping.
        assert!(pong(&packet).is_none());
    }

    #[test]
    fn malformed_packets_are_refused() {
        let good = udp(addr(2, 1234), addr(3, 53), b"hello").unwrap();
        for cut in 0..good.len() {
            assert!(Packet::parse(&good[..cut]).is_none(), "{cut}");
        }
        let mut fragment = good.clone();
        fragment[6] = 0x20;
        assert!(Packet::parse(&fragment).is_none());
        let mut six = good.clone();
        six[0] = 0x65;
        assert!(Packet::parse(&six).is_none());
        // A UDP length that runs past the packet.
        let mut long = good;
        long[25] = 200;
        assert_eq!(Packet::parse(&long).unwrap().udp_data(), None);
        assert!(Packet {
            payload: &[1, 2],
            ..Packet::parse(&long).unwrap()
        }
        .flow()
        .is_none());
    }
}
