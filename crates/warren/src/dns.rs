//! The little DNS warren needs: answer for `NAME.warren`, and look up an IPv4
//! address without going through the system resolver. Everything else is passed
//! along as opaque messages.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::time::{timeout, Duration};

use crate::egress;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

pub const NOERROR: u8 = 0;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;

const HEADER: usize = 12;
/// Per resolver; a lost packet gets one retry.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
/// How long IPv6 addresses may take once there are IPv4 ones.
const LATECOMERS: Duration = Duration::from_millis(300);

/// The first question of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// Lowercase, without the trailing dot.
    pub name: String,
    pub qtype: u16,
    /// Where the question ends in the message.
    end: usize,
}

/// Read a name starting at `at`, following compression pointers. Returns it with
/// the offset just past it in the original spot.
fn read_name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    // A name has at most 127 labels; more steps than that is a pointer loop.
    for _ in 0..128 {
        let len = *msg.get(at)? as usize;
        match len {
            0 => return Some((name, end.unwrap_or(at + 1))),
            1..=63 => {
                let label = msg.get(at + 1..at + 1 + len)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
                at += 1 + len;
            }
            _ if len & 0xC0 == 0xC0 => {
                end.get_or_insert(at + 2);
                at = (len & 0x3F) << 8 | *msg.get(at + 1)? as usize;
            }
            _ => return None,
        }
    }
    None
}

fn u16_at(msg: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(msg.get(at..at + 2)?.try_into().ok()?))
}

/// The question in a query, or None if this isn't one we can read.
pub fn question(msg: &[u8]) -> Option<Question> {
    let is_query = msg.get(2)? & 0x80 == 0;
    if !is_query || u16_at(msg, 4)? == 0 {
        return None;
    }
    let (name, at) = read_name(msg, HEADER)?;
    let qtype = u16_at(msg, at)?;
    let _class = u16_at(msg, at + 2)?;
    Some(Question {
        name,
        qtype,
        end: at + 4,
    })
}

/// Answer `query` with `ips` (none is a valid, empty answer).
pub fn reply(query: &[u8], question: &Question, rcode: u8, ips: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(question.end + ips.len() * 16);
    out.extend_from_slice(&query[..2]); // id
    out.push(0x80 | (query[2] & 0x79)); // response, same opcode and recursion-desired
    out.push(0x80 | rcode); // recursion available
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0; 4]); // no authority, no additional
    out.extend_from_slice(&query[HEADER..question.end]);
    for ip in ips {
        out.extend_from_slice(&[0xC0, HEADER as u8]); // the name asked about
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

fn query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(HEADER + name.len() + 6);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion desired, one question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(out)
}

/// The addresses in a response to our query `id`. None if it isn't one.
fn addresses(msg: &[u8], id: u16) -> Option<Vec<IpAddr>> {
    if u16_at(msg, 0)? != id || msg.get(2)? & 0x80 == 0 {
        return None;
    }
    let mut at = HEADER;
    for _ in 0..u16_at(msg, 4)? {
        at = read_name(msg, at)?.1 + 4;
    }
    let mut ips = Vec::new();
    for _ in 0..u16_at(msg, 6)? {
        at = read_name(msg, at)?.1;
        let rtype = u16_at(msg, at)?;
        let len = u16_at(msg, at + 8)? as usize;
        let data = msg.get(at + 10..at + 10 + len)?;
        if let (TYPE_A, Ok(ip)) = (rtype, <[u8; 4]>::try_from(data)) {
            ips.push(ip.into());
        } else if let (TYPE_AAAA, Ok(ip)) = (rtype, <[u8; 16]>::try_from(data)) {
            ips.push(ip.into());
        }
        at += 10 + len;
    }
    Some(ips)
}

/// Look up a name with these resolvers, over the real network. IPv4 addresses come
/// first; there are networks where only the others work.
pub async fn lookup(name: &str, resolvers: &[IpAddr]) -> io::Result<Vec<IpAddr>> {
    let (host, ask) = (name.to_string(), resolvers.to_vec());
    let v6 = tokio::spawn(async move { lookup_kind(&host, &ask, TYPE_AAAA).await });
    let v4 = lookup_kind(name, resolvers, TYPE_A).await;
    if let Ok(mut ips) = v4 {
        if !ips.is_empty() {
            if let Ok(Ok(Ok(more))) = timeout(LATECOMERS, v6).await {
                ips.extend(more);
            }
            return Ok(ips);
        }
    }
    v6.await.map_err(io::Error::other)?
}

async fn lookup_kind(name: &str, resolvers: &[IpAddr], qtype: u16) -> io::Result<Vec<IpAddr>> {
    let id = rand::random();
    let query = query(id, name, qtype)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("bad name {name}")))?;
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no resolver to ask");
    // Two rounds, so one lost packet doesn't fail the lookup.
    for resolver in resolvers.iter().chain(resolvers) {
        match exchange(&query, (*resolver, 53).into()).await {
            Ok(answer) => {
                if let Some(ips) = addresses(&answer, id) {
                    return Ok(ips);
                }
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// Send one query over the real network and wait for its response.
pub async fn exchange(query: &[u8], resolver: SocketAddr) -> io::Result<Vec<u8>> {
    let socket = egress::udp(resolver.ip()).await?;
    // Connected, so only this resolver can answer.
    socket.connect(resolver).await?;
    socket.send(query).await?;
    let mut buf = vec![0; 4096];
    let answer = async {
        loop {
            let len = socket.recv(&mut buf).await?;
            if buf.get(..2) == query.get(..2) {
                return Ok::<_, io::Error>(len);
            }
        }
    };
    let len = timeout(LOOKUP_TIMEOUT, answer)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "name lookup timed out"))??;
    buf.truncate(len);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn query_and_reply_round_trip() {
        let msg = query(7, "Home-PC.warren.", TYPE_A).unwrap();
        let q = question(&msg).unwrap();
        assert_eq!(q.name, "home-pc.warren");
        assert_eq!(q.qtype, TYPE_A);
        let ip = Ipv4Addr::new(198, 19, 0, 2);
        let answer = reply(&msg, &q, NOERROR, &[ip], 60);
        assert_eq!(addresses(&answer, 7), Some(vec![ip.into()]));
        assert_eq!(addresses(&answer, 8), None);
        let none = reply(&msg, &q, NXDOMAIN, &[], 60);
        assert_eq!(none[3] & 0x0F, NXDOMAIN);
        assert_eq!(addresses(&none, 7), Some(vec![]));
        // A response is not a question.
        assert_eq!(question(&answer), None);
    }

    #[test]
    fn half_a_query_is_no_question() {
        let msg = query(7, "home-pc.warren", TYPE_A).unwrap();
        for length in 0..msg.len() {
            assert_eq!(question(&msg[..length]), None, "{length}");
        }
    }

    #[test]
    fn reads_ipv6_addresses() {
        let msg = query(3, "hub.example", TYPE_AAAA).unwrap();
        let q = question(&msg).unwrap();
        assert_eq!(q.qtype, TYPE_AAAA);
        let mut answer = reply(&msg, &q, NOERROR, &[], 60);
        answer[7] = 1; // one answer
        answer.extend_from_slice(&[0xC0, HEADER as u8, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        let ip: Ipv6Addr = "64:ff9b::203.0.113.80".parse().unwrap();
        answer.extend_from_slice(&ip.octets());
        assert_eq!(addresses(&answer, 3), Some(vec![ip.into()]));
        // Cut short, it is no answer rather than a wrong one.
        assert_eq!(addresses(&answer[..answer.len() - 1], 3), None);
    }

    #[test]
    fn skips_aliases_in_answers() {
        let msg = query(1, "a.example", TYPE_A).unwrap();
        let q = question(&msg).unwrap();
        let mut answer = reply(&msg, &q, NOERROR, &[], 60);
        answer[7] = 2; // two answers: a CNAME, then the address
        answer.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 4, 1, b'b', 0xC0, 12]);
        answer.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 9, 9, 9, 9]);
        assert_eq!(
            addresses(&answer, 1),
            Some(vec![Ipv4Addr::new(9, 9, 9, 9).into()])
        );
    }

    #[test]
    fn malformed_messages_are_refused() {
        assert_eq!(question(&[]), None);
        assert_eq!(question(&[0; 12]), None);
        let mut looping = query(1, "x", TYPE_A).unwrap();
        looping.truncate(HEADER);
        looping.extend_from_slice(&[0xC0, HEADER as u8, 0, 1, 0, 1]);
        assert_eq!(question(&looping), None);
        let whole = query(1, "example.com", TYPE_A).unwrap();
        for cut in 0..whole.len() - 2 {
            let _ = question(&whole[..cut]);
            let _ = addresses(&whole[..cut], 1);
        }
        assert!(query(1, "a..b", TYPE_A).is_none());
        assert!(query(1, &"x".repeat(64), TYPE_A).is_none());
    }
}
