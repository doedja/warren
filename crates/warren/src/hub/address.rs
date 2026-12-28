//! The address this computer has on the internet, for join codes, commands and proxy
//! URLs. Unless it was given, a website says what it is. Only those who show it to
//! somebody wait for that. Devices and clients don't.

use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

/// So long after the start the address is waited for, then things are shown without.
const FIRST_ANSWER: Duration = Duration::from_secs(3);
/// After this long a question is asked again. Looking up the name may take a while.
const NO_ANSWER: Duration = Duration::from_secs(30);
/// The longest pause between two questions.
const MOST: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PublicIp {
    /// It was asked for, and there may be an answer any moment.
    Asked,
    /// Not known so far, or nobody asked.
    Unknown,
    Is(IpAddr),
}

impl PublicIp {
    pub fn get(self) -> Option<IpAddr> {
        match self {
            PublicIp::Is(ip) => Some(ip),
            _ => None,
        }
    }
}

/// `ask` until there is an answer. The network may come up long after the hub.
pub async fn find<F>(told: watch::Sender<PublicIp>, ask: impl Fn() -> F)
where
    F: Future<Output = Option<IpAddr>>,
{
    let not_yet = || {
        told.send_if_modified(|ip| {
            let first = *ip == PublicIp::Asked;
            *ip = PublicIp::Unknown;
            first
        })
    };
    let answer = async {
        let mut pause = Duration::from_secs(1);
        loop {
            if let Ok(Some(ip)) = timeout(NO_ANSWER, ask()).await {
                return ip;
            }
            not_yet();
            sleep(pause).await;
            pause = (pause * 2).min(MOST);
        }
    };
    tokio::pin!(answer);
    let ip = tokio::select! {
        ip = &mut answer => ip,
        () = sleep(FIRST_ANSWER) => {
            not_yet();
            answer.await
        }
    };
    told.send_replace(PublicIp::Is(ip));
}

/// The address. Waits as long as there may be an answer any moment.
pub async fn known(ip: &watch::Receiver<PublicIp>) -> Option<IpAddr> {
    let mut ip = ip.clone();
    let settled = ip.wait_for(|ip| *ip != PublicIp::Asked).await;
    let settled = settled.map(|ip| *ip);
    settled.ok()?.get()
}

/// Ask a website what address this computer has.
pub async fn ask() -> Option<IpAddr> {
    let mut stream = tokio::net::TcpStream::connect("icanhazip.com:80")
        .await
        .ok()?;
    let request = b"GET / HTTP/1.1\r\nHost: icanhazip.com\r\nConnection: close\r\n\r\n";
    stream.write_all(request).await.ok()?;
    let mut answer = Vec::new();
    // The answer may come in pieces, and half an address may look like a whole one.
    let mut more = stream.take(4096);
    while more.read_buf(&mut answer).await.ok()? > 0 {
        if let ip @ Some(_) = read_answer(&answer, false) {
            return ip;
        }
    }
    read_answer(&answer, true)
}

fn read_answer(answer: &[u8], whole: bool) -> Option<IpAddr> {
    let (_, body) = std::str::from_utf8(answer).ok()?.split_once("\r\n\r\n")?;
    (whole || body.ends_with('\n')).then(|| body.trim().parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::Instant;

    const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7));

    /// Ask someone who takes so many seconds for each question, and knows the answer
    /// to the last one only. When did they stop waiting who show the address, with
    /// which, and when did it arrive?
    async fn told(seconds: &'static [u64]) -> (u64, Option<IpAddr>, u64) {
        let (told, ip) = watch::channel(PublicIp::Asked);
        let (start, asked) = (Instant::now(), std::sync::Arc::new(AtomicUsize::new(0)));
        let count = asked.clone();
        tokio::spawn(find(told, move || {
            let number = count.fetch_add(1, Ordering::Relaxed);
            async move {
                sleep(Duration::from_secs(seconds[number])).await;
                (number + 1 == seconds.len()).then_some(HERE)
            }
        }));
        let first = known(&ip).await;
        let waited = start.elapsed().as_secs();
        let mut ip = ip.clone();
        ip.wait_for(|ip| ip.get() == Some(HERE)).await.unwrap();
        assert_eq!(asked.load(Ordering::Relaxed), seconds.len());
        (waited, first, start.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn the_address_arrives_however_long_it_takes() {
        // Fast, slow, and only after others have failed: at once, after a while, and
        // with a question that never got an answer.
        assert_eq!(told(&[1]).await, (1, Some(HERE), 1));
        assert_eq!(told(&[8]).await, (3, None, 8));
        assert_eq!(told(&[0, 0, 0]).await, (0, None, 3));
        assert_eq!(told(&[2, 5, 2]).await, (2, None, 12));
        assert_eq!(told(&[3600, 0]).await, (3, None, 31));
    }

    #[tokio::test(start_paused = true)]
    async fn a_hub_without_internet_hardly_asks() {
        let (told, ip) = watch::channel(PublicIp::Asked);
        let asked = AtomicUsize::new(0);
        let find = find(told, || {
            asked.fetch_add(1, Ordering::Relaxed);
            std::future::ready(None)
        });
        let day = Duration::from_secs(24 * 3600);
        assert!(timeout(day, find).await.is_err());
        assert_eq!(known(&ip).await, None);
        assert!((250..310).contains(&asked.load(Ordering::Relaxed)));
    }

    #[test]
    fn half_an_address_is_not_taken_for_one() {
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n";
        let read = |body: &str, whole| read_answer(format!("{head}{body}").as_bytes(), whole);
        assert_eq!(read("198.51.100.7\n", false), Some(HERE));
        assert_eq!(read("198.51.100.7", true), Some(HERE));
        assert_eq!(read("198.51.100.7", false), None, "it may go on with a 2");
        assert_eq!(read("2001:db8::7\n", false), "2001:db8::7".parse().ok());
        assert_eq!(read("<html>\n", true), None);
        assert_eq!(read_answer(&head.as_bytes()[..30], true), None);
    }
}
