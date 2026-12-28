//! Where an address is, according to ip-api.com.
//!
//! It answers 15 questions a minute from one address, each about up to 100
//! others, refuses any more with a 429 and blocks an address that keeps on for an
//! hour. Each answer says how many are left (`X-Rl`) and for how many seconds
//! (`X-Ttl`), and those count for everybody behind that address. So questions are
//! collected here, and one that got no answer is asked again.
//!
//! If the answers to such questions can't be read, it goes on with one address at
//! a time for a while, of which the service allows 45 a minute.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{timeout, timeout_at, Instant};

use super::{GeoLocation, GeoLookupFn};

pub(super) const SERVICE: &str = "ip-api.com:80";
/// How many addresses one question may be about.
const BATCH: usize = 100;
/// What comes this soon after an address goes into the same question.
const GATHER: Duration = Duration::from_millis(100);
/// After this many answers in a row that can't be read, it's one address at a
/// time for so long.
const UNREADABLE: u32 = 3;
const SINGLES: Duration = Duration::from_secs(3600);
/// While more than this many questions are left, they follow each other directly
/// as long as somebody waits. Otherwise they're spread over the time that is left.
const SPARE: u64 = 5;
/// The wait after a refusal that doesn't name one.
const WINDOW: Duration = Duration::from_secs(60);
/// No answer in this long is none.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(16);

type Place = Option<GeoLocation>;
/// The addresses that wait for an answer, and who wants to know.
type Waiting = HashMap<String, Vec<oneshot::Sender<Place>>>;

struct Answer {
    /// One for each address, or `None` if the service refused.
    places: Option<Vec<Place>>,
    /// How many more questions it answers, and for how long that counts.
    left: Option<u64>,
    window: Duration,
}

/// Ask the service that `connect` reaches. The answer takes as long as it takes:
/// whoever doesn't want it any more drops the future. `None` means that the
/// service doesn't know.
pub(super) fn lookup<S, F>(connect: impl Fn() -> F + Send + Sync + 'static) -> GeoLookupFn
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = std::io::Result<S>> + Send + 'static,
{
    let (ask, questions) = mpsc::unbounded_channel();
    tokio::spawn(answer(connect, questions));
    Arc::new(move |ip| {
        let (reply, place) = oneshot::channel();
        if ip.parse::<IpAddr>().is_ok() {
            let _ = ask.send((ip, reply));
        }
        Box::pin(async move { place.await.ok().flatten() })
    })
}

async fn answer<S, F>(
    connect: impl Fn() -> F,
    mut questions: mpsc::UnboundedReceiver<(String, oneshot::Sender<Place>)>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = std::io::Result<S>>,
{
    let mut waiting = Waiting::new();
    let mut next = Instant::now();
    let (mut failures, mut unreadable, mut singles_until) = (0, 0, next);
    loop {
        if waiting.is_empty() {
            let Some((ip, reply)) = questions.recv().await else {
                return;
            };
            waiting.entry(ip).or_default().push(reply);
            next = next.max(Instant::now() + GATHER);
        }
        while let Ok(question) = timeout_at(next, questions.recv()).await {
            let Some((ip, reply)) = question else {
                return;
            };
            waiting.entry(ip).or_default().push(reply);
        }
        waiting.retain(|_, replies| {
            replies.retain(|reply| !reply.is_closed());
            !replies.is_empty()
        });
        let batch = Instant::now() >= singles_until;
        let most = if batch { BATCH } else { 1 };
        let ips: Vec<String> = waiting.keys().take(most).cloned().collect();
        if ips.is_empty() {
            continue;
        }
        let question = async { ask(connect().await?, &ips, batch).await };
        let asked = timeout(ANSWER_TIMEOUT, question)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer")));
        let pause = match asked {
            Ok(answer) => {
                (failures, unreadable) = (0, 0);
                for (ip, place) in ips.iter().zip(answer.places.into_iter().flatten()) {
                    for reply in waiting.remove(ip).unwrap_or_default() {
                        let _ = reply.send(place.clone());
                    }
                }
                match answer.left {
                    Some(0) => answer.window,
                    Some(left) if left <= SPARE || waiting.is_empty() => {
                        answer.window / left.min(1000) as u32
                    }
                    Some(_) => Duration::ZERO,
                    None if batch => WINDOW / 15,
                    None => WINDOW / 45,
                }
            }
            Err(error) => {
                tracing::debug!(error = %format!("{error:#}"), "no country from the location service");
                unreadable += (batch && error.is::<Unreadable>()) as u32;
                if unreadable == UNREADABLE {
                    unreadable = 0;
                    singles_until = Instant::now() + SINGLES;
                }
                failures = (failures + 1).min(6);
                Duration::from_secs(5 << (failures - 1)) // up to 160 s
            }
        };
        next = Instant::now() + pause;
    }
}

/// The service answered, but not in the way its documentation says.
#[derive(Debug)]
struct Unreadable;

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the answer can't be read")
    }
}

impl std::error::Error for Unreadable {}

/// Ask about one address, or in a `batch` about several.
async fn ask(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    ips: &[String],
    batch: bool,
) -> Result<Answer> {
    let request = if batch {
        let body = serde_json::to_string(ips)?;
        format!(
            "POST /batch?fields=status,country,city,query HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\nUser-Agent: warren\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    } else {
        format!(
            "GET /line/{}?fields=status,country,city HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\nUser-Agent: warren\r\n\r\n",
            ips[0]
        )
    };
    stream.write_all(request.as_bytes()).await?;
    // Bounded read: this is plaintext HTTP, so an on-path attacker controls the
    // body; a tiny geo answer must not become an unbounded allocation.
    let mut response = Vec::new();
    stream.take(64 * 1024).read_to_end(&mut response).await?;
    read(&response, ips, batch).context(Unreadable)
}

fn read(response: &[u8], ips: &[String], batch: bool) -> Result<Answer> {
    let (head, body) = split(response, b"\r\n\r\n").context("not HTTP")?;
    let head = String::from_utf8_lossy(head);
    let header = |name: &str| {
        head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    let number = |name: &str| header(name)?.parse::<u64>().ok();
    let window = number("X-Ttl").map_or(WINDOW, |s| Duration::from_secs(s.min(3600) + 1));
    let places = match head.split_whitespace().nth(1) {
        Some("429") => {
            return Ok(Answer {
                places: None,
                left: Some(0),
                window,
            })
        }
        Some("200") => {
            let chunked = header("Transfer-Encoding").is_some_and(|t| t.contains("chunked"));
            let body = if chunked {
                unchunk(body)?
            } else {
                body.to_vec()
            };
            let body = String::from_utf8_lossy(&body);
            if batch {
                places(&body, ips)?
            } else {
                vec![place(&body)?]
            }
        }
        status => bail!("status {status:?}"),
    };
    Ok(Answer {
        places: Some(places),
        left: number("X-Rl"),
        window,
    })
}

/// `fields=status,country,city`, one on each line.
fn place(body: &str) -> Result<Place> {
    let mut lines = body.lines().map(str::trim).filter(|l| !l.is_empty());
    match lines.next() {
        Some("success") => Ok(Some((
            lines.next().map(Into::into),
            lines.next().map(Into::into),
        ))),
        Some("fail") => Ok(None),
        _ => bail!("neither success nor fail"),
    }
}

/// One object for each address.
fn places(body: &str, ips: &[String]) -> Result<Vec<Place>> {
    #[derive(serde::Deserialize)]
    struct Entry {
        status: String,
        country: Option<String>,
        city: Option<String>,
        query: IpAddr,
    }
    let known = |text: Option<String>| text.filter(|text| !text.is_empty());
    let entries: Vec<Entry> = serde_json::from_str(body.trim())?;
    let entries: HashMap<IpAddr, Place> = entries
        .into_iter()
        .map(|entry| {
            let place =
                (entry.status == "success").then(|| (known(entry.country), known(entry.city)));
            (entry.query, place)
        })
        .collect();
    ips.iter()
        .map(|ip| Ok(entries.get(&ip.parse()?).context("one is missing")?.clone()))
        .collect()
}

/// What comes before the first `mark`, and what comes after it.
fn split<'a>(bytes: &'a [u8], mark: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = bytes.windows(mark.len()).position(|part| part == mark)?;
    Some((&bytes[..at], &bytes[at + mark.len()..]))
}

/// Join a body that was sent in chunks. They're cut anywhere, also within a
/// letter, so this has to happen before it becomes text.
fn unchunk(mut body: &[u8]) -> Result<Vec<u8>> {
    let mut whole = Vec::new();
    loop {
        let (size, rest) = split(body, b"\r\n").context("no chunk")?;
        let size = std::str::from_utf8(size)?;
        let size = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16)?;
        if size == 0 {
            return Ok(whole);
        }
        let (chunk, rest) = rest.split_at_checked(size).context("half a chunk")?;
        whole.extend_from_slice(chunk);
        body = rest.strip_prefix(b"\r\n").context("no end of a chunk")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::Mutex;
    use tokio::io::{duplex, DuplexStream};

    /// A stand-in for the service, in memory and on the test's clock.
    struct Service {
        /// When the current minute began, and how many questions it has seen, of
        /// either kind.
        start: Instant,
        used: [u64; 2],
        /// Every question, and whether it was answered.
        asked: Vec<(Vec<String>, bool)>,
        /// So many connections fail first.
        gone: u32,
        /// So many questions about several addresses get an error page first.
        broken: u32,
    }

    type Shared = Arc<Mutex<Service>>;

    fn service() -> Shared {
        Arc::new(Mutex::new(Service {
            start: Instant::now(),
            used: [0; 2],
            asked: Vec::new(),
            gone: 0,
            broken: 0,
        }))
    }

    /// A hub of its own that asks `service`.
    fn hub(service: &Shared) -> GeoLookupFn {
        let service = service.clone();
        lookup(move || {
            let (service, (ours, theirs)) = (service.clone(), duplex(1 << 20));
            async move {
                let gone = &mut service.lock().unwrap().gone;
                if *gone > 0 {
                    *gone -= 1;
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                tokio::spawn(serve(service.clone(), theirs));
                Ok(ours)
            }
        })
    }

    async fn serve(service: Shared, mut stream: DuplexStream) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        let batch = head.starts_with("POST /batch?fields=status,country,city,query HTTP/1.1");
        let ips = if batch {
            let length = head.split("Content-Length: ").nth(1).unwrap();
            let length = length.split("\r\n").next().unwrap().parse().unwrap();
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            serde_json::from_slice(&body).unwrap()
        } else {
            let rest = head.strip_prefix("GET /line/").unwrap();
            vec![rest.split('?').next().unwrap().to_string()]
        };
        assert!(ips.len() <= 100);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let answer = {
            let mut service = service.lock().unwrap();
            if service.start.elapsed() >= Duration::from_secs(60) {
                (service.start, service.used) = (Instant::now(), [0; 2]);
            }
            let limit = if batch { 15u64 } else { 45 };
            service.used[batch as usize] += 1;
            let left = limit.checked_sub(service.used[batch as usize]);
            service.asked.push((ips.clone(), left.is_some()));
            let limits = format!(
                "X-Ttl: {}\r\nX-Rl: {}\r\n",
                60 - service.start.elapsed().as_secs(),
                left.unwrap_or(0)
            );
            if left.is_none() {
                format!("HTTP/1.1 429 Too Many Requests\r\n{limits}\r\n").into_bytes()
            } else if batch && service.broken > 0 {
                service.broken -= 1;
                b"HTTP/1.1 502 Bad Gateway\r\n\r\n<html>".to_vec()
            } else {
                let body = if batch { json(&ips) } else { lines(&ips[0]) };
                in_chunks(&limits, body.as_bytes(), 1000)
            }
        };
        stream.write_all(&answer).await.unwrap();
    }

    fn lines(ip: &str) -> String {
        match land(ip) {
            Some((land, city)) => format!("success\n{}\n{}\n", land.unwrap(), city.unwrap()),
            None => "fail\n".into(),
        }
    }

    fn json(ips: &[String]) -> String {
        let entry = |ip: &String| match land(ip) {
            Some((country, city)) => serde_json::json!({
                "status": "success", "country": country, "city": city, "query": ip
            }),
            None => serde_json::json!({ "status": "fail", "query": ip }),
        };
        // Nothing says that they come in the same order.
        serde_json::Value::from_iter(ips.iter().rev().map(entry)).to_string()
    }

    fn in_chunks(headers: &str, body: &[u8], size: usize) -> Vec<u8> {
        let head = format!("HTTP/1.1 200 OK\r\n{headers}Transfer-Encoding: chunked\r\n\r\n");
        let mut answer = head.into_bytes();
        for chunk in body.chunks(size) {
            answer.extend(format!("{:x}\r\n", chunk.len()).bytes());
            answer.extend(chunk);
            answer.extend(b"\r\n");
        }
        answer.extend(b"0\r\n\r\n");
        answer
    }

    fn land(ip: &str) -> Place {
        (ip != "10.0.0.1").then(|| (Some(format!("Land {ip}")), Some("São Paulo".into())))
    }

    fn addresses(n: u32) -> Vec<String> {
        (0..n)
            .map(|i| std::net::Ipv4Addr::from(0xc633_0000 + i).to_string())
            .collect()
    }

    /// Ask for every address at once.
    async fn all_answered(hub: &GeoLookupFn, ips: &[String]) {
        let answers: Vec<_> = ips.iter().map(|ip| hub(ip.clone())).collect();
        for (ip, answer) in ips.iter().zip(answers) {
            assert_eq!(answer.await, land(ip));
        }
    }

    #[test]
    fn an_answer_can_be_cut_into_chunks_anywhere() {
        let ips = [addresses(1).remove(0), "10.0.0.1".into()];
        let expected = Some(vec![land(&ips[0]), None]);
        let body = json(&ips);
        assert!(body.contains('ã'));
        for size in 1..=body.len() {
            let answer = in_chunks("X-Rl: 7\r\nx-ttl: 9\r\n", body.as_bytes(), size);
            let answer = read(&answer, &ips, true).unwrap();
            assert_eq!(answer.places, expected, "{size}");
            assert_eq!(answer.left, Some(7));
            assert_eq!(answer.window, Duration::from_secs(10));
        }
        let whole = format!("HTTP/1.1 200 OK\r\n\r\n{body}");
        assert_eq!(read(whole.as_bytes(), &ips, true).unwrap().places, expected);
        // Half of it is no answer, wherever it ends.
        let answer = in_chunks("", body.as_bytes(), 9);
        for end in 0..answer.len() - 5 {
            assert!(read(&answer[..end], &ips, true).is_err(), "{end}");
        }
        for end in 0..whole.len() {
            assert!(read(&whole.as_bytes()[..end], &ips, true).is_err());
        }
        let one = in_chunks("", lines(&ips[0]).as_bytes(), 22);
        assert_eq!(
            read(&one, &ips[..1], false).unwrap().places,
            Some(vec![land(&ips[0])])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn many_addresses_take_few_questions() {
        let (service, started) = (service(), Instant::now());
        // Each one twice, as if two devices were behind it.
        let mut ips = addresses(950);
        ips.extend(["10.0.0.1".into(), "2001:db8::1".into()]);
        all_answered(&hub(&service), &[ips.clone(), ips].concat()).await;
        let asked = &service.lock().unwrap().asked;
        assert_eq!(asked.len(), 10);
        assert_eq!(asked.iter().map(|(ips, _)| ips.len()).sum::<usize>(), 952);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn more_than_the_service_allows_takes_longer() {
        let (service, started) = (service(), Instant::now());
        all_answered(&hub(&service), &addresses(5000)).await;
        let asked = &service.lock().unwrap().asked;
        assert_eq!(asked.len(), 50);
        assert!(asked.iter().all(|(_, answered)| *answered), "none refused");
        assert!(started.elapsed() < Duration::from_secs(4 * 60));
    }

    #[tokio::test(start_paused = true)]
    async fn two_hubs_behind_one_address_share_what_there_is() {
        let service = service();
        let (one, other) = (hub(&service), hub(&service));
        let ips = addresses(6000);
        tokio::join!(
            all_answered(&one, &ips[..3000]),
            all_answered(&other, &ips[3000..])
        );
        // Both may go for the last one.
        let refused = |(_, answered): &&(Vec<String>, bool)| !answered;
        let refused = service.lock().unwrap().asked.iter().filter(refused).count();
        assert!(refused <= 5, "{refused} in five minutes");
    }

    fn sizes(service: &Shared) -> Vec<usize> {
        let asked = &mut service.lock().unwrap().asked;
        assert!(asked.iter().all(|(_, answered)| *answered), "none refused");
        std::mem::take(asked)
            .iter()
            .map(|(ips, _)| ips.len())
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_page_or_two_change_nothing() {
        let service = service();
        let hub = hub(&service);
        for _ in 0..3 {
            service.lock().unwrap().broken = 2;
            all_answered(&hub, &addresses(100)).await;
            assert_eq!(sizes(&service), [100; 3]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn without_batches_it_is_one_at_a_time_for_an_hour() {
        let service = service();
        let hub = hub(&service);
        service.lock().unwrap().broken = 3;
        all_answered(&hub, &addresses(100)).await;
        assert_eq!(sizes(&service), [vec![100; 3], vec![1; 100]].concat());
        tokio::time::sleep(SINGLES).await;
        all_answered(&hub, &addresses(100)).await;
        assert_eq!(sizes(&service), [100]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_is_not_an_answer() {
        let service = service();
        service.lock().unwrap().used = [45, 15];
        assert_eq!(
            hub(&service)("198.51.100.1".into()).await,
            land("198.51.100.1")
        );
        let asked = &service.lock().unwrap().asked;
        assert_eq!(asked.iter().map(|a| a.1).collect::<Vec<_>>(), [false, true]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_without_a_place_and_one_nobody_waits_for() {
        let service = service();
        let hub = hub(&service);
        assert_eq!(hub("10.0.0.1".into()).await, None);
        drop(hub("198.51.100.1".into()));
        assert_eq!(hub("198.51.100.2".into()).await, land("198.51.100.2"));
        assert_eq!(service.lock().unwrap().asked.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_service_that_is_gone_is_asked_less_and_less() {
        let (service, started) = (service(), Instant::now());
        service.lock().unwrap().gone = 8;
        all_answered(&hub(&service), &addresses(1)).await;
        let waited = 5 + 10 + 20 + 40 + 80 + 160 + 160 + 160;
        assert_eq!(started.elapsed().as_secs(), waited);
    }
}
