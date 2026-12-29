//! How fast a link sends on a line that loses packets.
//!
//! TCP takes every lost packet for a sign that the line is full, and slows down.
//! On a line that merely loses some, such as a weak wireless one, that leaves most
//! of it unused, and all that a device does shares its link's one connection. BBR,
//! which Linux has too, goes by what arrives instead. But where the line really is
//! full, it can crowd out others who share it. From one end, a full line with little
//! room for packets to wait can look just like one that loses some by itself. So this
//! is off unless `WARREN_BBR` is set, for who knows the line.
//!
//! Then a link starts with what the system uses, and tries BBR once it loses packets
//! while nothing queues up. It stays with it only if that is much faster and loses
//! hardly more, only while the line loses packets by itself, and even then checks
//! every few minutes whether it could do without. Meanwhile it slows BBR down
//! whenever more gets lost, or waits on the way, than before. BBR by itself ignores
//! the one and takes long to notice the other.

use std::time::{Duration, Instant};

/// What TCP says about a connection. The amounts are counted from its start.
#[derive(Clone, Copy, Debug)]
pub struct Reading {
    pub at: Instant,
    /// Bytes that arrived, that were sent, and of those the ones sent again.
    pub arrived: u64,
    pub sent: u64,
    pub resent: u64,
    /// Is there more to send than TCP lets out?
    pub waiting: bool,
    pub round_trip: Duration,
    /// The shortest there was.
    pub shortest: Duration,
    /// With BBR: how many bytes per second it finds the line can take, once it knows.
    pub found: Option<f64>,
}

/// What to do now.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Change {
    UseBbr,
    /// Go back to what the system uses.
    GoBack,
}

/// How often to look, while there is something to send.
pub const LOOK_EVERY: Duration = Duration::from_secs(1);
/// Judge what the line does without BBR by at least this much sending, and this many
/// bytes sent again. What BBR may lose depends on that, so it has to be about right.
const WATCH: Duration = Duration::from_secs(8);
const ENOUGH: u64 = 8 * 1448;
/// Judge BBR by this much sending, and once it pays, by that much each time.
const JUDGE_BY: Duration = Duration::from_secs(3);
const JUDGE_ON: Duration = Duration::from_secs(10);
/// Forget slowly what is older than this.
const REMEMBER: Duration = Duration::from_secs(30);
/// So few bytes sent again could be a coincidence.
const FEW: u64 = 4000;
/// BBR has to be this much faster to be worth it. Where the line is merely shared with
/// one other, pushing that aside can't make it so.
const FASTER: f64 = 2.0;
/// Losing more than this with BBR means that the line is full.
const FULL: f64 = 0.05;
/// By itself, BBR starts by sending nearly three times what the line can take, which
/// several links at once can't do without harm. So it starts with this many times the
/// speed so far, but no slower than that many bytes per second.
const START: f64 = 3.0;
const START_AT_LEAST: f64 = 250e3;
/// If the line has room for that, no more is lost than before. If it is full, much is,
/// until others give way, and from then on it looks like a line that had room. So what
/// counts is the start, at least for this many round trips.
const START_FOR: u32 = 8;
/// How much of the speed that BBR finds it may use. After it was too much, it goes on
/// with a little more, and each time twice as much more, up to the first.
const SEARCH: f64 = 1.5;
const MORE: f64 = 1.05;
/// Once more gets lost, or waits on the way, than before: how much of what arrives it
/// may send, and for how long. So most of the time some of the line is free for others.
const LESS: f64 = 0.85;
const HOLD: Duration = Duration::from_secs(12);
/// How long it takes until that shows.
const TELLS_AFTER: Duration = Duration::from_secs(3);
/// Round trips differ by this much anyway.
const SLACK: Duration = Duration::from_millis(1);
/// BBR has twice as much on its way as the line needs, in case answers come late, and
/// goes by the fastest of the last ten round trips. What follows it would go on from
/// there and fill the line's queue for seconds. So BBR first sends this much slower,
/// for that many round trips.
const LEAVE: f64 = 0.5;
const LEAVE_FOR: u32 = 12;
/// Undecided for so long: there wasn't enough to send.
const TRIAL: Duration = Duration::from_secs(60);
/// After this long with BBR, see whether the line still needs it.
const CHECK_AFTER: Duration = Duration::from_secs(5 * 60);
/// The first time, much sooner: if others tried BBR just then as well, the line may have
/// had room only because they gave way.
const CONFIRM_AFTER: Duration = Duration::from_secs(20);
/// For how long to do without BBR then, once the line lost nothing any more, and after
/// it didn't pay off or lost too much.
const SHORT_REST: Duration = Duration::from_secs(2);
const CLEAN_REST: Duration = Duration::from_secs(60);
const LONG_REST: Duration = Duration::from_secs(15 * 60);

/// Some time of sending as fast as TCP allowed.
#[derive(Clone, Copy, Debug, Default)]
struct Stretch {
    time: Duration,
    arrived: u64,
    sent: u64,
    resent: u64,
    /// For how much of it packets queued up on the way.
    queued: Duration,
    /// The round trip, times how long it was that.
    round_trips: f64,
}

impl Stretch {
    fn add(&mut self, from: &Reading, to: &Reading) {
        let time = to.at - from.at;
        self.time += time;
        self.arrived += to.arrived.saturating_sub(from.arrived);
        self.sent += to.sent.saturating_sub(from.sent);
        self.resent += to.resent.saturating_sub(from.resent);
        if to.round_trip > to.shortest.mul_f64(1.1) + Duration::from_millis(1) {
            self.queued += time;
        }
        self.round_trips += to.round_trip.as_secs_f64() * time.as_secs_f64();
        if self.time > REMEMBER {
            self.time /= 2;
            self.arrived /= 2;
            self.sent /= 2;
            self.resent /= 2;
            self.queued /= 2;
            self.round_trips /= 2.0;
        }
    }

    fn round_trip(&self) -> Duration {
        Duration::from_secs_f64(self.round_trips / self.time.as_secs_f64())
    }

    fn speed(&self) -> f64 {
        self.arrived as f64 / self.time.as_secs_f64()
    }

    fn lost(&self) -> f64 {
        self.resent as f64 / self.sent.max(1) as f64
    }
}

/// Decides for one connection.
#[derive(Debug, Default)]
pub struct Choice {
    last: Option<Reading>,
    /// The system's choice has lost something. Until then it goes ever faster, which
    /// says nothing about how fast it stays.
    has_lost: bool,
    /// How it went with what is used now.
    seen: Stretch,
    /// With the system's choice: not to try BBR before this.
    rest_until: Option<Instant>,
    bbr: Option<Trial>,
    /// BBR paid off, and is only pausing for a check.
    confirming: bool,
    /// How many bytes per second to send at most.
    pub most: Option<f64>,
}

#[derive(Debug)]
struct Trial {
    since: Instant,
    /// How it went without.
    before: Stretch,
    /// How it started, until that is judged.
    start: Option<Stretch>,
    pays: bool,
    /// How much of the speed that BBR finds it may use next.
    more: f64,
    /// When it was too much last.
    slowed: Option<Instant>,
    /// Packets waited on the way when it last looked.
    waited: bool,
    /// How often in a row the line lost next to nothing, and too much.
    clean: u32,
    full: u32,
    /// When it decided to go back, and for how long to do without BBR.
    leaves: Option<(Instant, Duration)>,
}

impl Choice {
    pub fn read(&mut self, now: Reading) -> Option<Change> {
        let last = self.last.replace(now)?;
        // Only a time when it had to wait to send says how fast it could.
        let counts = last.waiting && now.waiting && now.at - last.at < 3 * LOOK_EVERY;

        let Some(trial) = &mut self.bbr else {
            if !counts || self.rest_until.is_some_and(|until| now.at < until) {
                return None;
            }
            if !self.has_lost {
                self.has_lost = now.resent > last.resent;
                return None;
            }
            self.seen.add(&last, &now);
            let empty = self.seen.queued <= self.seen.time / 4;
            if self.seen.time < WATCH || self.seen.resent < ENOUGH || !empty {
                return None;
            }
            let before = std::mem::take(&mut self.seen);
            let start_with = (before.speed() * START).max(START_AT_LEAST);
            self.bbr = Some(Trial {
                since: now.at,
                before,
                start: Some(Stretch::default()),
                pays: false,
                more: SEARCH,
                slowed: None,
                waited: false,
                clean: 0,
                full: 0,
                leaves: None,
            });
            self.most = Some(start_with);
            return Some(Change::UseBbr);
        };

        if let Some((since, rest)) = trial.leaves {
            if now.at - since < LEAVE_FOR * now.shortest {
                return None;
            }
            self.rest_until = Some(now.at + rest);
            self.seen = Stretch::default();
            self.has_lost = false;
            self.bbr = None;
            self.most = None;
            return Some(Change::GoBack);
        }
        let so_far = now.at - trial.since;
        let mut rest = None;
        if let Some(start) = &mut trial.start {
            start.add(&last, &now);
            if so_far >= (START_FOR * now.shortest).max(LOOK_EVERY) {
                let (lost, before) = (start.lost(), trial.before.lost());
                let full = start.resent > 2 * FEW && lost > before * 2.0 + 0.004;
                tracing::debug!(
                    "link: starts with {} KB/s and {:.2}% lost, before {} and {:.2}%, round trip {:?} of {:?}{}",
                    start.speed() as u64 / 1000,
                    lost * 100.0,
                    trial.before.speed() as u64 / 1000,
                    before * 100.0,
                    trial.before.round_trip(),
                    now.shortest,
                    if full { ", the line is full" } else { "" },
                );
                trial.start = None;
                rest = full.then_some(LONG_REST);
            }
        }
        // BBR goes by the last ten round trips.
        if counts && so_far > LOOK_EVERY + 10 * now.shortest {
            self.seen.add(&last, &now);
            let mut latest = Stretch::default();
            latest.add(&last, &now);
            let before = &trial.before;
            let loses = latest.resent > FEW && latest.lost() > before.lost() * 2.0 + 0.001;
            // Once can be a coincidence on a wireless line.
            let waits = now.round_trip > before.round_trip().mul_f64(1.1) + 2 * SLACK;
            let too_much = loses || waits && trial.waited;
            trial.waited = waits;
            let slowed = |ago| trial.slowed.is_some_and(|at| now.at < at + ago);
            if too_much && !slowed(TELLS_AFTER) {
                // Slower than this, it isn't worth it.
                let least = before.speed() * FASTER;
                self.most = Some((latest.speed() * LESS).max(least));
                if trial.slowed.is_none() {
                    // How it goes from here on is what counts.
                    self.seen = Stretch::default();
                }
                trial.slowed = Some(now.at);
                trial.more = MORE;
            } else if !too_much && !slowed(HOLD) {
                self.most = now.found.map(|found| found * trial.more).or(self.most);
                trial.more = SEARCH.min(2.0 * trial.more - 1.0);
            }
        }
        if self.seen.time >= if trial.pays { JUDGE_ON } else { JUDGE_BY } {
            let seen = std::mem::take(&mut self.seen);
            let before = &trial.before;
            // What the line itself loses doesn't change with who sends, or how fast.
            let full = seen.lost() > FULL.min(before.lost() * 1.5 + 0.001);
            trial.full = if full { trial.full + 1 } else { 0 };
            let stay = if trial.pays {
                seen.speed() >= before.speed() && trial.full < 2
            } else {
                seen.speed() >= before.speed() * FASTER && !full
            };
            if !stay || !trial.pays {
                tracing::debug!(
                    "link: {} KB/s with BBR and {:.2}% lost, before {} and {:.2}%, {}",
                    seen.speed() as u64 / 1000,
                    seen.lost() * 100.0,
                    before.speed() as u64 / 1000,
                    before.lost() * 100.0,
                    if stay { "staying" } else { "going back" },
                );
            }
            // With so little sent that hardly any loss was due, none says nothing.
            let due = before.lost() * seen.sent as f64;
            let clean = due > 4.0 * FEW as f64 && (seen.resent as f64) < due / 10.0;
            trial.clean = if clean { trial.clean + 1 } else { 0 };
            trial.pays = true;
            if !stay {
                rest = Some(LONG_REST);
            } else if trial.clean == 2 {
                tracing::debug!("link: the line loses nothing any more, going back");
                rest = Some(CLEAN_REST);
            }
        }
        let enough = match (trial.pays, self.confirming) {
            (false, _) => TRIAL,
            (true, false) => CONFIRM_AFTER,
            (true, true) => CHECK_AFTER,
        };
        if so_far > enough {
            rest = rest.or(Some(SHORT_REST));
        }
        let rest = rest?;
        self.confirming = trial.pays && rest == SHORT_REST;
        self.most = now.found.map(|found| found * LEAVE).or(self.most);
        trial.leaves = Some((now.at, rest));
        None
    }
}

/// What `WARREN_BBR` says.
fn wanted(value: Option<&str>) -> bool {
    value.is_some_and(|value| !matches!(value.trim(), "" | "0" | "false" | "no" | "off"))
}

/// Looks after one connection.
pub struct Control {
    choice: Choice,
    /// What the system uses.
    usual: Vec<u8>,
    next: Instant,
    /// What was set last.
    most: Option<f64>,
}

/// There is no BBR here, or we may not use it.
static UNAVAILABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl Control {
    /// None if there is nothing to choose.
    pub fn new(tcp: &tokio::net::TcpStream) -> Option<Control> {
        if !wanted(std::env::var("WARREN_BBR").ok().as_deref())
            || UNAVAILABLE.load(std::sync::atomic::Ordering::Relaxed)
        {
            return None;
        }
        let mut usual = socket2::SockRef::from(tcp).tcp_congestion().ok()?;
        usual.retain(|byte| *byte != 0);
        (!usual.starts_with(b"bbr")).then(|| Control {
            choice: Choice::default(),
            usual,
            next: Instant::now(),
            most: None,
        })
    }

    /// Call this whenever something was sent. False if it needn't be called again.
    pub fn sent(&mut self, tcp: &tokio::net::TcpStream) -> bool {
        let now = Instant::now();
        if now < self.next {
            return true;
        }
        self.next = now + LOOK_EVERY;
        let Some(reading) = read(tcp, now) else {
            return false;
        };
        let socket = socket2::SockRef::from(tcp);
        match self.choice.read(reading) {
            None => {}
            Some(Change::GoBack) => {
                let _ = socket.set_tcp_congestion(&self.usual);
            }
            Some(Change::UseBbr) => {
                if let Err(error) = socket.set_tcp_congestion(b"bbr") {
                    if !UNAVAILABLE.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        tracing::debug!(%error, "link: loses packets, but BBR isn't available");
                    }
                    return false;
                }
                tracing::debug!("link: loses packets on a line that isn't full, trying BBR");
            }
        }
        if self.most != self.choice.most {
            self.most = self.choice.most;
            set_most(tcp, self.most);
        }
        true
    }
}

/// Set how many bytes per second it sends at most.
fn set_most(tcp: &tokio::net::TcpStream, most: Option<f64>) {
    use std::os::fd::AsRawFd;
    // The highest number stands for no limit.
    let most = most.map_or(u32::MAX, |most| most as u32);
    // SAFETY: the socket is open, and the kernel reads one u32.
    unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MAX_PACING_RATE,
            (&raw const most).cast(),
            size_of::<u32>() as libc::socklen_t,
        );
    }
}

/// How fast the line is in BBR's view, in bytes per second. None while it is still
/// finding out, which takes sending much faster than that.
fn found(tcp: &tokio::net::TcpStream) -> Option<f64> {
    use std::os::fd::AsRawFd;
    /// `struct tcp_bbr_info` in linux/inet_diag.h. A gain of 256 is 1.
    #[repr(C)]
    #[derive(Default)]
    struct Info {
        speed_low: u32,
        speed_high: u32,
        min_rtt: u32,
        pacing_gain: u32,
        window_gain: u32,
    }
    let mut info = Info::default();
    let size = size_of::<Info>() as libc::socklen_t;
    let mut length = size;
    // SAFETY: the socket is open, and the kernel writes at most `length` bytes
    // into a struct of plain numbers of that size.
    let done = unsafe {
        libc::getsockopt(
            tcp.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CC_INFO,
            (&raw mut info).cast(),
            &mut length,
        )
    };
    let speed = u64::from(info.speed_high) << 32 | u64::from(info.speed_low);
    let known = done == 0 && length == size && speed > 0 && info.pacing_gain <= 320;
    known.then_some(speed as f64)
}

fn read(tcp: &tokio::net::TcpStream, at: Instant) -> Option<Reading> {
    use std::os::fd::AsRawFd;
    /// The start of `struct tcp_info` in linux/tcp.h, which only ever grows. libc's
    /// ends before the parts that matter here.
    #[repr(C)]
    #[derive(Default)]
    struct Info {
        state_to_flags: [u8; 8],
        rto_to_rcv_ssthresh: [u32; 15],
        rtt: u32,
        rttvar_to_total_retrans: [u32; 8],
        pacing: [u64; 2],
        bytes_acked: u64,
        bytes_received: u64,
        segs: [u32; 2],
        notsent_bytes: u32,
        min_rtt: u32,
        data_segs: [u32; 2],
        delivery_rate_to_sndbuf_limited: [u64; 4],
        delivered: [u32; 2],
        bytes_sent: u64,
        bytes_retrans: u64,
    }
    let mut info = Info::default();
    let size = size_of::<Info>() as libc::socklen_t;
    let mut length = size;
    // SAFETY: the socket is open, and the kernel writes at most `length` bytes
    // into a struct of plain numbers of that size.
    let done = unsafe {
        libc::getsockopt(
            tcp.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &mut length,
        )
    };
    // Before Linux 4.19 there is less.
    (done == 0 && length == size).then(|| Reading {
        at,
        arrived: info.bytes_acked,
        sent: info.bytes_sent,
        resent: info.bytes_retrans,
        waiting: info.notsent_bytes > 0,
        round_trip: Duration::from_micros(info.rtt.into()),
        shortest: Duration::from_micros(info.min_rtt.into()),
        found: found(tcp),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line, and a link that sends over it.
    struct Line {
        choice: Choice,
        now: Reading,
        bbr: bool,
        changes: u32,
        /// Bytes per second, with the system's choice and with BBR if it may.
        speeds: [f64; 2],
        /// What part of the packets is lost, with the one and with the other.
        lost: [f64; 2],
        /// By how much what waits on the way makes the round trip longer.
        queue: f64,
    }

    impl Line {
        fn new(speeds: [f64; 2], lost: [f64; 2], queue: f64) -> Line {
            let shortest = Duration::from_millis(40);
            Line {
                choice: Choice::default(),
                now: Reading {
                    at: Instant::now(),
                    arrived: 0,
                    sent: 0,
                    resent: 0,
                    waiting: true,
                    round_trip: shortest,
                    shortest,
                    found: None,
                },
                bbr: false,
                changes: 0,
                speeds,
                lost,
                queue,
            }
        }

        /// How many of the next seconds it sends with BBR.
        fn send(&mut self, seconds: u32) -> u32 {
            let mut with_bbr = 0;
            for _ in 0..seconds {
                let may = self.choice.most.unwrap_or(f64::INFINITY);
                let arrived = self.speeds[usize::from(self.bbr)].min(may);
                let resent = arrived * self.lost[usize::from(self.bbr)];
                self.now.at += LOOK_EVERY;
                self.now.arrived += arrived as u64;
                self.now.sent += (arrived + resent) as u64;
                self.now.resent += resent as u64;
                self.now.round_trip = self.now.shortest.mul_f64(1.0 + self.queue);
                self.now.found = self.bbr.then_some(arrived);
                if let Some(change) = self.choice.read(self.now) {
                    let bbr = change == Change::UseBbr;
                    assert_ne!(self.bbr, bbr, "a change to what it uses already");
                    self.bbr = bbr;
                    self.changes += 1;
                }
                with_bbr += u32::from(self.bbr);
            }
            with_bbr
        }
    }

    const HOUR: u32 = 3600;

    #[test]
    fn a_line_that_loses_packets_gets_bbr() {
        let mut line = Line::new([1e6, 10e6], [0.001, 0.001], 0.0);
        assert!(line.send(15) > 0, "soon");
        assert!(line.send(HOUR) > HOUR * 9 / 10, "and nearly always");
    }

    #[test]
    fn a_clean_line_keeps_what_the_system_uses() {
        let mut line = Line::new([10e6, 20e6], [0.0, 0.0], 0.0);
        assert_eq!(line.send(HOUR), 0);
    }

    #[test]
    fn a_full_line_keeps_what_the_system_uses() {
        // Also one that has little room for packets to wait.
        for queue in [0.2, 4.0] {
            let mut line = Line::new([10e6, 20e6], [0.001, 0.001], queue);
            assert_eq!(line.send(HOUR), 0);
        }
    }

    /// What it may send, in times `speed`.
    fn may(line: &Line, speed: f64) -> f64 {
        (line.choice.most.unwrap() / speed * 100.0).round() / 100.0
    }

    #[test]
    fn bbr_starts_no_faster_than_it_has_to() {
        let mut line = Line::new([1e6, 100e6], [0.001, 0.001], 0.0);
        while !line.bbr {
            line.send(1);
        }
        assert_eq!(may(&line, 1e6), START);
        let mut before = line.choice.most.unwrap();
        for _ in 0..20 {
            line.send(1);
            let now = line.choice.most.unwrap();
            assert!(now <= before * SEARCH, "from {before} to {now}");
            before = now;
        }
        assert_eq!(may(&line, 100e6), SEARCH, "it found all there is");
    }

    #[test]
    fn bbr_slows_down_while_it_does_harm() {
        let mut line = Line::new([1e6, 10e6], [0.001, 0.001], 0.0);
        assert_eq!(line.choice.most, None);
        line.send(20);
        assert!(line.bbr);
        assert_eq!(may(&line, 10e6), SEARCH);
        line.lost[1] = 0.008;
        line.send(1);
        assert_eq!(may(&line, 10e6), LESS);
        line.lost[1] = 0.001;
        line.send(HOLD.as_secs() as u32 - 1);
        assert_eq!(may(&line, 10e6), LESS, "leaves room for a while");
        line.send(1);
        assert_eq!(may(&line, 10e6 * LESS), MORE, "carefully from now on");
        line.queue = 0.2;
        let before = line.choice.most;
        line.send(1);
        assert!(line.choice.most >= before, "once says nothing");
        line.send(1);
        assert!(line.choice.most < before);
    }

    #[test]
    fn bbr_goes_at_once_when_the_line_is_full() {
        // Others give way later, and then it would look good.
        let mut line = Line::new([1e6, 10e6], [0.001, 0.02], 0.0);
        while !line.bbr {
            line.send(1);
        }
        line.send(1);
        line.lost[1] = 0.001;
        assert!(line.send(10) <= 2);
        assert_eq!(line.send(14 * 60), 0, "and stays away for a good while");
    }

    #[test]
    fn bbr_has_to_start_well_twice() {
        let mut line = Line::new([1e6, 10e6], [0.001, 0.001], 0.0);
        while !line.bbr {
            line.send(1);
        }
        while line.bbr {
            line.send(1);
        }
        // The others that made room while it began are back.
        line.lost[1] = 0.02;
        assert!(line.send(60) <= 5);
        assert_eq!(line.send(13 * 60), 0);
    }

    #[test]
    fn bbr_goes_when_it_is_no_faster_or_loses_more() {
        for (faster, lost) in [(1.2, 0.001), (3.0, 0.03), (3.0, 0.015)] {
            let mut line = Line::new([1e6, 1e6 * faster], [0.001, lost], 0.0);
            // A few seconds each time, and then it rests.
            assert!((1..=4 * 10).contains(&line.send(HOUR)));
            assert!(line.changes <= 2 * 4, "{} changes", line.changes);
        }
    }

    #[test]
    fn a_fast_start_is_not_what_bbr_has_to_beat() {
        // Until the first loss, the system's choice is as fast as the line.
        let mut line = Line::new([10e6, 10e6], [0.0, 0.001], 0.0);
        assert_eq!(line.send(5), 0);
        line.speeds[0] = 1e6;
        line.lost[0] = 0.001;
        line.send(20);
        assert!(line.bbr);
    }

    #[test]
    fn bbr_shrinks_its_window_before_it_goes() {
        let mut line = Line::new([1e6, 1.2e6], [0.001, 0.001], 0.0);
        while !line.bbr {
            line.send(1);
        }
        let mut last = None;
        while line.bbr {
            last = line.choice.most;
            line.send(1);
        }
        assert_eq!(last, Some(1.2e6 * LEAVE));
        assert_eq!(line.choice.most, None);
    }

    #[test]
    fn bbr_goes_soon_when_somebody_else_needs_the_line() {
        let mut line = Line::new([1e6, 10e6], [0.001, 0.001], 0.0);
        line.send(60);
        assert!(line.bbr);
        // Now two push into a line with little room, and both lose more.
        line.speeds = [5e6, 9e6];
        line.lost = [0.001, 0.018];
        assert!(line.send(40) <= 25);
        assert_eq!(line.send(14 * 60), 0, "and stays away for a good while");
    }

    #[test]
    fn bbr_goes_when_the_line_gets_better() {
        let mut line = Line::new([1e6, 10e6], [0.001, 0.001], 0.0);
        line.send(60);
        assert!(line.bbr);
        line.speeds[0] = 10e6;
        line.lost = [0.0, 0.0];
        assert!(line.send(40) <= 25, "soon when it loses nothing any more");
        assert_eq!(line.send(HOUR), 0);

        let mut line = Line::new([1e6, 10e6], [0.001, 0.001], 0.0);
        line.send(60);
        assert!(line.bbr);
        // What it still loses may be because of BBR, so that says nothing.
        line.speeds[0] = 10e6;
        line.lost = [0.0, 0.001];
        assert!(line.send(600) <= 300, "after five minutes at most");
        assert_eq!(line.send(HOUR), 0);
    }

    #[test]
    fn bbr_starts_gently_after_a_check_too() {
        let mut line = Line::new([1e6, 10e6], [0.001, 0.001], 0.0);
        while line.choice.most != Some(10e6 * SEARCH) {
            line.send(1);
        }
        while line.bbr {
            line.send(1);
        }
        assert_eq!(line.choice.most, None);
        while !line.bbr {
            line.send(1);
        }
        assert_eq!(may(&line, 1e6), START);
    }

    #[test]
    fn a_line_that_keeps_changing_does_not_make_it_flap() {
        let mut line = Line::new([1e6, 10e6], [0.001, 0.001], 0.0);
        for _ in 0..HOUR / 10 {
            line.lost = [0.01, 0.01];
            line.send(5);
            line.lost = [0.0, 0.0];
            line.send(5);
        }
        // Once a minute, and back.
        assert!(line.changes <= 2 * 61, "{} changes", line.changes);
    }

    #[test]
    fn a_link_with_little_to_send_is_left_alone() {
        let mut line = Line::new([1e4, 1e4], [0.01, 0.01], 0.0);
        line.now.waiting = false;
        assert_eq!(line.send(HOUR), 0);
        // When there is too little to tell whether it helps, it goes, too.
        line.speeds = [1e6, 1e6];
        line.now.waiting = true;
        line.send(11);
        assert!(line.bbr);
        line.now.waiting = false;
        line.send(120);
        assert!(!line.bbr);
    }

    #[test]
    fn only_who_asks_gets_it() {
        for off in [None, Some(""), Some(" "), Some("0"), Some("off")] {
            assert!(!wanted(off), "{off:?}");
        }
        assert!(wanted(Some("1")));
    }

    #[tokio::test]
    async fn reads_what_the_system_says() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let mut near = tokio::net::TcpStream::connect(to).await.unwrap();
        let (mut far, _) = listener.accept().await.unwrap();
        near.write_all(&[1; 5000]).await.unwrap();
        far.read_exact(&mut [0; 5000]).await.unwrap();
        far.write_all(b"!").await.unwrap();
        near.read_exact(&mut [0]).await.unwrap();
        let reading = read(&near, Instant::now()).unwrap();
        // The first byte counted is the one that opened the connection.
        assert!((5000..=5001).contains(&reading.arrived), "{reading:?}");
        assert!((5000..=5001).contains(&reading.sent), "{reading:?}");
        assert_eq!(reading.resent, 0);
        assert!(!reading.waiting);
        assert!(reading.shortest > Duration::ZERO);
        assert!(reading.shortest <= Duration::from_secs(1));
        assert!(reading.round_trip <= Duration::from_secs(1));
    }
}
