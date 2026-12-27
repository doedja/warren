//! How many files this program may have open. Every connection is one, and most
//! systems give a program few to start with: 1,024 under systemd, 256 on macOS.

use std::process::Command;

/// More than this isn't asked for, and never more than the second number where
/// the system wants no more (macOS may).
#[cfg(unix)]
const MOST: [libc::rlim_t; 2] = [16_384, 10_240];

/// One for every 512 KB of memory, so 2,048 with 1 GB: it's better to turn some
/// away than to be stopped for the memory they take. An open connection needs
/// about 25 KB, but ten times that if the client doesn't read what it asked for.
#[cfg(unix)]
fn that_fit_in(memory: u64) -> libc::rlim_t {
    (memory / (512 << 10)) as libc::rlim_t
}

/// The computer's memory, or what a container may use of it.
#[cfg(unix)]
fn memory() -> Option<u64> {
    // SAFETY: sysconf only looks a number up.
    let [pages, size] = [libc::_SC_PHYS_PAGES, libc::_SC_PAGESIZE]
        .map(|name| u64::try_from(unsafe { libc::sysconf(name) }).ok());
    let container = [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ]
    .iter()
    .filter_map(|file| std::fs::read_to_string(file).ok()?.trim().parse().ok());
    pages
        .zip(size)
        .map(|(pages, size)| pages.saturating_mul(size))
        .into_iter()
        .chain(container)
        .min()
}

/// How many a hub keeps free of clients, for its devices, dashboard and database.
/// An eighth, if it can't have many.
#[cfg(unix)]
const KEPT: libc::rlim_t = 128;

/// What this program was started with.
#[cfg(unix)]
static BEFORE: std::sync::OnceLock<libc::rlimit> = std::sync::OnceLock::new();

#[cfg(unix)]
fn limit() -> Option<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit only writes to the struct it is given.
    (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0).then_some(limit)
}

/// Let this program open many files, as far as the system allows it and the memory
/// is enough. What it can't have it does without. It never gets less than it had.
#[cfg(unix)]
pub fn allow_many() {
    let Some(before) = limit() else { return };
    let before = BEFORE.get_or_init(|| before);
    let fit = memory().map_or(0, that_fit_in);
    for most in MOST {
        let mut more = *before;
        more.rlim_cur = fit.min(most).min(before.rlim_max).max(before.rlim_cur);
        // SAFETY: setrlimit only reads the struct it is given.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &more) } == 0 {
            return;
        }
    }
}

/// Windows has no such limit.
#[cfg(not(unix))]
pub fn allow_many() {}

/// Are only the files left that are kept free of clients? The system numbers a new
/// file with the lowest number that is free, so the one of `newest` tells.
#[cfg(unix)]
pub fn few_left(newest: &impl std::os::fd::AsRawFd) -> bool {
    let number = newest.as_raw_fd() as libc::rlim_t;
    limit().is_some_and(|limit| number >= limit.rlim_cur - KEPT.min(limit.rlim_cur / 8))
}

#[cfg(not(unix))]
pub fn few_left<T>(_newest: &T) -> bool {
    false
}

/// Did this fail because this program, or the whole computer, has no file left?
pub fn none_left(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    let numbers = [libc::EMFILE, libc::ENFILE];
    #[cfg(not(unix))]
    let numbers = [10024]; // WSAEMFILE
    error.raw_os_error().is_some_and(|n| numbers.contains(&n))
}

/// Another program, to be started with the limit that this one was started with:
/// some can't handle more than 1,024 files, or go through all they might have.
pub fn command(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut command = Command::new(program);
    #[cfg(unix)]
    if let Some(before) = BEFORE.get().copied() {
        use std::os::unix::process::CommandExt;
        // SAFETY: between fork and exec this makes one system call and nothing else.
        unsafe {
            command.pre_exec(move || {
                libc::setrlimit(libc::RLIMIT_NOFILE, &before);
                Ok(())
            });
        }
    }
    command
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn this_program_may_open_many_files_and_others_as_many_as_before() {
        allow_many();
        allow_many();
        let (before, now) = (*BEFORE.get().unwrap(), limit().unwrap());
        let fit = that_fit_in(memory().unwrap());
        assert!(now.rlim_cur >= before.rlim_max.min(fit).min(10_240));
        assert!(now.rlim_cur >= before.rlim_cur);
        assert_eq!(now.rlim_max, before.rlim_max, "it could go back up");
        let theirs = command("sh").args(["-c", "ulimit -n"]).output().unwrap();
        let theirs = String::from_utf8(theirs.stdout).unwrap();
        let before = match before.rlim_cur {
            libc::RLIM_INFINITY => "unlimited".to_string(),
            number => number.to_string(),
        };
        assert_eq!(theirs.trim(), before);
    }

    #[test]
    fn a_small_computer_gets_a_smaller_limit() {
        assert_eq!(that_fit_in(1 << 30), 2048);
        assert_eq!(that_fit_in(8 << 30), MOST[0]);
        assert!(memory().unwrap() > 64 << 20, "it's known");
    }
}
