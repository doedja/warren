//! How many files this program may have open. Every connection is one, and most
//! systems give a program few to start with: 1,024 under systemd, 256 on macOS.

use std::process::Command;

/// Ask for as many as this, or for the second number where the system wants no
/// more (macOS may). It also bounds the memory that connections take: a hub needs
/// about 25 KB for each.
#[cfg(unix)]
const WANTED: [libc::rlim_t; 2] = [16_384, 10_240];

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

/// Let this program open many files, as far as the system allows it. What it can't
/// have it does without.
#[cfg(unix)]
pub fn allow_many() {
    let Some(before) = limit() else { return };
    let before = BEFORE.get_or_init(|| before);
    for wanted in WANTED {
        let mut more = *before;
        more.rlim_cur = wanted.min(before.rlim_max).max(before.rlim_cur);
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
        assert!(now.rlim_cur >= before.rlim_max.min(10_240));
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
}
