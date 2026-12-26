//! Windows opens a console window for every program marked as a command line
//! one, and lets go of the terminal for every other. warren is the first kind;
//! the icon needs the second. The mark is one number in the file, so
//! `warren-tray.exe` is a copy of warren with that number changed.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// `program`, marked as one with windows of its own.
fn windowless(mut program: Vec<u8>) -> Option<Vec<u8>> {
    const CONSOLE: u8 = 3;
    const WINDOWS: u8 = 2;
    let at = program.get(0x3c..0x40)?;
    let header = u32::from_le_bytes(at.try_into().ok()?) as usize;
    if program.get(header..header.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    // Past the signature, the file header, and 68 bytes into the optional one.
    let subsystem = program.get_mut(header + 4 + 20 + 68)?;
    if *subsystem != CONSOLE {
        return None;
    }
    *subsystem = WINDOWS;
    Some(program)
}

/// Make the copy of `program` at `copy`, unless it is there already.
fn make(program: &Path, copy: &Path) -> Result<()> {
    let bytes = std::fs::read(program).with_context(|| format!("read {}", program.display()))?;
    let bytes = windowless(bytes).context("not the kind of program it should be")?;
    // It may have been running still when it was replaced.
    let old = copy.with_extension("old");
    let _ = std::fs::remove_file(&old);
    if std::fs::read(copy).is_ok_and(|now| now == bytes) {
        return Ok(());
    }
    let new = copy.with_extension("new");
    std::fs::write(&new, bytes).with_context(|| format!("write {}", new.display()))?;
    // One that runs can't be replaced, but it can be moved out of the way.
    let _ = std::fs::rename(copy, &old);
    std::fs::rename(&new, copy).with_context(|| format!("write {}", copy.display()))?;
    let _ = std::fs::remove_file(&old);
    Ok(())
}

/// Next to the program the service runs, where the service keeps it current.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn refresh() -> Result<()> {
    let program = std::env::current_exe()?;
    make(&program, &program.with_file_name("warren-tray.exe"))
}

/// The service's copy, else one of this user's own.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn find(own_dir: &Path) -> Result<PathBuf> {
    let shared = crate::service::service_binary().with_file_name("warren-tray.exe");
    if shared.exists() {
        return Ok(shared);
    }
    std::fs::create_dir_all(own_dir)?;
    let own = own_dir.join("warren-tray.exe");
    make(&std::env::current_exe()?, &own)?;
    Ok(own)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_one_number_in_a_windows_program() {
        let mut program = vec![0; 512];
        program[0x3c] = 0x80;
        program[0x80..0x84].copy_from_slice(b"PE\0\0");
        program[0x80 + 92] = 3;
        let changed = windowless(program.clone()).unwrap();
        let differ: Vec<_> = (0..512).filter(|&n| program[n] != changed[n]).collect();
        assert_eq!((differ, changed[0x80 + 92]), (vec![0x80 + 92], 2));
        // Only that kind.
        assert!(windowless(changed).is_none());
        assert!(windowless(b"#!/bin/sh".to_vec()).is_none());
        assert!(windowless(vec![0xff; 512]).is_none());
    }

    #[test]
    #[cfg(windows)]
    fn replaces_a_copy_that_is_running() {
        let dir = std::env::temp_dir().join(format!("warren-windowless-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = Path::new(env!("CARGO_MANIFEST_DIR")).join(r"..\..\target\debug\warren.exe");
        let program = if program.exists() {
            program
        } else {
            std::env::current_exe().unwrap()
        };
        let copy = dir.join("warren-tray.exe");
        make(&program, &copy).unwrap();
        let first = std::fs::read(&copy).unwrap();
        std::fs::write(&copy, "an older one").unwrap();
        make(&program, &copy).unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), first);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
