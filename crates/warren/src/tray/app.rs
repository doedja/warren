//! warren as an app of this user's desktop: something to open it by, starting
//! at login, and only one running at a time.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};

use crate::settings::Paths;

/// 256 by 256 pixels.
const ICON: &[u8] = include_bytes!("icon.png");

pub struct App {
    home: PathBuf,
    /// Do the environment's directories belong to this home?
    ours: bool,
}

impl App {
    /// The app of the user running this.
    pub fn here() -> App {
        // Some terminals on Windows set HOME, to something else even.
        let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        let home = std::env::var(home).unwrap_or_else(|_| ".".into()).into();
        App { home, ours: true }
    }

    #[cfg(test)]
    fn of(home: impl Into<PathBuf>) -> App {
        let (home, ours) = (home.into(), false);
        App { home, ours }
    }

    /// Is this root with the home of the person behind sudo? What it made there
    /// would be root's, and in that person's way.
    pub fn is_someone_elses(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let owner = fs::metadata(&self.home).map(|home| home.uid());
            crate::service::is_admin() && owner.is_ok_and(|owner| owner != 0)
        }
        #[cfg(not(unix))]
        false
    }

    /// A directory that the environment may have moved.
    fn dir(&self, variable: &str, usual: &str) -> PathBuf {
        let moved = std::env::var_os(variable).map(PathBuf::from);
        let moved = moved.filter(|dir| self.ours && dir.is_absolute());
        moved.unwrap_or_else(|| self.home.join(usual))
    }

    /// Where it keeps what is only its own.
    pub fn own_dir(&self) -> PathBuf {
        self.home.join(".warren")
    }

    /// What people open: in the launcher, Applications, or the Start menu.
    fn entry(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.home.join("Applications/warren.app")
        } else if cfg!(windows) {
            self.start_menu().join("warren.lnk")
        } else {
            let data = self.dir("XDG_DATA_HOME", ".local/share");
            data.join("applications/warren.desktop")
        }
    }

    /// What starts it at login.
    fn login_entry(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.home.join("Library/LaunchAgents/com.warren.menu.plist")
        } else if cfg!(windows) {
            self.start_menu().join(r"Startup\warren.lnk")
        } else {
            let config = self.dir("XDG_CONFIG_HOME", ".config");
            config.join("autostart/warren.desktop")
        }
    }

    fn start_menu(&self) -> PathBuf {
        self.dir("APPDATA", r"AppData\Roaming")
            .join(r"Microsoft\Windows\Start Menu\Programs")
    }

    fn icon(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.entry().join("Contents/Resources/warren.icns")
        } else if cfg!(windows) {
            self.own_dir().join("warren.ico")
        } else {
            let data = self.dir("XDG_DATA_HOME", ".local/share");
            data.join("icons/hicolor/256x256/apps/warren.png")
        }
    }

    fn lock(&self) -> PathBuf {
        self.own_dir().join("tray.lock")
    }

    pub fn installed(&self) -> bool {
        self.entry().exists()
    }

    /// Make the entry people open, which runs `program`.
    pub fn install(&self, program: &Path) -> Result<()> {
        write(&self.icon(), &icon_file())?;
        let entry = self.entry();
        if cfg!(target_os = "macos") {
            let launcher = entry.join("Contents/MacOS/warren");
            write(&launcher, launcher_script(program).as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755))?;
            }
            write(&entry.join("Contents/Info.plist"), INFO_PLIST.as_bytes())
        } else if cfg!(windows) {
            write_shortcut(&entry, program, &self.icon())
        } else {
            write(&entry, desktop_file(program).as_bytes())
        }
    }

    pub fn at_login(&self) -> bool {
        self.login_entry().exists()
    }

    pub fn set_at_login(&self, on: bool) -> Result<()> {
        let login = self.login_entry();
        if !on {
            return fs::remove_file(&login).with_context(|| format!("remove {}", login.display()));
        }
        if cfg!(target_os = "macos") {
            let launcher = self.entry().join("Contents/MacOS/warren");
            return write(&login, login_plist(&launcher).as_bytes());
        }
        let entry = self.entry();
        let entry = fs::read(&entry).with_context(|| format!("read {}", entry.display()))?;
        write(&login, &entry)
    }

    /// Take everything away again, for good.
    pub fn remove(&self) {
        if cfg!(target_os = "macos") {
            let _ = fs::remove_dir_all(self.entry());
        }
        for file in [
            self.login_entry(),
            self.entry(),
            self.icon(),
            self.lock(),
            self.own_dir().join("warren-tray.exe"),
            self.own_dir().join("warren-tray.old"),
        ] {
            let _ = fs::remove_file(file);
        }
        // Only when it is empty; harmless otherwise.
        let _ = fs::remove_dir(self.own_dir());
    }

    /// Be the one that runs, for as long as the file is held. None if another is.
    pub fn only_one(&self) -> Result<Option<File>> {
        let paths = Paths {
            dir: self.own_dir(),
            ..Paths::user()
        };
        paths.create()?;
        let path = self.lock();
        let mut options = File::options();
        let options = options.create(true).truncate(false).read(true).write(true);
        let mut file = options
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        if file.try_lock().is_err() {
            return Ok(None);
        }
        file.set_len(0)?;
        write!(file, "{}", std::process::id())?;
        Ok(Some(file))
    }

    pub fn running(&self) -> bool {
        // From an elevated terminal it may be another user's, whose lock this
        // isn't.
        #[cfg(windows)]
        if super::system::shown() {
            return true;
        }
        File::open(self.lock()).is_ok_and(|file| file.try_lock().is_err())
    }

    /// Start it, if it isn't running.
    pub fn start(&self, program: &Path) -> Result<()> {
        if self.running() {
            return Ok(());
        }
        // From an elevated terminal, Explorer starts it as an ordinary program.
        let mut command = if cfg!(windows) && crate::service::is_admin() {
            let mut explorer = Command::new("explorer.exe");
            explorer.arg(program);
            explorer
        } else {
            let mut command = Command::new(program);
            command.args(RUN);
            command
        };
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Outlive the terminal.
            // SAFETY: setsid may be called between fork and exec.
            unsafe {
                command.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
        }
        command
            .spawn()
            .with_context(|| format!("start {}", program.display()))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.running() {
            anyhow::ensure!(Instant::now() < deadline, "the icon didn't start");
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    /// Stop the one that runs, and wait until it has. To be followed by `remove`.
    pub fn stop(&self) {
        #[cfg(windows)]
        super::system::retire();
        #[cfg(unix)]
        if self.running() {
            let pid = fs::read_to_string(self.lock()).ok();
            let pid = pid.and_then(|pid| pid.trim().parse::<i32>().ok());
            // The numbers up to 1 mean more than one process, or init.
            if let Some(pid) = pid.filter(|pid| *pid > 1) {
                // SAFETY: only sends a signal, to the process holding the lock.
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if cfg!(windows) && self.running() {
            crate::service::run_cmd_quiet("taskkill", &["/F", "/IM", "warren-tray.exe"]);
        }
    }
}

/// How the app itself is run.
const RUN: [&str; 2] = ["tray", "--run"];

/// The program behind the running app, which an update replaces and an
/// uninstall deletes.
pub struct Program {
    pub path: PathBuf,
    made: Option<SystemTime>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Fate {
    Same,
    Replaced,
    Deleted,
}

impl Program {
    pub fn own() -> Result<Program> {
        let path = std::env::current_exe()?;
        let made = modified(&path);
        Ok(Program { path, made })
    }

    pub fn fate(&self) -> Fate {
        match modified(&self.path) {
            None => Fate::Deleted,
            made if made == self.made => Fate::Same,
            _ => Fate::Replaced,
        }
    }

    /// Become the new version. Only returns if that fails, or on Windows, where
    /// this one has to end.
    pub fn restart(&self) -> std::io::Result<()> {
        let mut command = Command::new(&self.path);
        command.args(RUN);
        #[cfg(unix)]
        return Err(std::os::unix::process::CommandExt::exec(&mut command));
        #[cfg(not(unix))]
        command.spawn().map(|_| ())
    }
}

fn modified(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok()?.modified().ok()
}

/// Is someone looking at this computer's screen, rather than reaching it by ssh?
pub fn on_a_desktop() -> bool {
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    if set("SSH_CONNECTION") {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: getuid has no preconditions and cannot fail.
        let me = unsafe { libc::getuid() };
        fs::metadata("/dev/console").is_ok_and(|screen| screen.uid() == me)
    }
    #[cfg(not(target_os = "macos"))]
    {
        // Under sudo, the desktop is someone else's.
        cfg!(windows)
            || (set("WAYLAND_DISPLAY") || set("DISPLAY"))
                && set("XDG_CURRENT_DESKTOP")
                && !set("SUDO_UID")
    }
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("a file is in a directory")?;
    fs::create_dir_all(dir)
        .and_then(|()| fs::write(path, bytes))
        .with_context(|| format!("write {}", path.display()))
}

/// The icon in the format the system wants, which on macOS and Windows is a
/// short header before the same picture.
fn icon_file() -> Vec<u8> {
    let size = ICON.len() as u32;
    let mut out = Vec::with_capacity(ICON.len() + 22);
    if cfg!(target_os = "macos") {
        out.extend_from_slice(b"icns");
        out.extend_from_slice(&(size + 16).to_be_bytes());
        out.extend_from_slice(b"ic08");
        out.extend_from_slice(&(size + 8).to_be_bytes());
    } else if cfg!(windows) {
        // One picture; a side of 0 means 256; 1 plane of 32 bits; from byte 22 on.
        out.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 32, 0]);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&22u32.to_le_bytes());
    }
    out.extend_from_slice(ICON);
    out
}

fn desktop_file(program: &Path) -> String {
    let program = program.to_string_lossy();
    // Quoted as the specification for these files wants it, twice over.
    let mut quoted = String::new();
    for c in program.chars() {
        match c {
            '"' | '`' | '$' => quoted.extend(['\\', '\\', c]),
            '\\' => quoted.push_str(r"\\\\"),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=warren\n\
         Comment=Your devices on one network\n\
         Exec=\"{quoted}\" {}\n\
         TryExec={}\n\
         Icon=warren\n\
         Terminal=false\n\
         Categories=Network;\n",
        RUN.join(" "),
        program.replace('\\', r"\\"),
    )
}

fn launcher_script(program: &Path) -> String {
    let program = program.to_string_lossy().replace('\'', r"'\''");
    format!("#!/bin/sh\nexec '{program}' {}\n", RUN.join(" "))
}

/// Without the architectures, macOS takes a script for an Intel program and
/// offers to install Rosetta.
const INFO_PLIST: &str = concat!(
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.warren.menu</string>
<key>CFBundleName</key><string>warren</string>
<key>CFBundleExecutable</key><string>warren</string>
<key>CFBundleIconFile</key><string>warren</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>"#,
    env!("CARGO_PKG_VERSION"),
    r#"</string>
<key>LSArchitecturePriority</key><array><string>arm64</string><string>x86_64</string></array>
<key>LSUIElement</key><true/>
</dict></plist>
"#
);

fn login_plist(launcher: &Path) -> String {
    let launcher = crate::service::xml_escape(&launcher.to_string_lossy());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n\
         <key>Label</key><string>com.warren.menu</string>\n\
         <key>ProgramArguments</key><array><string>{launcher}</string></array>\n\
         <key>RunAtLoad</key><true/>\n\
         <key>ProcessType</key><string>Interactive</string>\n\
         </dict></plist>\n"
    )
}

/// Windows has no plain way to write a shortcut, but its scripting host does.
fn write_shortcut(at: &Path, program: &Path, icon: &Path) -> Result<()> {
    if let Some(dir) = at.parent() {
        fs::create_dir_all(dir).with_context(|| format!("make {}", dir.display()))?;
    }
    let quote = |path: &Path| crate::service::ps_single_quote(&path.to_string_lossy());
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         $s=(New-Object -ComObject WScript.Shell).CreateShortcut({}); \
         $s.TargetPath={}; $s.IconLocation={}; $s.Description='Your devices on one network'; \
         $s.Save()",
        quote(at),
        quote(program),
        quote(icon),
    );
    let made = crate::service::run_cmd_quiet(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    );
    anyhow::ensure!(made, "couldn't write {}", at.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_with_odd_characters_stay_one_path() {
        let odd = Path::new("/home/o'neil $x/50% \"off\"/warren");
        let script = launcher_script(odd);
        assert!(script.contains(r#"exec '/home/o'\''neil $x/50% "off"/warren' tray --run"#));
        let entry = desktop_file(odd);
        assert!(
            entry.contains(r#"Exec="/home/o'neil \\$x/50%% \\"off\\"/warren" tray --run"#),
            "{entry}"
        );
    }

    #[test]
    fn only_one_runs_and_everything_can_be_removed() {
        let home = std::env::temp_dir().join(format!("warren-app-{}", std::process::id()));
        fs::create_dir_all(home.join(".warren")).unwrap();
        let app = App::of(&home);
        assert!(!app.running() && !app.installed() && !app.at_login());
        let one = app.only_one().unwrap();
        assert!(one.is_some() && app.running());
        assert!(app.only_one().unwrap().is_none());
        drop(one);
        assert!(!app.running());

        app.install(&std::env::current_exe().unwrap()).unwrap();
        app.set_at_login(true).unwrap();
        assert!(app.installed() && app.at_login());
        app.set_at_login(false).unwrap();
        assert!(app.installed() && !app.at_login());
        app.remove();
        assert!(!app.installed() && !home.join(".warren").exists());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn notices_an_update_and_an_uninstall() {
        let path = std::env::temp_dir().join(format!("warren-program-{}", std::process::id()));
        fs::write(&path, "old").unwrap();
        let made = modified(&path);
        let program = Program {
            path: path.clone(),
            made,
        };
        assert_eq!(program.fate(), Fate::Same);
        let later = SystemTime::now() + Duration::from_secs(5);
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(later).unwrap();
        assert_eq!(program.fate(), Fate::Replaced);
        drop(file);
        fs::remove_file(&path).unwrap();
        assert_eq!(program.fate(), Fate::Deleted);
    }
}
