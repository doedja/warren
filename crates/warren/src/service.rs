//! Boot services: systemd, launchd, and the Windows task scheduler.
//!
//! Two can be installed. `warren` is the device service behind `warren up`; its
//! settings are in a file. `warren-node` is the older one made by
//! `warren node install`, which carries its settings as arguments.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result};

use crate::settings::{Paths, Settings};

const NODE: &str = "warren-node";
const NODE_LAUNCHD: &str = "com.warren.node";
const DEVICE: &str = "warren";
const DEVICE_LAUNCHD: &str = "com.warren.device";
pub const MAC_LOG: &str = "/var/log/warren.log";

/// Is this process root, or an elevated administrator?
pub fn is_admin() -> bool {
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions and cannot fail.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(windows)]
    // SAFETY: takes nothing, returns a BOOL.
    return unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0;
    #[cfg(not(any(unix, windows)))]
    false
}

/// Can this computer run warren as a boot service?
pub fn supported() -> bool {
    // How systemd says to check that it is what runs this machine.
    cfg!(any(windows, target_os = "macos"))
        || (cfg!(target_os = "linux") && Path::new("/run/systemd/system").exists())
}

/// The user running this command, in the form the control socket's permissions
/// want: the user behind sudo rather than root.
pub fn operator() -> Option<String> {
    #[cfg(unix)]
    {
        // SAFETY: as in is_admin.
        let uid = match unsafe { libc::getuid() } {
            0 => std::env::var("SUDO_UID").ok()?.parse().ok()?,
            uid => uid,
        };
        (uid != 0).then(|| uid.to_string())
    }
    #[cfg(not(unix))]
    {
        let user = std::env::var("USERNAME").ok()?;
        match std::env::var("USERDOMAIN") {
            Ok(domain) => Some(format!(r"{domain}\{user}")),
            Err(_) => Some(user),
        }
    }
}

/// Install and start the device service, which `operator` may then control.
/// Needs [`is_admin`].
pub fn install_device(operator: Option<String>) -> Result<()> {
    // Before it starts: it wouldn't take orders from a user it doesn't know.
    let paths = Paths::system();
    paths.create()?;
    protect(&paths.dir)?;
    let mut settings = Settings::load(&paths.settings())?;
    if operator.is_some() {
        settings.operator = operator;
    }
    // The hub and its users know this device by the older service's name.
    if let Some(name) = node_service_name().filter(|_| settings.hub.is_none()) {
        settings.name = name;
        settings.auto_name = false;
    }
    settings.save(&paths.settings())?;
    let exe = settle_binary()?;
    let exe = exe.to_string_lossy().into_owned();
    // The older service would compete for the same key and name.
    remove_node_service();
    let argv = [exe, "daemon".to_string()];
    if cfg!(target_os = "linux") {
        install_systemd(DEVICE, "warren device", &argv)
    } else if cfg!(target_os = "macos") {
        let plist = format!("/Library/LaunchDaemons/{DEVICE_LAUNCHD}.plist");
        std::fs::write(&plist, launchd_plist(DEVICE_LAUNCHD, &argv, Some(MAC_LOG)))
            .with_context(|| format!("write {plist}"))?;
        load_launchd("system", DEVICE_LAUNCHD, &plist)
    } else {
        install_windows(DEVICE, &argv)
    }
}

/// Install and start the older node service.
pub fn install_node(argv: &[String]) -> Result<()> {
    if cfg!(target_os = "linux") {
        install_systemd(NODE, "warren proxy node", argv)?;
        println!("installed and started systemd service: {NODE}");
    } else if cfg!(target_os = "macos") {
        install_node_launchd(argv)?;
    } else if cfg!(windows) {
        install_windows(NODE, argv)?;
        println!(
            "installed Windows scheduled task '{NODE}' (runs at startup, restarts on failure)"
        );
    } else {
        println!(
            "Automatic install is not supported on this platform. Run manually:\n  {}",
            argv.join(" ")
        );
    }
    Ok(())
}

/// The binary the device service runs. (install.sh and install.ps1 know these
/// places too.)
fn service_binary() -> PathBuf {
    if cfg!(windows) {
        let programs = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        PathBuf::from(programs).join("warren").join("warren.exe")
    } else if cfg!(target_os = "macos") && !only_root_writes(Path::new("/usr/local/bin")) {
        // Homebrew gives /usr/local/bin to the user on Intel Macs.
        "/Library/PrivilegedHelperTools/warren".into()
    } else {
        "/usr/local/bin/warren".into()
    }
}

/// Would a directory be root's alone to change? One that doesn't exist yet will be.
fn only_root_writes(dir: &Path) -> bool {
    #[cfg(unix)]
    if let Ok(dir) = std::fs::metadata(dir) {
        use std::os::unix::fs::MetadataExt;
        return dir.uid() == 0 && dir.mode() & 0o022 == 0;
    }
    let _ = dir;
    true
}

/// A service run by root must not run a file someone else can replace, so put
/// the binary where only root can write unless it is there already.
fn settle_binary() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let home = service_binary();
    if exe == home.canonicalize().unwrap_or_else(|_| home.clone()) {
        return Ok(home);
    }
    let dir = home.parent().expect("an absolute path has a parent");
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    // Renamed into place: a running copy can't be written to.
    let new = home.with_extension("new");
    std::fs::copy(&exe, &new).with_context(|| format!("write {}", new.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::os::unix::fs::chown(&new, Some(0), Some(0))?;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))?;
    }
    if cfg!(windows) {
        run_cmd_quiet("schtasks", &["/End", "/TN", DEVICE]);
        // The network driver library travels with the binary.
        if let Some(driver) = exe.parent().map(|dir| dir.join("wintun.dll")) {
            if driver.exists() {
                std::fs::copy(&driver, dir.join("wintun.dll")).context("install wintun.dll")?;
            }
        }
    }
    std::fs::rename(&new, &home).with_context(|| format!("replace {}", home.display()))?;
    Ok(home)
}

/// Close a directory to everyone but administrators. On Unix its mode already
/// does that.
#[cfg(unix)]
pub fn protect(_: &Path) -> Result<()> {
    Ok(())
}

/// Close a directory to everyone but administrators. Anyone may create one in
/// C:\ProgramData, and would keep a say in it and what is inside, so one that
/// isn't an administrator's is replaced.
#[cfg(not(unix))]
pub fn protect(dir: &Path) -> Result<()> {
    if !owned_by_admins(dir).with_context(|| format!("see who owns {}", dir.display()))? {
        tracing::warn!(dir = %dir.display(), "someone else made this directory; starting afresh");
        std::fs::remove_dir_all(dir).with_context(|| format!("replace {}", dir.display()))?;
        std::fs::create_dir_all(dir)?;
        let path = dir.to_string_lossy();
        run_cmd_quiet("icacls", &[&*path, "/setowner", "*S-1-5-32-544"]);
    }
    let dir = dir.to_string_lossy();
    // By id, since the names are translated: SYSTEM and Administrators.
    let (system, admins) = ("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F");
    let grant = ["/inheritance:r", "/grant:r", system, "/grant:r", admins];
    if !run_cmd_quiet("icacls", &[&[&*dir][..], &grant].concat()) {
        anyhow::bail!("could not close {dir} to other users");
    }
    Ok(())
}

#[cfg(windows)]
fn owned_by_admins(path: &Path) -> std::io::Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION,
    };
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: a terminated wide string and two places to write pointers to. The
    // owner points into the descriptor, which is freed after its last use.
    unsafe {
        let error = GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        );
        if error != 0 {
            return Err(std::io::Error::from_raw_os_error(error as i32));
        }
        let ours = [WinBuiltinAdministratorsSid, WinLocalSystemSid]
            .iter()
            .any(|kind| IsWellKnownSid(owner, *kind) != 0);
        LocalFree(descriptor);
        Ok(ours)
    }
}

#[cfg(not(any(unix, windows)))]
fn owned_by_admins(_: &Path) -> std::io::Result<bool> {
    Ok(true)
}

/// Let one more user read a file in a protected directory (Windows).
#[cfg(not(unix))]
pub fn allow_read(path: &Path, user: &str) {
    let path = path.to_string_lossy();
    run_cmd_quiet("icacls", &[&*path, "/grant", &format!("{user}:R")]);
}

/// Take over the key of a `warren node install` service, so the hub recognizes
/// this device and it needs no new approval.
pub fn adopt_old_key(paths: &Paths) {
    if !paths.system {
        return;
    }
    for old in old_keys() {
        if let Ok(key) = std::fs::read(&old) {
            if crate::settings::write_private(&paths.key(), &key).is_ok() {
                tracing::info!(from = %old.display(), "took over this device's existing key");
                return;
            }
        }
    }
}

/// Where the older node service kept its key, besides [`Paths::system`].
fn old_keys() -> Vec<PathBuf> {
    if cfg!(target_os = "linux") {
        // systemd gives services no $HOME, and the fallback was relative to "/".
        vec!["/warren-node.key".into()]
    } else if cfg!(target_os = "macos") {
        login_user()
            .map(|user| Path::new(&user.home).join(".warren/node.key"))
            .into_iter()
            .collect()
    } else if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        vec![Path::new(&root).join(r"System32\config\systemprofile\.warren\node.key")]
    } else {
        Vec::new()
    }
}

/// Remove both services, their state, and the binary.
pub fn uninstall() -> Result<()> {
    let root_owned = if cfg!(target_os = "linux") {
        [DEVICE, NODE].map(systemd_unit).to_vec()
    } else if cfg!(target_os = "macos") {
        vec![format!("/Library/LaunchDaemons/{DEVICE_LAUNCHD}.plist")]
    } else {
        vec![service_binary().to_string_lossy().into_owned()]
    };
    if !is_admin() && root_owned.iter().any(|file| Path::new(file).exists()) {
        anyhow::bail!(
            "warren runs as a service here, so removing it takes {}",
            if cfg!(windows) {
                "an administrator terminal"
            } else {
                "sudo: `sudo warren uninstall`"
            }
        );
    }
    let mut binaries: Vec<PathBuf> = std::env::current_exe().into_iter().collect();
    if remove_device_service() && !binaries.contains(&service_binary()) {
        binaries.push(service_binary());
    }
    remove_node_service();
    // If it had to be stopped the hard way, it didn't do this itself.
    crate::net::clean_up();
    for paths in [Paths::system(), Paths::user()] {
        remove_state(&paths);
    }
    for key in old_keys() {
        if std::fs::remove_file(&key).is_ok() {
            println!("removed {}", key.display());
        }
    }
    if Path::new(&systemd_unit("warren-hub")).exists() {
        println!("kept the warren program, since the hub on this computer runs it");
        return Ok(());
    }
    for binary in binaries {
        // On Unix a program can delete its own file; Windows doesn't let it.
        if std::fs::remove_file(&binary).is_ok() {
            println!("removed {}", binary.display());
        } else if binary.exists() {
            println!("to finish, delete {}", binary.display());
        }
    }
    Ok(())
}

fn remove_state(paths: &Paths) {
    for file in [paths.key(), paths.settings(), paths.socket.clone()] {
        if std::fs::remove_file(&file).is_ok() {
            println!("removed {}", file.display());
        }
    }
    // Only when it is empty; harmless otherwise.
    let _ = std::fs::remove_dir(&paths.dir);
}

fn remove_device_service() -> bool {
    let removed = if cfg!(target_os = "linux") {
        remove_systemd(DEVICE)
    } else if cfg!(target_os = "macos") {
        let plist = format!("/Library/LaunchDaemons/{DEVICE_LAUNCHD}.plist");
        run_cmd_quiet(
            "launchctl",
            &["bootout", &format!("system/{DEVICE_LAUNCHD}")],
        );
        let _ = std::fs::remove_file(MAC_LOG);
        std::fs::remove_file(plist).is_ok()
    } else {
        remove_windows(DEVICE)
    };
    if removed {
        println!("removed the warren service");
    }
    removed
}

/// Stop and remove the older node service, if this device has one.
fn remove_node_service() {
    let removed = if cfg!(target_os = "linux") {
        remove_systemd(NODE)
    } else if cfg!(target_os = "macos") {
        match login_user() {
            Some(user) => {
                let plist = format!("{}/Library/LaunchAgents/{NODE_LAUNCHD}.plist", user.home);
                let service = format!("gui/{}/{NODE_LAUNCHD}", user.uid);
                // bootout the modern way; fall back to legacy unload.
                if Path::new(&plist).exists() && !run_cmd_quiet("launchctl", &["bootout", &service])
                {
                    run_cmd_quiet("launchctl", &["unload", "-w", &plist]);
                }
                std::fs::remove_file(plist).is_ok()
            }
            None => false,
        }
    } else {
        remove_windows(NODE)
    };
    if removed {
        println!("removed the older {NODE} service");
    }
}

/// The name the older node service was given, if there is one.
fn node_service_name() -> Option<String> {
    let definition = if cfg!(target_os = "linux") {
        std::fs::read_to_string(systemd_unit(NODE)).ok()?
    } else if cfg!(target_os = "macos") {
        let home = login_user()?.home;
        let plist = format!("{home}/Library/LaunchAgents/{NODE_LAUNCHD}.plist");
        std::fs::read_to_string(plist).ok()?
    } else {
        output("schtasks", &["/Query", "/TN", NODE, "/XML"])?
    };
    name_argument(&definition)
}

/// The value of `--name`, as systemd, launchd and Task Scheduler write it.
fn name_argument(definition: &str) -> Option<String> {
    let (_, rest) = definition.split_once("--name")?;
    let rest = rest.trim_start_matches('"').trim_start_matches("</string>");
    let rest = rest.trim_start();
    let name = if let Some(rest) = rest.strip_prefix('"') {
        rest.split('"').next()?
    } else if let Some(rest) = rest.strip_prefix("<string>") {
        rest.split('<').next()?
    } else {
        rest.split(|c: char| c.is_whitespace() || c == '<').next()?
    };
    // With an escaped character in it, it isn't what the hub knows.
    (!name.is_empty() && !name.contains(['&', '\\'])).then(|| name.to_string())
}

fn systemd_unit(name: &str) -> String {
    format!("/etc/systemd/system/{name}.service")
}

/// Quote one argv element for a systemd ExecStart= line (double quotes,
/// backslash escapes), so a name or token containing a space or quote cannot
/// split into extra arguments or corrupt the unit.
fn systemd_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn install_systemd(name: &str, description: &str, argv: &[String]) -> Result<()> {
    let exec = argv
        .iter()
        .map(|a| systemd_quote(a))
        .collect::<Vec<_>>()
        .join(" ");
    let unit = format!(
        "[Unit]\n\
         Description={description}\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         ExecStart={exec}\n\
         Restart=always\n\
         RestartSec=3\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    let path = systemd_unit(name);
    std::fs::write(&path, unit)
        .with_context(|| format!("write {path} (need root? re-run with sudo)"))?;
    run_cmd("systemctl", &["daemon-reload"])?;
    run_cmd("systemctl", &["--quiet", "enable", name])?;
    // Not `enable --now`, which leaves a running one on the old binary.
    run_cmd("systemctl", &["restart", name])
}

fn remove_systemd(name: &str) -> bool {
    let unit = systemd_unit(name);
    if !Path::new(&unit).exists() {
        return false;
    }
    run_cmd_quiet("systemctl", &["disable", "--now", name]);
    let removed = std::fs::remove_file(unit).is_ok();
    run_cmd_quiet("systemctl", &["daemon-reload"]);
    removed
}

/// Windows: a Scheduled Task that runs the node at startup as SYSTEM.
///
/// Built with PowerShell's ScheduledTask cmdlets, which generate schema-valid
/// task XML for us. Hand-written XML is too fragile here: the Settings elements
/// must appear in a fixed order, and the restart Interval has a 1-minute minimum
/// (PT15S is rejected as "out of range"). The cmdlets give us the parity the
/// flat `schtasks /TR` form cannot: restart-on-failure (matches systemd
/// `Restart=always` / launchd `KeepAlive`), no execution time limit (the flat
/// form inherits the 72h default and would kill a long-running node), and
/// run-on-batteries. If PowerShell is unavailable or fails, fall back to the
/// flat form so the node still starts at boot (just without auto-restart).
fn install_windows(name: &str, argv: &[String]) -> Result<()> {
    let exe = ps_single_quote(&argv[0]);
    let args = ps_single_quote(&argv[1..].join(" "));
    // RestartInterval is 1 minute (the Task Scheduler minimum); ExecutionTimeLimit
    // of zero means no limit; SYSTEM + Highest, triggered at boot.
    let ps = format!(
        "$ErrorActionPreference='Stop'; \
         $a=New-ScheduledTaskAction -Execute {exe} -Argument {args}; \
         $t=New-ScheduledTaskTrigger -AtStartup; \
         $p=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; \
         $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartInterval (New-TimeSpan -Minutes 1) -RestartCount 999; \
         Register-ScheduledTask -TaskName '{name}' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null"
    );
    let registered = run_cmd_quiet(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &ps],
    );
    if !registered {
        // Fallback: the basic boot task without restart-on-failure, using the
        // flat schtasks form that has always worked. Better a node that starts
        // at boot than no service at all.
        let tr = format!("\"{}\" {}", argv[0], argv[1..].join(" "));
        run_cmd(
            "schtasks",
            &[
                "/Create",
                "/TN",
                name,
                "/TR",
                tr.as_str(),
                "/SC",
                "ONSTART",
                "/RU",
                "SYSTEM",
                "/RL",
                "HIGHEST",
                "/F",
            ],
        )
        .context("schtasks /Create failed (run from an elevated/admin shell?)")?;
    }
    let _ = run_cmd_quiet("schtasks", &["/Run", "/TN", name]);
    Ok(())
}

fn remove_windows(name: &str) -> bool {
    run_cmd_quiet("schtasks", &["/End", "/TN", name]);
    run_cmd_quiet("schtasks", &["/Delete", "/TN", name, "/F"])
}

/// One command line from arguments, for programs that are only handed the line.
pub(crate) fn windows_args(args: &[String]) -> String {
    let quote = |arg: &String| match arg.contains(' ') {
        true => format!("\"{arg}\""),
        false => arg.clone(),
    };
    args.iter().map(quote).collect::<Vec<_>>().join(" ")
}

/// Wrap a value as a PowerShell single-quoted literal (doubling embedded quotes),
/// so an exe path or argument cannot break out of the -Command string.
pub(crate) fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Escape XML text so plist string values containing `&`, `<`, `>`, or quotes
/// (e.g. a binary path or argument) produce a well-formed plist.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn launchd_plist(label: &str, argv: &[String], log: Option<&str>) -> String {
    // By default it gets 20 seconds to stop, as long as connections get to finish.
    let device = log.map_or(String::new(), |log| {
        format!(
            "<key>StandardOutPath</key><string>{log}</string>\n\
             <key>ExitTimeOut</key><integer>30</integer>\n"
        )
    });
    let args_xml: String = argv
        .iter()
        .map(|a| format!("    <string>{}</string>\n", xml_escape(a)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n\
         <key>Label</key><string>{label}</string>\n\
         <key>ProgramArguments</key><array>\n{args_xml}</array>\n\
         <key>RunAtLoad</key><true/>\n\
         <key>KeepAlive</key><true/>\n\
         {device}\
         </dict></plist>\n"
    )
}

fn install_node_launchd(argv: &[String]) -> Result<()> {
    // A launchd LaunchAgent is per-user. It must be loaded into the target
    // user's GUI domain (gui/<uid>), not root's. If the installer runs as root
    // (curl | sudo sh, or `sudo warren node install`), a root `launchctl load`
    // lands the agent in the wrong domain and it silently never starts. Resolve
    // the real login user instead, and chown the plist to them so it stays
    // user-managed (an upgrade/uninstall later runs without sudo).
    let user = login_user().context("no user to install the service for")?;
    let dir = format!("{}/Library/LaunchAgents", user.home);
    std::fs::create_dir_all(&dir).ok();
    let plist = format!("{dir}/{NODE_LAUNCHD}.plist");
    std::fs::write(&plist, launchd_plist(NODE_LAUNCHD, argv, None))
        .with_context(|| format!("write {plist}"))?;
    // If we ran as root, hand both back to the user so they can manage them.
    #[cfg(unix)]
    if is_admin() {
        for path in [&dir, &plist] {
            let _ = std::os::unix::fs::chown(path, Some(user.uid), Some(user.gid));
        }
    }
    let domain = format!("gui/{}", user.uid);
    load_launchd(&domain, NODE_LAUNCHD, &plist)?;
    println!("installed and loaded launchd agent: {plist} (domain {domain})");
    Ok(())
}

/// (Re)load a service into a launchd domain. bootout + bootstrap is the modern
/// path; a KeepAlive service torn down by bootout settles asynchronously, so an
/// immediate bootstrap can fail with EIO (error 5). Retry a few times, then fall
/// back to the legacy `load -w` for pre-bootstrap macOS.
fn load_launchd(domain: &str, label: &str, plist_path: &str) -> Result<()> {
    let service = format!("{domain}/{label}");
    let _ = run_cmd_quiet("launchctl", &["bootout", &service]);
    for _ in 0..4 {
        if run_cmd_quiet("launchctl", &["bootstrap", domain, plist_path]) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(700));
        let _ = run_cmd_quiet("launchctl", &["bootout", &service]);
    }
    // Loud fallback: surfaces the real launchctl error if this also fails.
    run_cmd("launchctl", &["load", "-w", plist_path])
}

/// A macOS user: uid, gid, and home directory.
struct LoginUser {
    uid: u32,
    #[cfg_attr(not(unix), allow(dead_code))]
    gid: u32,
    home: String,
}

/// The person using this Mac, even when running as root: SUDO_USER (sudo), then
/// the owner of the screen (plain root), then the current user. Root's own GUI
/// domain (gui/0) does not work, so agents must target the human's.
fn login_user() -> Option<LoginUser> {
    let sudo = std::env::var("SUDO_USER")
        .ok()
        .map(|user| user.trim().to_string())
        .filter(|user| !user.is_empty());
    let user = match sudo {
        Some(user) => user,
        None if is_admin() => console_user()?,
        None => output("id", &["-un"])?,
    };
    Some(LoginUser {
        uid: output("id", &["-u", &user])?.parse().ok()?,
        gid: output("id", &["-g", &user])?.parse().ok()?,
        home: home_for_user(&user),
    })
}

/// The GUI/console session owner, or None when it is root/loginwindow (no human
/// session to target).
fn console_user() -> Option<String> {
    output("stat", &["-f", "%Su", "/dev/console"])
        .filter(|user| !user.is_empty() && user != "root" && user != "loginwindow")
}

/// Look up a macOS user's home dir (dscl), falling back to the /Users convention.
fn home_for_user(user: &str) -> String {
    output(
        "dscl",
        &[".", "-read", &format!("/Users/{user}"), "NFSHomeDirectory"],
    )
    .and_then(|line| line.split_whitespace().last().map(str::to_string))
    .filter(|path| path.starts_with('/'))
    .unwrap_or_else(|| format!("/Users/{user}"))
}

fn output(cmd: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(cmd).args(args).output().ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    output.status.success().then(|| text.trim().to_string())
}

fn run_cmd(cmd: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(cmd)
        .args(args)
        .status()
        .with_context(|| format!("run {cmd}"))?;
    if !status.success() {
        anyhow::bail!("{cmd} {args:?} exited with {status}");
    }
    Ok(())
}

pub(crate) fn run_cmd_quiet(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_name_in_an_older_service() {
        let argv = ["warren", "--join", "x", "--name", "Living Room", "--tls"].map(String::from);
        let quoted: Vec<_> = argv.iter().map(|arg| systemd_quote(arg)).collect();
        let name = Some("Living Room".to_string());
        assert_eq!(name_argument(&quoted.join(" ")), name);
        assert_eq!(name_argument(&launchd_plist("x", &argv, None)), name);
        let task = "<Arguments>node run --name tv-box --auto-update</Arguments>";
        assert_eq!(name_argument(task).as_deref(), Some("tv-box"));
        let task = "<Arguments>node run --name tv-box</Arguments>";
        assert_eq!(name_argument(task).as_deref(), Some("tv-box"));
        assert_eq!(name_argument("ExecStart=\"warren\" \"daemon\""), None);
    }
}
