//! The commands people type on a device: up, down, status, use, ssh, nc, leave.
//! Each one asks the warren service to do the work, see `ipc`.

use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Args;
use tokio::io::{copy, AsyncWriteExt};

use crate::daemon::{self, Stop};
use crate::ipc::{Client, Interface, Request, Status};
use crate::link::LinkState;
use crate::peers::{describe_exit, label, Peer};
use crate::settings::{Change, Join, Paths};
use crate::{hub, identity, node, service, tray};

/// How long `warren up` keeps an eye on a hub that isn't answering.
const GIVE_UP_AFTER: Duration = Duration::from_secs(12);
/// How often `up` looks whether the link is there, once that takes a while.
const LOOK_EVERY: Duration = Duration::from_millis(300);

#[derive(Args, Debug, Clone)]
pub struct UpArgs {
    /// The hub's address, or a join code. Not needed again after the first time.
    pub hub: Option<String>,
    /// What to call this device (default: its hostname).
    #[arg(long)]
    pub name: Option<String>,
    /// Don't let others use this device's internet connection.
    #[arg(long, overrides_with = "share")]
    pub no_share: bool,
    /// Let others use this device's internet connection (default).
    #[arg(long)]
    pub share: bool,
    /// Don't accept connections to this device or its local network.
    #[arg(long, overrides_with = "no_shields_up")]
    pub shields_up: bool,
    /// Accept connections to this device (default).
    #[arg(long)]
    pub no_shields_up: bool,
    /// Update by itself when the hub does.
    #[arg(long, overrides_with = "no_auto_update")]
    pub auto_update: bool,
    /// Only update when told to (default).
    #[arg(long)]
    pub no_auto_update: bool,
    /// The hub runs with --no-tls. A join code already says so.
    #[arg(long)]
    pub no_tls: bool,
    /// Run here until interrupted instead of as a background service.
    #[arg(long)]
    pub foreground: bool,
    /// Don't put an icon in the menu bar or system tray (default: on a desktop,
    /// when joining a network).
    #[arg(long)]
    pub no_tray: bool,
}

/// Which of a pair of opposite flags was given, if either.
fn choice(on: bool, off: bool) -> Option<bool> {
    (on || off).then_some(on)
}

impl UpArgs {
    fn change(&self) -> Result<Change> {
        let name = match &self.name {
            Some(name) => {
                // The name is also a hostname and a proxy username.
                let clean = label(name);
                if clean.is_empty() {
                    anyhow::bail!("'{name}' has no letters or digits to make a name from");
                }
                if clean != *name {
                    println!("Using the name {clean}.");
                }
                Some(clean)
            }
            None => None,
        };
        Ok(Change {
            join: self
                .hub
                .as_deref()
                .map(|hub| Join::parse(hub, !self.no_tls))
                .transpose()?,
            name,
            share: choice(self.share, self.no_share),
            shields_up: choice(self.shields_up, self.no_shields_up),
            auto_update: choice(self.auto_update, self.no_auto_update),
            operator: service::operator(),
        })
    }
}

pub async fn up(args: UpArgs) -> Result<()> {
    // Complain about a bad address before asking for anyone's password.
    let change = args.change()?;
    if args.foreground {
        return up_here(change).await;
    }
    let client = match Client::connect().await? {
        Some(client) => client,
        None if !service::supported() => {
            println!(
                "This system has no service manager warren knows, so it runs until you stop it."
            );
            return up_here(change).await;
        }
        None => {
            install_service()?;
            service_ready().await?
        }
    };
    let client = with_this_version(client).await?;
    client.call(Request::Up(change)).await?;
    follow().await?;
    if args.hub.is_some() && !args.no_tray {
        tray::offer().await;
    }
    Ok(())
}

/// After installing a newer warren, the service still runs the old one. Set it up
/// again if so.
async fn with_this_version(client: Client) -> Result<Client> {
    let ours = env!("CARGO_PKG_VERSION");
    let theirs = client.status().await.map(|status| status.version);
    let older = theirs.is_ok_and(|theirs| node::version_gt(ours, &theirs));
    if older && Client::at(&Paths::system()).await.is_ok() {
        install_service()?;
    }
    service_ready().await
}

/// Run the service in this process.
async fn up_here(change: Change) -> Result<()> {
    if Client::connect().await?.is_some() {
        anyhow::bail!(
            "warren already runs in the background here; use `warren up` without --foreground"
        );
    }
    let stopped = node::shutdown_signal();
    let service = daemon::run(Paths::own(), stopped, Stop::AtOnce);
    let commands = async {
        service_ready().await?.call(Request::Up(change)).await?;
        if let Err(error) = follow().await {
            println!("{error:#}\nTrying again until you stop it with Ctrl-C.");
        }
        std::future::pending::<Result<()>>().await
    };
    tokio::select! {
        result = service => result,
        result = commands => result,
        // Where shutdown_signal has nothing to listen to.
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

async fn service_ready() -> Result<Client> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        // While it starts, there is a moment when only root may talk to it.
        let client = Client::connect().await;
        if let Ok(Some(client)) = client {
            return Ok(client);
        }
        if Instant::now() > deadline {
            client?;
            anyhow::bail!("the warren service didn't start; see {}", logs());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn logs() -> &'static str {
    if cfg!(target_os = "linux") {
        "`journalctl -u warren`"
    } else if cfg!(target_os = "macos") {
        service::MAC_LOG
    } else {
        "the task 'warren' in Task Scheduler"
    }
}

/// Install the service, getting the rights for it if this process lacks them.
fn install_service() -> Result<()> {
    let operator = service::operator();
    if service::is_admin() {
        return service::install_device(operator);
    }
    // Asking for the rights may make us another user, so say who asks.
    let mut args = vec!["install-service".to_string()];
    if let Some(operator) = operator {
        args.extend(["--operator".into(), operator]);
    }
    let exe = std::env::current_exe()?;
    println!("Setting up the warren service. This needs administrator rights once.");
    let status = if cfg!(windows) {
        let script = format!(
            "$p = Start-Process -FilePath {} -ArgumentList {} -Verb RunAs \
             -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode",
            service::ps_single_quote(&exe.to_string_lossy()),
            // It joins these with spaces, and Windows names may have some.
            service::ps_single_quote(&service::windows_args(&args)),
        );
        Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .status()
    } else {
        Command::new("sudo").arg(&exe).args(&args).status()
    };
    match status {
        Ok(status) if status.success() => Ok(()),
        Ok(_) => {
            anyhow::bail!("the service wasn't set up. To run without it: `warren up --foreground`")
        }
        Err(_) => anyhow::bail!(
            "setting up the service needs root. Run this as root, or without the service: \
             `warren up --foreground`"
        ),
    }
}

/// Watch the link come up, and say what is needed if it doesn't by itself.
async fn follow() -> Result<()> {
    let mut asked = false;
    let mut failing_since = None;
    let mut online_since = None;
    let start = Instant::now();
    loop {
        let status = Client::required().await?.status().await?;
        match &status.link {
            LinkState::Online => {
                // The interface comes up right after the link, or says why it can't.
                let since = *online_since.get_or_insert_with(Instant::now);
                if status.interface != Interface::Off || since.elapsed() > LOOK_EVERY {
                    print!("{}", render(&status));
                    return Ok(());
                }
            }
            LinkState::Waiting { code, url } => {
                failing_since = None;
                if !asked {
                    asked = true;
                    ask_for_approval(code, url.as_deref());
                }
            }
            LinkState::Failed { reason } => {
                let since = *failing_since.get_or_insert_with(Instant::now);
                if since.elapsed() > GIVE_UP_AFTER {
                    anyhow::bail!(
                        "not connected: {reason}\nwarren keeps trying in the background; \
                         `warren status` shows how it goes"
                    );
                }
            }
            LinkState::Connecting => {}
            LinkState::Off => anyhow::bail!("warren was stopped by another command"),
        }
        tokio::time::sleep(next_look(start.elapsed())).await;
    }
}

/// Whoever has waited for so long looks again after this, so that looking adds no
/// more than a quarter to it.
fn next_look(waited: Duration) -> Duration {
    (waited / 4).clamp(Duration::from_millis(10), LOOK_EVERY)
}

fn ask_for_approval(code: &str, url: Option<&str>) {
    println!("\nThis device needs approval. Its code is {code}.\n");
    if let Some(url) = url {
        println!("  Open       {url}");
    }
    println!(
        "  {} `sudo warren approve {code}` on the hub\n\nWaiting...",
        if url.is_some() {
            "or run    "
        } else {
            "Run       "
        }
    );
}

pub async fn down() -> Result<()> {
    Client::required().await?.call(Request::Down).await?;
    println!("warren is down. `warren up` brings it back.");
    Ok(())
}

pub async fn status(json: bool) -> Result<()> {
    let status = Client::required().await?.status().await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        print!("{}", render(&status));
    }
    Ok(())
}

/// Without a command: how things stand if warren runs here, else how to start.
pub async fn overview() -> Result<bool> {
    match Client::connect().await? {
        Some(client) => {
            print!("{}", render(&client.status().await?));
            Ok(true)
        }
        None => Ok(false),
    }
}

pub async fn use_exit(want: Option<String>) -> Result<()> {
    let want = want.filter(|want| !want.eq_ignore_ascii_case("off") && want != "none");
    let stop = want.is_none();
    Client::required().await?.call(Request::Use(want)).await?;
    if stop {
        println!("This computer uses its own internet connection.");
        return Ok(());
    }
    let status = Client::required().await?.status().await?;
    println!("{}", exit_line(&status).unwrap_or_default());
    Ok(())
}

pub async fn leave() -> Result<()> {
    Client::required().await?.call(Request::Leave).await?;
    println!("This device left the network.");
    Ok(())
}

/// Connect stdin and stdout to a port, for ssh's ProxyCommand and the like.
pub async fn nc(host: String, port: u16) -> Result<()> {
    let request = Request::Dial { host, port };
    let (_, stream) = Client::required().await?.call(request).await?;
    let (mut from, mut to) = tokio::io::split(stream);
    let send = async {
        let _ = copy(&mut tokio::io::stdin(), &mut to).await;
        // The other side may still have something to say.
        let _ = to.shutdown().await;
        std::future::pending::<()>().await;
    };
    let mut stdout = tokio::io::stdout();
    tokio::select! {
        result = copy(&mut from, &mut stdout) => { result?; }
        () = send => {}
    }
    stdout.flush().await?;
    // A blocking read of stdin would hold up a normal exit.
    std::process::exit(0);
}

/// Run ssh over the network. Works without the network interface too.
pub fn ssh(target: String, rest: Vec<String>) -> Result<()> {
    let (user, device) = match target.rsplit_once('@') {
        Some((user, device)) => (Some(user), device),
        None => (None, target.as_str()),
    };
    let device = device
        .strip_suffix(".warren")
        .map_or_else(|| label(device), label);
    let exe = std::env::current_exe()?;
    // ssh hands the command to a shell, so mind spaces in the path.
    let proxy = format!("ProxyCommand=\"{}\" nc %h %p", exe.display());
    let mut command = Command::new("ssh");
    command.args(["-o", &proxy]);
    command.arg(match user {
        Some(user) => format!("{user}@{device}.warren"),
        None => format!("{device}.warren"),
    });
    command.args(rest);
    let status = command.status().context("run ssh")?;
    std::process::exit(status.code().unwrap_or(1));
}

/// Approve a waiting device from the hub's own command line.
pub fn approve(code: Option<String>, share_only: bool, db: Option<String>) -> Result<()> {
    let (store, db) = hub::open_db(db)?;
    let fingerprint = hub::stored_fingerprint(&db);
    let waiting: Vec<_> = store
        .list_pending()?
        .into_iter()
        .map(|(key, name, ..)| {
            let code = hub::approve_code_for(&key, fingerprint.as_deref());
            (key, name, code)
        })
        .collect();
    let Some(typed) = code else {
        if waiting.is_empty() {
            println!("No devices are waiting for approval.");
        }
        for (_, name, code) in &waiting {
            println!("{name}: warren approve {code}");
        }
        return Ok(());
    };
    let Some((key, name, _)) = waiting
        .iter()
        .find(|(_, _, code)| identity::same_code(&typed, code))
    else {
        anyhow::bail!("no device with the code {typed} is waiting");
    };
    if !store.approve_node_if_name_free(key, name, !share_only)? {
        anyhow::bail!("another device is already called '{name}'; rename this one with `warren up --name NAME` on it");
    }
    println!(
        "Approved {name}.{}",
        if share_only {
            " It can share its connection, but not use the network."
        } else {
            ""
        }
    );
    Ok(())
}

/// Get the latest release and restart whatever runs here on it.
pub fn update() -> Result<()> {
    let status = if cfg!(windows) {
        let script = format!(
            "& ([scriptblock]::Create((irm {} -UseBasicParsing))) -Upgrade",
            hub::INSTALL_PS1
        );
        Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .status()
    } else {
        Command::new("sh")
            .args(["-c", &node::installer("--upgrade")])
            .status()
    };
    if !status.context("run the installer")?.success() {
        anyhow::bail!("the update didn't finish");
    }
    Ok(())
}

/// The status as people read it.
fn render(status: &Status) -> String {
    let hub = status.hub.as_deref().unwrap_or("no hub");
    let hub = hub.strip_suffix(":7000").unwrap_or(hub);
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    match &status.link {
        LinkState::Online => {}
        LinkState::Off if status.hub.is_none() => {
            line("This device isn't on a network. Join one with `warren up HUB`.".into());
            return out;
        }
        LinkState::Off => {
            line(format!(
                "warren is down (hub: {hub}). `warren up` brings it back."
            ));
            return out;
        }
        LinkState::Connecting => {
            line(format!("Connecting to {hub}..."));
            return out;
        }
        LinkState::Waiting { code, url } => {
            line(format!("Waiting for approval by {hub}. Code: {code}"));
            if let Some(url) = url {
                line(format!("Approve it at {url}"));
            }
            return out;
        }
        LinkState::Failed { reason } => {
            line(format!("Not connected to {hub}, still trying: {reason}"));
            return out;
        }
    }

    let network = status.network.as_ref();
    let ip = network
        .and_then(|n| n.me.ip)
        .map(|ip| format!(" ({ip})"))
        .unwrap_or_default();
    line(format!("{}{ip} is connected to {hub}.\n", status.name));

    match network {
        Some(network) if !network.me.access => line(
            "  This device only shares its connection. To use the others from here, allow it\n  \
             in the hub's dashboard: Devices, then \"can use the network\".\n"
                .into(),
        ),
        Some(network) if network.peers.is_empty() => {
            line("  No other devices yet.\n".into());
        }
        Some(network) => {
            let width = |of: fn(&Peer) -> usize| network.peers.iter().map(of).max().unwrap_or(0);
            let names = width(|p| shown_name(p).chars().count());
            for peer in &network.peers {
                let address = peer.ip.map(|ip| ip.to_string()).unwrap_or_default();
                let row = format!(
                    "  {:names$}  {address:14}  {}",
                    shown_name(peer),
                    describe(peer)
                );
                line(row.trim_end().to_string());
            }
            if network.left_out > 0 {
                line(format!("  and {} more, too many to list", network.left_out));
            }
            line(String::new());
        }
        // An older hub, or one that was slow to answer.
        None => line("  The hub didn't say who else is here.\n".into()),
    }

    if let Some(exit) = exit_line(status) {
        line(format!("  {exit}"));
    }
    if let Some(proxy) = &status.proxy {
        line(format!("  Proxy: {proxy}"));
    }
    let limits = match (status.share, status.shields_up) {
        (true, false) => None,
        (false, false) => Some("This device doesn't share its internet connection."),
        (true, true) => Some("Shields are up: others can't connect to this device."),
        (false, true) => Some("This device neither shares its connection nor accepts any."),
    };
    if let Some(limits) = limits {
        line(format!("  {limits}"));
    }
    if let Interface::Unavailable { reason } = &status.interface {
        line(format!(
            "  Only programs that use the proxy can reach the network: {reason}."
        ));
    }
    out
}

/// Devices are shown by the name to reach them by.
fn shown_name(peer: &Peer) -> String {
    if peer.device {
        label(&peer.name)
    } else {
        peer.name.clone()
    }
}

fn describe(peer: &Peer) -> String {
    let mut parts = Vec::new();
    if !peer.online {
        parts.push("offline");
    }
    if let Some(country) = &peer.country {
        parts.push(country);
    }
    if !peer.device {
        parts.push("external proxy");
    } else if peer.online && !peer.exit {
        parts.push("not sharing");
    }
    parts.join(", ")
}

fn exit_line(status: &Status) -> Option<String> {
    let exit = describe_exit(status.exit.as_ref()?);
    Some(match status.interface {
        Interface::On { .. } => {
            format!("All traffic goes through {exit}. `warren use off` stops that.")
        }
        _ => format!("The proxy goes through {exit}. `warren use off` stops that."),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::{Me, Network};
    use warren_proto::Exit;

    #[test]
    fn looking_adds_no_more_than_a_quarter_to_the_waiting() {
        for came_up in [1, 9, 40, 200, 1000, 5000].map(Duration::from_millis) {
            let (mut looked, mut looks) = (Duration::ZERO, 0);
            while looked < came_up {
                looked += next_look(looked);
                looks += 1;
            }
            let added = looked - came_up;
            assert!(added <= (came_up / 4).max(Duration::from_millis(10)));
            assert!(added <= LOOK_EVERY);
            assert!(looks <= 40, "{looks} looks for {came_up:?}");
        }
    }

    fn online() -> Status {
        let peer = |name: &str, last: u8| Peer {
            name: name.into(),
            device: true,
            ip: Some([198, 19, 0, last].into()),
            online: true,
            exit: true,
            country: Some("Japan".into()),
            ..Default::default()
        };
        Status {
            version: "0".into(),
            hub: Some("hub.example.com:7000".into()),
            name: "laptop".into(),
            share: true,
            shields_up: false,
            link: LinkState::Online,
            network: Some(Network {
                hub_version: "0".into(),
                dashboard_url: None,
                dashboard_port: None,
                left_out: 0,
                me: Me {
                    name: "laptop".into(),
                    ip: Some([198, 19, 0, 2].into()),
                    access: true,
                },
                peers: vec![
                    peer("Home PC", 3),
                    Peer {
                        online: false,
                        exit: false,
                        country: None,
                        ..peer("nas", 4)
                    },
                ],
            }),
            exit: Some(Exit::Name("Home PC".into())),
            proxy: Some("http://localhost:1080".into()),
            interface: Interface::On {
                name: "warren0".into(),
            },
            dashboard: None,
        }
    }

    #[test]
    fn status_reads_well() {
        assert_eq!(
            render(&online()),
            "laptop (198.19.0.2) is connected to hub.example.com.\n\
             \n  \
             home-pc  198.19.0.3      Japan\n  \
             nas      198.19.0.4      offline\n\
             \n  \
             All traffic goes through Home PC. `warren use off` stops that.\n  \
             Proxy: http://localhost:1080\n"
        );
    }

    #[test]
    fn status_says_what_to_do_when_not_connected() {
        let with = |link| render(&Status { link, ..online() });
        assert!(with(LinkState::Off).contains("`warren up` brings it back"));
        let waiting = with(LinkState::Waiting {
            code: "7K3Q-M2XB".into(),
            url: Some("http://hub:9000/#approve=7K3Q-M2XB".into()),
        });
        assert!(waiting.contains("Code: 7K3Q-M2XB\nApprove it at http://hub:9000/#approve="));
        let mut limited = online();
        limited.network.as_mut().unwrap().me.access = false;
        assert!(render(&limited).contains("only shares its connection"));
    }

    #[test]
    fn opposite_flags() {
        assert_eq!(choice(false, false), None);
        assert_eq!(choice(true, false), Some(true));
        assert_eq!(choice(false, true), Some(false));
    }
}
