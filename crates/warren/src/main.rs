//! warren: your devices on one network, reachable by name and usable as a proxy
//! pool. One binary: `warren hub` runs the hub, `warren up` joins a device.

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use warren::settings::Paths;
use warren::{cli, daemon, hub, node, service, tray};

#[derive(Parser, Debug)]
#[command(
    name = "warren",
    version,
    about = "Your devices on one network, reachable by name and usable as a proxy pool",
    after_help = "Start with `warren hub` on a server, then `warren up HUB` on each device."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Join a network, or bring this device back up.
    Up(cli::UpArgs),
    /// Disconnect this device until the next `up`.
    Down,
    /// Show this device and the others on the network.
    Status {
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Send this computer's traffic through a device, a country or a group.
    Use {
        /// A device or proxy, a country, a group, "any", or "off".
        exit: Option<String>,
    },
    /// Show warren in the menu bar or system tray, now and at login.
    Tray(tray::TrayArgs),
    /// ssh to a device by name.
    Ssh {
        /// DEVICE or USER@DEVICE
        target: String,
        /// Anything else for ssh: options, or a command to run there.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Connect stdin and stdout to a port on a device.
    Nc { host: String, port: u16 },
    /// Take this device off the network and forget the hub.
    #[command(alias = "logout")]
    Leave,
    /// Install the latest release.
    Update,
    /// Remove warren from this device.
    Uninstall,

    /// Run the hub, the server that connects your devices.
    Hub(hub::HubArgs),
    /// (on the hub) Let a waiting device in. Without a code, list them.
    Approve {
        /// The code the device shows.
        code: Option<String>,
        /// It may share its connection but not use the network.
        #[arg(long)]
        share_only: bool,
        #[arg(long, env = "WARREN_DB", hide = true)]
        db: Option<String>,
    },
    /// (on the hub) Make a join code for devices to be let in without asking.
    Enroll(hub::EnrollArgs),
    /// (on the hub) Manage external proxies.
    #[command(subcommand)]
    Proxy(ProxyCommand),

    /// The older way to run a device that only shares its connection.
    #[command(hide = true)]
    Node(node::NodeArgs),
    /// What the service runs.
    #[command(hide = true)]
    Daemon,
    /// What `up` runs as administrator.
    #[command(hide = true)]
    InstallService {
        /// Who may control the service without administrator rights.
        #[arg(long)]
        operator: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum ProxyCommand {
    /// Import proxies from a file or stdin.
    Import {
        /// Path to proxy list file, or "-" for stdin
        file: String,
        /// Group name for imported proxies
        #[arg(long)]
        group: Option<String>,
        /// Default scheme for lines without explicit scheme
        #[arg(long, default_value = "http")]
        scheme: String,
        /// The hub's database, if it isn't the installed one or ./warren.db
        #[arg(long, env = "WARREN_DB")]
        db: Option<String>,
    },
    /// List all configured proxies.
    List {
        /// The hub's database, if it isn't the installed one or ./warren.db
        #[arg(long, env = "WARREN_DB")]
        db: Option<String>,
    },
    /// Remove a proxy by name or ID.
    Rm {
        /// Proxy name or ID to remove
        name_or_id: String,
        /// The hub's database, if it isn't the installed one or ./warren.db
        #[arg(long, env = "WARREN_DB")]
        db: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    if tray::is_the_program() {
        return tray::run().await;
    }
    let cli = Cli::parse();
    let long_running = matches!(
        cli.command,
        Some(Command::Hub(_) | Command::Node(_) | Command::Daemon)
    );
    init_tracing(long_running);
    let Some(command) = cli.command else {
        if !cli::overview().await? {
            Cli::command().print_help()?;
        }
        return Ok(());
    };
    match command {
        Command::Up(args) => cli::up(args).await,
        Command::Down => cli::down().await,
        Command::Status { json } => cli::status(json).await,
        Command::Use { exit } => cli::use_exit(exit).await,
        Command::Tray(args) => tray::command(args).await,
        Command::Ssh { target, args } => cli::ssh(target, args),
        Command::Nc { host, port } => cli::nc(host, port).await,
        Command::Leave => cli::leave().await,
        Command::Update => cli::update(),
        Command::Hub(args) => hub::run(args).await,
        Command::Approve {
            code,
            share_only,
            db,
        } => cli::approve(code, share_only, db),
        Command::Enroll(args) => hub::enroll(args).await,
        Command::Node(args) => node::run(args).await,
        Command::Daemon => {
            daemon::run(
                Paths::own(),
                node::shutdown_signal(),
                daemon::Stop::Gracefully,
            )
            .await
        }
        Command::Uninstall => service::uninstall(),
        Command::InstallService { operator } => service::install_device(operator),
        Command::Proxy(command) => proxy(command),
    }
}

fn proxy(command: ProxyCommand) -> Result<()> {
    use warren::proxy_cli;
    // Opening it also checks that we may, with advice if not.
    let database = |db| hub::open_db(db).map(|(_, path)| path);
    match command {
        ProxyCommand::Import {
            file,
            group,
            scheme,
            db,
        } => {
            let scheme = scheme
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid scheme: {}", scheme))?;
            proxy_cli::import_proxies(&file, group, scheme, &database(db)?)
        }
        ProxyCommand::List { db } => proxy_cli::list_proxies(&database(db)?),
        ProxyCommand::Rm { name_or_id, db } => proxy_cli::remove_proxy(&name_or_id, &database(db)?),
    }
}

/// Services log what they do; commands only speak up when something is wrong.
fn init_tracing(long_running: bool) {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};
    // rustls WARNs on every ClientHello whose SNI is a literal IP (RFC 6066: SNI
    // must be a hostname). Internet scanners hitting the exposed node port do this
    // constantly; the warning is harmless (rustls ignores the SNI, auth is the
    // app-layer enroll token) but floods the dashboard hub-log card. Drop just that
    // target below WARN. RUST_LOG still overrides the whole filter when set.
    let default = if long_running {
        "info,rustls::msgs::handshake=error"
    } else {
        "error"
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    // stdout/journald as before, plus an in-memory ring the hub dashboard reads
    // (bounded in logbuf, so it never bloats).
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer())
        .with(
            fmt::layer()
                .with_ansi(false)
                .with_writer(warren::logbuf::RingWriter),
        )
        .init();
}
