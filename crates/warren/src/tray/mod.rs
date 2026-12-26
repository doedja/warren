//! warren in the menu bar or the system tray. What the menu says is in `menu`,
//! how it gets on the screen in a file for each system, and here is what both
//! are about: following the service and telling it what was clicked.

// Without a menu for this system, most of this has nobody to use it.
#![cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(dead_code, unused_imports)
)]

mod app;
mod icon;
mod menu;
#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    path = "other.rs"
)]
mod system;
#[cfg(any(windows, test))]
mod windowless;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::Args;
use tokio::sync::{watch, Notify};
use tokio::time::sleep;

use crate::ipc::{Client, Request};
use crate::settings::Change;
use app::{App, Fate, Program};
use menu::{Action, Item, View};

const WHERE: &str = if cfg!(target_os = "macos") {
    "in the menu bar"
} else if cfg!(windows) {
    "in the system tray (behind the ^ next to the clock)"
} else {
    "in the system tray"
};

#[derive(Args, Debug, Clone)]
pub struct TrayArgs {
    /// Remove it from there, and from the programs that start at login.
    #[arg(long)]
    pub off: bool,
    /// Be the program behind the icon.
    #[arg(long, hide = true)]
    pub run: bool,
}

pub async fn command(args: TrayArgs) -> Result<()> {
    if args.run {
        return run().await;
    }
    let app = App::here();
    anyhow::ensure!(
        !app.is_someone_elses(),
        "the icon belongs to whoever uses this computer: run this without sudo"
    );
    if args.off {
        app.stop();
        app.remove();
        println!("Removed the icon. This device stays on its network.");
        return Ok(());
    }
    system::check().await?;
    if let Some(service) = Client::connect().await.ok().flatten() {
        let (ours, theirs) = (env!("CARGO_PKG_VERSION"), service.status().await?.version);
        anyhow::ensure!(
            ours == theirs,
            "this is warren {ours}, but {theirs} is running; `warren up` or `warren update` \
             makes them the same"
        );
    }
    show(&app)?;
    println!("warren is {WHERE}. `warren tray --off` removes it.");
    Ok(())
}

/// Put it on the screen, and make it come back at login the first time.
fn show(app: &App) -> Result<()> {
    let program = program(app)?;
    // An administrator may not be the one who uses this computer. The icon runs
    // as that one, and then does the rest itself.
    if !(cfg!(windows) && crate::service::is_admin()) {
        install(app, &program)?;
    }
    app.start(&program)
}

fn install(app: &App, program: &Path) -> Result<()> {
    let at_login = !app.installed() || app.at_login();
    app.install(program)?;
    if at_login {
        app.set_at_login(true)?;
    }
    Ok(())
}

/// The program to run for it, which on Windows is one without a console window.
fn program(_app: &App) -> Result<PathBuf> {
    #[cfg(windows)]
    return windowless::find(&_app.own_dir());
    #[cfg(not(windows))]
    {
        // The installed one, which updates replace. This one may be a download
        // that is deleted tomorrow.
        let installed = crate::service::service_binary();
        let version = std::process::Command::new(&installed)
            .arg("--version")
            .output();
        let same = version.is_ok_and(|version| {
            let ours = concat!("warren ", env!("CARGO_PKG_VERSION"));
            String::from_utf8_lossy(&version.stdout).trim() == ours
        });
        match same {
            true => Ok(installed),
            false => Ok(std::env::current_exe()?),
        }
    }
}

/// After joining a network: show the icon if there is a screen to show it on.
pub async fn offer() {
    if !app::on_a_desktop() || system::check().await.is_err() {
        return;
    }
    let app = App::here();
    if app.installed() && !app.at_login() {
        // They have seen it, and don't want it all the time.
        return;
    }
    match show(&app) {
        Ok(()) => println!("\nwarren is also {WHERE}. `warren tray --off` removes it."),
        Err(error) => tracing::warn!("no icon: {error:#}"),
    }
}

/// Before warren is removed from this device: the icon too, of this user and of
/// the one behind sudo.
pub fn remove() {
    #[cfg(unix)]
    crate::service::as_user_behind_sudo(&["tray", "--off"]);
    let app = App::here();
    if !app.is_someone_elses() {
        app.stop();
        app.remove();
    }
}

/// The service starts on Windows: have the program without a console window
/// ready, in the same version.
pub fn prepare() {
    #[cfg(windows)]
    if let Err(error) = windowless::refresh() {
        tracing::warn!("no program for the system tray: {error:#}");
    }
}

/// Was this started as the program behind the icon, by its name alone?
pub fn is_the_program() -> bool {
    let exe = std::env::current_exe().unwrap_or_default();
    cfg!(windows) && exe.file_stem().is_some_and(|name| name == "warren-tray")
}

pub async fn run() -> Result<()> {
    let app = App::here();
    let mut held = app.only_one()?;
    // After an update, the old one needs a moment to go.
    for _ in 0..30 {
        if held.is_some() {
            break;
        }
        sleep(Duration::from_millis(100)).await;
        held = app.only_one()?;
    }
    if held.is_none() {
        return Ok(());
    }
    let program = Program::own()?;
    let shared = Arc::new(Shared {
        app,
        view: watch::Sender::new(View::Gone("Starting...".into())),
        ask: Notify::new(),
        quit: Notify::new(),
        runtime: tokio::runtime::Handle::current(),
    });
    if cfg!(windows) && !shared.app.installed() {
        let (shared, program) = (shared.clone(), program.path.clone());
        tokio::task::spawn_blocking(move || {
            if let Err(error) = install(&shared.app, &program) {
                tracing::warn!("not among the programs: {error:#}");
            }
        });
    }
    tokio::spawn(follow(shared.clone(), program));
    system::run(shared).await
}

/// What the part that follows the service and the part on the screen share.
struct Shared {
    app: App,
    view: watch::Sender<View>,
    ask: Notify,
    #[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
    quit: Notify,
    runtime: tokio::runtime::Handle,
}

impl Shared {
    fn view(&self) -> View {
        self.view.borrow().clone()
    }

    fn menu(&self) -> Vec<Item> {
        self.view.borrow().menu(self.app.at_login())
    }

    /// Someone looks at the menu, or is about to: get the latest.
    fn ask(&self) {
        self.ask.notify_one();
    }

    /// Do what was clicked. Comes from the thread the menu is on.
    fn act(&self, action: Action) {
        match action {
            Action::Copy(text) => system::copy(&text),
            Action::Open(address) => system::open(&address),
            Action::Quit => system::quit(self),
            Action::AtLogin(on) => {
                if let Err(error) = self.app.set_at_login(on) {
                    system::tell(&format!("{error:#}"));
                }
                // The same view, but the menu has a different mark.
                self.view.send_modify(|_| ());
            }
            Action::Up => self.call(Request::Up(Change::default())),
            Action::Down => self.call(Request::Down),
            Action::Use(exit) => self.call(Request::Use(exit)),
            Action::Share(on) => self.call(Request::Up(Change {
                share: Some(on),
                ..Change::default()
            })),
            Action::Accept(on) => self.call(Request::Up(Change {
                shields_up: Some(!on),
                ..Change::default()
            })),
        }
    }

    fn call(&self, request: Request) {
        self.runtime.spawn(async move {
            let done = async { Client::required().await?.call(request).await };
            if let Err(error) = done.await {
                system::tell(&format!("{error:#}"));
            }
        });
    }
}

/// Keep the view current, through restarts and updates of the service.
async fn follow(shared: Arc<Shared>, program: Program) {
    let mut away = 0;
    let mut deleted = 0;
    loop {
        let client = Client::connect().await;
        // An update replaces the program first and restarts the service then, so
        // this is the time to look.
        match program.fate() {
            Fate::Same => deleted = 0,
            Fate::Replaced => {
                if let Err(error) = program.restart() {
                    tracing::warn!(%error, "couldn't start the new version");
                } else {
                    system::quit(&shared);
                }
            }
            // Not in the moment it takes to replace it.
            Fate::Deleted if deleted < 2 => deleted += 1,
            Fate::Deleted => {
                shared.app.remove();
                system::quit(&shared);
            }
        }
        let why = match client {
            Ok(Some(client)) => {
                let news = |status| {
                    away = 0;
                    shared.view.send_replace(View::Here(Box::new(status)));
                };
                let _ = client.watch(news, &shared.ask).await;
                "warren isn't running here".into()
            }
            Ok(None) => "warren isn't running here".into(),
            Err(error) => format!("{error:#}"),
        };
        // A service that restarts is back in a moment; don't blink.
        away += 1;
        if away > 2 {
            shared.view.send_if_modified(|view| {
                let gone = View::Gone(why);
                std::mem::replace(view, gone.clone()) != gone
            });
        }
        sleep(Duration::from_millis(700)).await;
    }
}
