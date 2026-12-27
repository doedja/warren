//! The warren service on a device: keeps the link up, serves the local proxy
//! and the network interface, and takes orders from the `warren` command.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use tokio::io::{copy_bidirectional, AsyncReadExt};
use tokio::sync::watch;
use tokio::time::{sleep, timeout, Duration};
use warren_proto::Exit;

use crate::files;
use crate::identity::Identity;
use crate::ipc::{self, Interface, Listener, Request, Response, Status};
use crate::link::{Link, LinkState};
use crate::node::{Agent, Backoff, LinkConfig, LinkEnd, LinkEvents};
use crate::peers::{dashboard, device_ref, label};
use crate::router::{Router, Stream};
use crate::settings::{Paths, Settings};
use crate::{localproxy, net, service, tray};

/// How often a device asks whether it has been approved. The hub refuses two
/// handshakes in the same second.
const APPROVAL_POLL: Duration = Duration::from_millis(2200);
/// Retrying a name someone else has won't help until they give it up.
const NAME_TAKEN_RETRY: Duration = Duration::from_secs(30);
/// `warren status` should answer promptly even when the hub doesn't.
const STATUS_TIMEOUT: Duration = Duration::from_secs(3);
/// How soon someone watching learns what only the hub knows: who came and went.
const WATCH_PEERS: Duration = Duration::from_secs(30);

pub struct Daemon {
    paths: Paths,
    settings: watch::Sender<Settings>,
    /// Bumped when the link has to be made anew: the settings behind it changed.
    restart: watch::Sender<u32>,
    link: Link,
    router: Router,
    proxy: Mutex<Option<String>>,
    interface: Arc<watch::Sender<Interface>>,
}

/// What the service does when it is told to stop.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Let connections other devices have through this one finish first.
    Gracefully,
    AtOnce,
}

/// Run the service until `shutdown` flips.
pub async fn run(paths: Paths, mut shutdown: watch::Receiver<bool>, stop: Stop) -> Result<()> {
    files::allow_many();
    if paths.system {
        service::protect(&paths.dir)?;
        tray::prepare();
    }
    paths.create()?;
    let listener = Listener::bind(&paths)
        .await
        .context("open the control socket")?;
    let listener = Arc::new(listener);
    let settings = Settings::load(&paths.settings())?;
    if let Some(operator) = &settings.operator {
        listener.allow(operator);
    }
    if !paths.key().exists() {
        service::adopt_old_key(&paths);
    }
    let identity = Identity::load_or_create(&paths.key().to_string_lossy())?;

    let settings = watch::Sender::new(settings);
    let link = Link::default();
    let daemon = Arc::new(Daemon {
        router: Router::new(link.clone(), settings.subscribe()),
        paths,
        settings,
        restart: watch::Sender::new(0),
        link: link.clone(),
        proxy: Mutex::new(None),
        interface: Arc::new(watch::Sender::new(Interface::Off)),
    });
    let proxy = match localproxy::start(daemon.router.clone()).await {
        Ok((port, serve)) => {
            *daemon.proxy.lock().unwrap() = Some(localproxy::url(port));
            Some(tokio::spawn(serve))
        }
        Err(error) => {
            tracing::warn!(error = format!("{error:#}"), "no local proxy");
            None
        }
    };

    let prepared = match daemon.paths.system {
        true => net::prepare(),
        false => Err(net::NEEDS_ADMIN.into()),
    };
    let interface = async {
        match prepared {
            Ok(()) => {
                let remember = |ip| {
                    if daemon.settings.borrow().address != Some(ip) {
                        daemon.change(|s| s.address = Some(ip));
                    }
                };
                net::run(daemon.router.clone(), daemon.interface.clone(), remember).await;
            }
            Err(reason) => {
                let state = Interface::Unavailable { reason };
                daemon.interface.send_replace(state);
            }
        }
        // Without an interface, everything else goes on.
        std::future::pending().await
    };

    let agent = Agent::new(identity, link);
    let result = tokio::select! {
        () = daemon.keep_link(&agent, shutdown.clone(), stop) => Ok(()),
        result = daemon.serve_commands(&listener) => result,
        () = interface => Ok(()),
        () = async {
            let _ = shutdown.wait_for(|stop| *stop).await;
            if stop == Stop::Gracefully {
                // keep_link finishes first, once connections have drained.
                std::future::pending::<()>().await;
            }
        } => Ok(()),
    };
    if let Some(proxy) = proxy {
        proxy.abort();
    }
    result
}

impl LinkEvents for Daemon {
    fn pinned(&self, fingerprint: &str) {
        tracing::info!(%fingerprint, "first contact with this hub; remembering its certificate");
        self.change(|s| s.fingerprint = Some(fingerprint.to_string()));
    }

    fn welcomed(&self) {
        if self.settings.borrow().token.is_some() {
            self.change(|s| s.token = None);
        }
    }
}

impl Daemon {
    /// Change the settings and write them down.
    fn change(&self, change: impl FnOnce(&mut Settings)) {
        self.settings.send_modify(change);
        let settings = self.settings.borrow().clone();
        if let Err(error) = settings.save(&self.paths.settings()) {
            tracing::error!(error = format!("{error:#}"), "could not save the settings");
        }
    }

    /// Act on a change of the settings. The old connection counts for nothing
    /// from here on, so whoever asks next hears so.
    fn restart_link(&self) {
        let up = self.settings.borrow().link().is_some();
        self.link.set_state(match up {
            true => LinkState::Connecting,
            false => LinkState::Off,
        });
        self.restart.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Keep a link to the hub for as long as the settings say so.
    async fn keep_link(&self, agent: &Agent, mut shutdown: watch::Receiver<bool>, stop: Stop) {
        let mut restart = self.restart.subscribe();
        let mut backoff = Backoff::default();
        let never = watch::Sender::new(false);
        while !*shutdown.borrow() {
            restart.borrow_and_update();
            let Some(config) = self.settings.borrow().link() else {
                self.link.set_state(LinkState::Off);
                backoff = Backoff::default();
                tokio::select! {
                    _ = restart.changed() => continue,
                    _ = shutdown.changed() => return,
                }
            };
            // Keep showing the last trouble until there is news.
            if matches!(self.link.state(), LinkState::Off | LinkState::Online) {
                self.link.set_state(LinkState::Connecting);
            }
            // Told to stop, the agent lets its connections finish; dropped, it
            // cuts them.
            let drain = match stop {
                Stop::Gracefully => shutdown.clone(),
                Stop::AtOnce => never.subscribe(),
            };
            let end = tokio::select! {
                end = agent.connect(&config, self, drain) => end,
                _ = restart.changed() => {
                    backoff = Backoff::default();
                    continue;
                }
            };
            let wait = self.after(end, &config, &mut backoff);
            tokio::select! {
                () = agent.pause(wait, &mut backoff) => {}
                _ = restart.changed() => {}
                _ = shutdown.changed() => {}
            }
        }
    }

    /// React to the end of a link, and say how long to wait before the next.
    fn after(&self, end: LinkEnd, config: &LinkConfig, backoff: &mut Backoff) -> Duration {
        let reason = match &end {
            LinkEnd::Closed => {
                self.link.set_state(LinkState::Connecting);
                *backoff = Backoff::default();
                return Duration::ZERO;
            }
            LinkEnd::Waiting => return APPROVAL_POLL,
            LinkEnd::NameTaken if self.settings.borrow().auto_name => {
                let name = next_name(&config.name);
                tracing::info!(taken = %config.name, %name, "that name is taken; trying another");
                self.change(|s| s.name = name);
                return APPROVAL_POLL;
            }
            LinkEnd::NameTaken => {
                let reason = format!(
                    "another device is already called '{}'; pick a name with `warren up --name NAME`",
                    config.name
                );
                self.link.set_state(LinkState::Failed { reason });
                return NAME_TAKEN_RETRY;
            }
            LinkEnd::Failed(error) | LinkEnd::Lost(error, _) => explain(error, config),
        };
        tracing::warn!(%reason, "not connected");
        self.link.set_state(LinkState::Failed { reason });
        backoff.after(&end)
    }

    async fn serve_commands(self: &Arc<Self>, listener: &Arc<Listener>) -> Result<()> {
        loop {
            let stream = match listener.accept().await {
                Ok(stream) => stream,
                Err(error) => {
                    tracing::warn!(%error, "control socket");
                    sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            let (daemon, listener) = (self.clone(), listener.clone());
            tokio::spawn(async move {
                let request = async {
                    let mut stream = listener.admit(stream).await?;
                    let request = ipc::read_line(&mut stream).await?;
                    Ok::<_, std::io::Error>((request, stream))
                };
                let request = timeout(Duration::from_secs(5), request).await;
                let Ok(Ok((request, stream))) = request else {
                    return;
                };
                if let Request::Up(change) = &request {
                    if let Some(operator) = &change.operator {
                        listener.allow(operator);
                    }
                }
                daemon.obey(request, Box::new(stream)).await;
            });
        }
    }

    async fn obey(&self, request: Request, mut stream: Stream) {
        let mut dialed = None;
        let result = match request {
            Request::Watch => return self.watch(stream).await,
            Request::Status => Ok(Response::Status(Box::new(self.status().await))),
            Request::Up(change) => {
                let before = self.settings.borrow().link();
                self.change(|s| s.apply(change));
                if self.settings.borrow().hub.is_none() {
                    self.change(|s| s.up = false);
                    Err("which hub? Run `warren up HUB` with its address or a join code".into())
                } else {
                    let same = before == self.settings.borrow().link();
                    if !same || self.link.state() != LinkState::Online {
                        self.restart_link();
                    }
                    Ok(Response::Ok)
                }
            }
            Request::Down => {
                self.change(|s| s.up = false);
                self.restart_link();
                Ok(Response::Ok)
            }
            Request::Use(want) => self.use_exit(want).await.map(|()| Response::Ok),
            Request::Leave => self.leave().await.map(|()| Response::Ok),
            Request::Dial { host, port } => {
                // A bare word can only be a device here.
                let host = match device_ref(&host) {
                    None if !host.contains(['.', ':']) => format!("{}.warren", label(&host)),
                    _ => host,
                };
                self.router.connect(&host, port, None).await.map(|target| {
                    dialed = Some(target);
                    Response::Ok
                })
            }
        };
        let response = result.unwrap_or_else(Response::Error);
        if ipc::write_line(&mut stream, &response).await.is_err() {
            return;
        }
        if let Some(mut target) = dialed {
            let _ = copy_bidirectional(&mut stream, &mut target).await;
        }
    }

    /// Report the status now and whenever it changes, until nobody listens.
    async fn watch(&self, stream: Stream) {
        let (mut from, mut to) = tokio::io::split(stream);
        let mut link = self.link.watch();
        let mut settings = self.settings.subscribe();
        let mut interface = self.interface.subscribe();
        let mut told = None;
        loop {
            link.borrow_and_update();
            settings.borrow_and_update();
            interface.borrow_and_update();
            let status = self.status().await;
            if told.as_ref() != Some(&status) {
                let news = Response::Status(Box::new(status.clone()));
                told = Some(status);
                if ipc::write_line(&mut to, &news).await.is_err() {
                    return;
                }
            }
            tokio::select! {
                _ = link.changed() => {}
                _ = settings.changed() => {}
                _ = interface.changed() => {}
                () = sleep(WATCH_PEERS) => {}
                asked = from.read_u8() => match asked {
                    Ok(_) => told = None,
                    Err(_) => return,
                },
            }
        }
    }

    async fn status(&self) -> Status {
        let link = self.link.state();
        let network = match link {
            LinkState::Online => timeout(STATUS_TIMEOUT, self.link.peers())
                .await
                .ok()
                .and_then(Result::ok)
                .map(|network| (*network).clone()),
            _ => None,
        };
        let settings = self.settings.borrow().clone();
        let dashboard = network.as_ref().and_then(|n| {
            let hub = settings.hub.as_ref()?;
            dashboard(hub, n.dashboard_url.clone(), n.dashboard_port)
        });
        Status {
            dashboard,
            version: env!("CARGO_PKG_VERSION").to_string(),
            hub: settings.hub,
            name: settings.name,
            share: settings.share,
            shields_up: settings.shields_up,
            link,
            network,
            exit: settings.exit,
            proxy: self.proxy.lock().unwrap().clone(),
            interface: self.interface.borrow().clone(),
        }
    }

    async fn use_exit(&self, want: Option<String>) -> Result<(), String> {
        let exit: Option<Exit> = match want {
            Some(want) => Some(self.router.find_exit(&want).await?),
            None => None,
        };
        self.change(|s| s.exit = exit);
        Ok(())
    }

    /// Have the hub forget this device, and forget the hub.
    async fn leave(&self) -> Result<(), String> {
        if self.settings.borrow().hub.is_none() {
            return Err("this device isn't on a network".into());
        }
        // Forget it here even if the hub can't be told; the hub's admin can
        // remove the device there.
        let told = self.link.leave().await;
        self.change(|s| {
            *s = Settings {
                operator: s.operator.take(),
                ..Settings::default()
            }
        });
        self.restart_link();
        told.map_err(|reason| {
            format!("left, but the hub doesn't know yet ({reason}); remove this device in its dashboard")
        })
    }
}

/// home, home-2, home-3, ...
fn next_name(name: &str) -> String {
    match name.rsplit_once('-') {
        Some((base, n)) if n.parse::<u8>().is_ok_and(|n| n >= 2) => {
            format!("{base}-{}", n.parse::<u32>().unwrap_or(1) + 1)
        }
        _ => format!("{name}-2"),
    }
}

/// Turn a failure into something to act on.
fn explain(error: &anyhow::Error, config: &LinkConfig) -> String {
    let text = format!("{error:#}");
    if text.contains("fingerprint mismatch") {
        return format!(
            "{} has a different certificate than before. If you reinstalled the hub, run \
             `warren up` with a new join code from it. If not, someone may be \
             impersonating it",
            config.hub
        );
    }
    if config.tls && (text.contains("InvalidContentType") || text.contains("corrupt message")) {
        return format!(
            "{} doesn't speak TLS. Is that the hub's device port? If the hub runs with \
             --no-tls, pass --no-tls here too",
            config.hub
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taken_names_count_up() {
        assert_eq!(next_name("home"), "home-2");
        assert_eq!(next_name("home-2"), "home-3");
        assert_eq!(next_name("home-9"), "home-10");
        assert_eq!(next_name("raspberry-pi"), "raspberry-pi-2");
        // A model number is part of the name.
        assert_eq!(next_name("nas-1"), "nas-1-2");
        assert_eq!(next_name("pixel-2024"), "pixel-2024-2");
    }
}
