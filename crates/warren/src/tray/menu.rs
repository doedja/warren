//! What the menu says, whatever system shows it.

use warren_proto::Exit;

use crate::ipc::{Interface, Status};
use crate::link::LinkState;
use crate::peers::{describe_exit, label, Network, Peer};

/// What there is to show.
#[derive(Debug, Clone, PartialEq)]
pub enum View {
    /// No service to ask, and why.
    Gone(String),
    Here(Box<Status>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Text(String),
    Line,
    /// Something to click. `mark` is for what can be on or off.
    Click {
        label: String,
        mark: Option<bool>,
        action: Action,
    },
    Menu {
        label: String,
        items: Vec<Item>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Up,
    Down,
    Use(Option<String>),
    /// Let others use this computer's internet connection.
    Share(bool),
    /// Let others connect to this computer.
    Accept(bool),
    AtLogin(bool),
    Copy(String),
    Open(String),
    Quit,
}

/// How the icon looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    Off,
    Busy,
    On,
    /// On, with this computer's traffic going through an exit.
    Exit,
}

/// More external proxies than this don't make a menu anyone can use.
const MAX_PROXIES: usize = 20;

fn text(text: impl Into<String>) -> Item {
    Item::Text(text.into())
}

fn click(label: impl Into<String>, action: Action) -> Item {
    let (label, mark) = (label.into(), None);
    Item::Click {
        label,
        mark,
        action,
    }
}

fn choice(label: impl Into<String>, on: bool, action: Action) -> Item {
    let (label, mark) = (label.into(), Some(on));
    Item::Click {
        label,
        mark,
        action,
    }
}

impl View {
    pub fn look(&self) -> Look {
        match self {
            View::Gone(_) => Look::Off,
            View::Here(status) => match status.link {
                LinkState::Off => Look::Off,
                LinkState::Online if status.exit.is_some() => Look::Exit,
                LinkState::Online => Look::On,
                _ => Look::Busy,
            },
        }
    }

    /// One line on how things stand.
    pub fn title(&self) -> String {
        let status = match self {
            View::Gone(why) => return why.clone(),
            View::Here(status) => status,
        };
        match &status.link {
            LinkState::Off if status.hub.is_none() => "Not on a network yet".into(),
            LinkState::Off => "Disconnected".into(),
            LinkState::Connecting => "Connecting...".into(),
            LinkState::Waiting { code, .. } => format!("Waiting for approval, code {code}"),
            LinkState::Failed { .. } => "Can't connect, still trying".into(),
            LinkState::Online => match &status.exit {
                Some(exit) => format!("Connected, through {}", describe_exit(exit)),
                None => format!("Connected as {}", status.name),
            },
        }
    }

    pub fn menu(&self, at_login: bool) -> Vec<Item> {
        let mut items = vec![text(self.title())];
        let mut quit = "Quit";
        if let View::Here(status) = self {
            match status.link {
                LinkState::Online => {
                    online(status, &mut items);
                    quit = "Quit, and stay connected";
                }
                _ => offline(status, &mut items),
            }
        }
        items.push(Item::Line);
        items.push(choice(
            "Start at login",
            at_login,
            Action::AtLogin(!at_login),
        ));
        items.push(click(quit, Action::Quit));
        items
    }
}

fn offline(status: &Status, items: &mut Vec<Item>) {
    match &status.link {
        LinkState::Off if status.hub.is_none() => {
            items.push(text("Join one with `warren up HUB` in a terminal"));
            return;
        }
        LinkState::Off => {
            items.push(click("Connect", Action::Up));
            return;
        }
        LinkState::Waiting { url: Some(url), .. } => {
            items.push(click("Approve this device...", Action::Open(url.clone())));
        }
        LinkState::Failed { reason } => items.push(text(short(reason))),
        _ => {}
    }
    if let Some(exit) = &status.exit {
        // Traffic waits for the exit rather than going around it.
        let exit = describe_exit(exit);
        items.push(text(format!("Internet is paused: it goes through {exit}")));
        items.push(click(format!("Stop using {exit}"), Action::Use(None)));
    }
    items.push(click("Disconnect", Action::Down));
}

fn online(status: &Status, items: &mut Vec<Item>) {
    items.push(click("Disconnect", Action::Down));
    items.push(Item::Line);
    match &status.network {
        Some(network) if network.me.access => {
            items.push(Item::Menu {
                label: "Devices".into(),
                items: devices(network),
            });
            items.push(Item::Menu {
                label: match &status.exit {
                    Some(exit) => format!("Exit: {}", describe_exit(exit)),
                    None => "Use an exit".into(),
                },
                items: exits(status, network),
            });
        }
        Some(_) => items.push(text("The dashboard doesn't let this device see the others")),
        None => items.push(text("The hub didn't say who else is here")),
    }
    items.push(Item::Menu {
        label: "This computer".into(),
        items: vec![
            choice(
                "Others may use its internet connection",
                status.share,
                Action::Share(!status.share),
            ),
            choice(
                "Others may connect to it",
                !status.shields_up,
                Action::Accept(status.shields_up),
            ),
        ],
    });
    if let Some(url) = &status.dashboard {
        items.push(click("Open the dashboard", Action::Open(url.clone())));
    }
}

fn devices(network: &Network) -> Vec<Item> {
    let mut items = vec![text("Click one to copy its address")];
    for peer in network.peers.iter().filter(|p| p.device) {
        let name = label(&peer.name);
        let shown = match peer.online {
            true => name.clone(),
            false => format!("{name} (offline)"),
        };
        items.push(click(shown, Action::Copy(format!("{name}.warren"))));
    }
    if items.len() == 1 {
        return vec![text("No others yet")];
    }
    items
}

fn exits(status: &Status, network: &Network) -> Vec<Item> {
    let now = status.exit.as_ref();
    let mut items = vec![choice("None", now.is_none(), Action::Use(None))];
    if !matches!(status.interface, Interface::On { .. }) {
        items.insert(0, text("Only for programs that use the proxy"));
    }
    let usable: Vec<&Peer> = network.peers.iter().filter(|p| p.exit).collect();
    let named = |peer: &&Peer| {
        let exit = Exit::Name(peer.name.clone());
        let shown = match &peer.country {
            Some(country) => format!("{} ({country})", peer.name),
            None => peer.name.clone(),
        };
        choice(
            shown,
            now == Some(&exit),
            Action::Use(Some(peer.name.clone())),
        )
    };
    items.extend(usable.iter().filter(|p| p.device).map(named));

    let several = |of: fn(&Peer) -> Option<&String>, exit: fn(String) -> Exit| {
        let mut names: Vec<&String> = usable.iter().filter_map(|p| of(p)).collect();
        names.sort_unstable();
        names.dedup();
        let choices = names.into_iter().map(move |name| {
            let exit = exit(name.clone());
            let action = Action::Use(Some(name.clone()));
            choice(capital(&describe_exit(&exit)), now == Some(&exit), action)
        });
        choices.collect::<Vec<_>>()
    };
    let countries = several(|p| p.country.as_ref(), Exit::Region);
    let groups = several(|p| p.group.as_ref(), Exit::Group);
    if !countries.is_empty() || !groups.is_empty() {
        items.push(Item::Line);
        items.extend(countries);
        items.extend(groups);
    }

    let proxies: Vec<_> = usable.iter().filter(|p| !p.device).collect();
    if !proxies.is_empty() {
        items.push(Item::Line);
    }
    items.extend(proxies.iter().take(MAX_PROXIES).copied().map(named));
    if let Some(more) = proxies.len().checked_sub(MAX_PROXIES + 1) {
        let more = more + 1;
        items.push(text(format!("{more} more: `warren use NAME`")));
    }

    let shown = |item: &Item| {
        matches!(
            item,
            Item::Click {
                mark: Some(true),
                ..
            }
        )
    };
    if let Some(exit) = now.filter(|_| !items.iter().any(shown)) {
        // It is offline, or it isn't in the menu.
        let action = Action::Use(Some(match exit {
            Exit::Any => "any".into(),
            Exit::Name(name) | Exit::Device(name) => name.clone(),
            Exit::Region(name) | Exit::Group(name) => name.clone(),
        }));
        items.push(choice(capital(&describe_exit(exit)), true, action));
    }
    items
}

fn capital(text: &str) -> String {
    match text.strip_prefix("any ") {
        Some(rest) => format!("Any {rest}"),
        None => text.into(),
    }
}

/// Menus are as wide as their longest line.
fn short(text: &str) -> String {
    const MAX: usize = 64;
    if text.chars().count() <= MAX {
        return text.into();
    }
    let cut: String = text.chars().take(MAX - 3).collect();
    format!("{}...", cut.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::Me;

    fn peer(name: &str, country: Option<&str>) -> Peer {
        Peer {
            name: name.into(),
            device: true,
            online: true,
            exit: true,
            country: country.map(Into::into),
            ..Default::default()
        }
    }

    fn online() -> Status {
        Status {
            version: "0".into(),
            hub: Some("hub.example.com:7000".into()),
            name: "laptop".into(),
            share: true,
            shields_up: false,
            link: LinkState::Online,
            network: Some(Network {
                me: Me {
                    name: "laptop".into(),
                    ip: None,
                    access: true,
                },
                peers: vec![
                    peer("Home PC", Some("Japan")),
                    Peer {
                        online: false,
                        exit: false,
                        ..peer("nas", None)
                    },
                ],
                ..Default::default()
            }),
            exit: None,
            proxy: None,
            interface: Interface::On { name: "w".into() },
            dashboard: Some("http://hub.example.com:9000".into()),
        }
    }

    /// The menu as an outline, which is easier to read than its parts.
    fn outline(items: &[Item]) -> String {
        let mut out = String::new();
        for item in items {
            let line = match item {
                Item::Text(text) => format!("  {text}"),
                Item::Line => "  --".into(),
                Item::Click { label, mark, .. } => match mark {
                    Some(true) => format!("x {label}"),
                    Some(false) => format!("o {label}"),
                    None => format!("> {label}"),
                },
                Item::Menu { label, items } => {
                    let inner = outline(items).replace('\n', "\n    ");
                    format!("+ {label}\n    {}", inner.trim_end())
                }
            };
            out.push_str(&line);
            out.push('\n');
        }
        out
    }

    fn shown(status: Status) -> String {
        outline(&View::Here(Box::new(status)).menu(true))
    }

    fn actions(items: &[Item]) -> Vec<&Action> {
        let each = items.iter().flat_map(|item| match item {
            Item::Click { action, .. } => vec![action],
            Item::Menu { items, .. } => actions(items),
            _ => Vec::new(),
        });
        each.collect()
    }

    #[test]
    fn reads_well_when_connected() {
        let expected = "  Connected as laptop
> Disconnect
  --
+ Devices
      Click one to copy its address
    > home-pc
    > nas (offline)
+ Use an exit
    x None
    o Home PC (Japan)
      --
    o Any device in Japan
+ This computer
    x Others may use its internet connection
    x Others may connect to it
> Open the dashboard
  --
x Start at login
> Quit, and stay connected
";
        assert_eq!(shown(online()), expected);
    }

    #[test]
    fn marks_the_exit_in_use_also_when_it_is_gone() {
        let with = |exit| Status {
            exit: Some(exit),
            ..online()
        };
        let home = shown(with(Exit::Name("Home PC".into())));
        assert!(home.contains("Connected, through Home PC\n"));
        assert!(home.contains("+ Exit: Home PC\n    o None\n    x Home PC (Japan)"));
        assert!(shown(with(Exit::Region("Japan".into()))).contains("x Any device in Japan"));
        let gone = shown(with(Exit::Name("nas".into())));
        assert!(
            gone.contains("o Any device in Japan\n    x nas\n"),
            "{gone}"
        );
    }

    #[test]
    fn clicking_undoes_what_is_marked() {
        let view = View::Here(Box::new(online()));
        let menu = view.menu(true);
        let actions = actions(&menu);
        for action in [
            Action::Down,
            Action::Copy("home-pc.warren".into()),
            Action::Use(Some("Home PC".into())),
            Action::Use(Some("Japan".into())),
            Action::Share(false),
            Action::Accept(false),
            Action::AtLogin(false),
            Action::Open("http://hub.example.com:9000".into()),
        ] {
            assert!(actions.contains(&&action), "no {action:?}");
        }
    }

    #[test]
    fn says_what_to_do_when_not_connected() {
        let with = |link| Status { link, ..online() };
        let off = shown(with(LinkState::Off));
        assert!(
            off.starts_with("  Disconnected\n> Connect\n  --\n"),
            "{off}"
        );
        let new = shown(Status {
            hub: None,
            ..with(LinkState::Off)
        });
        assert!(new.contains("Not on a network yet\n  Join one with"));
        let waiting = shown(with(LinkState::Waiting {
            code: "7K2M-9QXD".into(),
            url: Some("http://hub/#approve".into()),
        }));
        assert!(waiting.contains("code 7K2M-9QXD\n> Approve this device...\n> Disconnect"));
        // An exit that can't be reached leaves this computer without internet.
        let failed = shown(Status {
            exit: Some(Exit::Name("Home PC".into())),
            ..with(LinkState::Failed {
                reason: "x".repeat(200),
            })
        });
        assert!(failed.contains("Internet is paused: it goes through Home PC\n> Stop using Home"));
        assert!(failed.lines().all(|line| line.chars().count() < 70));
        let gone = View::Gone("warren isn't running here".into());
        assert_eq!(gone.look(), Look::Off);
        assert!(outline(&gone.menu(false)).contains("isn't running here\n  --\no Start at login"));
    }

    #[test]
    fn a_big_pool_stays_a_usable_menu() {
        let mut status = online();
        let network = status.network.as_mut().unwrap();
        for n in 0..300 {
            network.peers.push(Peer {
                device: false,
                ..peer(&format!("proxy-{n:03}"), None)
            });
        }
        let menu = shown(status);
        assert!(
            menu.contains("o proxy-019\n      280 more: `warren use NAME`"),
            "{menu}"
        );
        assert!(!menu.contains("proxy-020"));
    }
}
