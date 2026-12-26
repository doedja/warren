//! Linux: a StatusNotifierItem, which KDE, Cinnamon, Xfce and most bars show as
//! they are, and GNOME with its AppIndicator extension.

use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result};
use ksni::menu::{CheckmarkItem, StandardItem, Submenu};
use ksni::{MenuItem, TrayMethods};
use zbus::zvariant::Value;

use super::menu::{Action, Item};
use super::{icon, Shared};

struct Rabbit(Arc<Shared>);

impl ksni::Tray for Rabbit {
    // A click with either button opens the menu.
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "warren".into()
    }

    fn title(&self) -> String {
        "warren".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let look = self.0.view().look();
        let sizes = [16, 22, 24, 32, 48, 64].into_iter();
        let icons = sizes.map(|size| ksni::Icon {
            width: size,
            height: size,
            data: icon::draw(look, size as usize, false)
                .into_iter()
                .flat_map(|[r, g, b, a]| [a, r, g, b])
                .collect(),
        });
        icons.collect()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "warren".into(),
            description: self.0.view().title(),
            ..Default::default()
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        self.0.menu().into_iter().map(native).collect()
    }

    fn menu_about_to_show(&mut self) {
        self.0.ask();
    }
}

fn native(item: Item) -> MenuItem<Rabbit> {
    // One underscore would underline the letter after it.
    let escape = |label: String| label.replace('_', "__");
    let act = |action: Action| -> Box<dyn Fn(&mut Rabbit, _) + Send> {
        Box::new(move |rabbit, _| rabbit.0.act(action.clone()))
    };
    match item {
        Item::Line => MenuItem::Separator,
        Item::Text(text) => StandardItem {
            label: escape(text),
            enabled: false,
            ..Default::default()
        }
        .into(),
        Item::Click {
            label,
            mark: None,
            action,
        } => StandardItem {
            label: escape(label),
            activate: act(action),
            ..Default::default()
        }
        .into(),
        Item::Click {
            label,
            mark: Some(checked),
            action,
        } => CheckmarkItem {
            label: escape(label),
            checked,
            activate: act(action),
            ..Default::default()
        }
        .into(),
        Item::Menu { label, items } => Submenu {
            label: escape(label),
            submenu: items.into_iter().map(native).collect(),
            ..Default::default()
        }
        .into(),
    }
}

/// Does this desktop show such icons?
pub async fn check() -> Result<()> {
    let shown = async {
        let bus = zbus::Connection::session().await?;
        let bus = zbus::fdo::DBusProxy::new(&bus).await?;
        let watcher = "org.kde.StatusNotifierWatcher".try_into();
        bus.name_has_owner(watcher.expect("a valid name")).await
    };
    match shown.await {
        Ok(true) => Ok(()),
        Ok(false) => anyhow::bail!(
            "this desktop has no place for tray icons. On GNOME, the AppIndicator extension \
             adds one: https://extensions.gnome.org/extension/615/appindicator-support/"
        ),
        Err(_) => anyhow::bail!("no desktop session here; run this in a terminal on the desktop"),
    }
}

pub async fn run(shared: Arc<Shared>) -> Result<()> {
    // Panels ask for several parts of the menu at once and count on answers in
    // the same order: GTK's otherwise shows some submenus empty. So all of this
    // is on one thread, whose tasks take turns.
    let one_thread = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    tokio::task::spawn_blocking(move || one_thread.block_on(show(shared))).await?
}

async fn show(shared: Arc<Shared>) -> Result<()> {
    let mut view = shared.view.subscribe();
    // At login, this may be earlier than the panel.
    let icon = Rabbit(shared.clone()).assume_sni_available(true);
    let icon = icon.spawn().await.context("show the icon")?;
    loop {
        tokio::select! {
            _ = view.changed() => { icon.update(|_| ()).await; }
            () = shared.quit.notified() => break,
        }
    }
    icon.shutdown().await;
    Ok(())
}

pub fn quit(shared: &Shared) {
    shared.quit.notify_one();
}

/// Show a notification.
pub fn tell(text: &str) {
    let text = text.to_string();
    tokio::spawn(async move {
        let shown = async {
            let bus = zbus::Connection::session().await?;
            let nothing: (&[&str], HashMap<&str, Value>) = (&[], HashMap::new());
            bus.call_method(
                Some("org.freedesktop.Notifications"),
                "/org/freedesktop/Notifications",
                Some("org.freedesktop.Notifications"),
                "Notify",
                &(
                    "warren", 0u32, "warren", "warren", &text, nothing.0, nothing.1, -1i32,
                ),
            )
            .await
        };
        if let Err(error) = shown.await {
            tracing::warn!(%error, %text, "no notification");
        }
    });
}

/// The clipboard belongs to a program with a window, which this isn't, so ask
/// one that is made for it.
pub fn copy(text: &str) {
    let tools: [&[&str]; 3] = [
        &["wl-copy"],
        &["xclip", "-selection", "clipboard"],
        &["xsel", "--clipboard", "--input"],
    ];
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
    let copied = tools.iter().any(|tool| {
        if tool[0] == "wl-copy" && !wayland {
            return false;
        }
        let copy = Command::new(tool[0])
            .args(&tool[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        copy.is_ok_and(|mut copy| {
            // Closed again right away, which is how it knows that was all.
            let given = copy
                .stdin
                .take()
                .map(|mut to| to.write_all(text.as_bytes()));
            given.is_some_and(|given| given.is_ok())
                && copy.wait().is_ok_and(|status| status.success())
        })
    });
    if copied {
        tell(&format!("Copied {text}"));
    } else {
        let tool = if wayland { "wl-clipboard" } else { "xclip" };
        tell(&format!("{text}\n(Install {tool} to have it copied)"));
    }
}

pub fn open(address: &str) {
    if Command::new("xdg-open").arg(address).spawn().is_err() {
        tell(address);
    }
}
