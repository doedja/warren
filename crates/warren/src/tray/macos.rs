//! macOS: an item in the menu bar. AppKit wants all of this on the main thread.

use std::cell::RefCell;
use std::process::Command;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result};
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, ProtocolObject};
use objc2::{
    define_class, msg_send, sel, AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly,
};
use objc2_app_kit::{
    NSAlert, NSApplication, NSApplicationActivationPolicy, NSBitmapImageRep, NSControlStateValueOn,
    NSDeviceRGBColorSpace, NSImage, NSMenu, NSMenuDelegate, NSMenuItem, NSPasteboard,
    NSPasteboardTypeString, NSStatusBar, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{NSObjectProtocol, NSSize, NSString};

use super::menu::{Action, Item, Look};
use super::{icon, Shared};

/// What the menu bar gives an icon, in points, and the pixels for a sharp screen.
const POINTS: usize = 18;
const PIXELS: usize = 2 * POINTS;

struct Parts {
    shared: Arc<Shared>,
    item: Retained<NSStatusItem>,
    menu: Retained<NSMenu>,
    shown: RefCell<(Option<Look>, Vec<Item>)>,
    /// What each menu item does, by its tag.
    actions: RefCell<Vec<Action>>,
}

define_class!(
    // SAFETY: NSObject has no rules for subclasses, and this has no Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "WarrenMenu"]
    #[ivars = Parts]
    struct Menu;

    unsafe impl NSObjectProtocol for Menu {}

    unsafe impl NSMenuDelegate for Menu {
        #[unsafe(method(menuWillOpen:))]
        fn will_open(&self, _menu: &NSMenu) {
            self.ivars().shared.ask();
        }
    }

    impl Menu {
        #[unsafe(method(clicked:))]
        fn clicked(&self, item: &NSMenuItem) {
            let action = self.ivars().actions.borrow().get(item.tag() as usize).cloned();
            if let Some(action) = action {
                self.ivars().shared.act(action);
            }
        }

        #[unsafe(method(refresh))]
        fn refresh(&self) {
            self.draw();
            let told = std::mem::take(&mut *TOLD.lock().unwrap());
            for text in told {
                alert(self.mtm(), &text);
            }
        }
    }
);

/// What to tell the user, on the way to the main thread.
static TOLD: Mutex<Vec<String>> = Mutex::new(Vec::new());
static MENU: OnceLock<Handle> = OnceLock::new();

/// The menu, to be sent messages from other threads. It is never freed.
struct Handle(NonNull<Menu>);
// SAFETY: only used to have the main thread call a method, which is allowed from
// every thread.
unsafe impl Send for Handle {}
// SAFETY: as above.
unsafe impl Sync for Handle {}

/// Have the main thread show the latest.
fn refresh() {
    if let Some(menu) = MENU.get() {
        // SAFETY: the menu lives as long as the process, and has this method.
        let menu = unsafe { menu.0.as_ref() };
        // SAFETY: NSObject's method, with the arguments it takes.
        let () = unsafe {
            msg_send![
                menu,
                performSelectorOnMainThread: sel!(refresh),
                withObject: None::<&AnyObject>,
                waitUntilDone: false
            ]
        };
    }
}

impl Menu {
    fn new(mtm: MainThreadMarker, shared: Arc<Shared>) -> Retained<Menu> {
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        let menu = NSMenu::new(mtm);
        menu.setAutoenablesItems(false);
        item.setMenu(Some(&menu));
        let this = Menu::alloc(mtm).set_ivars(Parts {
            shared,
            item,
            menu,
            shown: RefCell::default(),
            actions: RefCell::default(),
        });
        // SAFETY: NSObject's initializer, on an object that has its parts.
        let this: Retained<Menu> = unsafe { msg_send![super(this), init] };
        let delegate = ProtocolObject::from_ref(&*this);
        this.ivars().menu.setDelegate(Some(delegate));
        this
    }

    fn draw(&self) {
        let parts = self.ivars();
        let view = parts.shared.view();
        let mut shown = parts.shown.borrow_mut();
        if shown.0 != Some(view.look()) {
            shown.0 = Some(view.look());
            if let Some(button) = parts.item.button(self.mtm()) {
                button.setImage(image(view.look()).as_deref());
            }
        }
        if let Some(button) = parts.item.button(self.mtm()) {
            let title = format!("warren: {}", view.title());
            button.setToolTip(Some(&NSString::from_str(&title)));
        }
        // It may be open: leave it alone unless it says something else now.
        let items = parts.shared.menu();
        if shown.1 != items {
            let mut actions = Vec::new();
            parts.menu.removeAllItems();
            self.fill(&parts.menu, &items, &mut actions);
            parts.actions.replace(actions);
            shown.1 = items;
        }
    }

    fn fill(&self, menu: &NSMenu, items: &[Item], actions: &mut Vec<Action>) {
        let mtm = self.mtm();
        let new = |label: &str, action| {
            let label = NSString::from_str(label);
            // SAFETY: `clicked:` is a method of the target set below.
            unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    NSMenuItem::alloc(mtm),
                    &label,
                    action,
                    &NSString::new(),
                )
            }
        };
        for item in items {
            let native = match item {
                Item::Line => NSMenuItem::separatorItem(mtm),
                Item::Text(text) => {
                    let native = new(text, None);
                    native.setEnabled(false);
                    native
                }
                Item::Click {
                    label,
                    mark,
                    action,
                } => {
                    let native = new(label, Some(sel!(clicked:)));
                    // SAFETY: the menu item keeps no hold on its target, which
                    // lives as long as the process.
                    unsafe { native.setTarget(Some(self)) };
                    native.setTag(actions.len() as isize);
                    if *mark == Some(true) {
                        native.setState(NSControlStateValueOn);
                    }
                    actions.push(action.clone());
                    native
                }
                Item::Menu { label, items } => {
                    let native = new(label, None);
                    let submenu = NSMenu::new(mtm);
                    submenu.setAutoenablesItems(false);
                    self.fill(&submenu, items, actions);
                    native.setSubmenu(Some(&submenu));
                    native
                }
            };
            menu.addItem(&native);
        }
    }
}

/// The icon as the menu bar wants it: a shape, for the system to color.
fn image(look: Look) -> Option<Retained<NSImage>> {
    let pixels = icon::draw(look, PIXELS, true);
    // SAFETY: with no planes given, it makes room for the pixels itself.
    let bitmap = unsafe {
        NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
            NSBitmapImageRep::alloc(),
            std::ptr::null_mut(),
            PIXELS as isize,
            PIXELS as isize,
            8,
            4,
            true,
            false,
            NSDeviceRGBColorSpace,
            4 * PIXELS as isize,
            32,
        )
    }?;
    let room = NonNull::new(bitmap.bitmapData())?;
    // SAFETY: that is PIXELS rows of PIXELS times 4 bytes, as just asked for.
    unsafe {
        room.copy_from_nonoverlapping(
            NonNull::new(pixels.as_ptr().cast_mut().cast())?,
            4 * pixels.len(),
        );
    }
    let size = NSSize::new(POINTS as f64, POINTS as f64);
    let image = NSImage::initWithSize(NSImage::alloc(), size);
    bitmap.setSize(size);
    image.addRepresentation(&bitmap);
    image.setTemplate(true);
    Some(image)
}

fn alert(mtm: MainThreadMarker, text: &str) {
    #[allow(deprecated)] // `activate` alone needs macOS 14.
    NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str("warren"));
    alert.setInformativeText(&NSString::from_str(text));
    alert.runModal();
}

pub async fn check() -> Result<()> {
    Ok(())
}

/// Blocks the main thread, which is this one, until the app ends. The rest of
/// warren goes on in the others.
pub async fn run(shared: Arc<Shared>) -> Result<()> {
    let mtm = MainThreadMarker::new().context("not on the main thread")?;
    let app = NSApplication::sharedApplication(mtm);
    // In the menu bar only: no icon in the Dock, no menus of its own.
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let menu = Menu::new(mtm, shared.clone());
    menu.draw();
    let menu = NonNull::new(Retained::into_raw(menu)).expect("an object");
    let _ = MENU.set(Handle(menu));
    let mut view = shared.view.subscribe();
    tokio::spawn(async move {
        loop {
            refresh();
            if view.changed().await.is_err() {
                return;
            }
        }
    });
    app.run();
    Ok(())
}

pub fn quit(_: &Shared) {
    // The icon goes with the process, and there is nothing to finish.
    std::process::exit(0);
}

pub fn tell(text: &str) {
    TOLD.lock().unwrap().push(text.to_string());
    refresh();
}

pub fn copy(text: &str) {
    let clipboard = NSPasteboard::generalPasteboard();
    clipboard.clearContents();
    // SAFETY: a constant of the system's.
    let kind = unsafe { NSPasteboardTypeString };
    clipboard.setString_forType(&NSString::from_str(text), kind);
}

pub fn open(address: &str) {
    if Command::new("open").arg(address).spawn().is_err() {
        tell(address);
    }
}
