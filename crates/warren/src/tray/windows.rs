//! Windows: an icon next to the clock, with a hidden window that is told what
//! happens to it.

use std::cell::RefCell;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use windows_sys::core::w;
use windows_sys::Win32::Foundation::{GlobalFree, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::UI::HiDpi::{
    GetDpiForWindow, GetSystemMetricsForDpi, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NINF_KEY, NIN_SELECT, NOTIFYICONDATAW,
    NOTIFYICON_VERSION_4,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::menu::{Action, Item, Look};
use super::{icon, Shared};

/// The hidden window's class, by which another warren finds it to close it.
const CLASS: windows_sys::core::PCWSTR = w!("warren-tray");
/// Something happened to the icon.
const ICON: u32 = WM_APP;
/// The view changed, or there is something to tell.
const REFRESH: u32 = WM_APP + 1;
/// Take everything of this user's away, and end.
const RETIRE: u32 = WM_APP + 2;

/// Explorer started, again perhaps, and has no icons yet. Windows picks the number.
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
/// The hidden window, for the other threads to send messages to.
static WINDOW: AtomicIsize = AtomicIsize::new(0);
/// What to tell the user, on the way to the window's thread.
static TOLD: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct State {
    shared: Arc<Shared>,
    icon: HICON,
    drawn: Option<(Look, i32)>,
    /// What the items of the menu do, by their number less one.
    actions: Vec<Action>,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Copy as much as fits, and end it.
fn put<const N: usize>(to: &mut [u16; N], text: &str) {
    let text = text.encode_utf16().take(N - 1);
    to.iter_mut().zip(text).for_each(|(to, unit)| *to = unit);
}

fn post(message: u32) {
    let window = WINDOW.load(Ordering::Acquire) as HWND;
    if !window.is_null() {
        // SAFETY: posting is allowed from any thread, also to a window that is gone.
        unsafe { PostMessageW(window, message, 0, 0) };
    }
}

pub async fn check() -> Result<()> {
    Ok(())
}

/// Blocks the main thread, which is this one, until the app ends. The rest of
/// warren goes on in the others.
pub async fn run(shared: Arc<Shared>) -> Result<()> {
    // SAFETY: plain calls into the system with strings that live long enough; the
    // window's procedure below has the signature it wants.
    let window = unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        follow_dark_mode();
        let class = WNDCLASSW {
            lpfnWndProc: Some(on_message),
            hInstance: GetModuleHandleW(null()),
            lpszClassName: CLASS,
            ..zeroed()
        };
        RegisterClassW(&class);
        let state = State {
            shared: shared.clone(),
            icon: null_mut(),
            drawn: None,
            actions: Vec::new(),
        };
        STATE.set(Some(state));
        let created = RegisterWindowMessageW(w!("TaskbarCreated"));
        TASKBAR_CREATED.store(created, Ordering::Relaxed);
        // Not a message-only window: those aren't told of a new taskbar.
        CreateWindowExW(
            0,
            CLASS,
            w!("warren"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            class.hInstance,
            null(),
        )
    };
    if window.is_null() {
        return Err(std::io::Error::last_os_error()).context("make the icon's window");
    }
    WINDOW.store(window as isize, Ordering::Release);
    let mut view = shared.view.subscribe();
    tokio::spawn(async move {
        loop {
            post(REFRESH);
            if view.changed().await.is_err() {
                return;
            }
        }
    });
    // SAFETY: the usual loop, with a message of this thread's own.
    unsafe {
        let mut message: MSG = zeroed();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    Ok(())
}

/// Menus are light in every program that doesn't ask for this. It has a number
/// instead of a name, but has been there since 2018 and does nothing if it goes.
unsafe fn follow_dark_mode() {
    const ALLOW_DARK: i32 = 1;
    let library = LoadLibraryExW(w!("uxtheme.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
    if library.is_null() {
        return;
    }
    if let Some(set_app_mode) = GetProcAddress(library, 135 as *const u8) {
        let set_app_mode: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(set_app_mode);
        set_app_mode(ALLOW_DARK);
    }
}

unsafe extern "system" fn on_message(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let low = |value: usize| (value & 0xffff) as u32;
    match message {
        ICON => {
            const KEY_SELECT: u32 = NIN_SELECT | NINF_KEY;
            if matches!(
                low(lparam as usize),
                WM_CONTEXTMENU | NIN_SELECT | KEY_SELECT
            ) {
                // Signed: a screen may be left of or above the main one.
                let x = low(wparam) as u16 as i16;
                let y = low(wparam >> 16) as u16 as i16;
                open_menu(window, x.into(), y.into());
            }
            0
        }
        WM_COMMAND => {
            let clicked = STATE.with_borrow(|state| {
                let state = state.as_ref()?;
                let number = (low(wparam) as usize).checked_sub(1)?;
                Some((state.shared.clone(), state.actions.get(number)?.clone()))
            });
            if let Some((shared, action)) = clicked {
                shared.act(action);
            }
            0
        }
        REFRESH | WM_DPICHANGED | WM_DISPLAYCHANGE => {
            show_icon(window);
            0
        }
        RETIRE => {
            let shared = STATE.with_borrow(|state| Some(state.as_ref()?.shared.clone()));
            if let Some(shared) = shared {
                shared.app.remove();
            }
            DestroyWindow(window);
            0
        }
        WM_DESTROY => {
            Shell_NotifyIconW(NIM_DELETE, &about(window));
            PostQuitMessage(0);
            0
        }
        _ => {
            if message == TASKBAR_CREATED.load(Ordering::Relaxed) {
                show_icon(window);
            }
            DefWindowProcW(window, message, wparam, lparam)
        }
    }
}

/// The icon, with nothing said about it yet.
fn about(window: HWND) -> NOTIFYICONDATAW {
    // SAFETY: a plain structure, for which all zeros is fine.
    let mut about: NOTIFYICONDATAW = unsafe { zeroed() };
    about.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    about.hWnd = window;
    about.uID = 1;
    about
}

/// Show the latest, and what there is to tell. The taskbar is another program:
/// while it is told, this thread may get other messages, so nothing is borrowed
/// or locked then.
unsafe fn show_icon(window: HWND) {
    let latest = STATE.with_borrow_mut(|state| {
        let state = state.as_mut()?;
        let view = state.shared.view();
        let size = GetSystemMetricsForDpi(SM_CXSMICON, GetDpiForWindow(window).max(96));
        let mut old = null_mut();
        if state.drawn != Some((view.look(), size)) {
            old = std::mem::replace(&mut state.icon, make_icon(view.look(), size));
            state.drawn = Some((view.look(), size));
        }
        Some((state.icon, old, view.title()))
    });
    let Some((icon, old, title)) = latest else {
        return;
    };
    let mut now = about(window);
    now.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
    now.uCallbackMessage = ICON;
    now.hIcon = icon;
    put(&mut now.szTip, &format!("warren: {title}"));
    if Shell_NotifyIconW(NIM_MODIFY, &now) == 0 && Shell_NotifyIconW(NIM_ADD, &now) != 0 {
        now.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &now);
    }
    if !old.is_null() {
        DestroyIcon(old);
    }
    let told = std::mem::take(&mut *TOLD.lock().unwrap());
    for text in told {
        let mut now = about(window);
        now.uFlags = NIF_INFO;
        put(&mut now.szInfoTitle, "warren");
        put(&mut now.szInfo, &text);
        Shell_NotifyIconW(NIM_MODIFY, &now);
    }
}

unsafe fn make_icon(look: Look, size: i32) -> HICON {
    let image = icon_image(look, size as usize);
    const VERSION: u32 = 0x0003_0000;
    CreateIconFromResourceEx(
        image.as_ptr(),
        image.len() as u32,
        1,
        VERSION,
        size,
        size,
        LR_DEFAULTCOLOR,
    )
}

/// As in a file: a header, the pixels from the bottom up, and a mask that
/// Windows wants there although the pixels have an opacity.
fn icon_image(look: Look, size: usize) -> Vec<u8> {
    let mut image = Vec::new();
    for number in [40, size as u32, 2 * size as u32] {
        image.extend_from_slice(&number.to_le_bytes());
    }
    // One plane of 32 bits; the rest can be zero.
    image.extend_from_slice(&[1, 0, 32, 0]);
    image.resize(40, 0);
    let pixels = icon::draw(look, size, false);
    for row in pixels.chunks(size).rev() {
        image.extend(row.iter().flat_map(|&[r, g, b, a]| [b, g, r, a]));
    }
    let mask = size.div_ceil(32) * 4 * size;
    image.resize(image.len() + mask, 0);
    image
}

unsafe fn open_menu(window: HWND, x: i32, y: i32) {
    let mut actions = Vec::new();
    let items = STATE.with_borrow(|state| {
        state.as_ref().map(|state| {
            state.shared.ask();
            state.shared.menu()
        })
    });
    let menu = make_menu(&items.unwrap_or_default(), &mut actions);
    STATE.with_borrow_mut(|state| {
        if let Some(state) = state {
            state.actions = actions;
        }
    });
    // Without being in front, the menu wouldn't close on a click elsewhere.
    SetForegroundWindow(window);
    // The state isn't borrowed here: until the menu closes, this calls
    // `on_message` for everything else that happens.
    let at = POINT { x, y };
    let how = TPM_RIGHTBUTTON | TPM_BOTTOMALIGN;
    TrackPopupMenuEx(menu, how, at.x, at.y, window, null());
    PostMessageW(window, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

unsafe fn make_menu(items: &[Item], actions: &mut Vec<Action>) -> HMENU {
    let menu = CreatePopupMenu();
    // One & would underline the letter after it.
    let label = |text: &str| wide(&text.replace('&', "&&"));
    for item in items {
        match item {
            Item::Line => AppendMenuW(menu, MF_SEPARATOR, 0, null()),
            Item::Text(text) => AppendMenuW(menu, MF_GRAYED, 0, label(text).as_ptr()),
            Item::Click {
                label: text,
                mark,
                action,
            } => {
                actions.push(action.clone());
                let mark = match mark {
                    Some(true) => MF_CHECKED,
                    _ => MF_UNCHECKED,
                };
                AppendMenuW(menu, mark, actions.len(), label(text).as_ptr())
            }
            Item::Menu { label: text, items } => {
                // Goes with the menu it is in.
                let submenu = make_menu(items, actions);
                AppendMenuW(menu, MF_POPUP, submenu as usize, label(text).as_ptr())
            }
        };
    }
    menu
}

pub fn quit(_: &Shared) {
    post(WM_CLOSE);
}

/// Is there an icon on this screen, whoever runs it?
pub fn shown() -> bool {
    // SAFETY: only looks for a window by its class.
    unsafe { !FindWindowW(CLASS, null()).is_null() }
}

/// Ask that one to end, and to remove what it made for the user it runs as.
pub fn retire() {
    // SAFETY: finds a window by its class, and only sends it a message.
    unsafe {
        let window = FindWindowW(CLASS, null());
        if !window.is_null() {
            PostMessageW(window, RETIRE, 0, 0);
        }
    }
}

/// Show a notification.
pub fn tell(text: &str) {
    TOLD.lock().unwrap().push(text.to_string());
    post(REFRESH);
}

pub fn copy(text: &str) {
    const UNICODE_TEXT: u32 = 13;
    let text = wide(text);
    let window = WINDOW.load(Ordering::Acquire) as HWND;
    // SAFETY: the memory has room for all of the text, and belongs to the
    // clipboard once that has taken it.
    unsafe {
        if OpenClipboard(window) == 0 {
            return tell("Another program is using the clipboard. Try again.");
        }
        EmptyClipboard();
        let memory = GlobalAlloc(GMEM_MOVEABLE, text.len() * size_of::<u16>());
        let room = GlobalLock(memory).cast::<u16>();
        if !room.is_null() {
            room.copy_from_nonoverlapping(text.as_ptr(), text.len());
            GlobalUnlock(memory);
            if SetClipboardData(UNICODE_TEXT, memory).is_null() {
                GlobalFree(memory);
            }
        }
        CloseClipboard();
    }
}

pub fn open(address: &str) {
    let target = wide(address);
    // SAFETY: all strings end with a zero and outlive the call.
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            w!("open"),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    // Up to 32 are errors, for reasons of the last century.
    if result as usize <= 32 {
        tell(address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_takes_the_icon() {
        for size in [16, 20, 24, 32, 48] {
            // SAFETY: makes an icon and frees it.
            unsafe {
                let icon = make_icon(Look::Exit, size);
                assert!(
                    !icon.is_null(),
                    "{size}: {}",
                    std::io::Error::last_os_error()
                );
                DestroyIcon(icon);
            }
        }
    }

    #[test]
    fn text_is_cut_to_fit_and_always_ends() {
        let mut room = [7u16; 4];
        put(&mut room, "ab");
        assert_eq!(room[..2], [97, 98]);
        let mut room = [0u16; 4];
        put(&mut room, "abcdef");
        assert_eq!(room, [97, 98, 99, 0]);
    }
}
