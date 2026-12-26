//! Windows: a Wintun device (the driver WireGuard uses; its DLL sits next to
//! warren.exe), `netsh` for addresses and routing, and name resolution policy
//! rules for names.

use std::ffi::{c_void, OsStr};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::{mpsc, Mutex};
use warren_proto::DEVICE_DOMAIN as DOMAIN;
use windows_sys::core::{GUID, PCWSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GetIpInterfaceEntry,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE,
};

use super::{MTU, PREFIX};
use crate::peers::RESOLVER;
use crate::service::run_cmd_quiet;

const NAME: &str = "warren";
/// Always the same, so Windows remembers it as one network and not a new one
/// each time.
const ADAPTER: GUID = GUID::from_u128(0x7e2a_30c1_5d4b_4f0e_9a57_7761_7272_656e);
/// Packets the driver may queue, in bytes. A power of two.
const RING: u32 = 4 * 1024 * 1024;

/// Together all of IPv4, and each more specific than the default route, which
/// can then stay as it is. Likewise for IPv6.
const HALVES: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const HALVES_V6: [&str; 2] = ["::/1", "8000::/1"];

type Adapter = *mut c_void;
type Session = *mut c_void;

/// The functions of wintun.dll, see its wintun.h.
#[derive(Clone, Copy)]
struct Wintun {
    create_adapter: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Adapter,
    close_adapter: unsafe extern "system" fn(Adapter),
    start_session: unsafe extern "system" fn(Adapter, u32) -> Session,
    end_session: unsafe extern "system" fn(Session),
    read_wait_event: unsafe extern "system" fn(Session) -> HANDLE,
    receive_packet: unsafe extern "system" fn(Session, *mut u32) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(Session, *const u8),
    allocate_send_packet: unsafe extern "system" fn(Session, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(Session, *const u8),
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

fn driver_path() -> io::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.with_file_name("wintun.dll"))
}

impl Wintun {
    // The fields below say which types the functions turn into.
    #[allow(clippy::missing_transmute_annotations)]
    fn load() -> io::Result<Wintun> {
        // By its full path, and its own imports from the system only: this runs
        // as SYSTEM and must not pick up a DLL from anywhere else.
        let path = wide(driver_path()?);
        // SAFETY: a valid, terminated wide string; the other arguments are flags.
        let library = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if library.is_null() {
            return Err(io::Error::last_os_error());
        }
        macro_rules! function {
            ($name:literal) => {{
                // SAFETY: the library stays loaded for the life of the process,
                // and the signatures above are those in wintun.h.
                unsafe {
                    let address = GetProcAddress(library, concat!($name, "\0").as_ptr())
                        .ok_or_else(io::Error::last_os_error)?;
                    std::mem::transmute(address)
                }
            }};
        }
        Ok(Wintun {
            create_adapter: function!("WintunCreateAdapter"),
            close_adapter: function!("WintunCloseAdapter"),
            start_session: function!("WintunStartSession"),
            end_session: function!("WintunEndSession"),
            read_wait_event: function!("WintunGetReadWaitEvent"),
            receive_packet: function!("WintunReceivePacket"),
            release_receive_packet: function!("WintunReleaseReceivePacket"),
            allocate_send_packet: function!("WintunAllocateSendPacket"),
            send_packet: function!("WintunSendPacket"),
        })
    }
}

/// An open adapter. Closing it removes the interface and its routes.
struct Tunnel {
    wintun: Wintun,
    adapter: Adapter,
    session: Session,
    /// Set to wake the reading thread for good.
    quit: HANDLE,
}

// SAFETY: Wintun's session functions may be called from any thread.
unsafe impl Send for Tunnel {}
// SAFETY: as above.
unsafe impl Sync for Tunnel {}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // SAFETY: opened by `open` and closed only here, after the last user of
        // this Arc is gone, the reading thread included.
        unsafe {
            (self.wintun.end_session)(self.session);
            (self.wintun.close_adapter)(self.adapter);
            CloseHandle(self.quit);
        }
    }
}

impl Tunnel {
    fn open() -> io::Result<Tunnel> {
        let wintun = Wintun::load()?;
        let name = wide(NAME);
        // SAFETY: valid, terminated wide strings and a live GUID; results are
        // checked before use.
        unsafe {
            let adapter = (wintun.create_adapter)(name.as_ptr(), name.as_ptr(), &ADAPTER);
            if adapter.is_null() {
                return Err(io::Error::last_os_error());
            }
            let session = (wintun.start_session)(adapter, RING);
            if session.is_null() {
                let error = io::Error::last_os_error();
                (wintun.close_adapter)(adapter);
                return Err(error);
            }
            Ok(Tunnel {
                wintun,
                adapter,
                session,
                quit: CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()),
            })
        }
    }

    /// Hand packets to `to` until told to quit.
    fn read(&self, to: &mpsc::Sender<Vec<u8>>) {
        // SAFETY: the session is open for as long as `self` lives, and a packet
        // is copied out before it is given back.
        unsafe {
            let events = [(self.wintun.read_wait_event)(self.session), self.quit];
            loop {
                let mut length = 0;
                let packet = (self.wintun.receive_packet)(self.session, &mut length);
                if !packet.is_null() {
                    let copy = std::slice::from_raw_parts(packet, length as usize).to_vec();
                    (self.wintun.release_receive_packet)(self.session, packet);
                    if to.blocking_send(copy).is_err() {
                        return;
                    }
                    continue;
                }
                if GetLastError() != ERROR_NO_MORE_ITEMS {
                    return;
                }
                let woken = WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE);
                if woken != WAIT_OBJECT_0 {
                    return;
                }
            }
        }
    }
}

pub struct Device {
    tunnel: Arc<Tunnel>,
    packets: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl Drop for Device {
    fn drop(&mut self) {
        // The reader may be waiting for room; closing the queue frees it.
        self.packets.get_mut().close();
        // SAFETY: the event is open for as long as the tunnel lives.
        unsafe { SetEvent(self.tunnel.quit) };
    }
}

impl Device {
    fn open() -> io::Result<Device> {
        let tunnel = Arc::new(Tunnel::open()?);
        let (sender, packets) = mpsc::channel(1024);
        let reader = tunnel.clone();
        std::thread::Builder::new()
            .name("interface".into())
            .spawn(move || reader.read(&sender))?;
        Ok(Device {
            tunnel,
            packets: Mutex::new(packets),
        })
    }

    pub async fn receive(&self, packet: &mut [u8]) -> io::Result<usize> {
        match self.packets.lock().await.recv().await {
            Some(received) => Ok(copy(&received, packet)),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    /// Take a packet that is already waiting.
    pub fn try_receive(&self, packet: &mut [u8]) -> Option<io::Result<usize>> {
        let received = self.packets.try_lock().ok()?.try_recv().ok()?;
        Some(Ok(copy(&received, packet)))
    }

    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        let wintun = &self.tunnel.wintun;
        // SAFETY: the session is open while `self.tunnel` lives, and the buffer
        // it allocates is exactly as long as `packet`.
        unsafe {
            let buffer = (wintun.allocate_send_packet)(self.tunnel.session, packet.len() as u32);
            if buffer.is_null() {
                return match GetLastError() {
                    // The queue is full. TCP sends it again; UDP may lose it.
                    ERROR_BUFFER_OVERFLOW => Ok(()),
                    code => Err(io::Error::from_raw_os_error(code as i32)),
                };
            }
            std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            (wintun.send_packet)(self.tunnel.session, buffer);
        }
        Ok(())
    }
}

fn copy(from: &[u8], to: &mut [u8]) -> usize {
    let length = from.len().min(to.len());
    to[..length].copy_from_slice(&from[..length]);
    length
}

pub struct System {
    /// None until the first call to `direct`.
    exit: Option<bool>,
}

/// Can the interface work here? Says why not.
pub fn check() -> Result<(), String> {
    if !crate::service::is_admin() {
        return Err(super::NEEDS_ADMIN.into());
    }
    if !driver_path().is_ok_and(|path| path.exists()) {
        return Err("wintun.dll is missing next to warren.exe; `warren update` brings it".into());
    }
    Ok(())
}

/// Undo what a run that ended badly left behind. The interface and its routes
/// went away with the process.
pub fn clean_up() {
    let _ = powershell(REMOVE_RULES);
}

const REMOVE_RULES: &str = "Get-DnsClientNrptRule | Where-Object Comment -eq 'warren' | \
                            Remove-DnsClientNrptRule -Force";

impl System {
    pub fn start(ip: Ipv4Addr) -> Result<(System, Device)> {
        let device = Device::open().context("create the network interface")?;
        let ip = format!("address={ip}");
        let name = format!("name={NAME}");
        let mask = Ipv4Addr::from(u32::MAX << (32 - PREFIX));
        let mask = format!("mask={mask}");
        let address = ["ipv4", "set", "address", &name, "source=static", &ip];
        netsh(&[&address[..], &[&mask, "store=active"]].concat())?;
        let mtu = format!("mtu={MTU}");
        for family in ["ipv4", "ipv6"] {
            // Fails for IPv6 where that is turned off.
            let _ = netsh(&[family, "set", "subinterface", NAME, &mtu, "store=active"]);
        }
        Ok((System { exit: None }, device))
    }

    pub fn name(&self) -> &str {
        NAME
    }

    /// Send all traffic to the interface, or only what is for devices. Called
    /// again every few seconds to keep it so.
    pub fn direct(&mut self, exit: bool) -> Result<()> {
        if self.exit == Some(exit) {
            return Ok(());
        }
        let change = if exit { "add" } else { "delete" };
        for half in HALVES {
            let route = ["ipv4", change, "route", half, NAME, "store=active"];
            let done = netsh(&route);
            if exit {
                done?;
            }
        }
        for half in HALVES_V6 {
            // Exits carry IPv4. What goes to the interface as IPv6 ends there,
            // so programs switch; let through, it would go around the exit. This
            // fails where IPv6 is turned off.
            let _ = netsh(&["ipv6", change, "route", half, NAME, "store=active"]);
        }
        // "." means every name. The suffix makes a bare `ssh home-pc` work.
        let names = if exit { "." } else { ".warren" };
        powershell(&format!(
            "{REMOVE_RULES}; \
             Add-DnsClientNrptRule -Namespace '{names}' -NameServers '{RESOLVER}' -Comment 'warren'; \
             Set-DnsClient -InterfaceAlias '{NAME}' -ConnectionSpecificSuffix '{DOMAIN}'; \
             Clear-DnsClientCache"
        ))
        .context("tell Windows about our resolver")?;
        super::check_ipv6(exit)?;
        self.exit = Some(exit);
        Ok(())
    }

    pub fn stop(&mut self) {
        clean_up();
        run_cmd_quiet("ipconfig", &["/flushdns"]);
    }
}

fn netsh(args: &[&str]) -> Result<()> {
    run("netsh", &[&["interface"], args].concat())
}

fn powershell(script: &str) -> Result<()> {
    let script = format!("$ErrorActionPreference='Stop'; {script}");
    run(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    )
}

/// Run a command that has to work, with what it said if it doesn't.
fn run(command: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(command)
        .args(args)
        .output()
        .with_context(|| format!("run {command}"))?;
    if !output.status.success() {
        // netsh complains on stdout.
        let said = [&output.stderr[..], &output.stdout[..]].concat();
        let said = String::from_utf8_lossy(&said);
        anyhow::bail!("{command} {}: {}", args.join(" "), said.trim());
    }
    Ok(())
}

/// The interface behind the default route. Ours is never that: its routes are
/// halves. Some networks have only IPv6.
pub fn physical_interface() -> Option<u32> {
    default_interface(AF_INET).or_else(|| default_interface(AF_INET6))
}

fn default_interface(family: ADDRESS_FAMILY) -> Option<u32> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: the table is only read after the call succeeded, within its stated
    // length, and freed once.
    unsafe {
        if GetIpForwardTable2(family, &mut table) != 0 {
            return None;
        }
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast(),
            (*table).NumEntries as usize,
        );
        let best = rows
            .iter()
            .filter(
                |row: &&windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2| {
                    row.DestinationPrefix.PrefixLength == 0
                },
            )
            .min_by_key(|row| {
                // What Windows compares: the route's metric plus its interface's.
                let mut interface: MIB_IPINTERFACE_ROW = std::mem::zeroed();
                interface.Family = family;
                interface.InterfaceIndex = row.InterfaceIndex;
                match GetIpInterfaceEntry(&mut interface) {
                    0 => u64::from(row.Metric) + u64::from(interface.Metric),
                    _ => u64::MAX,
                }
            })
            .map(|row| row.InterfaceIndex);
        FreeMibTable(table.cast());
        best
    }
}

/// The resolvers this computer would use without warren: those of the network
/// behind the default route.
pub fn resolvers() -> Vec<IpAddr> {
    let Some(physical) = physical_interface() else {
        return Vec::new();
    };
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    // u64s, for the alignment the structures need.
    let mut buffer = vec![0u64; 8 * 1024];
    let mut size = size_of_val(&buffer[..]) as u32;
    let mut found = Vec::new();
    // SAFETY: the buffer is as large as `size` says; the list inside it is only
    // followed after the call succeeded, and doesn't outlive it.
    unsafe {
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let family = u32::from(AF_UNSPEC);
        if GetAdaptersAddresses(family, flags, std::ptr::null(), first, &mut size) != 0 {
            return found;
        }
        let mut adapter = first.cast_const();
        while let Some(this) = adapter.as_ref() {
            if this.Anonymous1.Anonymous.IfIndex == physical {
                let mut server = this.FirstDnsServerAddress.cast_const();
                while let Some(entry) = server.as_ref() {
                    found.extend(ip_of(entry.Address.lpSockaddr));
                    server = entry.Next;
                }
            }
            adapter = this.Next;
        }
    }
    found
}

/// # Safety
/// `address` must be null or point to a socket address of the family it says.
unsafe fn ip_of(address: *const SOCKADDR) -> Option<IpAddr> {
    let family = address.as_ref()?.sa_family;
    match family {
        AF_INET => {
            let v4 = &*address.cast::<SOCKADDR_IN>();
            Some(Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes()).into())
        }
        AF_INET6 => {
            let v6 = &*address.cast::<SOCKADDR_IN6>();
            Some(Ipv6Addr::from(v6.sin6_addr.u.Byte).into())
        }
        _ => None,
    }
}
