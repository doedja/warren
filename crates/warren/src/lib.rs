//! warren library surface: hub, node, wire, proxy, conn, and tls modules.
//!
//! Exposed as a lib (in addition to the `warren` binary) so integration tests
//! under `tests/` can drive the hub and node directly.

pub mod admin_ui;
pub mod cli;
#[cfg(windows)]
mod closed_dir;
#[cfg(target_os = "linux")]
mod congestion;
pub mod conn;
mod countries;
pub mod daemon;
pub mod dns;
pub mod egress;
mod files;
pub mod hub;
pub mod identity;
pub mod ipc;
pub mod joincode;
pub mod link;
pub mod localproxy;
pub mod logbuf;
pub mod mux;
pub mod net;
pub mod node;
mod outbox;
pub mod peers;
pub mod proxy;
pub mod proxy_cli;
pub mod router;
pub mod service;
pub mod settings;
pub mod socks5;
mod splice;
pub mod store;
pub mod tls;
pub mod tray;
mod udp_names;
pub mod upstream;
pub mod wire;
