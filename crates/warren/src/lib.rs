//! warren library surface: hub, node, wire, proxy, conn, and tls modules.
//!
//! Exposed as a lib (in addition to the `warren` binary) so integration tests
//! under `tests/` can drive the hub and node directly.

pub mod admin_ui;
pub mod conn;
pub mod dns;
pub mod egress;
pub mod hub;
pub mod identity;
pub mod joincode;
pub mod link;
pub mod logbuf;
pub mod mux;
pub mod node;
pub mod peers;
pub mod proxy;
pub mod proxy_cli;
pub mod socks5;
pub mod store;
pub mod tls;
pub mod upstream;
pub mod wire;
