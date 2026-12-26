//! Systems without an interface of their own here. The local proxy still works.

use std::io;
use std::net::{IpAddr, Ipv4Addr};

pub fn check() -> Result<(), String> {
    Err("no network interface on this system yet".into())
}

pub fn clean_up() {}

pub fn physical_interface() -> Option<u32> {
    None
}

pub fn resolvers() -> Vec<IpAddr> {
    Vec::new()
}

/// Never made: [`check`] always says no.
pub enum System {}
pub enum Device {}

impl System {
    pub fn start(_: Ipv4Addr) -> anyhow::Result<(System, Device)> {
        anyhow::bail!("no network interface on this system yet")
    }
    pub fn name(&self) -> &str {
        match *self {}
    }
    pub fn direct(&mut self, _: bool) -> anyhow::Result<()> {
        match *self {}
    }
    pub fn stop(&mut self) {
        match *self {}
    }
}

impl Device {
    pub async fn receive(&self, _: &mut [u8]) -> io::Result<usize> {
        match *self {}
    }
    pub fn try_receive(&self, _: &mut [u8]) -> Option<io::Result<usize>> {
        match *self {}
    }
    pub async fn send(&self, _: &[u8]) -> io::Result<()> {
        match *self {}
    }
}
