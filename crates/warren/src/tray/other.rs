//! A system without a menu warren knows how to use.

use std::sync::Arc;

use anyhow::Result;

use super::Shared;

pub async fn check() -> Result<()> {
    anyhow::bail!("warren has no menu for this system")
}

pub async fn run(_: Arc<Shared>) -> Result<()> {
    check().await
}

pub fn tell(_: &str) {}
pub fn copy(_: &str) {}
pub fn open(_: &str) {}
pub fn quit(_: &Shared) {}
