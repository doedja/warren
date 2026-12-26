//! The dashboard and its sign-in page, embedded in the binary.

/// The dashboard (one file, no external assets).
pub const DASHBOARD: &str = include_str!("admin_ui.html");
/// Served in place of the dashboard until someone signs in.
pub const SIGN_IN: &str = include_str!("sign_in.html");
