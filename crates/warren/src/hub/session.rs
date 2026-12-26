//! Signing in to the dashboard.
//!
//! The admin password can arrive three ways: HTTP Basic (scripts, curl), the
//! sign-in form, or a `#key=` link printed by the hub. The part after `#` never
//! leaves the browser, so the password stays out of access logs. The form and
//! the link both end in a cookie, which also lets an approval link opened later
//! work without signing in again.

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::time::Duration;

use super::{ct_eq, AdminCtx, ApiError};

const COOKIE: &str = "warren_session";
const MAX_AGE_SECS: u32 = 30 * 24 * 60 * 60;

/// The cookie proves knowledge of the password without containing it, and stops
/// working when the password changes.
fn cookie_value(token: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"warren-session-v1");
    hash.update(token.as_bytes());
    hex::encode(hash.finalize())
}

/// Does this request carry a valid session cookie?
pub(super) fn signed_in(headers: &HeaderMap, token: &str) -> bool {
    let want = cookie_value(token);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .any(|(name, value)| name == COOKIE && ct_eq(value.as_bytes(), want.as_bytes()))
}

/// The sign-in page, served in place of the dashboard. It has no Basic
/// challenge, so the browser shows the page instead of its own prompt.
pub(super) fn sign_in_page() -> Response {
    (StatusCode::UNAUTHORIZED, Html(crate::admin_ui::SIGN_IN)).into_response()
}

#[derive(Deserialize)]
pub(super) struct SignIn {
    password: String,
}

/// Exchange the password for a session cookie. The cookie is `Lax` so a link to
/// the dashboard from elsewhere arrives signed in; changes still need the
/// `X-Warren-Admin` header, which another site cannot send.
pub(super) async fn sign_in(
    State(ctx): State<AdminCtx>,
    headers: HeaderMap,
    Json(req): Json<SignIn>,
) -> Result<Response, ApiError> {
    if !ct_eq(req.password.trim().as_bytes(), ctx.token.as_bytes()) {
        // Slow down guessing against a password someone picked themselves.
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "wrong password"));
    }
    // Behind a TLS proxy, keep the cookie off plain HTTP.
    let https = headers
        .get("x-forwarded-proto")
        .is_some_and(|proto| proto.as_bytes().eq_ignore_ascii_case(b"https"));
    Ok(set_cookie(&cookie_value(&ctx.token), MAX_AGE_SECS, https))
}

pub(super) async fn sign_out() -> Response {
    set_cookie("", 0, false)
}

fn set_cookie(value: &str, max_age: u32, secure: bool) -> Response {
    let secure = if secure { "; Secure" } else { "" };
    let cookie =
        format!("{COOKIE}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}");
    (StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response()
}
