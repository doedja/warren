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

use super::{ct_eq, unix_now, AdminCtx, ApiError};

const COOKIE: &str = "warren_session";
const MAX_AGE_SECS: u32 = 30 * 24 * 60 * 60;

/// The cookie proves knowledge of the password without containing it. It stops
/// working at `until` (Unix seconds), and when the password changes.
fn cookie_value(token: &str, until: i64) -> String {
    let password = Sha256::digest(token.as_bytes());
    let mut hash = Sha256::new();
    hash.update(b"warren-session-v1");
    hash.update(until.to_be_bytes());
    hash.update(password);
    format!("{until}.{}", hex::encode(hash.finalize()))
}

fn valid(cookie: &str, token: &str, now: i64) -> bool {
    let until = cookie.split_once('.').and_then(|(t, _)| t.parse().ok());
    until.is_some_and(|until| {
        now < until && ct_eq(cookie.as_bytes(), cookie_value(token, until).as_bytes())
    })
}

/// Does this request carry a valid session cookie?
pub(super) fn signed_in(headers: &HeaderMap, token: &str) -> bool {
    let now = unix_now();
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .any(|(name, value)| name == COOKIE && valid(value, token, now))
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
    let until = unix_now() + i64::from(MAX_AGE_SECS);
    let cookie = cookie_value(&ctx.token, until);
    Ok(set_cookie(&cookie, MAX_AGE_SECS, https))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_ends_with_its_time_or_the_password() {
        let cookie = cookie_value("secret", 1000);
        assert!(valid(&cookie, "secret", 999));
        assert!(!valid(&cookie, "secret", 1000));
        assert!(!valid(&cookie, "changed", 999));
        // Moving the time doesn't help.
        let later = cookie.replacen("1000", "9000", 1);
        assert!(!valid(&later, "secret", 999));
        assert!(!valid("", "secret", 0));
    }
}
