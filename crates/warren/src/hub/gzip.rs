//! Compressing what the dashboard downloads: the page when it opens, and the
//! state of the hub every few seconds after that.
//!
//! The size of a compressed answer says something about what is in it. Another
//! site could make a browser that remembers the admin password ask for one, so
//! only requests with the dashboard's own `X-Warren-Admin` header get their
//! answer compressed: other sites can't send it. The page itself has no secrets.

use std::io::Write;
use std::sync::LazyLock;

use axum::body::{to_bytes, Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use flate2::write::GzEncoder;
use flate2::Compression;
use tokio::task::spawn_blocking;

use crate::admin_ui::DASHBOARD;

/// Shorter answers fit in a packet or so either way.
const MIN_SIZE: u64 = 1024;

static PAGE: LazyLock<Bytes> = LazyLock::new(|| gzip(DASHBOARD.as_bytes(), Compression::best()));

fn gzip(data: &[u8], level: Compression) -> Bytes {
    let mut encoder = GzEncoder::new(Vec::new(), level);
    encoder
        .write_all(data)
        .and_then(|()| encoder.finish())
        .expect("writing to memory")
        .into()
}

/// Does `Accept-Encoding` name gzip, and not only to refuse it (`gzip;q=0`)?
fn accepted(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|coding| {
            let mut parts = coding.split(';').map(str::trim);
            let gzip = parts.next().is_some_and(|c| c.eq_ignore_ascii_case("gzip"));
            let weight = parts
                .filter_map(|part| part.split_once('='))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("q"))
                .map_or(Ok(1.0), |(_, weight)| weight.trim().parse::<f32>());
            gzip && weight.is_ok_and(|weight| weight > 0.0)
        })
}

fn varies(response: &mut Response) {
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
}

fn compressed(response: &mut Response) {
    let headers = response.headers_mut();
    headers.remove(header::CONTENT_LENGTH);
    headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
}

/// The dashboard, compressed once for everybody.
pub(super) async fn page(headers: &HeaderMap) -> Response {
    let small = match accepted(headers) {
        true => spawn_blocking(|| PAGE.clone()).await.ok(),
        false => None,
    };
    let mut response = match small {
        Some(small) => {
            let mut response = Html(small).into_response();
            compressed(&mut response);
            response
        }
        None => Html(DASHBOARD).into_response(),
    };
    varies(&mut response);
    response
}

/// Compress the answers the dashboard polls. Never one that a change returns,
/// which may hold a new password.
pub(super) async fn answers(request: Request, next: Next) -> Response {
    let dashboard =
        request.method() == Method::GET && request.headers().contains_key("x-warren-admin");
    let accepted = accepted(request.headers());
    let mut response = next.run(request).await;
    let long = response.body().size_hint().lower() >= MIN_SIZE;
    if !dashboard
        || !long
        || response.status() != StatusCode::OK
        || response.headers().contains_key(header::CONTENT_ENCODING)
    {
        return response;
    }
    varies(&mut response);
    if !accepted {
        return response;
    }
    let (parts, body) = response.into_parts();
    let small = match to_bytes(body, usize::MAX).await {
        // Megabytes with thousands of exits: not on a thread that carries traffic.
        Ok(data) => spawn_blocking(move || gzip(&data, Compression::fast())).await,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let Ok(small) = small else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut response = Response::from_parts(parts, Body::from(small));
    compressed(&mut response);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_request_that_wants_gzip_gets_it() {
        let accepted = |values: &[&'static str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(header::ACCEPT_ENCODING, HeaderValue::from_static(value));
            }
            accepted(&headers)
        };
        assert!(accepted(&["gzip"]));
        assert!(accepted(&["gzip, deflate, br, zstd"]));
        assert!(accepted(&["br;q=1.0, GZIP; Q=0.5"]));
        assert!(accepted(&["br", "gzip"]));
        assert!(!accepted(&[]));
        assert!(!accepted(&[""]));
        assert!(!accepted(&["br, deflate"]));
        assert!(!accepted(&["identity, *;q=0"]));
        assert!(!accepted(&["gzip;q=0"]));
        assert!(!accepted(&["br, gzip ; q = 0.000"]));
        assert!(!accepted(&["gzip;q=lots"]));
        assert!(!accepted(&["not-gzip"]));
    }
}
