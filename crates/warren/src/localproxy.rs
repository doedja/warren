//! The proxy on localhost. No password: only programs on this computer can reach
//! it, and the link to the hub already says who this device is. A username picks
//! the exit: `http://home-pc@localhost:1080`, `http://japan@localhost:1080`.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use tokio::io::{copy_bidirectional, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Duration};

use crate::router::Router;
use crate::{proxy, socks5};

const PORT: u16 = 1080;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Listen on the first free port from 1080 up and serve until dropped. Returns
/// the port along with the future that does the serving.
pub async fn start(router: Router) -> Result<(u16, impl std::future::Future<Output = ()>)> {
    let (port, v4, v6) = bind().await?;
    let serve = async move {
        match v6 {
            Some(v6) => tokio::join!(accept(v4, router.clone()), accept(v6, router)).0,
            None => accept(v4, router).await,
        }
    };
    Ok((port, serve))
}

/// `localhost` may mean either loopback address, so take the same port on both
/// where IPv6 exists.
async fn bind() -> Result<(u16, TcpListener, Option<TcpListener>)> {
    let mut last = None;
    for port in PORT..PORT + 20 {
        match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            Ok(v4) => match TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    last = Some(error);
                }
                v6 => return Ok((port, v4, v6.ok())),
            },
            Err(error) => last = Some(error),
        }
    }
    Err(last.expect("at least one port was tried")).context("no free port for the local proxy")
}

async fn accept(listener: TcpListener, router: Router) {
    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                let router = router.clone();
                tokio::spawn(async move {
                    if let Err(error) = serve(client, router).await {
                        tracing::debug!(%error, "local proxy connection ended");
                    }
                });
            }
            Err(error) => {
                // Out of file descriptors, most likely. Give some a chance to close.
                tracing::warn!(%error, "local proxy accept failed");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn serve(client: TcpStream, router: Router) -> Result<()> {
    let _ = client.set_nodelay(true);
    let mut first = [0u8; 1];
    if timeout(HANDSHAKE_TIMEOUT, client.peek(&mut first)).await?? == 0 {
        return Ok(());
    }
    if first[0] == 5 {
        serve_socks(client, router).await
    } else {
        serve_http(client, router).await
    }
}

/// The exit a username asks for. Some programs insist on one, so names that say
/// nothing are ignored.
fn wanted(username: &str) -> Option<&str> {
    let name = username.trim();
    (!name.is_empty() && !name.eq_ignore_ascii_case("warren")).then_some(name)
}

async fn serve_socks(mut client: TcpStream, router: Router) -> Result<()> {
    let username = Arc::new(Mutex::new(String::new()));
    let heard = username.clone();
    let take_username = move |user: &str, _: &str| {
        *heard.lock().unwrap() = user.to_string();
        true
    };
    let request = timeout(
        HANDSHAKE_TIMEOUT,
        socks5::negotiate_optional(&mut client, &take_username),
    )
    .await??;
    let (host, port) = match request {
        Some(socks5::Socks5Req::Connect { host, port }) => (host, port),
        Some(socks5::Socks5Req::UdpAssociate) => {
            socks5::write_reply(&mut client, socks5::REP_CMD_NOT_SUPPORTED).await?;
            return Ok(());
        }
        None => return Ok(()),
    };
    let username = username.lock().unwrap().clone();
    match router.connect(&host, port, wanted(&username)).await {
        Ok(mut target) => {
            socks5::write_reply(&mut client, socks5::REP_SUCCESS).await?;
            copy_bidirectional(&mut client, &mut target).await?;
        }
        Err(reason) => {
            tracing::debug!(%host, port, %reason, "local proxy could not connect");
            socks5::write_reply(&mut client, socks5::REP_GENERAL_FAILURE).await?;
        }
    }
    Ok(())
}

async fn serve_http(mut client: TcpStream, router: Router) -> Result<()> {
    let request = timeout(HANDSHAKE_TIMEOUT, proxy::read_request(&mut client)).await??;
    let username = request
        .authorization()
        .and_then(proxy::parse_basic)
        .map(|(user, _)| user)
        .unwrap_or_default();
    let tunnel = request.method.eq_ignore_ascii_case("CONNECT");
    // Only requests that are unmistakably for a proxy. A web page can make a
    // browser send ordinary ones here, and those end at this refusal.
    let target = if tunnel {
        proxy::split_connect_target(&request.target).map(|(host, port)| (host, port, Vec::new()))
    } else {
        proxy::forward_request(&request)
    };
    let Some((host, port, head)) = target else {
        return refuse(&mut client, "400 Bad Request", "this is a proxy").await;
    };
    match router.connect(&host, port, wanted(&username)).await {
        Ok(mut target) => {
            if tunnel {
                proxy::write_established(&mut client).await?;
            } else {
                target.write_all(&head).await?;
            }
            copy_bidirectional(&mut client, &mut target).await?;
            Ok(())
        }
        Err(reason) => refuse(&mut client, "502 Bad Gateway", &reason).await,
    }
}

/// Say no, and why, where a person will see it: the body of the response.
async fn refuse(client: &mut TcpStream, status: &str, reason: &str) -> Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\nwarren: {reason}\n",
        reason.len() + "warren: \n".len()
    );
    client.write_all(response.as_bytes()).await?;
    client.shutdown().await?;
    Ok(())
}

/// Where programs should point their proxy settings.
pub fn url(port: u16) -> String {
    format!("http://localhost:{port}")
}
