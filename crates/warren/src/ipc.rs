//! How the `warren` command talks to the warren service on the same computer:
//! one line of JSON each way. After a successful `Dial` the connection carries
//! raw bytes.
//!
//! On Unix this is a socket that only root and the operator can open. Windows
//! has no such thing in tokio's TCP-like form, so there it is a loopback port
//! plus a secret in a file only they can read.

use std::io;

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use warren_proto::Exit;

use crate::link::LinkState;
use crate::peers::Network;
use crate::router::Stream;
use crate::settings::{Change, Paths};

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Status,
    /// A `Status` now and after every change, for as long as the connection is
    /// open. Any byte sent on it asks for one more.
    Watch,
    Up(Change),
    Down,
    /// Send this computer's traffic through an exit; None stops that.
    Use(Option<String>),
    Dial {
        host: String,
        port: u16,
    },
    Leave,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Ok,
    Status(Box<Status>),
    Error(String),
}

/// Everything `warren status` shows.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Status {
    pub version: String,
    pub hub: Option<String>,
    pub name: String,
    pub share: bool,
    pub shields_up: bool,
    pub link: LinkState,
    /// Who is on the network. None while offline.
    pub network: Option<Network>,
    pub exit: Option<Exit>,
    /// The local proxy's address.
    pub proxy: Option<String>,
    pub interface: Interface,
    /// The hub's dashboard, if it is open to other computers.
    #[serde(default)]
    pub dashboard: Option<String>,
}

/// The network interface that lets every program use the network.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Interface {
    #[default]
    Off,
    On {
        name: String,
    },
    /// It can't work here; the local proxy still does.
    Unavailable {
        reason: String,
    },
}

/// Longest line accepted, far above any real one.
const MAX_LINE: usize = 4 * 1024 * 1024;

/// Read one line. Byte by byte, so nothing after it is swallowed.
pub async fn read_line<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut line = Vec::new();
    loop {
        match r.read_u8().await? {
            b'\n' => break,
            _ if line.len() >= MAX_LINE => return Err(io::ErrorKind::InvalidData.into()),
            byte => line.push(byte),
        }
    }
    serde_json::from_slice(&line).map_err(io::Error::from)
}

pub async fn write_line<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let mut line = serde_json::to_vec(msg)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    w.flush().await
}

/// A connection to the service, from whichever of this computer's services runs.
pub struct Client {
    stream: Stream,
}

impl Client {
    /// Connect to the service that has these files.
    pub async fn at(paths: &Paths) -> io::Result<Client> {
        let stream = transport::connect(paths).await?;
        Ok(Client {
            stream: Box::new(tokio::io::BufReader::new(stream)),
        })
    }

    /// Connect to the running service: the system's, else this user's own.
    /// `Ok(None)` when none is running.
    pub async fn connect() -> Result<Option<Client>> {
        for paths in [Paths::system(), Paths::user()] {
            match Client::at(&paths).await {
                Ok(client) => return Ok(Some(client)),
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    anyhow::bail!(
                        "warren was set up by another user of this computer; use {}",
                        if cfg!(windows) {
                            "an administrator terminal"
                        } else {
                            "sudo"
                        }
                    )
                }
                Err(_) => {}
            }
        }
        Ok(None)
    }

    /// Like [`Client::connect`], for commands that make no sense without it.
    pub async fn required() -> Result<Client> {
        Client::connect()
            .await?
            .context("warren isn't running here; start it with `warren up HUB`")
    }

    /// Send a request. An error reply becomes an error.
    pub async fn call(mut self, request: Request) -> Result<(Response, Stream)> {
        let exchange = async {
            write_line(&mut self.stream, &request).await?;
            read_line(&mut self.stream).await
        };
        match exchange.await.context("warren stopped answering")? {
            Response::Error(reason) => anyhow::bail!(reason),
            response => Ok((response, self.stream)),
        }
    }

    pub async fn status(self) -> Result<Status> {
        match self.call(Request::Status).await? {
            (Response::Status(status), _) => Ok(*status),
            _ => anyhow::bail!("unexpected answer from warren"),
        }
    }

    /// Hand every new status to `news` until the service goes away. Each time
    /// `ask` is notified, it is asked for one.
    pub async fn watch(
        mut self,
        mut news: impl FnMut(Status),
        ask: &tokio::sync::Notify,
    ) -> Result<()> {
        write_line(&mut self.stream, &Request::Watch).await?;
        let (mut from, mut to) = tokio::io::split(self.stream);
        let listen = async {
            loop {
                match read_line(&mut from).await? {
                    Response::Status(status) => news(*status),
                    _ => anyhow::bail!("unexpected answer from warren"),
                }
            }
        };
        let ask = async {
            loop {
                ask.notified().await;
                to.write_u8(b'\n').await?;
                to.flush().await?;
            }
        };
        tokio::select! {
            result = listen => result,
            result = ask => result,
        }
    }
}

pub use transport::Listener;

#[cfg(unix)]
mod transport {
    use std::io;
    use std::os::unix::fs::{chown, PermissionsExt};
    use std::path::PathBuf;

    use tokio::net::{UnixListener, UnixStream};

    use crate::settings::Paths;

    pub async fn connect(paths: &Paths) -> io::Result<UnixStream> {
        UnixStream::connect(&paths.socket).await
    }

    pub struct Listener {
        listener: UnixListener,
        path: PathBuf,
    }

    impl Listener {
        pub async fn bind(paths: &Paths) -> io::Result<Listener> {
            if connect(paths).await.is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "warren is already running",
                ));
            }
            let _ = std::fs::remove_file(&paths.socket);
            // Closed to others from the start, rather than a moment after.
            // SAFETY: umask only sets a number, and cannot fail.
            let before = unsafe { libc::umask(0o177) };
            let listener = UnixListener::bind(&paths.socket);
            // SAFETY: as above.
            unsafe { libc::umask(before) };
            let listener = listener?;
            std::fs::set_permissions(&paths.socket, std::fs::Permissions::from_mode(0o600))?;
            Ok(Listener {
                listener,
                path: paths.socket.clone(),
            })
        }

        /// Let this user (by id) control the service too.
        pub fn allow(&self, operator: &str) {
            if let Ok(uid) = operator.parse() {
                if let Err(error) = chown(&self.path, Some(uid), None) {
                    tracing::warn!(%error, "could not hand the control socket to its user");
                }
            }
        }

        pub async fn accept(&self) -> io::Result<UnixStream> {
            Ok(self.listener.accept().await?.0)
        }

        /// Whoever could open the socket may give orders.
        pub async fn admit(&self, stream: UnixStream) -> io::Result<UnixStream> {
            Ok(stream)
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(not(unix))]
mod transport {
    use std::io;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    use serde::{Deserialize, Serialize};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use crate::settings::Paths;

    #[derive(Serialize, Deserialize)]
    struct Door {
        port: u16,
        secret: String,
    }

    pub async fn connect(paths: &Paths) -> io::Result<TcpStream> {
        let door: Door = serde_json::from_slice(&std::fs::read(&paths.socket)?)?;
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, door.port)).await?;
        stream.write_all(door.secret.as_bytes()).await?;
        Ok(stream)
    }

    pub struct Listener {
        listener: TcpListener,
        path: PathBuf,
        secret: String,
    }

    impl Listener {
        pub async fn bind(paths: &Paths) -> io::Result<Listener> {
            if connect(paths).await.is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "warren is already running",
                ));
            }
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let secret = hex::encode(rand::random::<[u8; 32]>());
            let door = Door {
                port: listener.local_addr()?.port(),
                secret: secret.clone(),
            };
            // Written in place: a new file would lose the operator's permission.
            std::fs::write(&paths.socket, serde_json::to_vec(&door)?)?;
            Ok(Listener {
                listener,
                path: paths.socket.clone(),
                secret,
            })
        }

        /// Let this user control the service too. The directory is closed to
        /// everyone but administrators, see `service::protect`.
        pub fn allow(&self, operator: &str) {
            crate::service::allow_read(&self.path, operator);
        }

        pub async fn accept(&self) -> io::Result<TcpStream> {
            Ok(self.listener.accept().await?.0)
        }

        /// Any program can connect. Only who can read the file has the secret.
        pub async fn admit(&self, mut stream: TcpStream) -> io::Result<TcpStream> {
            let mut secret = vec![0; self.secret.len()];
            stream.read_exact(&mut secret).await?;
            if secret != self.secret.as_bytes() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(stream)
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::write(&self.path, b"");
        }
    }
}
