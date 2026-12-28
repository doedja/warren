use crate::peers::{self, DeviceRef};
use crate::upstream::UpstreamSpec;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Persistent hub state. Upstream credentials are plaintext, like proxy-user
/// passwords, so operators must protect `warren.db` from untrusted readers.
pub struct Store {
    conn: Mutex<Connection>,
    /// The devices as last read, and the state of the database they were read in.
    devices: Mutex<Option<(Version, Arc<Devices>)>>,
}

/// Changes with every write to the database: the rows this connection has
/// changed, and SQLite's count of commits by others (`warren approve`).
type Version = (u64, i64);

#[derive(Clone, PartialEq, Eq)]
pub struct StoredUpstream {
    pub id: i64,
    pub name: String,
    pub spec: UpstreamSpec,
    pub group: Option<String>,
    pub enabled: bool,
    pub created: i64,
}

impl fmt::Debug for StoredUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredUpstream")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("spec", &self.spec) // spec already redacts password
            .field("group", &self.group)
            .field("enabled", &self.enabled)
            .field("created", &self.created)
            .finish()
    }
}

/// The last check that an external proxy passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamCheck {
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub latency_ms: Option<u32>,
    /// When, in Unix seconds.
    pub checked: i64,
}

/// An approved device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredNode {
    pub pubkey: String,
    pub name: String,
    pub approved_at: i64,
    /// May this device use the network (reach other devices, pick an exit), or
    /// does it only share its own connection? Always false for devices approved
    /// before 0.6, which joined when sharing was all a device could do.
    pub access: bool,
    /// Host part of the device's address on the network, once it has one.
    pub addr: Option<u16>,
}

/// The approved devices, and quick ways to find one.
#[derive(Default)]
pub struct Devices {
    pub all: Vec<StoredNode>,
    by_label: HashMap<String, usize>,
    by_addr: HashMap<u16, usize>,
}

impl Devices {
    fn new(all: Vec<StoredNode>) -> Self {
        let (mut by_label, mut by_addr) = (HashMap::new(), HashMap::new());
        for (at, node) in all.iter().enumerate() {
            // Before 0.6 two could join with names that differ too little. The
            // first one has the name then, also while it is offline.
            let since = |at: usize| (all[at].approved_at, all[at].addr);
            let earlier = |has: &mut usize| {
                if since(at) < since(*has) {
                    *has = at;
                }
            };
            by_label
                .entry(peers::label(&node.name))
                .and_modify(earlier)
                .or_insert(at);
            if let Some(addr) = node.addr {
                by_addr.entry(addr).and_modify(earlier).or_insert(at);
            }
        }
        Devices {
            all,
            by_label,
            by_addr,
        }
    }

    pub fn find(&self, device: &DeviceRef) -> Option<&StoredNode> {
        let at = match device {
            DeviceRef::Label(label) => self.by_label.get(label),
            DeviceRef::Addr(addr) => self.by_addr.get(addr),
        };
        at.map(|at| &self.all[*at])
    }
}

/// First device address handed out. Lower ones are reserved: 0 is the network,
/// 1 is the resolver every device runs for itself.
const FIRST_NODE_ADDR: u16 = 2;
/// Last usable device address (65535 is the broadcast address).
const LAST_NODE_ADDR: u16 = u16::MAX - 1;

/// How long to wait for another program that writes to the same database.
const BUSY: Duration = Duration::from_secs(5);
/// And how long when opening it. A disk can stand still for seconds, and a hub
/// that gives up then doesn't start.
const BUSY_OPENING: Duration = Duration::from_secs(30);

/// Add a column to a table created by an older version. SQLite has no
/// `ADD COLUMN IF NOT EXISTS`, so this belongs in a transaction that keeps other
/// programs from adding it in between.
fn add_column(tx: &Transaction, table: &str, column: &str, decl: &str) -> Result<()> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
        rusqlite::params![table, column],
        |row| row.get(0),
    )?;
    if !exists {
        tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    }
    Ok(())
}

/// Error returned when importing external proxies while no proxy users exist.
/// External proxies are never served without proxy authentication.
pub const NO_PROXY_USERS_ERR: &str =
    "add a proxy user first: external proxies are never served without authentication";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddUpstream {
    Inserted(i64),
    Duplicate(i64),
}

/// Missing fields retain their values; `Some(None)` explicitly clears a group.
#[derive(Default)]
pub struct UpstreamUpdate<'a> {
    pub name: Option<&'a str>,
    pub group: Option<Option<&'a str>>,
    pub enabled: Option<bool>,
    pub spec: Option<&'a UpstreamSpec>,
}

fn upstream_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredUpstream> {
    let scheme: String = row.get(2)?;
    let scheme = scheme.parse().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(StoredUpstream {
        id: row.get(0)?,
        name: row.get(1)?,
        spec: UpstreamSpec {
            scheme,
            host: row.get(3)?,
            port: row.get(4)?,
            username: row.get(5)?,
            password: row.get(6)?,
        },
        group: row.get(7)?,
        enabled: row.get(8)?,
        created: row.get(9)?,
    })
}

fn read_upstreams(conn: &Connection) -> Result<Vec<StoredUpstream>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, scheme, host, port, username, password, group_name, enabled, created
         FROM upstreams ORDER BY id",
    )?;
    let rows = stmt.query_map([], upstream_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// The names of both exit kinds in lowercase, for many questions at once. See
/// [`name_taken`].
fn names(conn: &Connection) -> Result<HashSet<String>> {
    let mut stmt =
        conn.prepare("SELECT name FROM upstreams UNION ALL SELECT name FROM node_keys")?;
    let names = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let names = names.map(|name| Ok(name?.to_ascii_lowercase()));
    names.collect()
}

fn upstream_id(conn: &Connection, spec: &UpstreamSpec) -> Result<Option<i64>> {
    Ok(conn
        .query_row(
            "SELECT id FROM upstreams
             WHERE scheme = ?1 AND lower(host) = lower(?2) AND port = ?3 AND username IS ?4
             ORDER BY id LIMIT 1",
            rusqlite::params![spec.scheme.as_str(), spec.host, spec.port, spec.username],
            |row| row.get(0),
        )
        .optional()?)
}

fn read_nodes(conn: &Connection) -> Result<Vec<StoredNode>> {
    let mut stmt =
        conn.prepare("SELECT pubkey, name, approved_at, COALESCE(access, 0), addr FROM node_keys")?;
    let rows = stmt.query_map([], |row| {
        Ok(StoredNode {
            pubkey: row.get(0)?,
            name: row.get(1)?,
            approved_at: row.get(2)?,
            access: row.get(3)?,
            addr: row.get(4)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Both exit kinds share a routing selector, including approved offline nodes.
fn name_taken(
    conn: &Connection,
    name: &str,
    except_upstream: Option<i64>,
    except_node: Option<&str>,
) -> Result<bool> {
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS (
            SELECT 1 FROM upstreams WHERE name = ?1 COLLATE NOCASE AND (?2 IS NULL OR id != ?2)
            UNION ALL
            SELECT 1 FROM node_keys WHERE name = ?1 COLLATE NOCASE AND (?3 IS NULL OR pubkey != ?3)
        )",
    )?;
    Ok(stmt.query_row(
        rusqlite::params![name, except_upstream, except_node],
        |row| row.get(0),
    )?)
}

/// Is `name` in use for this device, or too close to another device's to tell
/// apart as `NAME.warren`? A device may keep a name it already has: before 0.6,
/// `home_pc` and `home-pc` could both join.
fn device_name_taken(conn: &Connection, name: &str, pubkey: &str) -> Result<bool> {
    if name_taken(conn, name, None, Some(pubkey))? {
        return Ok(true);
    }
    // Nearly every question is about a device that is back under the name it has,
    // so don't read all the others for those.
    let label = peers::label(name);
    if label.is_empty() || is_called(conn, pubkey, name)? {
        return Ok(false);
    }
    let mut stmt = conn.prepare_cached("SELECT name FROM node_keys WHERE pubkey != ?1")?;
    let mut others = stmt.query([pubkey])?;
    while let Some(other) = others.next()? {
        if peers::label(&other.get::<_, String>(0)?) == label {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Is this device approved under exactly this name?
fn is_called(conn: &Connection, pubkey: &str, name: &str) -> Result<bool> {
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM node_keys WHERE pubkey = ?1 AND name = ?2)",
    )?;
    Ok(stmt.query_row([pubkey, name], |row| row.get(0))?)
}

/// What is settled about a device's address: the one it has, or that it gets none
/// because it isn't approved. None if it is still to be given one.
fn settled_addr(conn: &Connection, pubkey: &str) -> Result<Option<Option<u16>>> {
    let mut stmt = conn.prepare_cached("SELECT addr FROM node_keys WHERE pubkey = ?1")?;
    let device: Option<Option<u16>> = stmt.query_row([pubkey], |row| row.get(0)).optional()?;
    Ok(match device {
        None => Some(None),
        Some(None) => None,
        Some(addr) => Some(addr),
    })
}

/// What the approved devices are called in the network, which no two may share.
fn device_labels(conn: &Connection) -> Result<HashSet<String>> {
    let mut stmt = conn.prepare_cached("SELECT name FROM node_keys")?;
    let mut names = stmt.query([])?;
    let mut labels = HashSet::new();
    while let Some(row) = names.next()? {
        labels.insert(peers::label(&row.get::<_, String>(0)?));
    }
    labels.remove("");
    Ok(labels)
}

/// The addresses that devices can still get.
struct FreeAddrs {
    taken: HashSet<u16>,
    /// The last one given, and what the database has.
    last: u16,
    written: u16,
}

impl FreeAddrs {
    fn read(conn: &Connection) -> Result<Self> {
        let mut stmt = conn.prepare_cached("SELECT addr FROM node_keys WHERE addr IS NOT NULL")?;
        let taken = stmt
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let last = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'last_addr'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        Ok(FreeAddrs {
            taken,
            last,
            written: last,
        })
    }

    /// Give a device the next one. None if there is none left.
    fn give(&mut self, conn: &Connection, pubkey: &str) -> Result<Option<u16>> {
        let mut onwards =
            (self.last.saturating_add(1)..=LAST_NODE_ADDR).chain(FIRST_NODE_ADDR..=LAST_NODE_ADDR);
        let free = |a: &u16| *a >= FIRST_NODE_ADDR && !self.taken.contains(a);
        let Some(addr) = onwards.find(free) else {
            return Ok(None);
        };
        conn.prepare_cached("UPDATE node_keys SET addr = ?2 WHERE pubkey = ?1")?
            .execute(rusqlite::params![pubkey, addr])?;
        self.taken.insert(addr);
        self.last = addr;
        Ok(Some(addr))
    }

    /// Remember where to go on.
    fn write(&self, conn: &Connection) -> Result<()> {
        if self.last != self.written {
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('last_addr', ?1)
                 ON CONFLICT (key) DO UPDATE SET value = ?1",
                [self.last.to_string()],
            )?;
        }
        Ok(())
    }
}

fn validate_upstream_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 63
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        anyhow::bail!("upstream name must be 1 to 63 letters, digits, '.', '_', or '-'");
    }
    // Reject routing markers that would break user+NAME pinning
    for marker in ["-session-", "-region-", "-group-", "-type-"] {
        if name.contains(marker) {
            anyhow::bail!("upstream name may not contain '{marker}' (reserved routing selector)");
        }
    }
    Ok(())
}

/// A device that wants to join, and the code it has.
pub struct Joining {
    pub pubkey: String,
    pub name: String,
    pub token: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Joined {
    Yes,
    /// The name is in use, or too close to another one.
    NameTaken,
    /// There is no such code any more.
    CodeGone,
}

impl Store {
    pub fn open(path: &str) -> Result<Store> {
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(BUSY_OPENING)?;
        // All at once: each write by itself takes a slow disk many times as long.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS enroll_tokens (
                token TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS proxy_users (
                username TEXT PRIMARY KEY,
                password TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS node_keys (
                pubkey TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                approved_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS node_keys_name ON node_keys (name COLLATE NOCASE);
            CREATE TABLE IF NOT EXISTS pending_nodes (
                pubkey TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                code TEXT NOT NULL,
                first_seen INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS upstreams (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                scheme TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT,
                password TEXT,
                group_name TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS upstream_checks (
                id INTEGER PRIMARY KEY,
                exit_ip TEXT,
                country TEXT,
                city TEXT,
                latency_ms INTEGER,
                checked INTEGER NOT NULL
            );
            -- What a check found out ends with the proxy it was about, whoever
            -- changes that: also the command line, or an older version.
            CREATE TRIGGER IF NOT EXISTS upstream_gone AFTER DELETE ON upstreams BEGIN
                DELETE FROM upstream_checks WHERE id = OLD.id;
            END;
            CREATE TRIGGER IF NOT EXISTS upstream_edited
            AFTER UPDATE OF scheme, host, port, username, password, enabled ON upstreams
            WHEN (OLD.scheme, OLD.host, OLD.port, OLD.username, OLD.password, OLD.enabled)
                IS NOT (NEW.scheme, NEW.host, NEW.port, NEW.username, NEW.password, NEW.enabled)
            BEGIN
                DELETE FROM upstream_checks WHERE id = OLD.id;
            END;",
        )?;
        // 0.6: devices can use the network, not just share. Default 0 so that
        // upgrading never lets an already-enrolled device (or a join code already
        // handed out) reach the others; new rows say what was decided.
        // (On devices, NULL means nobody has decided yet.)
        add_column(&tx, "node_keys", "access", "INTEGER")?;
        add_column(&tx, "node_keys", "addr", "INTEGER")?;
        // The token a device joined with; its name is the device's group.
        add_column(&tx, "node_keys", "token", "TEXT")?;
        add_column(&tx, "enroll_tokens", "access", "INTEGER NOT NULL DEFAULT 0")?;
        // Older hubs stored a blank `WARREN_ENROLL_TOKEN` (Compose's default) as a
        // real token, which auto-approved any node that sent an empty one. Drop
        // such rows; devices already approved keep their keys.
        let purged = tx.execute(
            "DELETE FROM enroll_tokens WHERE trim(token, ' ' || char(9, 10, 13)) = ''",
            [],
        )?;
        if purged > 0 {
            tracing::warn!(
                purged,
                "removed blank enrollment token(s) left by an older version"
            );
        }
        tx.commit()?;
        conn.busy_timeout(BUSY)?;
        Ok(Store {
            conn: Mutex::new(conn),
            devices: Mutex::new(None),
        })
    }

    fn validate_selector_label(field: &str, name: &str) -> Result<()> {
        if name.is_empty() {
            anyhow::bail!("{field} cannot be empty");
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            anyhow::bail!(
                "{field} may only contain letters, digits, '.', '_', '-' (it is also the user-group-NAME routing selector)"
            );
        }
        for marker in ["-session-", "-region-", "-group-", "-type-"] {
            if name.contains(marker) {
                anyhow::bail!("{field} may not contain '{marker}' (reserved routing selector)");
            }
        }
        Ok(())
    }

    /// A token's name doubles as its group label and, through that, the
    /// `user-group-NAME` proxy-routing selector. So it must be selector-safe:
    /// a name with whitespace or `:`/`@`/`+`/`&` breaks the copied curl, and one
    /// containing `-region-`/`-session-`/`-group-` is swallowed by the
    /// higher-priority branches in `parse_route` and never routes as a group.
    /// Restrict to `[A-Za-z0-9._-]` (which also keeps it curl- and shell-safe)
    /// and forbid the reserved routing markers.
    pub fn validate_token_name(name: &str) -> Result<()> {
        Self::validate_selector_label("token name", name)
    }

    /// Upstream group labels share the `user-group-NAME` selector grammar with
    /// enrollment token names, but report "group name" in error messages so API
    /// clients and the dashboard show field-specific validation text.
    pub fn validate_group_name(name: &str) -> Result<()> {
        Self::validate_selector_label("group name", name)
    }

    /// An enrollment token is a secret that rides in newline-separated join
    /// codes and on command lines, so it must be non-empty and free of whitespace
    /// and control characters.
    pub fn validate_token(token: &str) -> Result<()> {
        if token.is_empty() {
            anyhow::bail!("enrollment token cannot be empty");
        }
        if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
            anyhow::bail!("enrollment token may not contain whitespace or control characters");
        }
        Ok(())
    }

    pub fn add_token(&self, token: &str, name: &str) -> Result<()> {
        Self::validate_token(token)?;
        Self::validate_token_name(name)?;
        let conn = self.conn.lock().unwrap();
        let created = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        conn.execute(
            // An existing token keeps its access setting: hubs configured with a
            // fixed token re-add it on every start.
            "INSERT INTO enroll_tokens (token, name, created, access) VALUES (?1, ?2, ?3, 1)
             ON CONFLICT (token) DO UPDATE SET name = ?2, created = ?3",
            rusqlite::params![token, name, created],
        )?;
        Ok(())
    }

    /// Whether devices that join with this token may use the network. False for
    /// an unknown token.
    pub fn token_access(&self, token: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT access FROM enroll_tokens WHERE token = ?1",
                rusqlite::params![token],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    /// Change what the NEXT devices joining with this token may do. Devices that
    /// already joined keep their own setting. Returns false if no such token.
    /// (2 stands for "yes, but not from the start"; see
    /// [`Self::grant_access_if_undecided`].)
    pub fn set_token_access(&self, token: &str, access: bool) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE enroll_tokens SET access = CASE
                 WHEN NOT ?2 THEN 0 WHEN access = 1 THEN 1 ELSE 2 END
             WHERE token = ?1",
            rusqlite::params![token, access],
        )?;
        Ok(updated > 0)
    }

    pub fn list_tokens(&self) -> Result<Vec<(String, String, i64)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT token, name, created FROM enroll_tokens")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    /// Rename a token (changes its group label). Returns false if no such token.
    pub fn rename_token(&self, token: &str, name: &str) -> Result<bool> {
        Self::validate_token_name(name)?;
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE enroll_tokens SET name = ?2 WHERE token = ?1",
            rusqlite::params![token, name],
        )?;
        Ok(updated > 0)
    }

    pub fn delete_token(&self, token: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let removed = conn.execute(
            "DELETE FROM enroll_tokens WHERE token = ?1",
            rusqlite::params![token],
        )?;
        Ok(removed > 0)
    }

    pub fn token_valid(&self, token: &str) -> Result<bool> {
        // A node that presents an empty token never matches one.
        if token.is_empty() {
            return Ok(false);
        }
        let conn = self.conn.lock().unwrap();
        let exists: bool = match conn.query_row(
            "SELECT 1 FROM enroll_tokens WHERE token = ?1",
            rusqlite::params![token],
            |_| Ok(()),
        ) {
            Ok(_) => true,
            Err(rusqlite::Error::QueryReturnedNoRows) => false,
            Err(e) => return Err(e.into()),
        };
        Ok(exists)
    }

    /// Validate a proxy username/password pair. `+` and the `-session-` /
    /// `-region-` / `-group-` markers are reserved in proxy usernames: clients
    /// append them to control routing, so a username containing one would be
    /// ambiguous at proxy-auth time. Reject at creation.
    pub fn validate_username(username: &str, password: &str) -> Result<()> {
        if username.is_empty() || password.is_empty() {
            anyhow::bail!("proxy username and password must both be non-empty");
        }
        if username.contains('+') {
            anyhow::bail!(
                "proxy username may not contain '+' (it is reserved for device selection)"
            );
        }
        if username.contains("-session-") {
            anyhow::bail!(
                "proxy username may not contain '-session-' (it is reserved for sticky sessions)"
            );
        }
        if username.contains("-region-") {
            anyhow::bail!(
                "proxy username may not contain '-region-' (it is reserved for region selection)"
            );
        }
        if username.contains("-group-") {
            anyhow::bail!(
                "proxy username may not contain '-group-' (it is reserved for node-group selection)"
            );
        }
        if username.contains("-type-") {
            anyhow::bail!(
                "proxy username may not contain '-type-' (it is reserved for exit-type selection)"
            );
        }
        Ok(())
    }

    pub fn add_user(&self, username: &str, password: &str) -> Result<()> {
        Self::validate_username(username, password)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO proxy_users (username, password) VALUES (?1, ?2)",
            rusqlite::params![username, password],
        )?;
        Ok(())
    }

    /// Create a new proxy user without overwriting an existing one. Returns
    /// `Ok(false)` when `username` already exists so the admin API can return
    /// 409 instead of silently replacing credentials.
    pub fn create_user(&self, username: &str, password: &str) -> Result<bool> {
        Self::validate_username(username, password)?;
        let conn = self.conn.lock().unwrap();
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO proxy_users (username, password) VALUES (?1, ?2)",
            rusqlite::params![username, password],
        )?;
        Ok(inserted > 0)
    }

    pub fn list_users(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT username FROM proxy_users")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    /// List all proxy users with their passwords and usernames. Used by the
    /// dashboard (which is admin-gated, so the passwords are no more exposed
    /// than the other secrets already shown there).
    pub fn list_users_with_passwords(&self) -> Result<Vec<(String, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT username, password FROM proxy_users")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    /// First proxy user as (username, password). Used to prefill the dashboard's
    /// copy commands (the dashboard is admin-gated, so the password is no more
    /// exposed than the other secrets already shown there).
    pub fn first_user(&self) -> Result<Option<(String, String)>> {
        let conn = self.conn.lock().unwrap();
        match conn.query_row(
            "SELECT username, password FROM proxy_users LIMIT 1",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        ) {
            Ok(t) => Ok(Some(t)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn delete_user(&self, username: &str) -> Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let users: i64 = tx.query_row("SELECT COUNT(*) FROM proxy_users", [], |row| row.get(0))?;
        let upstreams: i64 =
            tx.query_row("SELECT COUNT(*) FROM upstreams", [], |row| row.get(0))?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM proxy_users WHERE username = ?1)",
            [username],
            |row| row.get(0),
        )?;
        if users == 1 && upstreams > 0 && exists {
            anyhow::bail!("cannot delete the final proxy user while upstreams exist");
        }
        let removed = tx.execute(
            "DELETE FROM proxy_users WHERE username = ?1",
            rusqlite::params![username],
        )?;
        tx.commit()?;
        Ok(removed > 0)
    }

    pub fn check_user(&self, username: &str, password: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let matches: bool = match conn.query_row(
            "SELECT 1 FROM proxy_users WHERE username = ?1 AND password = ?2",
            rusqlite::params![username, password],
            |_| Ok(()),
        ) {
            Ok(_) => true,
            Err(rusqlite::Error::QueryReturnedNoRows) => false,
            Err(e) => return Err(e.into()),
        };
        Ok(matches)
    }

    /// Settings hold small persisted hub choices, including the generated admin token.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![key, value],
        )?;
        Ok(())
    }

    /// Import idempotently by endpoint and username. A password change requires
    /// an explicit edit so re-importing a list never silently replaces a secret.
    pub fn add_upstream(
        &self,
        name: &str,
        spec: &UpstreamSpec,
        group: Option<&str>,
    ) -> Result<AddUpstream> {
        let mut conn = self.conn.lock().unwrap();
        // CLI imports may run beside the hub. The transaction makes the dedupe
        // and shared-name checks atomic across separate database connections.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Enforce atomically inside the write transaction so a concurrent
        // `delete_user` cannot race with an upstream import to open a relay.
        let users: i64 = tx.query_row("SELECT COUNT(*) FROM proxy_users", [], |row| row.get(0))?;
        if users == 0 {
            anyhow::bail!("{NO_PROXY_USERS_ERR}");
        }
        if let Some(id) = upstream_id(&tx, spec)? {
            return Ok(AddUpstream::Duplicate(id));
        }
        validate_upstream_name(name)?;
        if let Some(group) = group {
            Self::validate_group_name(group)?;
        }
        if name_taken(&tx, name, None, None)? {
            anyhow::bail!("exit name is already in use");
        }
        tx.execute(
            "INSERT INTO upstreams
             (name, scheme, host, port, username, password, group_name, enabled, created)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
            rusqlite::params![
                name,
                spec.scheme.as_str(),
                spec.host,
                spec.port,
                spec.username,
                spec.password,
                group,
                Self::now()
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(AddUpstream::Inserted(id))
    }

    pub fn list_upstreams(&self) -> Result<Vec<StoredUpstream>> {
        read_upstreams(&self.conn.lock().unwrap())
    }

    pub fn get_upstream(&self, id: i64) -> Result<Option<StoredUpstream>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT id, name, scheme, host, port, username, password, group_name, enabled, created
                 FROM upstreams WHERE id = ?1",
                [id],
                upstream_from_row,
            )
            .optional()?)
    }

    /// Apply a partial edit atomically. Dedupe and name collisions are rejected
    /// before any field changes, including when the new name only changes case.
    pub fn update_upstream(&self, id: i64, update: UpstreamUpdate<'_>) -> Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT id, name, scheme, host, port, username, password, group_name, enabled, created
                 FROM upstreams WHERE id = ?1",
                [id],
                upstream_from_row,
            )
            .optional()?;
        let Some(existing) = existing else {
            return Ok(false);
        };
        let name = update.name.unwrap_or(&existing.name);
        validate_upstream_name(name)?;
        if name_taken(&tx, name, Some(id), None)? {
            anyhow::bail!("exit name is already in use");
        }
        let group = update.group.unwrap_or(existing.group.as_deref());
        if let Some(group) = group {
            Self::validate_group_name(group)?;
        }
        let spec = update.spec.unwrap_or(&existing.spec);
        if upstream_id(&tx, spec)?.is_some_and(|other_id| other_id != id) {
            anyhow::bail!("upstream endpoint and username are already imported");
        }
        tx.execute(
            "UPDATE upstreams SET name = ?2, scheme = ?3, host = ?4, port = ?5,
             username = ?6, password = ?7, group_name = ?8, enabled = ?9 WHERE id = ?1",
            rusqlite::params![
                id,
                name,
                spec.scheme.as_str(),
                spec.host,
                spec.port,
                spec.username,
                spec.password,
                group,
                update.enabled.unwrap_or(existing.enabled)
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Remove every currently-down upstream in one transaction.
    pub fn prune_upstreams(&self, ids: &[i64]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut removed = 0;
        for id in ids {
            removed += tx.execute("DELETE FROM upstreams WHERE id = ?1", [id])?;
        }
        tx.commit()?;
        Ok(removed)
    }

    /// Import valid proxy rows atomically after the API has checked parser-level errors.
    /// What is there already is read once, not for each row: everyone who needs the
    /// database waits for this.
    pub fn add_upstreams(
        &self,
        rows: &[(String, UpstreamSpec, Option<String>)],
    ) -> Result<Vec<std::result::Result<AddUpstream, String>>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let users: i64 = tx.query_row("SELECT COUNT(*) FROM proxy_users", [], |row| row.get(0))?;
        if users == 0 {
            anyhow::bail!("{NO_PROXY_USERS_ERR}");
        }
        let mut known = HashMap::new();
        for row in read_upstreams(&tx)? {
            known.entry(row.spec.endpoint()).or_insert(row.id);
        }
        let mut names = names(&tx)?;
        let mut insert = tx.prepare(
            "INSERT INTO upstreams
             (name, scheme, host, port, username, password, group_name, enabled, created)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
        )?;
        let mut outcomes = Vec::with_capacity(rows.len());
        for (name, spec, group) in rows {
            if let Some(id) = known.get(&spec.endpoint()) {
                outcomes.push(Ok(AddUpstream::Duplicate(*id)));
                continue;
            }
            if let Err(error) = validate_upstream_name(name) {
                outcomes.push(Err(error.to_string()));
                continue;
            }
            if let Some(group) = group {
                if let Err(error) = Self::validate_group_name(group) {
                    outcomes.push(Err(error.to_string()));
                    continue;
                }
            }
            if names.contains(&name.to_ascii_lowercase()) {
                outcomes.push(Err("exit name is already in use".to_string()));
                continue;
            }
            let id = insert.insert(rusqlite::params![
                name,
                spec.scheme.as_str(),
                spec.host,
                spec.port,
                spec.username,
                spec.password,
                group,
                Self::now()
            ])?;
            known.insert(spec.endpoint(), id);
            names.insert(name.to_ascii_lowercase());
            outcomes.push(Ok(AddUpstream::Inserted(id)));
        }
        drop(insert);
        tx.commit()?;
        Ok(outcomes)
    }

    /// The checks that external proxies passed, by proxy.
    pub fn upstream_checks(&self) -> Result<HashMap<i64, UpstreamCheck>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, exit_ip, country, city, latency_ms, checked FROM upstream_checks",
        )?;
        let rows = stmt.query_map([], |row| {
            let check = UpstreamCheck {
                exit_ip: row.get(1)?,
                country: row.get(2)?,
                city: row.get(3)?,
                latency_ms: row.get(4)?,
                checked: row.get(5)?,
            };
            Ok((row.get(0)?, check))
        })?;
        rows.collect::<rusqlite::Result<_>>().map_err(Into::into)
    }

    /// Note which checks these proxies passed, `None` for one that no longer
    /// passes. One that was edited or switched off meanwhile is left out.
    pub fn save_upstream_checks(
        &self,
        checks: &[(StoredUpstream, Option<UpstreamCheck>)],
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut passed = tx.prepare_cached(
                "INSERT OR REPLACE INTO upstream_checks
                 (id, exit_ip, country, city, latency_ms, checked)
                 SELECT id, ?2, ?3, ?4, ?5, ?6 FROM upstreams WHERE id = ?1
                 AND (scheme, host, port, username, password) IS (?7, ?8, ?9, ?10, ?11)
                 AND enabled",
            )?;
            let mut failed = tx.prepare_cached("DELETE FROM upstream_checks WHERE id = ?1")?;
            for (upstream, check) in checks {
                let Some(check) = check else {
                    failed.execute([upstream.id])?;
                    continue;
                };
                passed.execute(rusqlite::params![
                    upstream.id,
                    check.exit_ip,
                    check.country,
                    check.city,
                    check.latency_ms,
                    check.checked,
                    upstream.spec.scheme.as_str(),
                    upstream.spec.host,
                    upstream.spec.port,
                    upstream.spec.username,
                    upstream.spec.password,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_upstream(&self, id: i64) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.execute("DELETE FROM upstreams WHERE id = ?1", [id])? > 0)
    }

    /// Check both stored exit kinds, including disabled upstreams and offline nodes.
    pub fn name_taken(&self, name: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        name_taken(&conn, name, None, None)
    }

    /// The names [`Store::name_taken`] is true for, in lowercase.
    pub fn names(&self) -> Result<HashSet<String>> {
        names(&self.conn.lock().unwrap())
    }

    /// A number that is another one after someone else has written to the database,
    /// in this program or another. What this `Store` writes doesn't count.
    pub fn writes_elsewhere(&self) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.query_row("PRAGMA data_version", [], |row| row.get(0))?)
    }

    pub fn auth_required(&self) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM proxy_users", [], |row| row.get(0))?;
        Ok(count > 0)
    }

    // --- node keys (approved) -------------------------------------------------

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    /// Approve a node pubkey (and drop any matching pending entry), respecting
    /// the shared exit-name namespace just like automatic enrollment.
    pub fn approve_node(&self, pubkey: &str, name: &str, access: bool) -> Result<()> {
        if !self.approve_node_if_name_free(pubkey, name, access)? {
            anyhow::bail!("exit name is already in use");
        }
        Ok(())
    }

    /// Check and approve in one transaction so simultaneous imports and node
    /// enrollments cannot claim the same selector. The node's own key is excluded
    /// so reconnecting with its existing name remains valid.
    pub fn approve_node_if_name_free(
        &self,
        pubkey: &str,
        name: &str,
        access: bool,
    ) -> Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if device_name_taken(&tx, name, pubkey)? {
            return Ok(false);
        }
        tx.execute(
            // Keep the address of a device that is approved again.
            "INSERT INTO node_keys (pubkey, name, approved_at, access) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (pubkey) DO UPDATE SET name = ?2, approved_at = ?3, access = ?4",
            rusqlite::params![pubkey, name, Self::now(), access],
        )?;
        tx.execute(
            "DELETE FROM pending_nodes WHERE pubkey = ?1",
            rusqlite::params![pubkey],
        )?;
        tx.commit()?;
        Ok(true)
    }

    #[cfg(test)]
    pub fn execute_for_tests(&self, sql: &str) {
        self.conn.lock().unwrap().execute_batch(sql).unwrap();
    }

    /// Let devices in that have a code, with an address for each, and write them down
    /// together. The outcome is the same as for one after the other.
    pub fn join(&self, devices: &[Joining]) -> Result<Vec<Joined>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut labels = device_labels(&tx)?;
        let mut free = FreeAddrs::read(&tx)?;
        let mut outcomes = Vec::with_capacity(devices.len());
        for Joining {
            pubkey,
            name,
            token,
        } in devices
        {
            let access: Option<bool> = tx
                .prepare_cached("SELECT access FROM enroll_tokens WHERE token = ?1")?
                .query_row([token], |row| row.get(0))
                .optional()?;
            let Some(access) = access else {
                outcomes.push(Joined::CodeGone);
                continue;
            };
            let known: bool = tx
                .prepare_cached("SELECT EXISTS (SELECT 1 FROM node_keys WHERE pubkey = ?1)")?
                .query_row([pubkey], |row| row.get(0))?;
            let label = peers::label(name);
            let taken = match known {
                true => device_name_taken(&tx, name, pubkey)?,
                false => labels.contains(&label) || name_taken(&tx, name, None, Some(pubkey))?,
            };
            if taken {
                outcomes.push(Joined::NameTaken);
                continue;
            }
            // Keep the address of a device that is approved again.
            tx.prepare_cached(
                "INSERT INTO node_keys (pubkey, name, approved_at, access, token)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (pubkey) DO UPDATE
                 SET name = ?2, approved_at = ?3, access = ?4, token = ?5",
            )?
            .execute(rusqlite::params![pubkey, name, Self::now(), access, token])?;
            tx.prepare_cached("DELETE FROM pending_nodes WHERE pubkey = ?1")?
                .execute([pubkey])?;
            if known {
                // It may have given a name back.
                labels = device_labels(&tx)?;
            } else if !label.is_empty() {
                labels.insert(label);
            }
            if settled_addr(&tx, pubkey)?.is_none() {
                free.give(&tx, pubkey)?;
            }
            outcomes.push(Joined::Yes);
        }
        free.write(&tx)?;
        tx.commit()?;
        Ok(outcomes)
    }

    pub fn is_node_approved(&self, pubkey: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        match conn.query_row(
            "SELECT 1 FROM node_keys WHERE pubkey = ?1",
            rusqlite::params![pubkey],
            |_| Ok(()),
        ) {
            Ok(_) => Ok(true),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// True if any upstream or an approved node with another key uses `name`.
    /// The check also covers offline nodes, whose pins must remain unambiguous.
    pub fn node_name_taken_by_other(&self, name: &str, pubkey: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        device_name_taken(&conn, name, pubkey)
    }

    /// The approved devices, read again only after something was written.
    pub fn devices(&self) -> Result<Arc<Devices>> {
        let conn = self.conn.lock().unwrap();
        // First, so that a change during the reading is noticed next time.
        let others = conn
            .prepare_cached("PRAGMA data_version")?
            .query_row([], |row| row.get(0))?;
        let version = (conn.total_changes(), others);
        let mut kept = self.devices.lock().unwrap();
        if let Some((_, devices)) = kept.as_ref().filter(|(at, _)| *at == version) {
            return Ok(devices.clone());
        }
        let devices = Arc::new(Devices::new(read_nodes(&conn)?));
        *kept = Some((version, devices.clone()));
        Ok(devices)
    }

    pub fn list_nodes(&self) -> Result<Vec<StoredNode>> {
        read_nodes(&self.conn.lock().unwrap())
    }

    /// May this device use the network? False for an unknown key.
    pub fn node_access(&self, pubkey: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT COALESCE(access, 0) FROM node_keys WHERE pubkey = ?1",
                rusqlite::params![pubkey],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    pub fn set_node_access(&self, pubkey: &str, access: bool) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE node_keys SET access = ?2 WHERE pubkey = ?1",
            rusqlite::params![pubkey, access],
        )?;
        Ok(updated > 0)
    }

    /// Remember which token a device joined with, so it stays in that token's
    /// group without having to present it again.
    pub fn set_node_token(&self, pubkey: &str, token: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE node_keys SET token = ?2 WHERE pubkey = ?1",
            rusqlite::params![pubkey, token],
        )?;
        Ok(())
    }

    /// The group a device belongs to: the current name of the token it joined
    /// with. None if it was approved by hand or the token is gone or unnamed.
    pub fn node_group(&self, pubkey: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT t.name FROM node_keys n JOIN enroll_tokens t ON t.token = n.token
                 WHERE n.pubkey = ?1 AND t.name != ''",
                rusqlite::params![pubkey],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Let a device from before 0.6 use the network because it joined again with a
    /// new code, unless an admin has already said yes or no. A token that got the
    /// permission later doesn't count: it may be the one the device always had,
    /// and sends whenever it connects.
    pub fn grant_access_if_undecided(&self, pubkey: &str, token: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE node_keys SET access = 1 WHERE pubkey = ?1 AND access IS NULL
             AND EXISTS (SELECT 1 FROM enroll_tokens WHERE token = ?2 AND access = 1)",
            rusqlite::params![pubkey, token],
        )?;
        Ok(updated > 0)
    }

    /// Follow a device that reconnects under a new name, so its old name is free
    /// again. Returns false (and changes nothing) if another exit has the name.
    pub fn rename_node(&self, pubkey: &str, name: &str) -> Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        if is_called(&conn, pubkey, name)? {
            return Ok(true);
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if device_name_taken(&tx, name, pubkey)? {
            return Ok(false);
        }
        tx.execute(
            "UPDATE node_keys SET name = ?2 WHERE pubkey = ?1",
            rusqlite::params![pubkey, name],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// The host part of an approved device's address, assigning the next free one
    /// the first time. It stays with the key until the device is removed, and even
    /// then others get theirs from further on, so an address someone wrote down
    /// doesn't lead to another device soon. None if the key is not approved or
    /// every address is taken.
    pub fn node_addr(&self, pubkey: &str) -> Result<Option<u16>> {
        let mut conn = self.conn.lock().unwrap();
        // It never changes once it is there, so most need no transaction.
        if let Some(settled) = settled_addr(&conn, pubkey)? {
            return Ok(settled);
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(settled) = settled_addr(&tx, pubkey)? {
            return Ok(settled);
        }
        let mut free = FreeAddrs::read(&tx)?;
        let addr = free.give(&tx, pubkey)?;
        free.write(&tx)?;
        tx.commit()?;
        Ok(addr)
    }

    pub fn delete_node(&self, pubkey: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM node_keys WHERE pubkey = ?1",
            rusqlite::params![pubkey],
        )?;
        Ok(n > 0)
    }

    // --- pending nodes (awaiting approval) ------------------------------------

    /// Record a pubkey awaiting admin approval, or follow its new name if it is
    /// already waiting. Capped so an attacker flooding unsigned/invalid Hellos
    /// cannot grow the table without bound; once full, only already-pending keys
    /// are refreshed.
    pub fn add_pending(&self, pubkey: &str, name: &str, code: &str) -> Result<()> {
        const MAX_PENDING: i64 = 256;
        let conn = self.conn.lock().unwrap();
        let already: bool = conn
            .query_row(
                "SELECT 1 FROM pending_nodes WHERE pubkey = ?1",
                rusqlite::params![pubkey],
                |_| Ok(()),
            )
            .is_ok();
        if !already {
            let count: i64 =
                conn.query_row("SELECT COUNT(*) FROM pending_nodes", [], |r| r.get(0))?;
            if count >= MAX_PENDING {
                anyhow::bail!("pending-node table full ({MAX_PENDING}); approve or clear entries");
            }
        }
        conn.execute(
            "INSERT INTO pending_nodes (pubkey, name, code, first_seen) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (pubkey) DO UPDATE SET name = ?2",
            rusqlite::params![pubkey, name, code, Self::now()],
        )?;
        Ok(())
    }

    pub fn list_pending(&self) -> Result<Vec<(String, String, String, i64)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT pubkey, name, code, first_seen FROM pending_nodes")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_pending(&self, pubkey: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM pending_nodes WHERE pubkey = ?1",
            rusqlite::params![pubkey],
        )?;
        Ok(n > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passed_check_ends_with_the_proxy_it_was_about() {
        let store = Store::open(":memory:").unwrap();
        store.add_user("u", "p").unwrap();
        let spec = crate::upstream::parse_line("10.0.0.1:1:u:p", crate::upstream::Scheme::Http);
        let spec = spec.unwrap();
        store.add_upstream("exit", &spec, None).unwrap();
        let row = store.list_upstreams().unwrap().remove(0);
        let check = UpstreamCheck {
            exit_ip: Some("198.51.100.1".into()),
            country: None,
            city: None,
            latency_ms: Some(7),
            checked: 5,
        };
        let known = |store: &Store| store.upstream_checks().unwrap().remove(&row.id);
        // Whoever changes the proxy, also without this code.
        for (change, kept) in [
            ("UPDATE upstreams SET name = 'x', group_name = 'g'", true),
            ("UPDATE upstreams SET port = port", true),
            ("UPDATE upstreams SET port = 2", false),
            ("UPDATE upstreams SET password = NULL", false),
            ("UPDATE upstreams SET enabled = 0", false),
            ("DELETE FROM upstreams", false),
        ] {
            let before = store.list_upstreams().unwrap().remove(0);
            let enabled = "UPDATE upstreams SET enabled = 1";
            store.conn.lock().unwrap().execute_batch(enabled).unwrap();
            let save = [(before, Some(check.clone()))];
            store.save_upstream_checks(&save).unwrap();
            assert_eq!(known(&store), Some(check.clone()));
            store.conn.lock().unwrap().execute_batch(change).unwrap();
            assert_eq!(known(&store).is_some(), kept, "{change}");
            // A check of the proxy as it was before says nothing about it now.
            store.save_upstream_checks(&save).unwrap();
            assert_eq!(known(&store).is_some(), kept, "{change}");
        }
    }

    #[test]
    fn upstream_crud_dedupes_and_preserves_updates() -> Result<()> {
        use crate::upstream::{parse_line, Scheme};

        let store = Store::open(":memory:")?;
        store.add_user("u", "p")?;
        let spec = parse_line("socks5h://user:pass@Proxy.Example:1080", Scheme::Http).unwrap();
        let inserted = store.add_upstream("vendor", &spec, Some("residential"))?;
        let AddUpstream::Inserted(id) = inserted else {
            panic!("first import must insert");
        };
        let duplicate =
            parse_line("socks5h://user:other@proxy.example:1080", Scheme::Http).unwrap();
        assert_eq!(
            store.add_upstream("unused", &duplicate, None)?,
            AddUpstream::Duplicate(id)
        );
        assert_eq!(
            store.get_upstream(id)?.unwrap().spec.password.as_deref(),
            Some("pass")
        );
        assert!(store.name_taken("VENDOR")?);

        let replacement = parse_line("https://next.example:443", Scheme::Http).unwrap();
        assert!(store.update_upstream(
            id,
            UpstreamUpdate {
                name: Some("renamed"),
                group: Some(None),
                enabled: Some(false),
                spec: Some(&replacement),
            },
        )?);
        let updated = store.get_upstream(id)?.unwrap();
        assert_eq!(updated.name, "renamed");
        assert_eq!(updated.group, None);
        assert!(!updated.enabled);
        assert_eq!(updated.spec, replacement);
        assert_eq!(store.list_upstreams()?.len(), 1);
        assert!(!store.update_upstream(id + 10, UpstreamUpdate::default())?);
        assert!(store.delete_upstream(id)?);
        assert!(!store.delete_upstream(id)?);
        Ok(())
    }

    #[test]
    fn upstream_and_node_names_share_case_insensitive_namespace() -> Result<()> {
        use crate::upstream::{parse_line, Scheme};

        let store = Store::open(":memory:")?;
        store.add_user("u", "p")?;
        let spec = parse_line("proxy.example:80", Scheme::Http).unwrap();
        store.add_upstream("shared", &spec, None)?;
        assert!(store.node_name_taken_by_other("SHARED", "node-key")?);
        assert!(!store.approve_node_if_name_free("node-key", "Shared", true)?);
        assert!(store.approve_node_if_name_free("node-key", "device", true)?);
        assert!(store.name_taken("DEVICE")?);
        assert!(store
            .add_upstream(
                "DEVICE",
                &parse_line("other.example:80", Scheme::Http).unwrap(),
                None
            )
            .is_err());
        assert!(store
            .update_upstream(
                1,
                UpstreamUpdate {
                    name: Some("DeViCe"),
                    ..UpstreamUpdate::default()
                }
            )
            .is_err());
        assert!(store.node_name_taken_by_other("device", "other-node-key")?);
        Ok(())
    }

    #[test]
    fn upstream_batch_rolls_back_on_database_failure() -> Result<()> {
        let store = Store::open(":memory:")?;
        store.add_user("u", "p")?;
        store.conn.lock().unwrap().execute_batch(
            "CREATE TRIGGER reject_second_upstream BEFORE INSERT ON upstreams
             WHEN NEW.name = 'second' BEGIN SELECT RAISE(ABORT, 'fixture disk failure'); END;",
        )?;
        let first =
            crate::upstream::parse_line("proxy.example:8080", crate::upstream::Scheme::Http)
                .unwrap();
        let second =
            crate::upstream::parse_line("proxy.example:8081", crate::upstream::Scheme::Http)
                .unwrap();
        assert!(store
            .add_upstreams(&[
                ("first".into(), first, None),
                ("second".into(), second, None)
            ])
            .is_err());
        assert!(
            store.list_upstreams()?.is_empty(),
            "the first row must roll back when the batch fails"
        );
        Ok(())
    }

    #[test]
    fn many_upstreams_at_once_are_added_like_one_by_one() -> Result<()> {
        use rand::{seq::SliceRandom, Rng, SeedableRng};
        for seed in 0..100 {
            let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
            let mut rows = Vec::new();
            for _ in 0..30 {
                // Few of each, so that they meet in all ways.
                let mut any = |of: &[&str]| of.choose(&mut rng).unwrap().to_string();
                let name = any(&[
                    "a",
                    "A",
                    "b",
                    "c",
                    "d",
                    "e",
                    "Phone",
                    "not valid",
                    "x-type-y",
                ]);
                let group = any(&["", "", "g", "no good"]);
                let url = format!(
                    "{}://{}{}:{}",
                    any(&["http", "socks5"]),
                    any(&["", "u:1@", "u:2@", "U:1@"]),
                    any(&["host", "Host", "other"]),
                    any(&["1", "2"]),
                );
                let spec = crate::upstream::parse_line(&url, crate::upstream::Scheme::Http);
                rows.push((name, spec.unwrap(), Some(group).filter(|g| !g.is_empty())));
            }
            let new = || -> Result<Store> {
                let store = Store::open(":memory:")?;
                store.add_user("u", "p")?;
                store.approve_node("key", "phone", true)?;
                store.add_upstream("b", &rows[0].1, None)?;
                Ok(store)
            };
            let (one_by_one, at_once) = (new()?, new()?);
            let expected: Vec<_> = rows
                .iter()
                .map(|(name, spec, group)| {
                    let added = one_by_one.add_upstream(name, spec, group.as_deref());
                    added.map_err(|error| error.to_string())
                })
                .collect();
            let (first, second) = rows.split_at(rng.gen_range(0..30));
            let mut outcomes = at_once.add_upstreams(first)?;
            outcomes.extend(at_once.add_upstreams(second)?);
            assert_eq!(outcomes, expected);
            let list = |store: &Store| -> Result<Vec<_>> {
                let rows = store.list_upstreams()?.into_iter();
                Ok(rows
                    .map(|row| (row.id, row.name, row.spec, row.group))
                    .collect())
            };
            assert_eq!(list(&at_once)?, list(&one_by_one)?);
        }
        Ok(())
    }

    #[test]
    fn concurrent_user_deletions_preserve_one_login_with_upstreams() -> Result<()> {
        let directory =
            std::env::temp_dir().join(format!("warren-final-user-{}", rand::random::<u64>()));
        std::fs::create_dir(&directory)?;
        let path = directory.join("warren.db");
        let store = Store::open(path.to_str().unwrap())?;
        store.add_user("first", "p")?;
        store.add_user("second", "p")?;
        let spec = crate::upstream::parse_line("proxy.example:8080", crate::upstream::Scheme::Http)
            .unwrap();
        store.add_upstream("external", &spec, None)?;
        let other = Store::open(path.to_str().unwrap())?;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let other_barrier = barrier.clone();
        let deletion = std::thread::spawn(move || {
            other_barrier.wait();
            other.delete_user("first")
        });
        barrier.wait();
        let second = store.delete_user("second");
        let first = deletion.join().unwrap();
        assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
        assert_eq!(store.list_users()?.len(), 1);
        assert!(store.auth_required()?);
        drop(store);
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn settings_round_trip_and_overwrite() -> Result<()> {
        let store = Store::open(":memory:")?;
        assert_eq!(store.get_setting("admin_token")?, None);
        store.set_setting("admin_token", "first")?;
        store.set_setting("admin_token", "second")?;
        assert_eq!(store.get_setting("admin_token")?.as_deref(), Some("second"));
        Ok(())
    }

    #[test]
    fn test_basic() -> Result<()> {
        let store = Store::open(":memory:")?;
        store.add_user("u", "p")?;
        assert!(store.check_user("u", "p")?);
        assert!(!store.check_user("u", "x")?);
        assert!(store.auth_required()?);
        store.add_token("t", "n")?;
        assert!(store.token_valid("t")?);
        assert!(!store.token_valid("z")?);
        // A device's group is the current name of the token it joined with.
        store.approve_node("pk", "phone", true)?;
        assert_eq!(store.node_group("pk")?, None);
        store.set_node_token("pk", "t")?;
        assert_eq!(store.node_group("pk")?, Some("n".to_string()));
        assert!(store.rename_token("t", "residential")?);
        assert_eq!(store.node_group("pk")?, Some("residential".to_string()));
        assert!(!store.rename_token("z", "x")?);
        assert!(store.delete_token("t")?);
        assert!(!store.token_valid("t")?);
        assert_eq!(store.node_group("pk")?, None);
        Ok(())
    }

    /// Upgrading must not hand existing devices or tokens a permission nobody
    /// gave them: before 0.6 a node could only share.
    #[test]
    fn devices_and_tokens_from_before_access_stay_without_it() -> Result<()> {
        let path = std::env::temp_dir().join(format!("warren-access-{}.db", std::process::id()));
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        rusqlite::Connection::open(path)?.execute_batch(
            "CREATE TABLE enroll_tokens (token TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL);
             CREATE TABLE node_keys (pubkey TEXT PRIMARY KEY, name TEXT NOT NULL, approved_at INTEGER NOT NULL);
             INSERT INTO enroll_tokens VALUES ('old', 'old', 1);
             INSERT INTO node_keys VALUES ('pk', 'phone', 1);",
        )?;
        let store = Store::open(path)?;
        assert!(!store.node_access("pk")?);
        assert!(!store.token_access("old")?);
        // The hub re-adds its own token on every start; that is not consent.
        store.add_token("old", "old")?;
        assert!(!store.token_access("old")?);
        store.add_token("new", "new")?;
        assert!(store.token_access("new")?);
        // Switching the old token on is for devices that join from now on, not
        // for those that have always had it.
        assert!(store.set_token_access("old", true)?);
        assert!(store.token_access("old")?);
        store.grant_access_if_undecided("pk", "old")?;
        assert!(!store.node_access("pk")?);
        // A decision, once made, is not overruled by a token.
        assert!(store.set_node_access("pk", false)?);
        store.grant_access_if_undecided("pk", "new")?;
        assert!(!store.node_access("pk")?);
        assert!(store.set_node_access("pk", true)?);
        assert!(store.node_access("pk")?);
        // Addresses are stable and distinct.
        store.approve_node("pk2", "laptop", true)?;
        let (one, two) = (store.node_addr("pk")?, store.node_addr("pk2")?);
        assert_eq!((one, two), (Some(2), Some(3)));
        assert_eq!(one, store.node_addr("pk")?);
        // A removed device's address isn't the next one's.
        store.delete_node("pk2")?;
        store.approve_node("pk3", "tablet", true)?;
        assert_eq!(store.node_addr("pk3")?, Some(4));
        store.set_setting("last_addr", &LAST_NODE_ADDR.to_string())?;
        store.approve_node("pk4", "tv", true)?;
        assert_eq!(store.node_addr("pk4")?, Some(3));
        drop(store);
        let _ = std::fs::remove_file(path);
        Ok(())
    }

    /// A hub that starts for the first time, and a command beside it.
    #[test]
    fn programs_that_make_the_database_together_all_open_it() {
        let path = std::env::temp_dir().join(format!("warren-together-{}.db", std::process::id()));
        for _ in 0..20 {
            let _ = std::fs::remove_file(&path);
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|s| {
                for _ in 0..4 {
                    s.spawn(|| {
                        start.wait();
                        Store::open(path.to_str().unwrap()).unwrap();
                    });
                }
            });
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn two_devices_never_answer_to_one_name() -> Result<()> {
        let store = Store::open(":memory:")?;
        assert!(store.approve_node_if_name_free("a", "home-pc", true)?);
        for close in ["home_pc", "HOME.PC", "home-pc.local", "home-pc"] {
            assert!(
                !store.approve_node_if_name_free("b", close, true)?,
                "{close}"
            );
            assert!(store.node_name_taken_by_other(close, "b")?, "{close}");
        }
        assert!(store.approve_node_if_name_free("b", "nas", true)?);
        assert!(!store.rename_node("b", "home_pc")?);
        assert!(store.rename_node("a", "Home PC")?);
        // Two that joined before this was checked can both stay.
        store.conn.lock().unwrap().execute(
            "INSERT INTO node_keys (pubkey, name, approved_at) VALUES ('c', 'home_pc', 1)",
            [],
        )?;
        assert!(!store.node_name_taken_by_other("home_pc", "c")?);
        assert!(store.rename_node("a", "Home PC")?);
        // Names without a usable letter have no NAME.warren to share.
        assert!(store.approve_node_if_name_free("d", "电视", true)?);
        assert!(store.approve_node_if_name_free("e", "手机", true)?);
        Ok(())
    }

    #[test]
    fn a_device_that_comes_back_writes_nothing() -> Result<()> {
        let store = Store::open(":memory:")?;
        assert!(store.approve_node_if_name_free("a", "laptop", true)?);
        let addr = store.node_addr("a")?;
        let writes = || store.conn.lock().unwrap().total_changes();
        let before = writes();
        assert!(!store.node_name_taken_by_other("laptop", "a")?);
        assert!(store.rename_node("a", "laptop")?);
        assert_eq!(store.node_addr("a")?, addr);
        assert_eq!(writes(), before);
        // A new name is still written down, if only the case differs.
        assert!(store.rename_node("a", "Laptop")?);
        assert_eq!(store.list_nodes()?[0].name, "Laptop");
        Ok(())
    }

    /// Joining together against one after the other as before: random devices, names
    /// that clash in every way, codes that are gone, and devices that are known.
    #[test]
    fn joining_together_is_like_joining_one_after_the_other() -> Result<()> {
        use rand::{rngs::StdRng, Rng, SeedableRng};
        let names = [
            "nas", "NAS", "n-a-s", "home_pc", "home-pc", "Home PC", "exit", "EXIT", "电视", "手机",
            "", "a", "b", "c", "d", "e",
        ];
        let mut seen = HashSet::new();
        for seed in 0..300 {
            let mut random = StdRng::seed_from_u64(seed);
            let stores = [Store::open(":memory:")?, Store::open(":memory:")?];
            for store in &stores {
                store.add_user("u", "p")?;
                let spec = crate::upstream::parse_line("1.2.3.4:80", crate::upstream::Scheme::Http);
                store.add_upstream("Exit", &spec.unwrap(), None)?;
                store.add_token("one", "first")?;
                store.add_token("two", "second")?;
                store.set_token_access("two", false)?;
            }
            let [together, single] = &stores;
            for _ in 0..4 {
                let devices: Vec<_> = (0..random.gen_range(1..8))
                    .map(|_| Joining {
                        pubkey: format!("key-{}", random.gen_range(0..12)),
                        name: names[random.gen_range(0..names.len())].into(),
                        token: ["one", "two", "gone"][random.gen_range(0..3)].into(),
                    })
                    .collect();
                for store in &stores {
                    store.add_pending(&devices[0].pubkey, "waiting", "code")?;
                }
                let outcomes = together.join(&devices)?;
                for (device, outcome) in devices.iter().zip(outcomes) {
                    let Joining {
                        pubkey,
                        name,
                        token,
                    } = device;
                    let expected = if !single.token_valid(token)? {
                        Joined::CodeGone
                    } else if single.approve_node_if_name_free(
                        pubkey,
                        name,
                        single.token_access(token)?,
                    )? {
                        single.set_node_token(pubkey, token)?;
                        single.node_addr(pubkey)?;
                        Joined::Yes
                    } else {
                        Joined::NameTaken
                    };
                    assert_eq!(outcome, expected, "seed {seed}, {name:?}");
                    seen.insert(format!("{outcome:?}"));
                }
                let all = |store: &Store| -> Result<Vec<String>> {
                    let conn = store.conn.lock().unwrap();
                    let mut rows = Vec::new();
                    for sql in [
                        "SELECT pubkey || name || coalesce(token, '-') || access || addr
                         FROM node_keys ORDER BY pubkey",
                        "SELECT pubkey || name FROM pending_nodes ORDER BY pubkey",
                        "SELECT key || value FROM settings ORDER BY key",
                    ] {
                        let mut stmt = conn.prepare(sql)?;
                        let found = stmt.query_map([], |row| row.get(0))?;
                        rows.extend(found.collect::<rusqlite::Result<Vec<String>>>()?);
                    }
                    Ok(rows)
                };
                assert_eq!(all(together)?, all(single)?, "seed {seed}");
                // One leaves again, and its address is not the next one given.
                let gone = format!("key-{}", random.gen_range(0..12));
                assert_eq!(together.delete_node(&gone)?, single.delete_node(&gone)?);
            }
        }
        assert_eq!(seen.len(), 3);
        Ok(())
    }

    #[test]
    fn devices_are_read_again_after_every_change() -> Result<()> {
        let path = std::env::temp_dir().join(format!("warren-dev-{}.db", rand::random::<u64>()));
        let path = path.to_str().unwrap();
        let store = Store::open(path)?;
        let label = |name: &str| DeviceRef::Label(name.into());
        assert!(store.devices()?.find(&label("home-pc")).is_none());
        store.approve_node("a", "Home PC", true)?;
        let addr = store.node_addr("a")?.unwrap();
        let known = store.devices()?;
        assert_eq!(known.find(&label("home-pc")).unwrap().pubkey, "a");
        assert_eq!(known.find(&DeviceRef::Addr(addr)).unwrap().pubkey, "a");
        assert!(Arc::ptr_eq(&known, &store.devices()?), "read again");

        // By another process, like `warren approve`.
        let other = Store::open(path)?;
        other.approve_node("b", "phone", false)?;
        let known = store.devices()?;
        assert!(!known.find(&label("phone")).unwrap().access);
        other.set_node_access("b", true)?;
        assert!(store.devices()?.find(&label("phone")).unwrap().access);
        assert!(store.rename_node("a", "attic")?);
        assert!(store.devices()?.find(&label("home-pc")).is_none());
        assert!(store.delete_node("b")?);
        assert_eq!(store.devices()?.all, store.list_nodes()?);
        assert!(store.devices()?.find(&label("phone")).is_none());
        // Windows deletes no file that is still open.
        drop((store, other));
        let _ = std::fs::remove_file(path);
        Ok(())
    }

    #[test]
    fn devices_that_arrive_together_share_no_name_or_address() -> Result<()> {
        let store = Store::open(":memory:")?;
        std::thread::scope(|threads| {
            for thread in 0..4 {
                let store = &store;
                threads.spawn(move || {
                    for n in 0..100 {
                        // Each name is wanted by all four, spelled in two ways.
                        let name = format!("{}{n}", ["dev-", "Dev_"][thread % 2]);
                        let key = format!("{thread}/{n}");
                        let got = store.approve_node_if_name_free(&key, &name, true).unwrap();
                        assert_eq!(store.node_addr(&key).unwrap().is_some(), got);
                    }
                });
            }
        });
        let nodes = store.list_nodes()?;
        let labels: HashSet<_> = nodes.iter().map(|n| peers::label(&n.name)).collect();
        let addrs: HashSet<_> = nodes.iter().map(|n| n.addr.unwrap()).collect();
        assert_eq!((nodes.len(), labels.len(), addrs.len()), (100, 100, 100));
        Ok(())
    }

    #[test]
    fn of_two_devices_with_one_label_the_first_has_it() {
        let node = |pubkey: &str, name: &str, approved_at| StoredNode {
            pubkey: pubkey.into(),
            name: name.into(),
            approved_at,
            access: true,
            addr: None,
        };
        let nodes = vec![
            node("later", "home-pc", 2),
            node("first", "home_pc", 1),
            node("latest", "Home PC", 3),
        ];
        let found = Devices::new(nodes);
        let found = found.find(&DeviceRef::Label("home-pc".into())).unwrap();
        assert_eq!(found.pubkey, "first");
    }

    #[test]
    fn token_name_validation() {
        // The token name is the user-group-NAME selector, so it must be
        // selector-safe. Empty, whitespace, reserved markers, and proxy-URL
        // metachars are rejected on both create and rename.
        assert!(Store::validate_token_name("residential").is_ok());
        assert!(Store::validate_token_name("us-east_1.b").is_ok());
        assert!(Store::validate_token_name("").is_err());
        assert!(Store::validate_token_name("my group").is_err()); // space
        assert!(Store::validate_token_name("eu:1").is_err()); // colon
        assert!(Store::validate_token_name("a@b").is_err()); // at
        assert!(Store::validate_token_name("a+b").is_err()); // plus
        assert!(Store::validate_token_name("a&b").is_err()); // shell metachar
        assert!(Store::validate_token_name("x-region-y").is_err()); // reserved
        assert!(Store::validate_token_name("x-group-y").is_err()); // reserved
        let store = Store::open(":memory:").unwrap();
        assert!(store.add_token("tk", "bad name").is_err());
        assert!(store.add_token("tk", "good").is_ok());
        assert!(store.rename_token("tk", "x-session-y").is_err());
    }

    #[test]
    fn rejects_blank_tokens() {
        let store = Store::open(":memory:").unwrap();
        assert!(store.add_token("", "cli").is_err());
        assert!(store.add_token(" ", "cli").is_err());
        assert!(store.add_token("abc\n", "cli").is_err());
        assert!(store.add_token("a b", "cli").is_err());
        assert!(!store.token_valid("").unwrap());
        assert!(store.add_token("abc", "cli").is_ok());
        assert!(store.token_valid("abc").unwrap());
    }

    #[test]
    fn open_purges_blank_tokens_from_older_versions() {
        let dir = std::env::temp_dir().join(format!("warren-store-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("warren.db");
        let path = path.to_str().unwrap();
        {
            // Write rows the way an older version could, bypassing validation.
            let store = Store::open(path).unwrap();
            let conn = store.conn.lock().unwrap();
            for token in ["", " ", "\n", "keep"] {
                conn.execute(
                    "INSERT INTO enroll_tokens (token, name, created) VALUES (?1, 'cli', 0)",
                    rusqlite::params![token],
                )
                .unwrap();
            }
        }
        let store = Store::open(path).unwrap();
        let tokens: Vec<String> = store
            .list_tokens()
            .unwrap()
            .into_iter()
            .map(|(t, _, _)| t)
            .collect();
        assert_eq!(tokens, vec!["keep".to_string()]);
        assert!(!store.token_valid("").unwrap());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_group_in_username() {
        let store = Store::open(":memory:").unwrap();
        assert!(store.add_user("me-group-x", "p").is_err());
    }

    #[test]
    fn rejects_plus_in_username() {
        let store = Store::open(":memory:").unwrap();
        // `+` is reserved for device selection (user+device), so it must not be
        // a valid username, otherwise auth would be ambiguous.
        assert!(store.add_user("me+phone", "p").is_err());
        assert!(store.add_user("me", "p").is_ok());
    }

    #[test]
    fn rejects_empty_credentials() {
        let store = Store::open(":memory:").unwrap();
        assert!(store.add_user("", "p").is_err());
        assert!(store.add_user("u", "").is_err());
        assert!(store.add_user("u", "p").is_ok());
    }

    #[test]
    fn node_name_uniqueness() {
        let store = Store::open(":memory:").unwrap();
        store.approve_node("pk-a", "phone", true).unwrap();
        // Same name, different key -> taken. Case-insensitive.
        assert!(store.node_name_taken_by_other("phone", "pk-b").unwrap());
        assert!(store.node_name_taken_by_other("PHONE", "pk-b").unwrap());
        // The owning key is excluded, so its own reconnect is fine.
        assert!(!store.node_name_taken_by_other("phone", "pk-a").unwrap());
        // A free name is fine.
        assert!(!store.node_name_taken_by_other("laptop", "pk-b").unwrap());
    }

    #[test]
    fn atomic_approve_respects_name_ownership() {
        let store = Store::open(":memory:").unwrap();
        assert!(store
            .approve_node_if_name_free("pk-a", "phone", true)
            .unwrap());
        // Different key, same name (any case): refused, nothing inserted.
        assert!(!store
            .approve_node_if_name_free("pk-b", "PHONE", true)
            .unwrap());
        assert!(!store.is_node_approved("pk-b").unwrap());
        // Same key re-approving its own name: fine (reconnect path).
        assert!(store
            .approve_node_if_name_free("pk-a", "phone", true)
            .unwrap());
        // Free name: fine.
        assert!(store
            .approve_node_if_name_free("pk-b", "laptop", true)
            .unwrap());
    }

    #[test]
    fn pending_table_is_capped() {
        let store = Store::open(":memory:").unwrap();
        for i in 0..256 {
            store
                .add_pending(&format!("pk{i}"), "n", &format!("c{i}"))
                .unwrap();
        }
        // 257th distinct key is rejected once the table is full...
        assert!(store.add_pending("overflow", "n", "co").is_err());
        // ...but an already-pending key is still refreshed (no growth).
        assert!(store.add_pending("pk0", "n", "c0").is_ok());
    }

    #[test]
    fn canonical_ipv6_dedupe() -> Result<()> {
        use crate::upstream::{parse_line, Scheme};

        let store = Store::open(":memory:")?;
        store.add_user("u", "p")?;
        let spec1 = parse_line("socks5://[2001:0db8::1]:1080", Scheme::Http).unwrap();
        let spec2 = parse_line("socks5://[2001:db8::1]:1080", Scheme::Http).unwrap();

        // Both should dedupe because IPv6 is canonicalized
        let inserted = store.add_upstream("first", &spec1, None)?;
        let AddUpstream::Inserted(id) = inserted else {
            panic!("first import must insert");
        };

        let result = store.add_upstream("second", &spec2, None)?;
        assert_eq!(result, AddUpstream::Duplicate(id));
        Ok(())
    }

    #[test]
    fn routing_markers_rejected_in_upstream_names() {
        use crate::upstream::{parse_line, Scheme};

        let store = Store::open(":memory:").unwrap();
        store.add_user("u", "p").unwrap();
        let spec = parse_line("proxy.example:8080", Scheme::Http).unwrap();

        // Names containing routing markers should be rejected
        assert!(store
            .add_upstream("proxy-session-123", &spec, None)
            .is_err());
        assert!(store.add_upstream("proxy-region-us", &spec, None).is_err());
        assert!(store.add_upstream("proxy-group-test", &spec, None).is_err());
        assert!(store
            .add_upstream("proxy-type-external", &spec, None)
            .is_err());

        // But normal names are fine
        assert!(store.add_upstream("proxy-us-1", &spec, None).is_ok());
    }

    #[test]
    fn stored_upstream_debug_redacts_password() -> Result<()> {
        use crate::upstream::{parse_line, Scheme};

        let store = Store::open(":memory:")?;
        store.add_user("u", "p")?;
        let spec = parse_line("http://user:secret123@proxy.example:8080", Scheme::Http).unwrap();
        let inserted = store.add_upstream("test", &spec, None)?;
        let AddUpstream::Inserted(id) = inserted else {
            panic!("first import must insert");
        };

        let stored = store.get_upstream(id)?.unwrap();
        let debug_output = format!("{:?}", stored);
        assert!(!debug_output.contains("secret123"));
        assert!(debug_output.contains("***"));
        Ok(())
    }

    #[test]
    fn upstream_inserts_require_at_least_one_proxy_user() -> Result<()> {
        use crate::upstream::{parse_line, Scheme};

        let store = Store::open(":memory:")?;
        let spec = parse_line("http://proxy.example:8080", Scheme::Http).unwrap();
        let err = store.add_upstream("ext", &spec, None).unwrap_err();
        assert!(err.to_string().contains(NO_PROXY_USERS_ERR), "{err}");
        let batch_err = store
            .add_upstreams(&[("ext".to_string(), spec.clone(), None)])
            .unwrap_err();
        assert!(
            batch_err.to_string().contains(NO_PROXY_USERS_ERR),
            "{batch_err}"
        );
        assert!(store.list_upstreams()?.is_empty());

        store.add_user("u", "p")?;
        assert!(matches!(
            store.add_upstream("ext", &spec, None)?,
            AddUpstream::Inserted(_)
        ));
        Ok(())
    }
}
