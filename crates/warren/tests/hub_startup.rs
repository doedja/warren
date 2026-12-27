//! Exercise real CLI environment handling without changing the test process env.
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("warren-startup-{}", rand::random::<u64>()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Hub(Child);

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn startup(dir: &TestDir, token: Option<&str>, address: Option<&str>) -> String {
    startup_with(dir, token, address, &[])
}

fn startup_with(
    dir: &TestDir,
    token: Option<&str>,
    address: Option<&str>,
    env: &[(&str, &str)],
) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_warren"));
    cmd.args([
        "hub",
        "--listen",
        "127.0.0.1:0",
        "--proxy-listen",
        "127.0.0.1:0",
    ])
    .arg("--db")
    .arg(dir.0.join("warren.db"))
    .arg("--tls-cert-dir")
    .arg(&dir.0)
    .env_remove("WARREN_ENROLL_TOKEN")
    .env_remove("WARREN_PUBLIC_NODE_ADDR")
    .env_remove("WARREN_ADMIN_LISTEN")
    .env_remove("WARREN_ADMIN_TOKEN")
    .env_remove("WARREN_PUBLIC_PROXY_ADDR")
    .env("WARREN_PROXY_USER", "test")
    .env("WARREN_PROXY_PASS", "test")
    .env("RUST_LOG", "info")
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    if let Some(token) = token {
        cmd.env("WARREN_ENROLL_TOKEN", token);
    }
    if let Some(address) = address {
        cmd.env("WARREN_PUBLIC_NODE_ADDR", address);
    }
    cmd.envs(env.iter().copied());
    let mut hub = Hub(cmd.spawn().unwrap());
    let stdout = hub.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut output = String::new();
    loop {
        let line = rx
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            .unwrap_or_else(|err| panic!("hub startup failed: {err}; output:\n{output}"));
        output.push_str(&line);
        output.push('\n');
        if line.contains("warren hub up") {
            break;
        }
    }
    drop(hub);
    reader.join().unwrap();
    output
}

fn printed<'a>(output: &'a str, prefix: &str) -> &'a str {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(prefix))
        .unwrap()
        .trim()
}

/// The code in the "add device" command.
fn join_code(output: &str) -> warren::joincode::Join {
    let command = printed(output, "add device ");
    assert!(command.starts_with("curl "), "{command}");
    warren::joincode::decode(command.rsplit(' ').next().unwrap()).unwrap()
}

fn extract_enroll_token(output: &str) -> String {
    join_code(output).token.unwrap()
}

/// The dashboard link signs in by itself: http://...:9000/#key=TOKEN
fn extract_admin_token(output: &str) -> &str {
    printed(output, "dashboard ")
        .split_once("/#key=")
        .unwrap()
        .1
}

fn db_path(dir: &TestDir) -> String {
    dir.0.join("warren.db").to_str().unwrap().to_string()
}

/// Store an empty enrollment token the way older versions did, bypassing the
/// validation that now rejects it.
fn seed_legacy_empty_token(dir: &TestDir) {
    drop(warren::store::Store::open(&db_path(dir)).unwrap());
    rusqlite::Connection::open(db_path(dir))
        .unwrap()
        .execute(
            "INSERT INTO enroll_tokens (token, name, created) VALUES ('', 'cli', 0)",
            [],
        )
        .unwrap();
}

#[test]
fn unset_and_empty_tokens_generate_and_reuse_a_secret() {
    for token in [None, Some(""), Some(" \n")] {
        let dir = TestDir::new();
        let output = startup(&dir, token, None);
        let secret = extract_enroll_token(&output);
        assert!(!secret.is_empty());
        let restarted = startup(&dir, token, None);
        assert_eq!(extract_enroll_token(&restarted), secret);
        let store = warren::store::Store::open(dir.0.join("warren.db").to_str().unwrap()).unwrap();
        assert_eq!(store.list_tokens().unwrap().len(), 1);
        assert!(!store.token_valid("").unwrap());
    }
}

#[test]
fn join_command_contains_public_address_token_and_tls_pin() {
    for token in [Some("explicit-secret"), Some("explicit-secret\n"), Some("")] {
        let dir = TestDir::new();
        let output = startup(&dir, token, Some("hub.example.com:7000"));
        let join = join_code(&output);
        assert_eq!(join.hub, "hub.example.com:7000");
        assert!(join.tls);
        assert_eq!(
            join.fingerprint.as_deref(),
            Some(
                warren::tls::load_fingerprint_from_dir(dir.0.to_str().unwrap())
                    .unwrap()
                    .as_str()
            )
        );
        let secret = join.token.unwrap();
        assert!(!secret.is_empty());
        if token != Some("") {
            assert_eq!(secret, "explicit-secret");
        }
    }
}

#[test]
fn unset_and_empty_public_addresses_omit_join_command() {
    // With auto-detection, the hub may or may not get a public IP depending
    // on the network environment. We test that either:
    // 1. A join code is shown (auto-detection succeeded), OR
    // 2. The fallback hint is shown (auto-detection failed)
    for address in [None, Some(""), Some(" ")] {
        let output = startup(&TestDir::new(), None, address);
        // Either auto-detection worked and we got a join code, or we got the hint
        let has_join_code = output.contains("| sh -s -- up ");
        let has_hint = output.contains("set --public-node-addr");
        assert!(
            has_join_code || has_hint,
            "expected either join code or hint, got neither"
        );
    }
}

#[test]
fn legacy_empty_token_is_removed_and_a_secret_minted() {
    let dir = TestDir::new();
    seed_legacy_empty_token(&dir);
    let output = startup(&dir, Some(""), Some("hub.example.com:7000"));
    let secret = extract_enroll_token(&output);
    assert!(!secret.is_empty());
    let store = warren::store::Store::open(&db_path(&dir)).unwrap();
    let tokens = store.list_tokens().unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].0, secret);
    assert!(!store.token_valid("").unwrap());
}

#[test]
fn legacy_empty_token_does_not_shadow_an_explicit_one() {
    let dir = TestDir::new();
    seed_legacy_empty_token(&dir);
    let output = startup(&dir, Some("explicit-secret"), Some("hub.example.com:7000"));
    assert_eq!(extract_enroll_token(&output), "explicit-secret");
    let store = warren::store::Store::open(&db_path(&dir)).unwrap();
    assert_eq!(store.list_tokens().unwrap().len(), 1);
    assert!(!store.token_valid("").unwrap());
}

#[test]
fn blank_optional_settings_are_unset() {
    // Each of these used to be taken literally: an empty admin listen address
    // failed to bind, and an empty proxy login failed validation.
    let output = startup_with(
        &TestDir::new(),
        None,
        None,
        &[
            ("WARREN_ADMIN_LISTEN", ""),
            ("WARREN_ADMIN_TOKEN", ""),
            ("WARREN_PUBLIC_PROXY_ADDR", ""),
            ("WARREN_PROXY_USER", ""),
            ("WARREN_PROXY_PASS", " "),
        ],
    );
    // New format: "proxy       http://warren:TOKEN@IP:PORT"
    // Check that proxy line contains warren user
    assert!(output.contains("warren:"), "proxy should use warren user");
}

#[test]
fn admin_token_persists_across_restarts() {
    // Start hub twice, verify the admin token stays the same
    let dir = TestDir::new();

    // First start
    let output1 = startup(&dir, None, Some("hub.example.com:7000"));
    let token1 = extract_admin_token(&output1);
    assert!(!token1.is_empty());

    // Second start (same DB)
    let output2 = startup(&dir, None, Some("hub.example.com:7000"));
    let token2 = extract_admin_token(&output2);

    // Token should be the same
    assert_eq!(token1, token2, "admin token should persist across restarts");
}

#[test]
fn admin_token_can_be_overridden() {
    // Verify that env var overrides the stored token
    let dir = TestDir::new();

    // First start with generated token
    let output1 = startup(&dir, None, Some("hub.example.com:7000"));
    let _token1 = extract_admin_token(&output1);

    // Second start with explicit override
    let output2 = startup_with(
        &dir,
        None,
        Some("hub.example.com:7000"),
        &[("WARREN_ADMIN_TOKEN", "my-override-token")],
    );
    let token2 = extract_admin_token(&output2);

    // Token should be the override
    assert_eq!(
        token2, "my-override-token",
        "admin token should be overridden"
    );
    let output3 = startup(&dir, None, Some("hub.example.com:7000"));
    assert_eq!(extract_admin_token(&output3), "my-override-token");
}

#[test]
fn info_flag_shows_stored_values() {
    // Start hub to populate DB
    let dir = TestDir::new();
    let _ = startup(&dir, Some("test-token"), Some("hub.example.com:7000"));

    // Run with --info flag
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_warren"))
        .args(["hub", "--info"])
        .arg("--db")
        .arg(dir.0.join("warren.db"))
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Should show the stored token
    assert!(stdout.contains("test-token"), "should show stored token");
    // Should show the banner header
    assert!(stdout.contains("warren hub is ready"), "should show banner");
}

#[test]
fn proxy_file_imports_on_fresh_zero_flag_hub() {
    let dir = TestDir::new();
    let proxy_file = dir.0.join("proxies.txt");
    std::fs::write(&proxy_file, "http://127.0.0.1:18081\n").unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_warren"));
    cmd.args([
        "hub",
        "--listen",
        "127.0.0.1:0",
        "--proxy-listen",
        "127.0.0.1:0",
        "--no-dashboard",
    ])
    .arg("--db")
    .arg(dir.0.join("warren.db"))
    .arg("--tls-cert-dir")
    .arg(&dir.0)
    .arg("--proxy-file")
    .arg(&proxy_file)
    .env_remove("WARREN_ENROLL_TOKEN")
    .env_remove("WARREN_ADMIN_LISTEN")
    .env_remove("WARREN_ADMIN_TOKEN")
    .env_remove("WARREN_PROXY_USER")
    .env_remove("WARREN_PROXY_PASS")
    .env("WARREN_PUBLIC_NODE_ADDR", "127.0.0.1:7000")
    .env("WARREN_PUBLIC_PROXY_ADDR", "127.0.0.1:8000")
    .env("RUST_LOG", "info")
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    let mut hub = Hub(cmd.spawn().unwrap());
    let stdout = hub.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut output = String::new();
    let mut hub_up = false;
    let mut imported = false;
    while !(hub_up && imported) {
        let line = rx
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            .unwrap_or_else(|err| {
                panic!("hub proxy-file startup failed: {err}; output:\n{output}")
            });
        output.push_str(&line);
        output.push('\n');
        if line.contains("warren hub up") {
            hub_up = true;
        }
        if line.contains("imported proxy file") {
            imported = true;
        }
    }
    drop(hub);
    reader.join().unwrap();

    assert!(output.contains("warren:"), "auto-generated user expected");
    assert!(
        !output.contains("add a proxy user first"),
        "zero-flag hub should seed proxy user before --proxy-file import:\n{output}"
    );
    let store = warren::store::Store::open(&db_path(&dir)).unwrap();
    assert_eq!(store.list_upstreams().unwrap().len(), 1);
}

#[test]
fn info_flag_reports_custom_admin_listen_and_disabled_dashboard() {
    let dir = TestDir::new();
    // Pick a free ephemeral port so the test never collides with a running hub.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let custom_listen = format!("127.0.0.1:{port}");

    let _ = startup_with(
        &dir,
        Some("test-token"),
        Some("hub.example.com:7000"),
        &[("WARREN_ADMIN_LISTEN", &custom_listen)],
    );

    let info = Command::new(env!("CARGO_BIN_EXE_warren"))
        .args(["hub", "--info", "--db"])
        .arg(dir.0.join("warren.db"))
        .env_remove("WARREN_ADMIN_LISTEN")
        .env_remove("WARREN_ADMIN_TOKEN")
        .output()
        .unwrap();
    assert!(info.status.success());
    let stdout = String::from_utf8_lossy(&info.stdout);
    let expected = format!("http://{custom_listen}");
    assert!(
        stdout.contains(&expected),
        "expected --info to show custom admin listen {expected}:\n{stdout}"
    );
    assert!(
        !stdout.contains(":9000"),
        "expected --info not to show default :9000:\n{stdout}"
    );

    // Restart the same DB with --no-dashboard and verify --info reports it off.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_warren"));
    cmd.args([
        "hub",
        "--listen",
        "127.0.0.1:0",
        "--proxy-listen",
        "127.0.0.1:0",
        "--no-dashboard",
    ])
    .arg("--db")
    .arg(dir.0.join("warren.db"))
    .arg("--tls-cert-dir")
    .arg(&dir.0)
    .env_remove("WARREN_ADMIN_LISTEN")
    .env_remove("WARREN_ADMIN_TOKEN")
    .env("WARREN_PUBLIC_NODE_ADDR", "hub.example.com:7000")
    .env("WARREN_PUBLIC_PROXY_ADDR", "hub.example.com:8000")
    .env("RUST_LOG", "info")
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    let mut hub = Hub(cmd.spawn().unwrap());
    let stdout_pipe = hub.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout_pipe).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut startup_out = String::new();
    loop {
        let line = rx
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            .unwrap_or_else(|err| panic!("no-dashboard startup failed: {err};\n{startup_out}"));
        startup_out.push_str(&line);
        startup_out.push('\n');
        if line.contains("warren hub up") {
            break;
        }
    }
    drop(hub);
    reader.join().unwrap();
    assert_eq!(printed(&startup_out, "dashboard"), "off (--no-dashboard)");

    let info_off = Command::new(env!("CARGO_BIN_EXE_warren"))
        .args(["hub", "--info", "--db"])
        .arg(dir.0.join("warren.db"))
        .env_remove("WARREN_ADMIN_LISTEN")
        .env_remove("WARREN_ADMIN_TOKEN")
        .output()
        .unwrap();
    assert!(info_off.status.success());
    let stdout_off = String::from_utf8_lossy(&info_off.stdout);
    assert_eq!(
        printed(&stdout_off, "dashboard"),
        "off (--no-dashboard)",
        "expected --info to report dashboard disabled:\n{stdout_off}"
    );
}

/// Clients can use up the files a hub may have open. What it needs to be reached
/// is kept, and a client that is too many hears so at once.
#[cfg(unix)]
#[test]
fn a_hub_with_no_room_for_clients_stays_within_reach() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    const FILES: usize = 120;
    let dir = TestDir::new();
    let mut hub = Command::new("sh");
    // This lowers what it may ask for too.
    hub.args(["-c", &format!("ulimit -n {FILES}; exec \"$0\" \"$@\"")])
        .arg(env!("CARGO_BIN_EXE_warren"))
        .args(["hub", "--listen", "127.0.0.1:0"])
        .args(["--proxy-listen", "127.0.0.1:0"])
        .args(["--admin-listen", "127.0.0.1:0", "--db", &db_path(&dir)])
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut hub = Hub(hub.spawn().unwrap());
    let mut said = String::new();
    let mut lines = BufReader::new(hub.0.stdout.take().unwrap()).lines();
    while !(said.contains("warren hub up") && said.contains("dashboard up")) {
        said.push_str(&lines.next().expect("the hub stopped").unwrap());
        said.push('\n');
    }
    let port = |after: &str| -> u16 {
        let rest = said.split_once(after).unwrap().1;
        let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap();
        rest[..end].parse().unwrap()
    };
    let connect = |port: u16| {
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
    };
    // Has the hub hung up? One that is let in hears nothing until it asks.
    let refused = |client: &mut TcpStream| {
        let wait = Some(Duration::from_millis(300));
        client.set_read_timeout(wait).unwrap();
        match client.read(&mut [0]) {
            Ok(0) => true,
            Ok(_) => panic!("it spoke first"),
            Err(error) => error.kind() == std::io::ErrorKind::ConnectionReset,
        }
    };

    let proxy = port("proxy_listen=Some(127.0.0.1:");
    let mut clients: Vec<_> = (0..FILES * 2).map(|_| connect(proxy)).collect();
    std::thread::sleep(Duration::from_millis(500));
    let last = clients.last_mut().unwrap();
    assert!(refused(last), "one too many has to wait");
    assert!(!refused(&mut clients[FILES / 2]), "there was room for this");

    let mut dashboard = connect(port("dashboard up port="));
    dashboard
        .write_all(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    let mut answer = String::new();
    dashboard.read_to_string(&mut answer).unwrap();
    assert!(answer.contains("<html"), "no sign-in page: {answer}");
    // A device would start with a TLS handshake. This isn't one, and hears so.
    let mut device = connect(port("node_listen=Some(127.0.0.1:"));
    device.write_all(b"not a handshake").unwrap();
    device.read(&mut [0]).expect("devices have to wait");

    // As soon as clients leave, there is room for others.
    clients.truncate(10);
    std::thread::sleep(Duration::from_millis(500));
    assert!(!refused(&mut connect(proxy)));
}
