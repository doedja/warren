//! CLI commands for managing upstream proxies.

use crate::store::{AddUpstream, Store};
use crate::upstream::{parse_list, ParseError, Scheme, UpstreamSpec};
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::time::{Duration, Instant};

/// Import proxies from a file or stdin.
pub fn import_proxies(
    path: &str,
    group: Option<String>,
    scheme: Scheme,
    db_path: &str,
) -> Result<()> {
    let content = if path == "-" {
        let mut buffer = String::new();
        io::stdin()
            .read_to_string(&mut buffer)
            .context("reading from stdin")?;
        buffer
    } else {
        std::fs::read_to_string(path).context(format!("reading {}", path))?
    };

    let store = Store::open(db_path)?;
    if !store.auth_required()? {
        anyhow::bail!("{}", crate::store::NO_PROXY_USERS_ERR);
    }
    if let Some(group) = &group {
        Store::validate_group_name(group)?;
    }
    let parsed = parse_list(&content, scheme);

    let mut imported = 0;
    let mut duplicates = 0;
    let mut errors = 0;
    let mut pause = Duration::ZERO;

    for (i, lines) in parsed.chunks(BATCH).enumerate() {
        if i > 0 {
            std::thread::sleep(pause);
        }
        let started = Instant::now();
        let outcomes = import_batch(&store, lines, group.as_deref())?;
        pause = pause_after(started.elapsed());
        for ((line_num, _), outcome) in lines.iter().zip(outcomes) {
            match outcome {
                Outcome::Imported(name, id) => {
                    println!("imported {name} (id={id})");
                    imported += 1;
                }
                Outcome::Duplicate(name, id) => {
                    println!("line {line_num}: duplicate of {name} (id={id})");
                    duplicates += 1;
                }
                Outcome::Error(error) => {
                    println!("line {line_num}: error: {error}");
                    errors += 1;
                }
            }
        }
    }

    println!(
        "\nSummary: {} imported, {} duplicate, {} error{}",
        imported,
        duplicates,
        errors,
        if errors == 1 { "" } else { "s" }
    );

    Ok(())
}

/// How many proxies to add at a time. All of them are written to the disk once,
/// and only for so long does everyone else wait for the database.
const BATCH: usize = 1000;

/// How long to leave the database alone after a write that took so long. Who finds
/// it locked asks again every 100 ms (SQLite's busy handler), and gives up after
/// five seconds. So on a slow disk one write right after the other could keep the
/// hub from checking a login until it refuses it.
fn pause_after(write: Duration) -> Duration {
    const NOTICEABLE: Duration = Duration::from_millis(40);
    const LONG_ENOUGH: Duration = Duration::from_millis(110);
    if write < NOTICEABLE {
        Duration::ZERO
    } else {
        LONG_ENOUGH
    }
}

type Line = (usize, std::result::Result<UpstreamSpec, ParseError>);

/// What became of a line: the proxy's name and id, or what is wrong with it.
enum Outcome {
    Imported(String, i64),
    Duplicate(String, i64),
    Error(String),
}

/// Add the proxies of these lines, or none of them if it fails.
fn import_batch(store: &Store, lines: &[Line], group: Option<&str>) -> Result<Vec<Outcome>> {
    let existing = store.list_upstreams()?;
    let mut known: HashSet<_> = existing.iter().map(|row| row.spec.endpoint()).collect();
    let mut names: HashMap<i64, String> =
        existing.into_iter().map(|row| (row.id, row.name)).collect();
    let mut taken = store.names()?;
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    for (_, line) in lines {
        let name = match line {
            // The store tells whose duplicate it is, so it gets no name.
            Ok(spec) if !known.insert(spec.endpoint()) => Ok(String::new()),
            Ok(spec) => unique_name(spec, &taken),
            Err(error) => Err(error.to_string()),
        };
        if let (Ok(name), Ok(spec)) = (&name, line) {
            taken.insert(name.to_ascii_lowercase());
            rows.push((name.clone(), spec.clone(), group.map(str::to_string)));
        }
        errors.push(name.err());
    }
    let mut added = store.add_upstreams(&rows)?.into_iter().zip(rows);
    let outcome = |error: Option<String>| match error {
        Some(error) => Outcome::Error(error),
        None => match added.next().expect("one answer for each row") {
            (Ok(AddUpstream::Inserted(id)), (name, ..)) => {
                names.insert(id, name.clone());
                Outcome::Imported(name, id)
            }
            (Ok(AddUpstream::Duplicate(id)), _) => {
                Outcome::Duplicate(names.get(&id).cloned().unwrap_or_default(), id)
            }
            (Err(error), _) => Outcome::Error(error),
        },
    };
    Ok(errors.into_iter().map(outcome).collect())
}

/// The proxy's own name, or with a number if that is taken.
fn unique_name(
    spec: &UpstreamSpec,
    taken: &HashSet<String>,
) -> std::result::Result<String, String> {
    let name = spec.default_name();
    let mut candidate = name.clone();
    let mut suffix = 2;
    while taken.contains(&candidate.to_ascii_lowercase()) {
        candidate = format!(
            "{}-{}",
            name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-'),
            suffix
        );
        if candidate.len() > 63 {
            // Truncate to make room
            let base = name.chars().take(60).collect::<String>();
            candidate = format!("{}-{}", base, suffix);
        }
        suffix += 1;
        if suffix > 100 {
            return Err("too many name collisions".into());
        }
    }
    Ok(candidate)
}

/// List all upstream proxies.
pub fn list_proxies(db_path: &str) -> Result<()> {
    let store = Store::open(db_path)?;
    let upstreams = store.list_upstreams()?;

    if upstreams.is_empty() {
        println!("No proxies configured.");
        return Ok(());
    }

    // Print header
    println!(
        "{:<4} {:<25} {:<10} {:<30} {:<8} {:<15} {:<8}",
        "ID", "Name", "Scheme", "Host:Port", "Auth", "Group", "Enabled"
    );
    println!("{}", "-".repeat(110));

    for upstream in upstreams {
        let endpoint = format!("{}:{}", upstream.spec.host, upstream.spec.port);
        let has_auth = if upstream.spec.username.is_some() {
            "yes"
        } else {
            "no"
        };
        let group = upstream.group.as_deref().unwrap_or("");
        let enabled = if upstream.enabled { "yes" } else { "no" };

        println!(
            "{:<4} {:<25} {:<10} {:<30} {:<8} {:<15} {:<8}",
            upstream.id,
            upstream.name,
            upstream.spec.scheme.as_str(),
            endpoint,
            has_auth,
            group,
            enabled
        );
    }

    Ok(())
}

/// Delete an upstream proxy by name or ID.
pub fn remove_proxy(name_or_id: &str, db_path: &str) -> Result<()> {
    let store = Store::open(db_path)?;

    // Try parsing as ID first
    if let Ok(id) = name_or_id.parse::<i64>() {
        if store.delete_upstream(id)? {
            println!("Deleted upstream {}", id);
            return Ok(());
        }
    }

    // Try finding by name
    let upstreams = store.list_upstreams()?;
    for upstream in upstreams {
        if upstream.name.eq_ignore_ascii_case(name_or_id) {
            store.delete_upstream(upstream.id)?;
            println!("Deleted upstream {} (id={})", upstream.name, upstream.id);
            return Ok(());
        }
    }

    anyhow::bail!("Upstream '{}' not found", name_or_id);
}

/// Watch a proxy file and import on startup and when it changes (for hub integration).
pub async fn spawn_proxy_file_watch(
    db_path: String,
    proxy_file: String,
    default_scheme: Scheme,
) -> Result<()> {
    use std::time::Duration;
    use tokio::time::interval;

    let store = Store::open(&db_path)?;

    // Before the import, so that a change during it isn't missed.
    let mut last_mtime = get_mtime(&proxy_file).ok();
    // Initial import
    match import_from_file(&store, &proxy_file, default_scheme).await {
        Ok((imported, duplicates, errors)) => {
            tracing::info!(
                path = %proxy_file,
                imported,
                duplicates,
                errors,
                "imported proxy file"
            );
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            tracing::warn!(path = %proxy_file, "proxy file not found (will retry on change)");
        }
        Err(e) => {
            tracing::warn!(path = %proxy_file, error = %e, "failed to import proxy file");
            // Try again, unless someone has to do something first.
            if !e.to_string().contains(crate::store::NO_PROXY_USERS_ERR) {
                last_mtime = None;
            }
        }
    }

    // Poll for changes every 30s
    let mut ticker = interval(Duration::from_secs(30));

    loop {
        ticker.tick().await;

        match get_mtime(&proxy_file) {
            Ok(mtime) if Some(mtime) != last_mtime => {
                tracing::debug!(path = %proxy_file, "proxy file changed, re-importing");
                // Reopen store for each import to pick up concurrent changes
                let store = Store::open(&db_path)?;
                match import_from_file(&store, &proxy_file, default_scheme).await {
                    Ok((imported, duplicates, errors)) => {
                        tracing::info!(
                            path = %proxy_file,
                            imported,
                            duplicates,
                            errors,
                            "re-imported proxy file"
                        );
                        last_mtime = Some(mtime);
                    }
                    Err(e) => {
                        tracing::warn!(path = %proxy_file, error = %e, "failed to re-import proxy file");
                    }
                }
            }
            Ok(_) => {} // No change
            Err(e) if last_mtime.is_some() => {
                tracing::debug!(path = %proxy_file, error = %e, "proxy file disappeared");
                last_mtime = None;
            }
            Err(_) => {} // Still missing
        }
    }
}

async fn import_from_file(
    store: &Store,
    path: &str,
    scheme: Scheme,
) -> std::io::Result<(usize, usize, usize)> {
    let content = tokio::fs::read_to_string(path).await?;
    if !store.auth_required().map_err(io::Error::other)? {
        return Err(io::Error::other(crate::store::NO_PROXY_USERS_ERR));
    }
    let parsed = parse_list(&content, scheme);

    let mut imported = 0;
    let mut duplicates = 0;
    let mut errors = 0;

    for lines in parsed.chunks(BATCH) {
        let started = Instant::now();
        let outcomes = import_batch(store, lines, None).map_err(io::Error::other)?;
        let took = started.elapsed();
        for outcome in outcomes {
            match outcome {
                Outcome::Imported(..) => imported += 1,
                Outcome::Duplicate(..) => duplicates += 1,
                Outcome::Error(_) => errors += 1,
            }
        }
        // Let the hub do other things, on this thread and with the database.
        tokio::task::yield_now().await;
        tokio::time::sleep(pause_after(took)).await;
    }

    Ok((imported, duplicates, errors))
}

fn get_mtime(path: &str) -> io::Result<std::time::SystemTime> {
    let metadata = std::fs::metadata(path)?;
    metadata.modified()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::Scheme;

    #[test]
    fn a_slow_write_leaves_time_for_others() {
        // SQLite's busy handler asks every 100 ms at the latest.
        let every = Duration::from_millis(100);
        assert!(pause_after(Duration::from_millis(80)) > every);
        assert!(pause_after(Duration::from_secs(3)) > every);
        assert!(pause_after(Duration::from_millis(10)).is_zero());
    }

    #[test]
    fn test_import_and_list() -> Result<()> {
        use std::io::Write;

        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("test-{}.db", rand::random::<u64>()));
        let file_path = temp_dir.join(format!("test-{}.txt", rand::random::<u64>()));
        Store::open(db_path.to_str().unwrap())?.add_user("u", "p")?;

        // Create test file
        let mut file = std::fs::File::create(&file_path)?;
        writeln!(file, "http://proxy1.example:8080")?;
        writeln!(file, "socks5://user:pass@proxy2.example:1080")?;
        writeln!(file, "# comment")?;
        writeln!(file, "invalid line")?;
        file.sync_all()?;

        import_proxies(
            file_path.to_str().unwrap(),
            None,
            Scheme::Http,
            db_path.to_str().unwrap(),
        )?;

        // List them
        let store = Store::open(db_path.to_str().unwrap())?;
        let upstreams = store.list_upstreams()?;
        assert_eq!(upstreams.len(), 2);

        // Cleanup
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&file_path);
        Ok(())
    }

    #[test]
    fn test_remove_by_id() -> Result<()> {
        use std::io::Write;

        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("test-{}.db", rand::random::<u64>()));
        let file_path = temp_dir.join(format!("test-{}.txt", rand::random::<u64>()));
        Store::open(db_path.to_str().unwrap())?.add_user("u", "p")?;

        let mut file = std::fs::File::create(&file_path)?;
        writeln!(file, "http://proxy1.example:8080")?;
        file.sync_all()?;

        import_proxies(
            file_path.to_str().unwrap(),
            None,
            Scheme::Http,
            db_path.to_str().unwrap(),
        )?;

        let store = Store::open(db_path.to_str().unwrap())?;
        let upstreams = store.list_upstreams()?;
        let id = upstreams[0].id;

        remove_proxy(&id.to_string(), db_path.to_str().unwrap())?;

        let upstreams = store.list_upstreams()?;
        assert_eq!(upstreams.len(), 0);

        // Cleanup
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&file_path);
        Ok(())
    }

    #[test]
    fn test_remove_by_name() -> Result<()> {
        use std::io::Write;

        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("test-{}.db", rand::random::<u64>()));
        let file_path = temp_dir.join(format!("test-{}.txt", rand::random::<u64>()));
        Store::open(db_path.to_str().unwrap())?.add_user("u", "p")?;

        let mut file = std::fs::File::create(&file_path)?;
        writeln!(file, "http://proxy1.example:8080")?;
        file.sync_all()?;

        import_proxies(
            file_path.to_str().unwrap(),
            None,
            Scheme::Http,
            db_path.to_str().unwrap(),
        )?;

        let store = Store::open(db_path.to_str().unwrap())?;
        let upstreams = store.list_upstreams()?;
        let name = upstreams[0].name.clone();

        remove_proxy(&name, db_path.to_str().unwrap())?;

        let upstreams = store.list_upstreams()?;
        assert_eq!(upstreams.len(), 0);

        // Cleanup
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&file_path);
        Ok(())
    }

    fn outcomes(store: &Store, text: &str) -> Vec<String> {
        let parsed = parse_list(text, Scheme::Http);
        let outcomes = import_batch(store, &parsed, None).unwrap();
        let told = outcomes.into_iter().map(|outcome| match outcome {
            Outcome::Imported(name, id) => format!("{name} is {id}"),
            Outcome::Duplicate(name, id) => format!("again {name}, {id}"),
            Outcome::Error(error) => error,
        });
        told.collect()
    }

    #[test]
    fn a_batch_names_its_proxies_and_tells_duplicates() -> Result<()> {
        let store = Store::open(":memory:")?;
        store.add_user("u", "p")?;
        store.approve_node("key", "HTTP-two-1", true)?;
        let list = "one:1\nONE:1\na:x@one:1\nb:x@one:1\ntwo:1\nb:other@One:1\none:port\n";
        assert_eq!(
            outcomes(&store, list),
            [
                "http-one-1 is 1",
                "again http-one-1, 1",
                "http-one-2 is 2",
                "http-one-3 is 3",
                "http-two-2 is 4",
                "again http-one-3, 3",
                &parse_list("one:port", Scheme::Http)[0]
                    .1
                    .as_ref()
                    .unwrap_err()
                    .to_string(),
            ]
        );
        // The numbers go up to 99.
        let list: String = (0..100).map(|n| format!("u{n}:x@one:1\n")).collect();
        let told = outcomes(&store, &list);
        assert_eq!(told[95], "http-one-99 is 100");
        assert_eq!(told[96], "too many name collisions");
        Ok(())
    }

    #[tokio::test]
    async fn an_import_that_was_cut_off_is_finished_the_next_time() -> Result<()> {
        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("test-{}.db", rand::random::<u64>()));
        let file_path = temp_dir.join(format!("test-{}.txt", rand::random::<u64>()));
        let (db, file) = (db_path.to_str().unwrap(), file_path.to_str().unwrap());
        let store = Store::open(db)?;
        store.add_user("u", "p")?;
        let list: String = (0..2500).map(|n| format!("p{n}.example:80\n")).collect();
        std::fs::write(&file_path, list)?;

        let other = rusqlite::Connection::open(&db_path)?;
        other.execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON upstreams WHEN NEW.host = 'p1700.example'
             BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
        )?;
        let error = import_from_file(&store, file, Scheme::Http).await;
        assert!(error.unwrap_err().to_string().contains("disk full"));
        // The first thousand, and nothing of the second.
        assert_eq!(store.list_upstreams()?.len(), 1000);
        assert!(import_proxies(file, None, Scheme::Http, db).is_err());
        assert_eq!(store.list_upstreams()?.len(), 1000);

        other.execute_batch("DROP TRIGGER full;")?;
        let done = import_from_file(&store, file, Scheme::Http).await?;
        assert_eq!(done, (1500, 1000, 0));
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&file_path);
        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_file_watch_import() -> Result<()> {
        use std::io::Write;

        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("test-{}.db", rand::random::<u64>()));
        let file_path = temp_dir.join(format!("test-{}.txt", rand::random::<u64>()));

        let store = Store::open(db_path.to_str().unwrap())?;
        store.add_user("u", "p")?;

        let mut file = std::fs::File::create(&file_path)?;
        writeln!(file, "http://proxy1.example:8080")?;
        file.sync_all()?;

        let (imported, duplicates, errors) =
            import_from_file(&store, file_path.to_str().unwrap(), Scheme::Http).await?;

        assert_eq!(imported, 1);
        assert_eq!(duplicates, 0);
        assert_eq!(errors, 0);

        // Re-import should detect duplicates
        let (imported, duplicates, errors) =
            import_from_file(&store, file_path.to_str().unwrap(), Scheme::Http).await?;

        assert_eq!(imported, 0);
        assert_eq!(duplicates, 1);
        assert_eq!(errors, 0);

        // Cleanup
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&file_path);
        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_file_watch_mtime_detection() -> Result<()> {
        use std::io::Write;
        use std::time::Duration;
        use tokio::time::sleep;

        let temp_dir = std::env::temp_dir();
        let file_path = temp_dir.join(format!("test-{}.txt", rand::random::<u64>()));

        let mut file = std::fs::File::create(&file_path)?;
        writeln!(file, "http://proxy1.example:8080")?;
        file.sync_all()?;

        let path_str = file_path.to_str().unwrap();
        let mtime1 = get_mtime(path_str)?;

        // Wait a bit and modify
        sleep(Duration::from_millis(100)).await;
        writeln!(file, "http://proxy2.example:8080")?;
        file.sync_all()?;

        let mtime2 = get_mtime(path_str)?;
        assert!(mtime2 > mtime1);

        // Cleanup
        let _ = std::fs::remove_file(&file_path);
        Ok(())
    }

    #[tokio::test]
    async fn test_import_and_proxy_file_fail_without_proxy_users() -> Result<()> {
        use std::io::Write;

        let temp_dir = std::env::temp_dir();
        let db_path = temp_dir.join(format!("test-nouser-{}.db", rand::random::<u64>()));
        let file_path = temp_dir.join(format!("test-nouser-{}.txt", rand::random::<u64>()));

        let mut file = std::fs::File::create(&file_path)?;
        writeln!(file, "http://proxy1.example:8080")?;
        file.sync_all()?;

        let err = import_proxies(
            file_path.to_str().unwrap(),
            None,
            Scheme::Http,
            db_path.to_str().unwrap(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(
                "add a proxy user first: external proxies are never served without authentication"
            ),
            "{err}"
        );

        let store = Store::open(db_path.to_str().unwrap())?;
        let file_err = import_from_file(&store, file_path.to_str().unwrap(), Scheme::Http)
            .await
            .unwrap_err();
        assert!(
            file_err.to_string().contains(
                "add a proxy user first: external proxies are never served without authentication"
            ),
            "{file_err}"
        );
        assert!(store.list_upstreams()?.is_empty());

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&file_path);
        Ok(())
    }
}
