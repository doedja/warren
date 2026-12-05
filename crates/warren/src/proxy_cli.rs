//! CLI commands for managing upstream proxies.

use crate::store::{AddUpstream, Store};
use crate::upstream::{parse_list, Scheme};
use anyhow::{Context, Result};
use std::io::{self, Read};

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
    let parsed = parse_list(&content, scheme);

    let mut imported = 0;
    let mut duplicates = 0;
    let mut errors = 0;

    for (line_num, result) in parsed {
        match result {
            Ok(spec) => {
                let name = spec.default_name();
                // Try to generate unique name with suffix
                let mut candidate = name.clone();
                let mut suffix = 2;
                while store.name_taken(&candidate)? {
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
                        println!("line {}: error: too many name collisions", line_num);
                        errors += 1;
                        break;
                    }
                }
                if suffix > 100 {
                    continue;
                }

                match store.add_upstream(&candidate, &spec, group.as_deref())? {
                    AddUpstream::Inserted(id) => {
                        println!("imported {} (id={})", candidate, id);
                        imported += 1;
                    }
                    AddUpstream::Duplicate(id) => {
                        let existing = store.get_upstream(id)?.unwrap();
                        println!(
                            "line {}: duplicate of {} (id={})",
                            line_num, existing.name, id
                        );
                        duplicates += 1;
                    }
                }
            }
            Err(e) => {
                println!("line {}: error: {}", line_num, e);
                errors += 1;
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
        }
    }

    // Poll for changes every 30s
    let mut last_mtime = get_mtime(&proxy_file).ok();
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

    for (_line_num, result) in parsed {
        match result {
            Ok(spec) => {
                let name = spec.default_name();
                let mut candidate = name.clone();
                let mut suffix = 2;

                // Generate unique name
                while store.name_taken(&candidate).unwrap_or(false) {
                    candidate = format!(
                        "{}-{}",
                        name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-'),
                        suffix
                    );
                    if candidate.len() > 63 {
                        let base = name.chars().take(60).collect::<String>();
                        candidate = format!("{}-{}", base, suffix);
                    }
                    suffix += 1;
                    if suffix > 100 {
                        errors += 1;
                        break;
                    }
                }

                if suffix <= 100 {
                    match store.add_upstream(&candidate, &spec, None) {
                        Ok(AddUpstream::Inserted(_)) => imported += 1,
                        Ok(AddUpstream::Duplicate(_)) => duplicates += 1,
                        Err(e) if e.to_string().contains(crate::store::NO_PROXY_USERS_ERR) => {
                            return Err(io::Error::other(crate::store::NO_PROXY_USERS_ERR));
                        }
                        Err(_) => errors += 1,
                    }
                }
            }
            Err(_) => {
                errors += 1;
            }
        }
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
