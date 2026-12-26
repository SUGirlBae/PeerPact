//! Isolate first authority pinning with disposable file-backed WAL stores.
//! Both callers use different projects. No daemon, live authority or network.
use peerpact_crypto::Identity;
use peerpact_node::roster::{load_project_authority, pin_project_authority};
use peerpact_proto::ErrorCode;
use peerpact_store::{now_ms, Store};
use serde_json::{json, Value};
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PAIRS: usize = 16;

async fn cohort(name: &str, parallel: bool) -> Result<Value> {
    let path = Path::new(name);
    if path.try_exists()? {
        return Err("expected a fresh database".into());
    }
    let store = Store::open_with_additive_migrations(path).await?;
    if store.journal_mode().await? != "wal" {
        return Err("WAL required".into());
    }
    let owner = Identity::generate().public();
    let mut results = Vec::new();
    for i in 0..PAIRS {
        let x = format!("qa-{i}-a");
        let y = format!("qa-{i}-b");
        let when = now_ms();
        let a = pin_project_authority(&store, &x, &owner, when);
        let b = pin_project_authority(&store, &y, &owner, when);
        let (first, second) = if parallel {
            tokio::join!(a, b)
        } else {
            (a.await, b.await)
        };
        results.push((x, first));
        results.push((y, second));
    }
    store.pool().close().await;
    let reopened = Store::open(path).await?;
    let mut ok = 0;
    let mut hash_mismatch = 0;
    let mut other = 0;
    let mut inconsistent = 0;
    for (project, result) in results {
        let stored = load_project_authority(&reopened, &project).await;
        match result {
            Ok(pin) => {
                ok += 1;
                if pin.project_id != project
                    || pin.authority_pubkey != owner.signing_key
                    || pin.authority_fp != owner.fingerprint.to_hex()
                    || stored != Ok(Some(pin))
                {
                    inconsistent += 1;
                }
            }
            Err(err) => {
                if err == ErrorCode::HashMismatch {
                    hash_mismatch += 1;
                } else {
                    other += 1;
                }
                if stored != Ok(None) {
                    inconsistent += 1;
                }
            }
        }
    }
    reopened.pool().close().await;
    Ok(json!({
        "pairs": PAIRS, "attempts": 2 * PAIRS, "accepted": ok,
        "hash_mismatch": hash_mismatch, "other_errors": other,
        "inconsistent_after_reopen": inconsistent,
        "status": if ok == 2 * PAIRS && inconsistent == 0 { "PASS" } else { "FAIL" }
    }))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cwd = std::env::current_dir()?;
    if std::env::args().count() != 1
        || std::env::var("QA05_FIXTURE").as_deref() != Ok("authority-only")
        || !cwd
            .file_name()
            .and_then(|v| v.to_str())
            .is_some_and(|s| s.starts_with("qa05-authority-"))
        || std::fs::read_dir(&cwd)?.next().is_some()
    {
        return Err("empty private QA directory required".into());
    }
    let report = json!({
        "sequential": cohort("serial.db",false).await?,
        "concurrent": cohort("parallel.db",true).await?,
        "sequential_after": cohort("control.db",false).await?,
    });
    serde_json::to_writer(std::io::stdout().lock(), &report)?;
    Ok(())
}
