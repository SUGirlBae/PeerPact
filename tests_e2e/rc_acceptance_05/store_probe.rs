//! Isolated Store consumer. Built with rustc against the locked integration-test
//! artifacts. No independent Cargo manifest and no source patches are needed.
use peerpact_store::Store;
use serde_json::{json, Value};
use sqlx::Row;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const NODE: &str = include_str!(concat!(
    env!("QA05_SOURCE"),
    "/crates/peerpact-node/src/tools.rs"
));
const STORE: &str = include_str!(concat!(
    env!("QA05_SOURCE"),
    "/crates/peerpact-store/src/lib.rs"
));

fn flush_query() -> Result<String> {
    // Never silently substitute an easier query if the runtime changes.
    let body = NODE
        .split_once("async fn flush_outbox_once(")
        .ok_or("flush function")?
        .1;
    let start = body.find("WITH ranked AS (").ok_or("ranked query")?;
    let raw = body[start..].split_once("\",").ok_or("SQL terminator")?.0;
    if !raw.contains("FROM outbox o")
        || !raw.contains("o.acked_at IS NULL")
        || !raw.ends_with("ORDER BY rowid ASC LIMIT 4096")
    {
        return Err("review updated outbox query".into());
    }
    Ok(raw.replace("\\\"", "\""))
}

async fn plan(db: &Store, name: &str, query: &str) -> Result<Value> {
    let rows = sqlx::query(&format!("EXPLAIN QUERY PLAN {query}"))
        .fetch_all(db.pool())
        .await?;
    let mut details = Vec::new();
    for row in rows {
        let detail: String = row.try_get("detail")?;
        // Plans contain only static SQLite table/index identifiers.
        if !detail
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _-.:,()<>?=+".contains(c))
        {
            return Err("unexpected planner detail".into());
        }
        details.push(detail);
    }
    let indexed = details.iter().any(|s| s.contains("idx_outbox_pending"));
    let full = details.iter().any(|s| {
        let fields: Vec<_> = s.split_whitespace().collect();
        fields.first() == Some(&"SCAN")
            && matches!(fields.get(1), Some(&"outbox") | Some(&"o"))
            && !fields.contains(&"USING")
    });
    Ok(json!({"query":name, "uses_pending_index":indexed, "full_outbox_scan":full, "plan":details}))
}

async fn plans(db: &Store) -> Result<Vec<Value>> {
    let count = "SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL";
    if !STORE.contains(count) {
        return Err("review changed pending_count query".into());
    }
    Ok(vec![
        plan(db, "pending_count", count).await?,
        plan(
            db,
            "pending_poll",
            "SELECT msg_id, project_id, peer_fp, next_attempt_at
            FROM outbox WHERE acked_at IS NULL AND next_attempt_at <= 9999999999999
            ORDER BY next_attempt_at ASC, created_at ASC",
        )
        .await?,
        plan(db, "flush_outbox_once", &flush_query()?).await?,
    ])
}

async fn upgrade() -> Result<Value> {
    let db = Store::open_in_memory().await?;
    let before = db.apply_additive_migrations_up_to(6).await?;
    sqlx::query("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<65536)
        INSERT INTO outbox(msg_id, project_id, peer_fp, frame_blob, next_attempt_at, acked_at, created_at)
        SELECT printf('qa-%d', i), 'qa', '00000001', zeroblob(96), i,
               CASE WHEN i%4096=0 THEN NULL ELSE i END, i FROM n")
        .execute(db.pool()).await?;
    let pending_before = db.pending_count().await?;
    let v6 = plans(&db).await?;
    let after = db.apply_additive_migrations().await?;
    let again = db.apply_additive_migrations().await?;
    let v7 = plans(&db).await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox")
        .fetch_one(db.pool())
        .await?;
    let pending_after = db.pending_count().await?;
    let ranked = sqlx::query(&flush_query()?)
        .fetch_all(db.pool())
        .await?
        .len();
    let tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'
        AND name IN ('project_memberships','membership_watermarks')",
    )
    .fetch_one(db.pool())
    .await?;
    let partial: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_index_list('outbox')
        WHERE name='idx_outbox_pending' AND partial=1",
    )
    .fetch_one(db.pool())
    .await?;
    let sqlite: String = sqlx::query_scalar("SELECT sqlite_version()")
        .fetch_one(db.pool())
        .await?;
    let ok = before == 6
        && after == 7
        && again == 7
        && count == 65536
        && pending_before == 16
        && pending_before == pending_after
        && ranked == 16
        && tables == 2
        && partial == 1
        && v6
            .iter()
            .all(|p| p["full_outbox_scan"] == true && p["uses_pending_index"] == false)
        && v7
            .iter()
            .all(|p| p["uses_pending_index"] == true && p["full_outbox_scan"] == false);
    Ok(
        json!({"status":if ok {"PASS"} else {"FAIL"}, "sqlite":sqlite,
        "versions":[before,after,again], "total_rows":count, "pending":[pending_before,pending_after],
        "flush_selected":ranked, "membership_tables":tables, "pending_partial_indexes":partial,
        "v6":v6,"v7":v7}),
    )
}

async fn seed(db: &Store, project: &str, count: i64) -> Result<()> {
    let channel = format!("{project}:general");
    db.upsert_project(project, "QA", None).await?;
    db.ensure_channel(&channel, project, "general").await?;
    for _ in 0..count {
        db.next_seq(project, &channel).await?;
    }
    Ok(())
}

async fn scoped(sibling: &str, destination_high: i64) -> Result<Value> {
    // Two genuine Store projects, independent channels and unrelated destination state.
    // Only typed Store operations produce the backup. Never modify the bundle.
    let from = Store::open_in_memory_with_additive_migrations().await?;
    let into = Store::open_in_memory_with_additive_migrations().await?;
    seed(&from, "qa", 2).await?;
    seed(&from, sibling, 3).await?;
    seed(&into, sibling, destination_high).await?;
    let other = format!("{sibling}:general");
    let previous = into.high_seq(sibling, &other).await?;
    from.set_local("identity.key", "qa-local-device-canary")
        .await?;
    from.set_local("control.token", "qa-local-control-canary")
        .await?;
    into.set_local("identity.key", "qa-destination-canary")
        .await?;
    into.set_local("control.token", "qa-destination-control-canary")
        .await?;
    from.enqueue_to("qa-private-outbox", "qa", Some("00000001"), b"qa-only")
        .await?;
    let backup = from.export_project_scope("qa").await?;
    let encoded = serde_json::to_string(&backup)?;
    let verified = backup.verify_integrity().is_ok();
    let foreign = backup
        .payload
        .channel_seqs
        .iter()
        .filter(|s| s.key != "seq.qa.qa:general")
        .count();
    let related_only = !encoded.contains(sibling);
    let secrets_absent = !encoded.contains("qa-local-device-canary")
        && !encoded.contains("qa-local-control-canary")
        && !encoded.contains("qa-private-outbox");
    let accepted = into.restore_project_scope(&backup).await.is_ok();
    let current = into.high_seq(sibling, &other).await?;
    let own = into.high_seq("qa", "qa:general").await?;
    let local_unchanged = into.get_local("identity.key").await?.as_deref()
        == Some("qa-destination-canary")
        && into.get_local("control.token").await?.as_deref()
            == Some("qa-destination-control-canary")
        && into.pending_count().await? == 0;
    let ok = verified
        && accepted
        && foreign == 0
        && previous == destination_high
        && previous == current
        && own == 2
        && local_unchanged
        && secrets_absent
        && related_only
        && backup.payload.channel_seqs.len() == 1;
    Ok(
        json!({"status":if ok {"PASS"} else {"FAIL"}, "backup_verified":verified,
        "restore_accepted":accepted,"exported_counters":backup.payload.channel_seqs.len(),
        "foreign_counters":foreign,"scope_only":related_only,"local_canaries_absent":secrets_absent,
        "private_destination_intact":local_unchanged,"target_high_seq":own,
        "unrelated_high_seq_before":previous,"unrelated_high_seq_after":current}),
    )
}

async fn stale_snapshot() -> Result<Value> {
    let db = Store::open_in_memory_with_additive_migrations().await?;
    seed(&db, "qa", 2).await?;
    let snapshot = db.export_project_scope("qa").await?;
    snapshot.verify_integrity()?;
    for _ in 0..5 {
        db.next_seq("qa", "qa:general").await?;
    }
    let before = db.high_seq("qa", "qa:general").await?;
    let accepted = db.restore_project_scope(&snapshot).await.is_ok();
    let after = db.high_seq("qa", "qa:general").await?;
    let ok = before == 7 && after == before;
    Ok(json!({"status": if ok {"PASS"} else {"FAIL"},
        "snapshot_high_seq":2,"restore_accepted":accepted,
        "high_seq_before":before,"high_seq_after":after}))
}

async fn older_destination() -> Result<Value> {
    let from = Store::open_in_memory_with_additive_migrations().await?;
    seed(&from, "qa", 2).await?;
    let backup = from.export_project_scope("qa").await?;
    backup.verify_integrity()?;
    let into = Store::open_in_memory().await?;
    let version = into.apply_additive_migrations_up_to(6).await?;
    seed(&into, "other", 7).await?;
    let rejected = matches!(
        into.restore_project_scope(&backup).await,
        Err(peerpact_store::StoreError::UnsupportedSchemaVersion {
            found: 7,
            max_supported: 6
        })
    );
    let target_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id='qa'")
            .fetch_one(into.pool())
            .await?;
    let untouched = into.high_seq("other", "other:general").await? == 7
        && into.additive_schema_version().await? == 6;
    let ok = version == 6 && rejected && untouched && target_rows == 0;
    Ok(json!({"status": if ok {"PASS"} else {"FAIL"},
        "source_version":backup.payload.additive_schema_version,"target_version":version,
        "unsupported_schema":rejected,"target_rows":target_rows,
        "existing_state_intact":untouched}))
}

async fn reverse_scope() -> Result<Value> {
    let from = Store::open_in_memory_with_additive_migrations().await?;
    seed(&from, "qa", 3).await?;
    seed(&from, "qa.other", 2).await?;
    let into = Store::open_in_memory_with_additive_migrations().await?;
    seed(&into, "qa", 7).await?;
    let backup = from.export_project_scope("qa.other").await?;
    backup.verify_integrity()?;
    let counters = &backup.payload.channel_seqs;
    let accepted = into.restore_project_scope(&backup).await.is_ok();
    let own = into.high_seq("qa.other", "qa.other:general").await?;
    let sibling = into.high_seq("qa", "qa:general").await?;
    let ok = counters.len() == 1
        && counters[0].key == "seq.qa.other.qa.other:general"
        && accepted
        && own == 2
        && sibling == 7;
    Ok(json!({"status": if ok {"PASS"} else {"FAIL"},
        "restore_accepted":accepted,"exported_counters":counters.len(),
        "target_high_seq":own,"unrelated_high_seq_after":sibling}))
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut cases = serde_json::Map::new();
    for (name, result) in [
        ("schema_and_plan", upgrade().await),
        ("separate_projects", scoped("other", 7).await),
        ("dotted_sibling", scoped("qa.other", 7).await),
        // A merge that preserves a higher sequence can obscure a scope error.
        // The neighboring project's sequence must also stay put if it is lower.
        ("dotted_lower", scoped("qa.other", 1).await),
        ("wildcard_sibling", scoped("qa_1%", 7).await),
        ("reverse_dotted", reverse_scope().await),
        ("stale_snapshot", stale_snapshot().await),
        ("v7_into_v6", older_destination().await),
    ] {
        let value =
            result.unwrap_or_else(|_| json!({"status":"ERROR","reason":"fixture_or_store_error"}));
        cases.insert(name.into(), value);
    }
    let ok = cases.values().all(|v| v["status"] == "PASS");
    println!("{}", Value::Object(cases));
    if !ok {
        std::process::exit(1)
    }
}
