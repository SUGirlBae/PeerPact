//! Hosted-WS proof budget, reusing existing node-only Probe/ProbeAck. A local
//! healthy relay is a scheduling gate, never evidence that another peer lives.
use crate::Node;
use peerpact_crypto::fingerprint_of;
use peerpact_store::Store;

const GLOBAL_INTERVAL_MS: i64 = 60 * 60 * 1000;
const TARGET_INTERVAL_MS: i64 = 60 * 60 * 1000;
const RECENT_MS: i64 = 5 * 60 * 1000;
const NEW_PIN_MS: i64 = 20 * 60 * 1000;
const ROUTE_ACTIVE_MS: i64 = 30 * 60 * 1000;
const ROUTE_REFRESH_MS: i64 = 60 * 60 * 1000;
const GLOBAL_KEY: &str = "adaptive-probe.global.v1";

// Free/default profile caps automatic presence proofs at one per hour per
// node. An operator may make this more conservative or turn it off. This
// configuration never limits real traffic or an explicit manual Probe.
fn configured_interval(value: Option<&str>) -> Option<i64> {
    let Some(raw) = value else {
        return Some(GLOBAL_INTERVAL_MS);
    };
    let secs = raw.parse::<u64>().ok()?;
    if secs.to_string() != raw || !(3600..=86400).contains(&secs) {
        return None;
    }
    i64::try_from(secs).ok()?.checked_mul(1000)
}

pub(crate) fn verified_key(project: &str, full_key: &str) -> String {
    format!(
        "verified-seen.v1.{}:{}",
        hex::encode(project.as_bytes()),
        full_key
    )
}

pub(crate) fn presence_state(last: Option<i64>, now: i64) -> &'static str {
    match last.filter(|at| *at >= 0 && *at <= now) {
        Some(at) if now.saturating_sub(at) <= RECENT_MS => "recent",
        Some(_) => "stale",
        None => "unknown",
    }
}
fn target_key(project: &str, pin: &[u8; 32]) -> String {
    format!(
        "adaptive-probe.target.v1.{}:{}",
        hex::encode(project.as_bytes()),
        hex::encode(pin)
    )
}

#[derive(Debug, Clone)]
struct Candidate {
    project: String,
    fp: String,
    pin: [u8; 32],
    paired_at: i64,
    last_verified: Option<i64>,
    pending_work: bool,
    expires: Option<i64>,
    last_attempt: Option<i64>,
}

impl Candidate {
    fn priority(&self, now: i64) -> Option<u8> {
        if self
            .last_attempt
            .is_some_and(|at| at > now.saturating_sub(TARGET_INTERVAL_MS))
        {
            return None;
        }
        let recent = presence_state(self.last_verified, now) == "recent";
        let recently_active = self
            .last_verified
            .is_some_and(|at| at <= now && now.saturating_sub(at) <= ROUTE_ACTIVE_MS);
        let due = self
            .expires
            .is_some_and(|at| at <= now.saturating_add(ROUTE_REFRESH_MS));
        if self.pending_work && !recent {
            return Some(0);
        }
        if !recent
            && self.paired_at <= now
            && self.paired_at >= 0
            && now.saturating_sub(self.paired_at) <= NEW_PIN_MS
        {
            return Some(1);
        }
        if due && recently_active {
            return Some(2);
        }
        None
    }
}

fn choose(candidates: &[Candidate], now: i64, own: &str) -> Option<Candidate> {
    candidates
        .iter()
        .filter_map(|c| c.priority(now).map(|p| (p, c)))
        .min_by_key(|(priority, c)| {
            let salt =
                blake3::hash(format!("{}:{}:{}", own, c.project, hex::encode(c.pin)).as_bytes());
            (*priority, c.last_attempt.unwrap_or(0), *salt.as_bytes())
        })
        .map(|(_, c)| c.clone())
}

async fn budget_available(store: &Store, now: i64, interval: i64) -> bool {
    match store.get_local(GLOBAL_KEY).await {
        Ok(None) => true,
        Ok(Some(v)) => v
            .parse::<i64>()
            .is_ok_and(|at| at >= 0 && at <= now.saturating_sub(interval)),
        Err(_) => false,
    }
}

// Reserve both persistent clocks in one transaction before any network proof.
// Restarts and clock rollback cannot reset the rate budget.
async fn claim(store: &Store, project: &str, pin: &[u8; 32], now: i64, interval: i64) -> bool {
    let Ok(mut tx) = store.pool().begin().await else {
        return false;
    };
    let key = target_key(project, pin);
    for (key, interval) in [(key.as_str(), TARGET_INTERVAL_MS), (GLOBAL_KEY, interval)] {
        let result=sqlx::query("INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v WHERE printf('%lld',CAST(local_device.v AS INTEGER))=local_device.v AND CAST(local_device.v AS INTEGER)>=0 AND CAST(local_device.v AS INTEGER)<=?")
            .bind(key).bind(now.to_string()).bind(now.saturating_sub(interval)).execute(&mut *tx).await;
        if !result.is_ok_and(|r| r.rows_affected() == 1) {
            return false;
        }
    }
    tx.commit().await.is_ok()
}

// Only the explicitly configured hosted project is eligible. Peer candidates
// come from current local pins and actual non-control queued frame headers;
// no plaintext/body or relay-supplied peer list is inspected.
pub(crate) async fn tick(node: &Node, project: &str) {
    if node.kill_switch.is_engaged() || !node.hosted_wss_ready(project) {
        return;
    }
    let configured = match std::env::var("PEERPACT_HOSTED_AUTO_PROOF_INTERVAL_S") {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return,
    };
    let Some(interval) = configured_interval(configured.as_deref()) else {
        return;
    };
    let now = peerpact_store::now_ms();
    if !budget_available(&node.store, now, interval).await {
        return;
    }
    let rows=sqlx::query_as::<_,(String,Vec<u8>,i64,bool,Option<String>,Option<String>)>(
        "SELECT p.fingerprint,p.pubkey,p.paired_at,EXISTS(
           SELECT 1 FROM outbox o WHERE o.acked_at IS NULL AND o.project_id=p.project_id AND LOWER(o.peer_fp)=LOWER(p.fingerprint)
            AND CASE WHEN json_valid(CAST(o.frame_blob AS TEXT)) THEN json_extract(CAST(o.frame_blob AS TEXT),'$.header.kind') END IN ('board','task','boost','chunk')
         ), attempt.v, route.v
         FROM peers p
         LEFT JOIN local_device attempt ON attempt.k='adaptive-probe.target.v1.'||LOWER(HEX(p.project_id))||':'||LOWER(HEX(p.pubkey))
         LEFT JOIN local_device route ON route.k='route-set.v1.'||LOWER(HEX(p.project_id))||':'||LOWER(HEX(p.pubkey))
         WHERE p.trust_state='pinned' AND p.project_id=? ORDER BY p.fingerprint LIMIT 1024"
    ).bind(project).fetch_all(node.store.pool()).await;
    let Ok(rows) = rows else {
        return;
    };
    let mut candidates = Vec::new();
    for (fp, raw_pin, paired_at, pending_work, attempt, route) in rows {
        let Ok(pin): Result<[u8; 32], _> = raw_pin.try_into() else {
            continue;
        };
        let Some(session) = node.live_peer_session_status(&fp) else {
            continue;
        };
        if session.revoked
            || !session.has_session
            || session.project_id != project
            || session.identity.signing_key != hex::encode(pin)
            || fingerprint_of(&pin).to_hex() != fp.to_ascii_lowercase()
        {
            continue;
        }
        let last_attempt = match attempt {
            Some(v) => match v.parse::<i64>() {
                Ok(at) if at >= 0 => Some(at),
                _ => continue,
            },
            None => None,
        };
        // Expiry metadata drives an ordinary existing proof only for recently
        // authenticated active peers. It is not a route grant or online proof.
        let expires = route
            .as_deref()
            .and_then(|v| serde_json::from_str::<crate::route_set::SignedRouteSet>(v).ok())
            .map(|set| set.claims.expires_ms);
        let (_, last_verified) = node.verified_presence(project, &fp);
        candidates.push(Candidate {
            project: project.to_owned(),
            fp,
            pin,
            paired_at,
            last_verified,
            pending_work,
            expires,
            last_attempt,
        });
    }
    let Some(chosen) = choose(&candidates, now, &node.identity().public().signing_key) else {
        return;
    };
    if !claim(&node.store, &chosen.project, &chosen.pin, now, interval).await {
        return;
    }
    let result = node
        .call(
            "peerpact_probe",
            &serde_json::json!({"project_id":chosen.project,"to":chosen.fp,"timeout_ms":5000}),
        )
        .await;
    if let Some(code) = crate::mcp::error_code(&result) {
        tracing::debug!(code = code.as_str(), "adaptive peer proof deferred");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    const NOW: i64 = 1_000_000_000;
    fn candidate(_i: usize) -> Candidate {
        let id = peerpact_crypto::Identity::generate();
        let pin: [u8; 32] = hex::decode(id.public().signing_key)
            .unwrap()
            .try_into()
            .unwrap();
        Candidate {
            project: "team".into(),
            fp: fingerprint_of(&pin).to_hex(),
            pin,
            paired_at: NOW - NEW_PIN_MS - 1,
            last_verified: None,
            pending_work: false,
            expires: None,
            last_attempt: None,
        }
    }
    #[tokio::test]
    async fn idle_8_50_no_sweep_and_durable_budget() {
        for count in [8, 50] {
            let store = Store::open_in_memory().await.unwrap();
            let mut all: Vec<_> = (0..count).map(candidate).collect();
            assert!(choose(&all, NOW, "self").is_none());
            for c in &mut all {
                c.pending_work = true;
            }
            let mut total = 0;
            for tick in 0..(24 * 60) {
                let now = NOW + tick * 60_000;
                if budget_available(&store, now, GLOBAL_INTERVAL_MS).await {
                    if let Some(c) = choose(&all, now, "self") {
                        assert!(claim(&store, &c.project, &c.pin, now, GLOBAL_INTERVAL_MS).await);
                        assert!(!claim(&store, &c.project, &c.pin, now, GLOBAL_INTERVAL_MS).await);
                        let idx = all.iter().position(|x| x.pin == c.pin).unwrap();
                        all[idx].last_attempt = Some(now);
                        total += 1;
                    }
                }
            }
            assert_eq!(total, 24);
            assert!(
                !budget_available(&store, NOW, GLOBAL_INTERVAL_MS).await,
                "rollback/restart cannot reset"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_reservations_one_winner() {
        let store = Store::open_in_memory().await.unwrap();
        let a = [1; 32];
        let b = [2; 32];
        let (x, y) = tokio::join!(
            claim(&store, "team", &a, NOW, GLOBAL_INTERVAL_MS),
            claim(&store, "team", &b, NOW, GLOBAL_INTERVAL_MS)
        );
        assert_ne!(x, y);
        assert!(!budget_available(&store, NOW, GLOBAL_INTERVAL_MS).await);
        assert!(budget_available(&store, NOW + GLOBAL_INTERVAL_MS, GLOBAL_INTERVAL_MS).await);
    }

    #[tokio::test]
    async fn budget_survives_actual_store_reopen_and_rejects_clock_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("budget.db");
        let store = Store::open(&path).await.unwrap();
        assert!(claim(&store, "team", &[1; 32], NOW, GLOBAL_INTERVAL_MS).await);
        drop(store);
        let restored = Store::open(&path).await.unwrap();
        assert!(!budget_available(&restored, NOW + 1, GLOBAL_INTERVAL_MS).await);
        assert!(!budget_available(&restored, NOW - 1, GLOBAL_INTERVAL_MS).await);
        assert!(!claim(&restored, "team", &[2; 32], NOW + 1, GLOBAL_INTERVAL_MS).await);
        assert!(
            claim(
                &restored,
                "team",
                &[2; 32],
                NOW + GLOBAL_INTERVAL_MS,
                GLOBAL_INTERVAL_MS
            )
            .await
        );
    }

    #[test]
    fn free_interval_is_operator_configurable_but_never_faster_than_hourly() {
        assert_eq!(configured_interval(None), Some(GLOBAL_INTERVAL_MS));
        assert_eq!(configured_interval(Some("3600")), Some(GLOBAL_INTERVAL_MS));
        assert_eq!(configured_interval(Some("7200")), Some(7_200_000));
        for bad in [
            "0", "600", "3599", "86401", "-1", " 3600", "03600", "garbage",
        ] {
            assert!(configured_interval(Some(bad)).is_none());
        }
    }

    #[test]
    fn actual_activity_and_expiring_routes_are_distinct_from_relay_health() {
        let mut c = candidate(1);
        assert_eq!(presence_state(None, NOW), "unknown");
        assert_eq!(presence_state(Some(NOW - RECENT_MS - 1), NOW), "stale");
        assert_eq!(presence_state(Some(NOW), NOW), "recent");
        assert_eq!(presence_state(Some(NOW + 1), NOW), "unknown");
        assert!(c.priority(NOW).is_none());
        c.paired_at = NOW - 1;
        assert_eq!(c.priority(NOW), Some(1));
        c.last_verified = Some(NOW - 1);
        assert!(c.priority(NOW).is_none());
        c.pending_work = true;
        assert!(c.priority(NOW).is_none());
        c.expires = Some(NOW + 1);
        assert_eq!(c.priority(NOW), Some(2));
        c.last_verified = Some(NOW - RECENT_MS - 1);
        assert_eq!(c.priority(NOW), Some(0));
        c.pending_work = false;
        c.last_verified = Some(NOW - ROUTE_ACTIVE_MS - 1);
        c.paired_at = NOW - NEW_PIN_MS - 1;
        assert!(c.priority(NOW).is_none());
    }
}
