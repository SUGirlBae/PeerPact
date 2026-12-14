//! Operational event ring, durable SQLite history, statistics, and redacted diagnostics.

use std::collections::{BTreeMap, VecDeque};
use std::str::FromStr;
use std::sync::Mutex;

use peerpact_store::Store;
use serde::{Deserialize, Serialize};

use crate::egress_guard::{inspect_and_redact, EgressMode};

/// Maximum number of recent entries retained in memory.
pub const OPS_RING_CAPACITY: usize = 2_000;
/// Maximum number of entries retained in SQLite.
pub const OPS_SQLITE_RETENTION: usize = 10_000;

/// Operational subsystems exposed by the Logs & Stats API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpsSubsystem {
    /// Peer transport and relay activity.
    Transport,
    /// Mesh discovery and membership.
    Mesh,
    /// Public tunnel lifecycle.
    Tunnel,
    /// MCP tool dispatch.
    Mcp,
    /// Agent hook execution.
    Hooks,
    /// Delegated sub-agent activity.
    SubAgents,
    /// Git synchronization.
    GitSync,
    /// Version checks and updates.
    Updater,
    /// Peer connectivity probes and acknowledgments.
    Probe,
}

impl OpsSubsystem {
    /// Stable lowercase subsystem key used by storage and HTTP clients.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transport => "transport",
            Self::Mesh => "mesh",
            Self::Tunnel => "tunnel",
            Self::Mcp => "mcp",
            Self::Hooks => "hooks",
            Self::SubAgents => "sub-agents",
            Self::GitSync => "git-sync",
            Self::Updater => "updater",
            Self::Probe => "probe",
        }
    }

    const ALL: [Self; 9] = [
        Self::Transport,
        Self::Mesh,
        Self::Tunnel,
        Self::Mcp,
        Self::Hooks,
        Self::SubAgents,
        Self::GitSync,
        Self::Updater,
        Self::Probe,
    ];
}

impl FromStr for OpsSubsystem {
    type Err = OpsLogError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized = raw.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|subsystem| subsystem.as_str() == normalized)
            .ok_or_else(|| OpsLogError::InvalidRecord(format!("unknown subsystem '{raw}'")))
    }
}

/// Severity accepted by the operational log API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum OpsLogLevel {
    /// Normal operational activity.
    Info,
    /// Degraded or suspicious activity.
    Warn,
    /// Failed operations.
    Error,
}

impl OpsLogLevel {
    /// Stable uppercase severity key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

impl FromStr for OpsLogLevel {
    type Err = OpsLogError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "INFO" => Ok(Self::Info),
            "WARN" => Ok(Self::Warn),
            "ERROR" => Ok(Self::Error),
            _ => Err(OpsLogError::InvalidRecord(format!(
                "unknown log level '{raw}'"
            ))),
        }
    }
}

/// Input for [`OpsLogger::log`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewOpsLogEntry {
    /// Subsystem which produced the event.
    pub subsystem: OpsSubsystem,
    /// Event severity.
    pub level: OpsLogLevel,
    /// Human-readable event message, scrubbed before it reaches either store.
    pub message: String,
    /// Optional operation latency in milliseconds.
    pub latency_ms: Option<u64>,
}

/// One retained operational event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpsLogEntry {
    /// Monotonically increasing local event sequence.
    pub id: i64,
    /// Creation time in Unix epoch milliseconds.
    pub timestamp_ms: i64,
    /// Subsystem which produced the event.
    pub subsystem: OpsSubsystem,
    /// Event severity.
    pub level: OpsLogLevel,
    /// Stored event message.
    pub message: String,
    /// Optional operation latency in milliseconds.
    pub latency_ms: Option<u64>,
}

/// Filters shared by in-memory and durable history queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpsLogFilter {
    /// Only return this subsystem when set.
    pub subsystem: Option<OpsSubsystem>,
    /// Only return this severity when set.
    pub level: Option<OpsLogLevel>,
    /// Maximum entries returned, newest first.
    pub limit: usize,
}

impl Default for OpsLogFilter {
    fn default() -> Self {
        Self {
            subsystem: None,
            level: None,
            limit: 200,
        }
    }
}

/// Counters and latency measurements for one subsystem.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OpsSubsystemStats {
    /// Number of retained events.
    pub events: u64,
    /// Number of retained warnings.
    pub warnings: u64,
    /// Number of retained errors.
    pub errors: u64,
    /// Number of events which included latency.
    pub latency_samples: u64,
    /// Mean latency across samples.
    pub average_latency_ms: Option<f64>,
    /// Largest observed latency.
    pub max_latency_ms: Option<u64>,
}

/// Aggregate counters over the durable retention window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpsStats {
    /// Statistics generation time in Unix epoch milliseconds.
    pub generated_at_ms: i64,
    /// Total retained events.
    pub total_events: u64,
    /// Total retained warnings.
    pub total_warnings: u64,
    /// Total retained errors.
    pub total_errors: u64,
    /// Per-subsystem counters, including zero-valued subsystems.
    pub subsystems: BTreeMap<String, OpsSubsystemStats>,
}

/// Errors produced by operational log storage or debug bundle generation.
#[derive(Debug, thiserror::Error)]
pub enum OpsLogError {
    /// SQLite operation failed.
    #[error("ops log storage failed: {0}")]
    Storage(#[from] sqlx::Error),
    /// A stored or requested enum value is invalid.
    #[error("invalid ops log record: {0}")]
    InvalidRecord(String),
    /// A log entry or debug bundle could not be encoded or decoded.
    #[error("ops log JSON error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Debug bundle redaction failed closed.
    #[error("debug bundle redaction failed: {0}")]
    Redaction(String),
}

/// Thread-safe recent-event ring backed by a bounded range of local-device keys.
#[derive(Debug)]
pub struct OpsLogger {
    store: Store,
    ring: Mutex<VecDeque<OpsLogEntry>>,
}

impl OpsLogger {
    /// Hydrate the ring from local-only history without modifying the schema.
    ///
    /// # Errors
    /// Returns an error if history cannot be read or decoded.
    pub async fn new(store: Store) -> Result<Self, OpsLogError> {
        let logger = Self {
            store,
            ring: Mutex::new(VecDeque::with_capacity(OPS_RING_CAPACITY)),
        };
        let entries = logger
            .query(&OpsLogFilter {
                limit: OPS_RING_CAPACITY,
                ..OpsLogFilter::default()
            })
            .await?;
        logger.lock_ring().extend(entries.into_iter().rev());
        Ok(logger)
    }

    /// Persist an event, prune durable history, and add it to the recent ring.
    ///
    /// # Errors
    /// Returns an error if the write transaction or JSON encoding fails.
    pub async fn log(&self, entry: NewOpsLogEntry) -> Result<OpsLogEntry, OpsLogError> {
        let message = inspect_and_redact(&entry.message, EgressMode::AutoRedact)
            .map_or_else(|_| "[REDACTED]".to_owned(), |outcome| outcome.text);
        let mut tx = self.store.pool().begin().await?;
        // Allocate the sequence with the first write so concurrent loggers never
        // try to upgrade a stale read snapshot to a writer.
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO local_device(k, v) VALUES ('ops_log.seq', '1') \
             ON CONFLICT(k) DO UPDATE SET v = CAST(v AS INTEGER) + 1 \
             RETURNING CAST(v AS INTEGER)",
        )
        .fetch_one(&mut *tx)
        .await?;
        let stored = OpsLogEntry {
            id,
            timestamp_ms: peerpact_store::now_ms(),
            subsystem: entry.subsystem,
            level: entry.level,
            message,
            latency_ms: entry.latency_ms,
        };
        sqlx::query("INSERT INTO local_device(k, v) VALUES (?, ?)")
            .bind(format!("ops_log.entry.{id:020}"))
            .bind(serde_json::to_string(&stored)?)
            .execute(&mut *tx)
            .await?;
        // IDs are dense because allocation and insertion commit together.
        let cutoff = id - OPS_SQLITE_RETENTION as i64;
        if cutoff > 0 {
            sqlx::query("DELETE FROM local_device WHERE k >= 'ops_log.entry.' AND k <= ?")
                .bind(format!("ops_log.entry.{cutoff:020}"))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;

        let mut ring = self.lock_ring();
        let insertion = ring.partition_point(|existing| existing.id < stored.id);
        ring.insert(insertion, stored.clone());
        while ring.len() > OPS_RING_CAPACITY {
            ring.pop_front();
        }
        Ok(stored)
    }

    /// Return matching recent entries from the 2,000-entry ring, newest first.
    #[must_use]
    pub fn recent(&self, filter: &OpsLogFilter) -> Vec<OpsLogEntry> {
        let ring = self.lock_ring();
        ring.iter()
            .rev()
            .filter(|entry| matches_filter(entry, filter))
            .take(filter.limit.min(OPS_RING_CAPACITY))
            .cloned()
            .collect()
    }

    /// Return matching durable entries, newest first.
    ///
    /// # Errors
    /// Returns an error if history cannot be read or decoded.
    pub async fn query(&self, filter: &OpsLogFilter) -> Result<Vec<OpsLogEntry>, OpsLogError> {
        let rows = sqlx::query_scalar::<_, String>(
            "SELECT v FROM local_device WHERE k >= 'ops_log.entry.' AND k < 'ops_log.entry/' \
             AND (?1 IS NULL OR json_extract(v, '$.subsystem') = ?1) \
             AND (?2 IS NULL OR json_extract(v, '$.level') = ?2) \
             ORDER BY k DESC LIMIT ?3",
        )
        .bind(filter.subsystem.map(OpsSubsystem::as_str))
        .bind(filter.level.map(OpsLogLevel::as_str))
        .bind(filter.limit.min(OPS_SQLITE_RETENTION) as i64)
        .fetch_all(self.store.pool())
        .await?;
        rows.into_iter()
            .map(|value| Ok(serde_json::from_str(&value)?))
            .collect()
    }

    /// Aggregate counters and latency statistics over retained SQLite history.
    ///
    /// # Errors
    /// Returns an error if history cannot be read or decoded.
    pub async fn stats(&self) -> Result<OpsStats, OpsLogError> {
        let rows = self
            .query(&OpsLogFilter {
                limit: OPS_SQLITE_RETENTION,
                ..OpsLogFilter::default()
            })
            .await?;
        let mut stats = OpsStats {
            generated_at_ms: peerpact_store::now_ms(),
            total_events: 0,
            total_warnings: 0,
            total_errors: 0,
            subsystems: OpsSubsystem::ALL
                .into_iter()
                .map(|subsystem| (subsystem.as_str().to_owned(), OpsSubsystemStats::default()))
                .collect(),
        };
        for OpsLogEntry {
            subsystem,
            level,
            latency_ms,
            ..
        } in rows
        {
            stats.total_events = stats.total_events.saturating_add(1);
            if level == OpsLogLevel::Warn {
                stats.total_warnings = stats.total_warnings.saturating_add(1);
            } else if level == OpsLogLevel::Error {
                stats.total_errors = stats.total_errors.saturating_add(1);
            }
            let sub = stats
                .subsystems
                .entry(subsystem.as_str().to_owned())
                .or_default();
            sub.events = sub.events.saturating_add(1);
            if level == OpsLogLevel::Warn {
                sub.warnings = sub.warnings.saturating_add(1);
            } else if level == OpsLogLevel::Error {
                sub.errors = sub.errors.saturating_add(1);
            }
            if let Some(latency) = latency_ms {
                sub.latency_samples = sub.latency_samples.saturating_add(1);
                let previous_total = sub.average_latency_ms.unwrap_or(0.0)
                    * (sub.latency_samples.saturating_sub(1) as f64);
                sub.average_latency_ms =
                    Some((previous_total + latency as f64) / sub.latency_samples as f64);
                sub.max_latency_ms = Some(sub.max_latency_ms.map_or(latency, |m| m.max(latency)));
            }
        }
        Ok(stats)
    }

    /// Serialize recent history and statistics, then redact the complete bundle.
    ///
    /// # Errors
    /// Returns an error if history, serialization or bundle inspection fails.
    pub async fn build_redacted_debug_bundle(&self) -> Result<String, OpsLogError> {
        let stats = self.stats().await?;
        let entries = self
            .query(&OpsLogFilter {
                limit: OPS_RING_CAPACITY,
                ..OpsLogFilter::default()
            })
            .await?;
        let json = serde_json::to_string_pretty(&serde_json::json!({
            "format": "peerpact-ops-debug-v1",
            "stats": stats,
            "entries": entries,
        }))?;
        inspect_and_redact(&json, EgressMode::AutoRedact)
            .map(|outcome| outcome.text)
            .map_err(|violation| OpsLogError::Redaction(violation.to_string()))
    }

    fn lock_ring(&self) -> std::sync::MutexGuard<'_, VecDeque<OpsLogEntry>> {
        match self.ring.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

fn matches_filter(entry: &OpsLogEntry, filter: &OpsLogFilter) -> bool {
    filter
        .subsystem
        .is_none_or(|subsystem| entry.subsystem == subsystem)
        && filter.level.is_none_or(|level| entry.level == level)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn initialization_preserves_thirteen_strict_tables() {
        let store = Store::open_in_memory().await.unwrap();
        let logger = OpsLogger::new(store).await.unwrap();
        let counts: (i64, i64) = sqlx::query_as(
            "SELECT count(*), sum(strict) FROM pragma_table_list \
             WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_one(logger.store.pool())
        .await
        .unwrap();
        assert_eq!(counts, (13, 13));
    }

    #[tokio::test]
    async fn redaction_precedes_storage_and_survives_restart() {
        let store = Store::open_in_memory().await.unwrap();
        let logger = OpsLogger::new(store.clone()).await.unwrap();
        let entry = logger
            .log(NewOpsLogEntry {
                subsystem: OpsSubsystem::Hooks,
                level: OpsLogLevel::Warn,
                message: "example 192.0.2.1 token=sk-1234567890abcdef".to_owned(),
                latency_ms: None,
            })
            .await
            .unwrap();
        assert!(entry.message.contains("REDACTED"));
        let value: String = sqlx::query_scalar(
            "SELECT v FROM local_device WHERE k = 'ops_log.entry.00000000000000000001'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert!(!value.contains("sk-1234567890abcdef"));
        assert!(!value.contains("192.0.2.1"));
        assert_eq!(serde_json::from_str::<OpsLogEntry>(&value).unwrap(), entry);
        let restarted = OpsLogger::new(store).await.unwrap();
        let filter = OpsLogFilter::default();
        assert_eq!(restarted.recent(&filter), vec![entry.clone()]);
        assert_eq!(restarted.query(&filter).await.unwrap(), vec![entry]);
    }

    #[tokio::test]
    async fn retention_prunes_oldest_only_and_preserves_other_keys() {
        let store = Store::open_in_memory().await.unwrap();
        store.set_local("ops_log.seq", "10000").await.unwrap();
        store
            .set_local("ops_log.entry/other", "untouched")
            .await
            .unwrap();
        sqlx::query(
            "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM ids WHERE n < 10000) \
             INSERT INTO local_device(k, v) SELECT printf('ops_log.entry.%020d', n), \
             json_object('id', n, 'timestamp_ms', 0, 'subsystem', 'mesh', 'level', 'INFO', \
                         'message', 'sample', 'latency_ms', NULL) FROM ids",
        )
        .execute(store.pool())
        .await
        .unwrap();
        let logger = OpsLogger::new(store.clone()).await.unwrap();
        let next = logger
            .log(NewOpsLogEntry {
                subsystem: OpsSubsystem::Mesh,
                level: OpsLogLevel::Info,
                message: "next".to_owned(),
                latency_ms: Some(42),
            })
            .await
            .unwrap();
        assert_eq!(next.id, 10001);
        let all = OpsLogFilter {
            limit: usize::MAX,
            ..OpsLogFilter::default()
        };
        let rows = logger.query(&all).await.unwrap();
        assert_eq!(rows.len(), OPS_SQLITE_RETENTION);
        assert_eq!(rows[0], next);
        assert_eq!(rows.last().unwrap().id, 2);
        assert_eq!(logger.recent(&all).last().unwrap().id, 8002);
        assert!(store
            .get_local("ops_log.entry.00000000000000000001")
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            store
                .get_local("ops_log.entry/other")
                .await
                .unwrap()
                .as_deref(),
            Some("untouched")
        );
    }

    #[tokio::test]
    async fn ring_filters_statistics_and_debug_redaction_work() {
        let store = peerpact_store::Store::open_in_memory().await.unwrap();
        let logger = OpsLogger::new(store).await.unwrap();
        for index in 0..2_005 {
            logger
                .log(NewOpsLogEntry {
                    subsystem: OpsSubsystem::Tunnel,
                    level: if index == 2_004 {
                        OpsLogLevel::Error
                    } else {
                        OpsLogLevel::Info
                    },
                    message: format!("event {index}"),
                    latency_ms: Some(index as u64),
                })
                .await
                .unwrap();
        }
        assert_eq!(
            logger.recent(&OpsLogFilter::default()).len(),
            OpsLogFilter::default().limit
        );
        assert_eq!(
            logger
                .recent(&OpsLogFilter {
                    limit: OPS_RING_CAPACITY,
                    ..OpsLogFilter::default()
                })
                .len(),
            OPS_RING_CAPACITY
        );
        let errors = logger
            .query(&OpsLogFilter {
                level: Some(OpsLogLevel::Error),
                subsystem: Some(OpsSubsystem::Tunnel),
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(errors.len(), 1);
        let stats = logger.stats().await.unwrap();
        assert_eq!(stats.total_events, 2_005);
        assert_eq!(stats.total_errors, 1);

        logger
            .log(NewOpsLogEntry {
                subsystem: OpsSubsystem::Mcp,
                level: OpsLogLevel::Warn,
                message: "token=sk-1234567890abcdef".to_owned(),
                latency_ms: None,
            })
            .await
            .unwrap();
        let bundle = logger.build_redacted_debug_bundle().await.unwrap();
        assert!(!bundle.contains("sk-1234567890abcdef"));
        assert!(bundle.contains("REDACTED"));
    }
}
