//! Scope and durable provenance for local checkpoint and saga HTTP operations.
//! No new database or remote coordination service.
use crate::{
    git_collab::run_git,
    team_scope,
    tools::{GitWorkspaceScope, Node},
    worktree_lease::{LeaseRegistry, DEFAULT_LEASE_TTL_SECONDS},
};
use peerpact_proto::{ErrorCode, ProtoError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Default, Deserialize)]
pub(crate) struct Target {
    pub(crate) worktree_id: Option<String>,
    pub(crate) lease_epoch: Option<u64>,
    pub(crate) task_claim_id: Option<String>,
    pub(crate) task_generation: Option<u64>,
    pub(crate) task_capability: Option<String>,
}

pub(crate) struct Proof {
    pub(crate) oid: String,
    pub(crate) phase: crate::checkpoint::CheckpointPhase,
    pub(crate) base_head: String,
}
pub(crate) struct Context {
    pub(crate) root: PathBuf,
    pub(crate) branch: String,
    pub(crate) head: String,
    digest: String,
}

fn refused(detail: &str) -> ProtoError {
    ProtoError::new(ErrorCode::ConsentRequired, detail)
}
fn conflict(detail: &str) -> ProtoError {
    ProtoError::new(ErrorCode::PathConflict, detail)
}
fn store_err(e: impl std::fmt::Display) -> ProtoError {
    ProtoError::new(
        ErrorCode::HashMismatch,
        format!("scoped checkpoint store: {e}"),
    )
}

fn object_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn head(root: &Path) -> Result<String, ProtoError> {
    let out = run_git(root, &["rev-parse", "--verify", "HEAD"])?;
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !out.status_ok || !object_id(&oid) {
        return Err(conflict("cannot resolve checkout HEAD"));
    }
    Ok(oid)
}

fn branch(root: &Path) -> Result<String, ProtoError> {
    let out = run_git(root, &["branch", "--show-current"])?;
    if !out.status_ok {
        return Err(conflict("cannot resolve checkout branch"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

pub(crate) async fn resolve(
    node: &Node,
    scope: &GitWorkspaceScope,
    target: &Target,
    writer: bool,
) -> Result<Context, ProtoError> {
    let common_dir = LeaseRegistry::common_dir(&scope.root)?;
    let (root, base, lease_id, epoch) = match (&target.worktree_id, target.lease_epoch) {
        (None, None) => (scope.root.clone(), None, None, None),
        (Some(id), Some(epoch)) if epoch > 0 => {
            let registry = LeaseRegistry::new(
                Arc::new(node.store.clone()),
                &node.device_fp,
                &scope.root,
                DEFAULT_LEASE_TTL_SECONDS,
            )
            .await?
            .for_project(&scope.project_id);
            let lease = registry
                .get_lease(id)
                .await?
                .ok_or_else(|| refused("no exact project worktree lease"))?;
            if lease.lease_epoch != epoch
                || lease.lease_expires_at <= peerpact_store::now_ms()
                || lease.state.as_str() != "claimed"
            {
                return Err(refused("worktree lease is stale or not live"));
            }
            let root = PathBuf::from(&lease.abs_path);
            if root.canonicalize().ok().as_deref() != Some(&root)
                || LeaseRegistry::common_dir(&root)? != common_dir
                || branch(&root)? != lease.branch
            {
                return Err(conflict("worktree path, repo or branch changed"));
            }
            let check = run_git(
                &root,
                &["merge-base", "--is-ancestor", &lease.base_head, "HEAD"],
            )?;
            if !check.status_ok {
                return Err(conflict(
                    "worktree HEAD no longer descends from leased base",
                ));
            }
            (root, Some(lease.base_head), Some(id.clone()), Some(epoch))
        }
        _ => {
            return Err(refused(
                "exact worktree_id and lease_epoch are required together",
            ))
        }
    };
    match (
        &target.task_claim_id,
        target.task_generation,
        &target.task_capability,
    ) {
        (None, None, None) => {
            if writer {
                team_scope::deny_generic_mutation(node, &scope.root, lease_id.as_deref()).await?;
            }
        }
        (Some(id), Some(gen), Some(token)) => {
            let (claimed, claim) =
                team_scope::worktree_for_claim(node, scope, id, gen, token).await?;
            if claimed != root
                || Some(claim.session.worktree_id.as_str()) != lease_id.as_deref()
                || Some(claim.worktree_epoch) != epoch
            {
                return Err(refused(
                    "task capability does not own this checkpoint worktree",
                ));
            }
        }
        _ => {
            return Err(refused(
                "complete task claim ID, generation and local capability required",
            ))
        }
    }
    let actual_branch = branch(&root)?;
    let head = head(&root)?;
    let branch_identity = if actual_branch.is_empty() {
        format!("detached:{head}")
    } else {
        actual_branch.clone()
    };
    let digest = blake3::hash(
        &serde_json::to_vec(&json!([
            1,
            node.public_identity().signing_key,
            scope.project_id,
            scope.root,
            common_dir,
            root,
            branch_identity,
            lease_id,
            epoch,
            base
        ]))
        .map_err(store_err)?,
    )
    .to_hex()
    .to_string();
    Ok(Context {
        root,
        branch: actual_branch,
        head,
        digest,
    })
}

impl Context {
    pub(crate) fn prefix(&self) -> String {
        format!("ppc1-{}-", self.digest)
    }
    pub(crate) fn checkpoint_scope(&self, label: &str) -> Result<String, ProtoError> {
        if label.is_empty() || label.len() > 160 || label.chars().any(char::is_control) {
            return Err(refused("invalid checkpoint scope label"));
        }
        if label.starts_with("ppc1-") {
            let suffix = label
                .strip_prefix(&self.prefix())
                .ok_or_else(|| refused("checkpoint scope belongs to another checkout"))?;
            if suffix.len() != 64 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(refused("invalid checkpoint scope namespace"));
            }
            return Ok(label.to_owned());
        }
        Ok(format!(
            "{}{}",
            self.prefix(),
            blake3::hash(label.as_bytes()).to_hex()
        ))
    }
    pub(crate) fn checkpoint_ref(&self, id: &str) -> Result<String, ProtoError> {
        let (scope, ord) = id
            .rsplit_once('-')
            .ok_or_else(|| refused("unscoped checkpoint ID"))?;
        let suffix = scope
            .strip_prefix(&self.prefix())
            .ok_or_else(|| refused("checkpoint belongs to a different or legacy scope"))?;
        let ordinal = ord
            .parse::<u64>()
            .map_err(|_| refused("invalid checkpoint ordinal"))?;
        if suffix.len() != 64
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
            || ordinal == 0
            || ordinal.to_string() != ord
        {
            return Err(refused("invalid scoped checkpoint ID"));
        }
        Ok(format!("refs/peerpact/checkpoints/{scope}/{ordinal}"))
    }
    pub(crate) fn ref_checkpoint(&self, reference: &str) -> Result<String, ProtoError> {
        let r = reference
            .strip_prefix("refs/peerpact/checkpoints/")
            .ok_or_else(|| refused("only scoped checkpoint refs or HEAD are accepted"))?;
        let (scope, ordinal) = r
            .rsplit_once('/')
            .ok_or_else(|| refused("invalid checkpoint ref"))?;
        let id = format!("{scope}-{ordinal}");
        if self.checkpoint_ref(&id)? != reference {
            return Err(refused("invalid checkpoint ref"));
        }
        Ok(id)
    }
    pub(crate) async fn proof(&self, node: &Node, id: &str) -> Result<Proof, ProtoError> {
        let reference = self.checkpoint_ref(id)?;
        let rows: Vec<(String,String)> = sqlx::query_as("SELECT payload_json, metadata_json FROM local_domain_events WHERE stream_kind='checkpoint' AND stream_id=? AND origin_device_fp=? AND event_type IN ('checkpoint.created','checkpoint.finalized') AND stream_version=1 AND provenance='native'").bind(id).bind(&node.device_fp).fetch_all(node.store.pool()).await.map_err(store_err)?;
        let [(payload, metadata)] = rows.as_slice() else {
            return Err(refused(
                "checkpoint has no exact durable capture provenance",
            ));
        };
        let payload: Value = serde_json::from_str(payload).map_err(store_err)?;
        let metadata: Value = serde_json::from_str(metadata).map_err(store_err)?;
        let oid = payload["commit_oid"]
            .as_str()
            .filter(|s| object_id(s))
            .ok_or_else(|| refused("checkpoint has no valid commit proof"))?;
        let (scope_id, ordinal) = id
            .rsplit_once('-')
            .ok_or_else(|| refused("invalid checkpoint id"))?;
        let phase = match payload["phase"].as_str() {
            Some("baseline") => crate::checkpoint::CheckpointPhase::Baseline,
            Some("final") => crate::checkpoint::CheckpointPhase::Final,
            Some("manual") => crate::checkpoint::CheckpointPhase::Manual,
            _ => return Err(refused("checkpoint phase provenance missing")),
        };
        let base_head = payload["base_head"]
            .as_str()
            .filter(|s| object_id(s))
            .ok_or_else(|| refused("checkpoint base proof missing"))?;
        if payload["checkpoint_id"] != id
            || payload["scope_id"] != scope_id
            || payload["ordinal"]
                .as_u64()
                .map(|i| i.to_string())
                .as_deref()
                != Some(ordinal)
            || payload["ref_name"] != reference
            || metadata["ref_name"] != reference
            || metadata["phase"] != phase.to_string()
            || metadata["status"] != "captured"
            || metadata["owner_fp"] != node.device_fp
        {
            return Err(refused(
                "checkpoint capture provenance does not match scoped ref",
            ));
        }
        let out = run_git(
            &self.root,
            &["rev-parse", "--verify", &format!("{reference}^{{commit}}")],
        )?;
        if !out.status_ok || String::from_utf8_lossy(&out.stdout).trim() != oid {
            return Err(conflict(
                "checkpoint ref is stale or missing; materialization denied",
            ));
        }
        Ok(Proof {
            oid: oid.to_owned(),
            phase,
            base_head: base_head.to_owned(),
        })
    }
    pub(crate) fn saga_new_id(&self, label: &str) -> Result<String, ProtoError> {
        if label.is_empty() || label.len() > 160 || label.chars().any(char::is_control) {
            return Err(refused("valid saga idempotency_key required"));
        }
        Ok(format!(
            "saga1-{}-{}",
            self.digest,
            blake3::hash(label.as_bytes()).to_hex()
        ))
    }
    pub(crate) fn saga_key(&self, id: &str) -> Result<String, ProtoError> {
        let prefix = format!("saga1-{}-", self.digest);
        let suffix = id
            .strip_prefix(&prefix)
            .ok_or_else(|| refused("saga belongs to a different or legacy scope"))?;
        if suffix.len() != 64 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(refused("invalid scoped saga ID"));
        }
        Ok(format!("saga.scoped.v1.{id}"))
    }
}
