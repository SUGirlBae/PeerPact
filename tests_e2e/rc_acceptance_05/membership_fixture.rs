//! A short-lived, QA-only owner of two new loopback identities. The parent receives
//! public metadata and signed records in a private pipe. No identity is imported.
use peerpact_crypto::{
    membership::{MembershipRole, MembershipTerm, SignedMembershipRecord},
    Identity,
};
use peerpact_node::{identity, roster};
use peerpact_store::{now_ms, Store};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn emit(value: Value) -> Result<()> {
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    serde_json::to_writer(&mut writer, &value)?;
    writeln!(writer)?;
    writer.flush()?;
    Ok(())
}

fn create(path: &Path) -> Result<Identity> {
    std::fs::create_dir(path)?;
    let who = Identity::generate();
    identity::save(&identity::identity_path(path), &who)?;
    Ok(who)
}

async fn advance(dir: &str, member: &Identity, project: &str) -> Result<()> {
    // The parent waits for this one child daemon to exit first. Exercise the
    // standard Store watermark API at a supplied time without touching host time.
    let folder = Path::new(dir);
    let path = folder.join("replica.db");
    if !path.is_file() || folder.is_symlink() || path.is_symlink() {
        return Err("expected a closed lab replica".into());
    }
    let store = Store::open(&path).await?;
    let at = now_ms() + 3_600_000;
    let check = roster::evaluate_identity_membership_at(&store, project, &member.public(), at)
        .await
        .map_err(|_| "watermark evaluation")?;
    store.pool().close().await;
    if !check.can_communicate || check.state != roster::MembershipState::Active {
        return Err("expected active membership before rollback".into());
    }
    emit(json!({"advanced":true}))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cwd = std::env::current_dir()?;
    if !cwd
        .file_name()
        .and_then(|p| p.to_str())
        .is_some_and(|p| p.starts_with("pp-qa05-pair-"))
        || std::env::args().count() != 1
        || io::IsTerminal::is_terminal(&io::stdin())
        || std::env::var("QA05_FIXTURE").as_deref() != Ok("fresh-loopback")
    {
        return Err("private QA05 fixture required".into());
    }
    let mut lines = io::stdin().lock().lines();
    let project = lines.next().ok_or("no project")??;
    if !project
        .strip_prefix("pp05-")
        .is_some_and(|s| s.len() == 12 && s.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return Err("invalid lab scope".into());
    }
    let member = create(Path::new("state-A"))?;
    let owner = create(Path::new("state-B"))?;
    let role = MembershipRole::Collaborator;
    let grant = |generation, term| {
        SignedMembershipRecord::create_grant(
            &owner,
            &project,
            member.public(),
            generation,
            now_ms(),
            term,
            role,
        )
    };
    let mut grants = Vec::new();
    for (i, term) in ["15d", "30d", "365d", "no-expiry"].iter().enumerate() {
        grants.push(grant(i as u64 + 1, MembershipTerm::parse(term)?)?);
    }
    emit(json!({"authority":owner.public(),"member":member.public(),"grants":grants}))?;
    for input in lines {
        let record = match input?.as_str() {
            "expired" => grant(5, MembershipTerm::custom_ms(2500)?)?,
            "signed_revocation" => SignedMembershipRecord::create_revoke(
                &owner,
                &project,
                member.public(),
                5,
                now_ms(),
                role,
            )?,
            "left" => SignedMembershipRecord::create_leave(
                &member,
                owner.public().signing_key,
                &project,
                5,
                now_ms(),
                role,
            )?,
            "watermark-A" => {
                advance("state-A", &member, &project).await?;
                continue;
            }
            "watermark-B" => {
                advance("state-B", &member, &project).await?;
                continue;
            }
            "done" => break,
            _ => return Err("unknown fixture action".into()),
        };
        record.verify(&project, &owner.public().signing_key, Some(now_ms()))?;
        emit(json!({"record":record}))?;
    }
    Ok(())
}
