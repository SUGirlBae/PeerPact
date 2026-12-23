//! The pairing exchange: four messages, two signatures, one session.
//!
//! The flow is the one documented on [`crate::peer::pairing`]:
//!
//! ```text
//! joiner -> host    PairingRequest  { project, spake2_share_a, identity, github }
//! host   -> joiner  PairingResponse { project, spake2_share_b, identity, signature, role, github }
//! joiner -> host    PairingProof    { signature }
//! host              establishes, pins, and reports the role it chose
//! ```
//!
//! Three properties are load-bearing and worth stating, because each one is a
//! defence against a specific attack:
//!
//! * **The code never travels.** It is the SPAKE2 password, so an eavesdropper who
//!   records every byte of the four messages cannot test a guess offline: every
//!   guess has to be a fresh interactive exchange, and the host burns the code
//!   after [`peerpact_crypto::PAIR_MAX_ATTEMPTS`].
//! * **Both signatures cover the SPAKE2 key.** SPAKE2 cannot tell a wrong password
//!   from a right one — it derives *a* key either way. Binding that key into the
//!   signed transcript turns the signatures into the key-confirmation step, so a
//!   mistyped code arrives as [`ErrorCode::HashMismatch`] instead of as a session
//!   that silently decrypts nothing.
//! * **The host chooses the role and says so after verifying.** The joiner cannot
//!   ask for `owner`; the response carries the role the host decided, and the
//!   joiner records that.
//!
//! Neither side needs to know the other's address: the exchange is a value-in,
//! value-out protocol. A caller with a socket wraps it in frames, a caller with a
//! relay sends it to a code-derived mailbox, and a test calls it directly. That is
//! why there is no I/O in this module at all.

use peerpact_crypto::session::{Direction, Session, SessionKeys};
use peerpact_crypto::{Fingerprint, Identity, PublicIdentity};
use peerpact_proto::ErrorCode;
use serde::{Deserialize, Serialize};

use crate::peer::github::{run_check, GithubCheck, GithubContext, GithubEndpoints, LayerResult};
use crate::peer::pairing::{PendingPairing, Spake2Side};

/// The joiner's first message: its share and its identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingRequest {
    /// The project the joiner believes this pairs.
    pub project_id: String,
    /// The joiner's SPAKE2 share, lowercase hex.
    pub spake2_share: String,
    /// The joiner's long-term public identity.
    pub identity: PublicIdentity,
    /// The joiner's GitHub handle, if it has one.
    #[serde(default)]
    pub github_username: Option<String>,
    /// `owner/repo` for the contributor check.
    #[serde(default)]
    pub repo: Option<String>,
    /// The joiner's optional local display alias.
    #[serde(default)]
    pub display_name: Option<String>,
}

impl PairingRequest {
    /// The joiner's share, decoded.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when the share is not hex.
    pub fn share(&self) -> Result<Vec<u8>, ErrorCode> {
        hex::decode(&self.spake2_share).map_err(|_| ErrorCode::HashMismatch)
    }

    /// The joiner's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.identity.fingerprint
    }
}

/// The host's answer: its share, its identity, and a signature over the transcript.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingResponse {
    /// The project, echoed.
    pub project_id: String,
    /// The host's SPAKE2 share, lowercase hex.
    pub spake2_share: String,
    /// The host's long-term public identity.
    pub identity: PublicIdentity,
    /// The host's Ed25519 signature over the transcript, hex.
    pub signature: String,
    /// The role the host is prepared to grant.
    pub role: String,
    /// The host's own GitHub layers, so the joiner can show both sides.
    pub github: GithubCheckWire,
    /// The host's optional local display alias.
    #[serde(default)]
    pub display_name: Option<String>,
}

impl PairingResponse {
    /// The host's share, decoded.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when the share is not hex.
    pub fn share(&self) -> Result<Vec<u8>, ErrorCode> {
        hex::decode(&self.spake2_share).map_err(|_| ErrorCode::HashMismatch)
    }

    /// The host's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.identity.fingerprint
    }
}

/// The joiner's confirmation that it derived the same key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingProof {
    /// The joiner's Ed25519 signature over the transcript, hex.
    pub signature: String,
}

/// A GitHub check reduced to the fields worth putting on the wire.
///
/// A mirror rather than a redaction — [`GithubCheck`] holds no secrets — so the
/// exchange types do not depend on the module that carries a `reqwest` client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubCheckWire {
    /// The handle that was checked.
    pub username: Option<String>,
    /// The repo that was checked.
    pub repo: Option<String>,
    /// L1.
    pub signature: LayerResult,
    /// L2.
    pub published_key: LayerResult,
    /// L3.
    pub contributor: LayerResult,
    /// Whether a token was used, never the token.
    pub used_pat: bool,
    /// The operator-facing note.
    pub note: String,
}

impl GithubCheckWire {
    /// The verdict: `verified`, `step_up` or `refused`.
    #[must_use]
    pub fn verdict(&self) -> &'static str {
        self.check().verdict()
    }

    /// The full check this wire form stands for.
    #[must_use]
    pub fn check(&self) -> GithubCheck {
        GithubCheck {
            username: self.username.clone(),
            repo: self.repo.clone(),
            signature: self.signature,
            published_key: self.published_key,
            contributor: self.contributor,
            used_pat: self.used_pat,
            note: self.note.clone(),
        }
    }

    /// Wrap a full check for the wire.
    #[must_use]
    pub fn from_check(check: &GithubCheck) -> Self {
        Self {
            username: check.username.clone(),
            repo: check.repo.clone(),
            signature: check.signature,
            published_key: check.published_key,
            contributor: check.contributor,
            used_pat: check.used_pat,
            note: check.note.clone(),
        }
    }
}

/// What a completed host-side exchange produced.
#[derive(Debug)]
pub struct EstablishedPair {
    /// The session to seal frames with.
    pub session: Session,
    /// The peer's pinned public identity.
    pub peer: PublicIdentity,
    /// The role the host granted.
    pub role: String,
    /// The GitHub verdict, for the operator and for telemetry.
    pub github: GithubCheckWire,
    /// `pinned` when GitHub verified the peer, `pending` when the owner must decide.
    pub trust_state: String,
}

/// Build the host's answer to a [`PairingRequest`].
///
/// The host has already minted the code and holds a [`PendingPairing`] for it. This
/// consumes the joiner's share, derives the SPAKE2 key, and signs the transcript
/// that binds it.
///
/// # Errors
///
/// * [`ErrorCode::NotPaired`] when the session is expired, out of attempts, or was
///   started for another project.
/// * [`ErrorCode::HashMismatch`] when the share is malformed.
pub fn host_answer(
    pending: &mut PendingPairing,
    own: &Identity,
    request: &PairingRequest,
    role: &str,
    now_ms: i64,
) -> Result<PairingResponse, ErrorCode> {
    if !pending.is_live(now_ms) {
        return Err(ErrorCode::NotPaired);
    }
    if request.project_id != pending.project_id {
        // A share minted for one project must not establish a session in another:
        // the transcript binds the project, so this is a real refusal.
        return Err(ErrorCode::NotPaired);
    }
    pending.record_attempt();
    let joiner_fp = request.fingerprint();
    // Read the host's own share *before* `finish` consumes the exchange: `finish`
    // drops the share along with the exchange, because a SPAKE2 share must never be
    // reused. Asking for it afterwards is a `NotPaired` error by construction.
    let own_share = pending.own_share()?.to_vec();
    let share = request.share()?;
    let _key = pending.finish(&share)?;
    pending.set_peer_identity(request.identity.clone());

    let transcript = pending.transcript(own, &joiner_fp);
    let signature = own.sign(&transcript);
    let own_check = GithubCheck::signature_only(
        LayerResult::Passed,
        "host side: the joiner's Ed25519 proof is verified before the pair is pinned",
    );

    Ok(PairingResponse {
        project_id: pending.project_id.clone(),
        spake2_share: hex::encode(own_share),
        identity: own.public(),
        signature: hex::encode(signature),
        role: role.to_owned(),
        github: GithubCheckWire::from_check(&own_check),
        display_name: None,
    })
}

/// Verify the host's answer and produce the joiner's proof.
///
/// # Errors
///
/// * [`ErrorCode::NotPaired`] when the session is expired or the answer names a
///   different project.
/// * [`ErrorCode::HashMismatch`] when the host's share is malformed or its
///   signature does not verify. A wrong code lands here, by design.
pub fn joiner_complete(
    pending: &mut PendingPairing,
    own: &Identity,
    response: &PairingResponse,
    now_ms: i64,
) -> Result<(PairingProof, Session, PublicIdentity), ErrorCode> {
    if !pending.is_live(now_ms) {
        return Err(ErrorCode::NotPaired);
    }
    if response.project_id != pending.project_id {
        return Err(ErrorCode::NotPaired);
    }
    let host_fp = response.fingerprint();
    let share = response.share()?;
    let _key = pending.finish(&share)?;
    pending.set_peer_identity(response.identity.clone());

    let transcript = pending.transcript(own, &host_fp);
    let signature = hex::decode(&response.signature).map_err(|_| ErrorCode::HashMismatch)?;
    response
        .identity
        .verify(&transcript, &signature)
        .map_err(|_| ErrorCode::HashMismatch)?;

    let proof = PairingProof {
        signature: hex::encode(own.sign(&transcript)),
    };
    let session = session_from(pending, own, &host_fp, &response.identity)?;
    Ok((proof, session, response.identity.clone()))
}

/// Verify the joiner's proof and establish the host's session.
///
/// This is where the optional three-layer GitHub check runs, and where the trust
/// state is decided: a fully verified peer is pinned at `collaborator` outright,
/// anything weaker is left `pending` for the owner to approve.
///
/// # Errors
///
/// * [`ErrorCode::NotPaired`] when the exchange was never finished.
/// * [`ErrorCode::HashMismatch`] when the proof does not verify.
/// * [`ErrorCode::PeerRevoked`] when GitHub reports a hard failure: that is the
///   "this is not who they say" case, and it must stop the pairing outright.
#[allow(clippy::too_many_arguments)]
pub async fn host_complete(
    pending: &PendingPairing,
    own: &Identity,
    proof: &PairingProof,
    role: &str,
    client: &reqwest::Client,
    endpoints: &GithubEndpoints,
    context: &GithubContext,
    request: &PairingRequest,
) -> Result<EstablishedPair, ErrorCode> {
    let Some(peer) = pending.peer_identity().cloned() else {
        return Err(ErrorCode::NotPaired);
    };
    let joiner_fp = peer.fingerprint;
    let transcript = pending.transcript(own, &joiner_fp);
    let signature = hex::decode(&proof.signature).map_err(|_| ErrorCode::HashMismatch)?;
    peer.verify(&transcript, &signature)
        .map_err(|_| ErrorCode::HashMismatch)?;

    let check = run_check(
        client,
        endpoints,
        &peer,
        request.github_username.as_deref(),
        context,
        LayerResult::Passed,
    )
    .await
    .map_err(|_| ErrorCode::PeerRevoked)?;
    if check.verdict() == "refused" {
        return Err(ErrorCode::PeerRevoked);
    }
    let github = GithubCheckWire::from_check(&check);
    let (trust_state, granted) = if check.is_verified() {
        ("pinned", "collaborator")
    } else {
        ("pending", role)
    };

    let session = session_from(pending, own, &joiner_fp, &peer)?;
    Ok(EstablishedPair {
        session,
        peer,
        role: granted.to_owned(),
        github,
        trust_state: trust_state.to_owned(),
    })
}

/// Derive the session both sides end up with.
///
/// The secret is the SPAKE2 key: the one value in the exchange an eavesdropper
/// cannot compute. The binding is the transcript [`SessionKeys::derive`] hashes into
/// its HKDF salt — both fingerprints and both X25519 **static public** keys. Those
/// two keys occupy the ephemeral slots; they are 32 bytes each and per-identity, so
/// a captured SPAKE2 key replayed against a different identity derives a different
/// session. They are not ephemeral and are not treated as such: the forward secrecy
/// of a session comes from rotating it with `peerpact_pair_revoke`, not from this
/// derivation.
fn session_from(
    pending: &PendingPairing,
    own: &Identity,
    peer_fp: &Fingerprint,
    peer: &PublicIdentity,
) -> Result<Session, ErrorCode> {
    let Some(key) = pending.session_key() else {
        return Err(ErrorCode::NotPaired);
    };
    let secret = fold_key(key);
    let own_static = static_key_bytes(&own.public())?;
    let peer_static = static_key_bytes(peer)?;
    let (initiator, responder, initiator_static, responder_static) = match pending.side {
        Spake2Side::Host => (own.fingerprint(), *peer_fp, own_static, peer_static),
        Spake2Side::Joiner => (*peer_fp, own.fingerprint(), peer_static, own_static),
    };
    let keys = SessionKeys::derive(
        &secret,
        &initiator,
        &responder,
        &initiator_static,
        &responder_static,
    )
    .map_err(|_| ErrorCode::NotPaired)?;
    let direction = match pending.side {
        Spake2Side::Host => Direction::ResponderToInitiator,
        Spake2Side::Joiner => Direction::InitiatorToResponder,
    };
    Ok(Session::new(keys, direction))
}

/// Fold the SPAKE2 key down to the 32 bytes [`SessionKeys::derive`] accepts.
///
/// SPAKE2 over Ed25519 already produces 32 bytes, so this is an identity on every
/// current path. It is written as a hash anyway so a future `spake2` that widens its
/// output cannot silently truncate a secret.
fn fold_key(key: &[u8]) -> [u8; 32] {
    if key.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(key);
        return out;
    }
    let digest = blake3::hash(key);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

/// The 32 raw bytes of an identity's X25519 static public key.
fn static_key_bytes(identity: &PublicIdentity) -> Result<[u8; 32], ErrorCode> {
    let bytes = hex::decode(&identity.static_key).map_err(|_| ErrorCode::NotPaired)?;
    let out: [u8; 32] = bytes.try_into().map_err(|_| ErrorCode::NotPaired)?;
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000_000;
    const CODE: &str = "K7M2QX";

    fn request_for(pending: &PendingPairing, own: &Identity) -> PairingRequest {
        PairingRequest {
            project_id: pending.project_id.clone(),
            spake2_share: hex::encode(pending.own_share().unwrap()),
            identity: own.public(),
            github_username: None,
            repo: None,
            display_name: None,
        }
    }

    struct Driver {
        host: PendingPairing,
        joiner: PendingPairing,
        host_id: Identity,
        join_id: Identity,
    }

    fn pair(code_joiner: &str) -> Driver {
        let host_id = Identity::generate();
        let join_id = Identity::generate();
        let host =
            PendingPairing::start_host(CODE, "p1", &host_id, &join_id.fingerprint(), NOW).unwrap();
        let joiner =
            PendingPairing::start_joiner(code_joiner, "p1", &join_id, &host_id.fingerprint(), NOW)
                .unwrap();
        Driver {
            host,
            joiner,
            host_id,
            join_id,
        }
    }

    #[tokio::test]
    async fn a_correct_code_establishes_the_same_key_on_both_sides() {
        let mut driver = pair(CODE);
        let request = request_for(&driver.joiner, &driver.join_id);
        let response =
            host_answer(&mut driver.host, &driver.host_id, &request, "observer", NOW).unwrap();
        let (proof, joiner_session, peer) =
            joiner_complete(&mut driver.joiner, &driver.join_id, &response, NOW).unwrap();

        let host_request = PairingRequest {
            project_id: request.project_id.clone(),
            spake2_share: String::new(),
            identity: peer,
            github_username: None,
            repo: None,
            display_name: None,
        };
        let established = host_complete(
            &driver.host,
            &driver.host_id,
            &proof,
            "observer",
            &reqwest::Client::new(),
            &GithubEndpoints::default(),
            &GithubContext::default(),
            &host_request,
        )
        .await
        .unwrap();
        assert_eq!(established.trust_state, "pending");
        assert_eq!(established.role, "observer");
        // Both sessions must agree on which direction each side owns, or every
        // frame fails its tag.
        assert_ne!(
            established.session.send_direction(),
            joiner_session.send_direction()
        );
    }

    #[tokio::test]
    async fn both_sides_can_actually_exchange_a_frame() {
        use crate::peer::frame::{open_frame, seal_frame, PeerFrame, SessionState};

        let mut driver = pair(CODE);
        let request = request_for(&driver.joiner, &driver.join_id);
        let response =
            host_answer(&mut driver.host, &driver.host_id, &request, "observer", NOW).unwrap();
        let (proof, mut joiner_session, joiner_public) =
            joiner_complete(&mut driver.joiner, &driver.join_id, &response, NOW).unwrap();
        let host_request = PairingRequest {
            project_id: request.project_id.clone(),
            spake2_share: String::new(),
            identity: joiner_public,
            github_username: None,
            repo: None,
            display_name: None,
        };
        let mut established = host_complete(
            &driver.host,
            &driver.host_id,
            &proof,
            "observer",
            &reqwest::Client::new(),
            &GithubEndpoints::default(),
            &GithubContext::default(),
            &host_request,
        )
        .await
        .unwrap()
        .session;

        let body = PeerFrame::Board {
            project_id: "p1".into(),
            channel: "general".into(),
            msg_id: "m1".into(),
            text: "over the wire".into(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let frame = seal_frame(
            &mut joiner_session,
            &driver.join_id,
            &driver.host_id.fingerprint(),
            "p1",
            1,
            NOW,
            &body,
        )
        .unwrap();
        let opened = open_frame(
            &mut established,
            SessionState::Established,
            &driver.join_id.public(),
            &driver.host_id.fingerprint(),
            &frame,
        )
        .unwrap();
        assert_eq!(opened.body, body);
    }

    #[tokio::test]
    async fn a_wrong_code_fails_the_signature_not_silently() {
        let mut driver = pair("AAAAAA");
        let request = request_for(&driver.joiner, &driver.join_id);
        let response =
            host_answer(&mut driver.host, &driver.host_id, &request, "observer", NOW).unwrap();
        // The host signed a transcript over *its* key; the joiner derives a
        // different one from the wrong password, so the signature cannot verify.
        let outcome = joiner_complete(&mut driver.joiner, &driver.join_id, &response, NOW);
        assert_eq!(outcome.err(), Some(ErrorCode::HashMismatch));
    }

    #[tokio::test]
    async fn an_expired_session_refuses_the_answer() {
        let mut driver = pair(CODE);
        let request = request_for(&driver.joiner, &driver.join_id);
        let late = NOW + (peerpact_crypto::PAIR_CODE_TTL_S as i64 + 1) * 1000;
        assert_eq!(
            host_answer(
                &mut driver.host,
                &driver.host_id,
                &request,
                "observer",
                late
            )
            .err(),
            Some(ErrorCode::NotPaired)
        );
    }

    #[tokio::test]
    async fn a_share_for_another_project_is_refused() {
        let host_id = Identity::generate();
        let join_id = Identity::generate();
        let mut host =
            PendingPairing::start_host(CODE, "p1", &host_id, &join_id.fingerprint(), NOW).unwrap();
        let joiner =
            PendingPairing::start_joiner(CODE, "p2", &join_id, &host_id.fingerprint(), NOW)
                .unwrap();
        let request = request_for(&joiner, &join_id);
        assert_eq!(
            host_answer(&mut host, &host_id, &request, "observer", NOW).err(),
            Some(ErrorCode::NotPaired)
        );
    }

    #[test]
    fn a_wire_check_keeps_its_verdict() {
        let check = GithubCheck::signature_only(LayerResult::Passed, "no handle");
        let wire = GithubCheckWire::from_check(&check);
        assert_eq!(wire.verdict(), check.verdict());
        assert_eq!(wire.check(), check);
    }
}
