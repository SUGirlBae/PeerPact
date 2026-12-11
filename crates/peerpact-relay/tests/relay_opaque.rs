//! Relay opacity and replay tests (spec M6 step 4, §7, S7).
//!
//! The claim under test is negative: the relay *cannot* leak a message body,
//! because nothing it records can hold one. Proving a negative needs more than
//! "the log looked fine in this run", so the test does three things:
//!
//! 1. Sends a body with a unique marker through the relay.
//! 2. Asserts the marker is absent from every log record and from the rendered
//!    log text.
//! 3. Asserts the *positive* facts are present instead — length and digest — which
//!    is what shows the log is actually populated and not simply empty.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_relay::{Relay, RelayError};

const MARKER: &[u8] = b"PLAINTEXT-MARKER-7f3a-this-must-never-appear";

fn ciphertext_looking_body() -> Vec<u8> {
    // A realistic sealed frame: the marker is there, and it is what a careless
    // relay would log when it "helpfully" dumps the payload.
    let mut frame = vec![0x00, 0x01, 0x02, 0x03];
    frame.extend_from_slice(MARKER);
    frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    frame
}

#[test]
fn relay_never_sees_plaintext() {
    let relay = Relay::new();
    relay.register_in("project-1", "alice").expect("alice");
    relay.register_in("project-1", "bob").expect("bob");

    let frame = ciphertext_looking_body();
    let forwarded = relay
        .submit("project-1", "alice", "bob", 1, &frame)
        .expect("accepted");

    // The relay forwards the bytes verbatim: it cannot alter what it cannot read.
    assert_eq!(forwarded.ciphertext, frame);

    let rendered = relay.rendered_log();
    let marker = String::from_utf8_lossy(MARKER);
    assert!(
        !rendered.contains(&*marker),
        "the relay log contains plaintext: {rendered}"
    );

    for record in relay.log() {
        let serialised = serde_json::to_string(&record).expect("json");
        assert!(
            !serialised.contains(&*marker),
            "a log record contains plaintext: {serialised}"
        );
        assert!(
            record.ciphertext_hash.is_some(),
            "the log should record a digest so an operator can correlate"
        );
        assert_eq!(record.ciphertext_len, Some(frame.len()));
    }
}

#[test]
fn replay_rejected() {
    let relay = Relay::new();
    relay.register_in("project-1", "alice").expect("alice");
    relay.register_in("project-1", "bob").expect("bob");

    relay
        .submit("project-1", "alice", "bob", 42, b"sealed-one")
        .expect("first accepted");

    // The exact same frame, replayed.
    let replay = relay
        .submit("project-1", "alice", "bob", 42, b"sealed-one")
        .expect_err("a replayed watermark must be refused");
    assert_eq!(
        replay,
        RelayError::Replay {
            peer: "alice".to_owned(),
            watermark: 42,
            last: 42,
        }
    );

    // A stale frame, captured earlier and injected later.
    let stale = relay
        .submit("project-1", "alice", "bob", 41, b"sealed-earlier")
        .expect_err("an older watermark must be refused");
    assert!(matches!(stale, RelayError::Replay { .. }));

    // Only the original frame is waiting for bob.
    let drained = relay.drain_in("project-1", "bob").expect("drain");
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].watermark, 42);

    // Both refusals are visible in the log, for an operator auditing a replay.
    let replays = relay
        .log()
        .iter()
        .filter(|record| record.event == "replay")
        .count();
    assert_eq!(replays, 2);
}

#[test]
fn a_forwarded_frame_carries_no_identity_beyond_routing() {
    let relay = Relay::new();
    relay.register_in("project-1", "alice").expect("alice");
    relay.register_in("project-1", "bob").expect("bob");
    relay
        .submit("project-1", "alice", "bob", 1, b"sealed")
        .expect("accepted");

    let drained = relay.drain_in("project-1", "bob").expect("drain");
    let frame = drained.first().expect("one frame");
    let json = serde_json::to_string(frame).expect("json");

    // No IP, no MAC, no clock. The protocol never carries network location
    // (spec §6.4), and the relay must not invent it.
    for forbidden in ["\"ip\"", "\"mac\"", "127.0.0.1", "sent_at"] {
        assert!(
            !json.contains(forbidden),
            "forwarded frame leaked {forbidden}: {json}"
        );
    }
}

#[test]
fn the_log_is_populated_by_real_traffic() {
    // Guards against the opacity test passing because the log is empty.
    let relay = Relay::new();
    relay.register_in("project-1", "alice").expect("alice");
    relay.register_in("project-1", "bob").expect("bob");
    relay
        .submit("project-1", "alice", "bob", 1, b"sealed")
        .expect("accepted");
    assert!(!relay.log().is_empty());
    assert!(relay.rendered_log().contains("event=accept"));
    assert!(relay.rendered_log().contains("len="));
}

#[test]
fn an_empty_payload_is_refused_before_it_reaches_a_mailbox() {
    let relay = Relay::new();
    relay.register_in("project-1", "alice").expect("alice");
    relay.register_in("project-1", "bob").expect("bob");
    assert_eq!(
        relay.submit("project-1", "alice", "bob", 1, b""),
        Err(RelayError::Empty)
    );
    assert!(relay
        .drain_in("project-1", "bob")
        .expect("drain")
        .is_empty());
}

#[test]
fn watermarks_and_mailboxes_do_not_leak_across_projects() {
    let relay = Relay::new();
    relay.register_in("project-1", "alice").expect("p1 alice");
    relay.register_in("project-1", "bob").expect("p1 bob");
    relay.register_in("project-2", "alice").expect("p2 alice");
    relay.register_in("project-2", "bob").expect("p2 bob");

    relay
        .submit("project-1", "alice", "bob", 100, b"sealed-p1")
        .expect("p1");
    // A second project starts its own count and its own mailbox, so a fresh
    // project is neither stalled by another project's watermark nor able to see its frames.
    relay
        .submit("project-2", "alice", "bob", 1, b"sealed-p2")
        .expect("p2");

    assert_eq!(relay.watermark("project-1", "alice"), 100);
    assert_eq!(relay.watermark("project-2", "alice"), 1);

    let p1_frames = relay.drain_in("project-1", "bob").expect("p1 drain");
    let p2_frames = relay.drain_in("project-2", "bob").expect("p2 drain");
    assert_eq!(p1_frames.len(), 1);
    assert_eq!(p1_frames[0].ciphertext, b"sealed-p1");
    assert_eq!(p2_frames.len(), 1);
    assert_eq!(p2_frames[0].ciphertext, b"sealed-p2");

    assert_eq!(relay.ack_in("project-1", "bob", 1).expect("ack p1"), 1);
    assert!(relay
        .drain_in("project-1", "bob")
        .expect("p1 empty")
        .is_empty());
    assert_eq!(
        relay.drain_in("project-2", "bob").expect("p2 intact").len(),
        1
    );
}
