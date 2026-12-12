//! The peer layer: pairing, sessions, sealed frames and the live listener.
//!
//! This is where the node stops being a local database with an HTTP façade and
//! becomes a peer. Four things live here:
//!
//! * [`pairing`] — a real SPAKE2 exchange over the wire, an Ed25519 proof of
//!   possession, and the optional three-layer GitHub check. The pairing code never
//!   travels; what travels is a SPAKE2 share, and an eavesdropper cannot test a
//!   guess offline because every guess costs an interactive handshake.
//! * [`frame`] — the envelope the peers exchange: a `postcard` [`Envelope`](peerpact_proto::Envelope) whose
//!   payload is an AEAD-sealed JSON body. The envelope is signed with the sender's
//!   Ed25519 key and sealed under the session key, so the receiver can tell
//!   `NotPaired` (no session), `PeerRevoked` (a pinned peer that was revoked) and
//!   `HashMismatch` (a bad signature or tag) apart.
//! * [`sync`] — outbound and inbound application of a `SyncPayload` to SQLite plus
//!   the [`EventQueue`](crate::events::EventQueue), which is what makes
//!   `peerpact_wait`, `peerpact_inbox` and `/v1/events/{pending,next}` wake.
//! * [`server`] — the peer listener on `0.0.0.0:8788` and the relay client loop.
//!
//! Everything here is reachable from a test without a socket, which is why the
//! two-node E2E test can drive a full pairing and a board post in-process.

pub mod exchange;
pub mod frame;
pub mod github;
pub mod pairing;
pub mod server;
pub mod sync;

pub use exchange::{
    EstablishedPair, GithubCheckWire, PairingProof, PairingRequest, PairingResponse,
};
pub use frame::{BoardAttachment, BoardMarker, PeerFrame, SealedFrame, SessionState};
pub use pairing::{PairingSession, PairingSessions, PendingPairing, Spake2Side};
pub use server::{
    normalise_relay_url, spawn as spawn_peer_surfaces, DirectTcpSink, FrameSink,
    InProcessRelaySink, PeerHandles, RelayHttpSink, SubmitReceipt,
};
pub use sync::{InboundOutcome, SyncPayload};
