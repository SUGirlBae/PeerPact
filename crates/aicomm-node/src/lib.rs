//! The ai-comm node library.
//!
//! The binary in `main.rs` is a thin shell around this crate so that everything
//! the node does is reachable from a test without spawning a process:
//!
//! * [`mcp`] — the declared tool surface, exactly 39 `ai_comm_*` tools.
//! * [`tools`] — their behaviour, over a [`aicomm_store::Store`].
//! * [`server`] — the loopback HTTP surface and the MCP JSON-RPC dispatch.
//! * [`killswitch`] — the switch that stops every egress path.
//! * [`rate_limit`] — the loop breaker: 30/min/peer and 600/h/project.
//! * [`events`] — the queue behind the hook drain and `ai_comm_wait`.
//! * [`blob`] — content-addressed storage keyed by BLAKE3.

#![deny(missing_docs)]

pub mod blob;
pub mod events;
pub mod killswitch;
pub mod mcp;
pub mod rate_limit;
pub mod server;
pub mod tools;

pub use blob::BlobStore;
pub use events::{Event, EventQueue, EVENT_QUEUE_CAPACITY};
pub use killswitch::KillSwitch;
pub use mcp::{ToolGroup, ToolSpec, TOOLS};
pub use rate_limit::{LimitKind, RateLimited, RateLimiter};
pub use server::{ApiState, Metrics};
pub use tools::{Node, Ports, SharedNode};
