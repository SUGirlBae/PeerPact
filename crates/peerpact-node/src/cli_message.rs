//! Small CLI adapter for the same board and event tools that agents call over MCP.

use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::{json, Value};

use super::{parse_peer, project_args, stdin_text, CONTROL_TIMEOUT};

#[derive(Debug, Args)]
pub(crate) struct Message {
    /// Project shared with the other agent.
    #[arg(long, global = true, default_value = "default")]
    project_id: String,
    /// Bare board channel name.
    #[arg(long, global = true, default_value = "general")]
    channel: String,
    /// Optional shared conversation ID (conv-v1-...).
    #[arg(long, global = true)]
    conversation_id: Option<String>,
    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Queue a message for one peer and include an explicit @fingerprint mention.
    Send {
        /// Recipient's eight-digit hexadecimal fingerprint.
        #[arg(long, value_parser = parse_peer)]
        to: String,
        /// UTF-8 message (up to 64 KiB).
        #[arg(long, required_unless_present = "stdin", conflicts_with = "stdin")]
        text: Option<String>,
        /// Read the message from stdin, keeping its contents out of process arguments.
        #[arg(long)]
        stdin: bool,
        /// Explicit opt-in direct wake target: @ plus full recipient signing key.
        #[arg(long)]
        wake_target: Option<String>,
        /// Reply to this local board sequence number.
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        ref_seq: Option<i64>,
    },
    /// Read durable board history, including messages received before a restart.
    Read {
        /// Local board sequence number returned by a previous read.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(i64).range(0..))]
        since_seq: i64,
        /// Maximum number of rows to return (1..=500).
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=500))]
        limit: u16,
    },
    /// Wait for an incoming board post. A timeout returns a null event.
    Wait {
        /// Event cursor from the previous wait (separate from board sequence numbers).
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(i64).range(0..))]
        since_seq: i64,
        /// Maximum wait in seconds (0..=240).
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(0..=240))]
        timeout_s: u64,
        /// Only return posts addressing this agent.
        #[arg(long)]
        mentions_only: bool,
    },
}

impl Message {
    pub(crate) fn request(
        &self,
    ) -> Result<(&'static str, Value, Duration), Box<dyn std::error::Error>> {
        let mut args = project_args(Some(&self.project_id))?;
        if self.channel.trim().is_empty()
            || self.channel.trim() != self.channel
            || self.channel.chars().any(char::is_control)
        {
            return Err("invalid channel".into());
        }
        args["channel"] = json!(self.channel);
        if let Some(id) = &self.conversation_id {
            if !id.strip_prefix("conv-v1-").is_some_and(|h| {
                h.len() == 32
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }) {
                return Err("invalid conversation id".into());
            }
            args["thread_id"] = json!(id);
        }
        Ok(match &self.action {
            Action::Send {
                to,
                text,
                stdin,
                wake_target,
                ref_seq,
            } => {
                let text = if *stdin {
                    stdin_text(65_536)?
                } else {
                    text.clone().ok_or("missing text")?
                };
                if text.trim().is_empty() || text.len() > 65_536 {
                    return Err("provide a non-empty message of at most 65536 bytes".into());
                }
                args["to"] = json!(to);
                args["mentions"] = json!([format!("@{to}")]);
                args["text"] = json!(text);
                if let Some(target) = wake_target {
                    args["wake_target"] = json!(target);
                }
                if let Some(seq) = ref_seq {
                    args["ref_seq"] = json!(seq);
                }
                ("peerpact_board_post", args, Duration::from_secs(60))
            }
            Action::Read { since_seq, limit } => {
                args["since_seq"] = json!(since_seq);
                args["limit"] = json!(limit);
                ("peerpact_board_read", args, CONTROL_TIMEOUT)
            }
            Action::Wait {
                since_seq,
                timeout_s,
                mentions_only,
            } => {
                args["since_seq"] = json!(since_seq);
                args["timeout_s"] = json!(timeout_s);
                args["mentions_only"] = json!(mentions_only);
                args["kinds"] = json!(["board.post"]);
                (
                    "peerpact_wait",
                    args,
                    Duration::from_secs(*timeout_s) + CONTROL_TIMEOUT,
                )
            }
        })
    }
}
