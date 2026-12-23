//! Drive the existing two-round pairing exchange over a shared relay.
//! Only the request and proof leave the joiner. The code stays on each node.

use std::time::Duration;

use tokio::sync::oneshot;

use super::{mcp, str_arg, value_arg, ErrorCode, Fingerprint, Node, PairingResponse, Value};
use crate::peer::pairing::Spake2Side;

#[derive(Debug)]
pub(super) struct ReplySlot {
    pub host: String,
    pub project: String,
    pub sender: oneshot::Sender<PairingResponse>,
}

// Also clean up when a controller disconnects while waiting for the host.
struct JoinGuard<'a>(&'a Node);

impl Drop for JoinGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.peer.state.lock() {
            state.relay_pair_reply = None;
            if state
                .pending
                .as_ref()
                .is_some_and(|p| p.side == Spake2Side::Joiner)
            {
                state.pending = None;
            }
        }
        self.0.notify_relay_projects();
    }
}

impl Node {
    pub(super) async fn pair_join(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let Ok(_call) = self.peer.pairing_call.try_lock() else {
            return mcp::err(
                ErrorCode::PathConflict,
                "another pairing call is in progress",
            );
        };
        if value_arg(args, "host_fp").is_none() {
            return self.pair_join_round(args).await;
        }
        let Some(fp) = str_arg(args, "host_fp").and_then(|s| Fingerprint::parse(s.trim()).ok())
        else {
            return mcp::err(
                ErrorCode::NotPaired,
                "host_fp must be an eight-digit hexadecimal fingerprint",
            );
        };
        let host = fp.to_hex();
        let project = str_arg(args, "project_id").unwrap_or("default");
        if host == self.device_fp
            || project.trim().is_empty()
            || value_arg(args, "response").is_some()
        {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "use a different host, a shared project and no manual response",
            );
        }
        let timeout = match value_arg(args, "timeout_ms") {
            None => 15_000,
            Some(value) => match value.as_u64() {
                Some(ms @ 1..=60_000) => ms,
                _ => {
                    return mcp::err(
                        ErrorCode::ConsentRequired,
                        "timeout_ms must be between 1 and 60000",
                    )
                }
            },
        };
        let Some(sink) = self.sink().filter(|s| s.has_shared_relay()) else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                "no shared relay configured",
                "start serve with PEERPACT_RELAY_URL or exchange signed auth cards",
            );
        };
        if let Ok(mut state) = self.peer.state.lock() {
            if state
                .pending
                .as_ref()
                .is_some_and(|p| p.side == Spake2Side::Host && p.is_live(peerpact_store::now_ms()))
            {
                return mcp::err(
                    ErrorCode::PathConflict,
                    "this node is already hosting a pairing",
                );
            }
            state.pairing_response = None;
        }
        let opening = self.pair_join_round(args).await;
        if !mcp::is_ok(&opening) {
            return opening;
        }
        let _guard = JoinGuard(self);
        let Some(request) = opening["data"].get("request") else {
            return mcp::err(ErrorCode::NotPaired, "no pairing request prepared");
        };
        let Ok(bytes) = serde_json::to_vec(request) else {
            return mcp::err(ErrorCode::HashMismatch, "cannot encode pairing request");
        };
        let (tx, rx) = oneshot::channel();
        if let Ok(mut state) = self.peer.state.lock() {
            state.relay_pair_reply = Some(ReplySlot {
                host: host.clone(),
                project: project.to_owned(),
                sender: tx,
            });
        }
        let exchange = async {
            // The relay rejects answers to mailboxes that are not registered.
            // Wait for this project's receiver before sending the first round.
            while !self.shared_mailbox_ready(project) {
                self.kill_switch.guard()?;
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            self.kill_switch.guard()?;
            sink.submit_pairing(project, &host, &bytes).await?;
            rx.await.map_err(|_| ErrorCode::NotPaired)
        };
        let response = match tokio::time::timeout(Duration::from_millis(timeout), exchange).await {
            Ok(Ok(response)) => response,
            Ok(Err(code)) => return mcp::err(code, "could not reach the host pairing mailbox"),
            Err(_) => {
                return mcp::err_with_hint(
                    ErrorCode::NotPaired,
                    "pairing response timed out",
                    "check the relay, project and host fingerprint, then create a fresh code",
                )
            }
        };
        let Ok(encoded) = serde_json::to_string(&response) else {
            return mcp::err(ErrorCode::HashMismatch, "cannot encode pairing response");
        };
        let mut finish = args.clone();
        finish["response"] = Value::String(encoded);
        let mut result = self.pair_join_round(&finish).await;
        if mcp::is_ok(&result) {
            let data = &mut result["data"];
            if data["proof_queued"] != true {
                return mcp::err_with_hint(
                    ErrorCode::NotPaired,
                    "host confirmation was not queued",
                    "create a fresh code on the host and retry before approving the peer",
                );
            }
            if let Some(object) = data.as_object_mut() {
                object.remove("proof");
            }
            data["project_id"] = Value::String(project.to_owned());
            data["device_fp"] = Value::String(self.device_fp.clone());
            data["note"] = Value::String("Confirmation queued. Verify both fingerprints, then approve the pending peers on each node.".into());
        }
        result
    }

    fn shared_mailbox_ready(&self, project: &str) -> bool {
        self.relay_telemetry.lock().is_ok_and(|entries| {
            entries.iter().any(|entry| {
                entry.project_id == project
                    && entry.route == "shared_relay"
                    && matches!(entry.mode.as_str(), "ws" | "wss" | "http_drain")
            })
        })
    }
}
