//! The kill switch (spec §3.1 I4, S10).
//!
//! One atomic boolean guards every outbound action. When it is engaged, any tool
//! that would put bytes on a network path fails with [`ErrorCode::Killed`],
//! before it opens a socket, resolves a peer or touches the outbox.
//!
//! The switch is deliberately *not* persisted as the only copy of its own state:
//! it is held here, mirrored into `local_device` so a restart does not silently
//! un-kill a node, and surfaced by `peerpact_status` so the operator can see it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use tokio::sync::watch;

/// The key under which the switch state is mirrored in `local_device`.
pub const KILL_SWITCH_KEY: &str = "kill_switch";

/// A cheap, cloneable kill switch.
#[derive(Debug, Clone)]
pub struct KillSwitch {
    engaged: Arc<AtomicBool>,
    watch_tx: watch::Sender<bool>,
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl KillSwitch {
    /// A switch that is off.
    #[must_use]
    pub fn new() -> Self {
        let (watch_tx, _rx) = watch::channel(false);
        Self {
            engaged: Arc::new(AtomicBool::new(false)),
            watch_tx,
        }
    }

    /// Subscribe to state transitions so active streams (e.g. UI WebSocket)
    /// close immediately when the kill switch engages.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.watch_tx.subscribe()
    }

    /// Whether the switch is engaged.
    #[must_use]
    pub fn is_engaged(&self) -> bool {
        self.engaged.load(Ordering::SeqCst)
    }

    /// Engage the switch: every egress path now refuses with [`ErrorCode::Killed`].
    pub fn engage(&self) {
        self.engaged.store(true, Ordering::SeqCst);
        let _sent = self.watch_tx.send(true);
    }

    /// Release the switch. Only an explicit operator action does this.
    pub fn release(&self) {
        self.engaged.store(false, Ordering::SeqCst);
        let _sent = self.watch_tx.send(false);
    }

    /// Return [`ErrorCode::Killed`] when the switch is engaged.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Killed`] when engaged.
    pub fn guard(&self) -> Result<(), ErrorCode> {
        if self.is_engaged() {
            Err(ErrorCode::Killed)
        } else {
            Ok(())
        }
    }

    /// Restore the mirrored state from `local_device` on startup.
    ///
    /// # Errors
    ///
    /// Returns the store error when the mirror cannot be read.
    pub async fn restore(&self, store: &Store) -> Result<(), peerpact_store::StoreError> {
        match store.get_local(KILL_SWITCH_KEY).await? {
            Some(value) if value == "1" => {
                self.engage();
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Persist the current state so a restart keeps it.
    ///
    /// # Errors
    ///
    /// Returns the store error when the mirror cannot be written.
    pub async fn persist(&self, store: &Store) -> Result<(), peerpact_store::StoreError> {
        let value = if self.is_engaged() { "1" } else { "0" };
        store.set_local(KILL_SWITCH_KEY, value).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn starts_released() {
        let switch = KillSwitch::new();
        assert!(!switch.is_engaged());
        assert_eq!(switch.guard(), Ok(()));
    }

    #[test]
    fn engage_blocks_and_release_unblocks() {
        let switch = KillSwitch::new();
        switch.engage();
        assert_eq!(switch.guard(), Err(ErrorCode::Killed));
        switch.release();
        assert_eq!(switch.guard(), Ok(()));
    }

    #[test]
    fn clones_share_one_state() {
        let switch = KillSwitch::new();
        let clone = switch.clone();
        switch.engage();
        assert!(clone.is_engaged());
        clone.release();
        assert!(!switch.is_engaged());
    }

    #[tokio::test]
    async fn state_survives_a_restart_via_the_mirror() {
        let store = Store::open_in_memory().await.expect("store");
        let switch = KillSwitch::new();
        switch.engage();
        switch.persist(&store).await.expect("persist");

        let revived = KillSwitch::new();
        assert!(!revived.is_engaged());
        revived.restore(&store).await.expect("restore");
        assert!(revived.is_engaged());
    }
}
