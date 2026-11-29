//! Info-level trail for handshakes on adopted NAT-traversal sockets.
//!
//! A traversal that punches through hands its UDP socket to the node, which
//! starts a link handshake on it. When that handshake never promotes, the
//! reasons are logged only at debug level, which production builds do not
//! capture. This module repeats the outcome at info level, and only for
//! adopted (bootstrap) transports, so a field log shows per LAN link whether
//! a msg1/msg2 arrived, why one was refused, whether the leg timed out, or
//! that it promoted. Logging only: nothing here changes what the node does.

use crate::node::Node;
use crate::transport::{TransportAddr, TransportId};
use tracing::info;

impl Node {
    /// Whether `transport_id` is a socket adopted from a NAT traversal.
    pub(in crate::node) fn is_adopted_transport(&self, transport_id: TransportId) -> bool {
        self.supervisor
            .nostr_rendezvous
            .is_bootstrap_transport(&transport_id)
    }

    /// Log one handshake step on an adopted traversal socket at info level.
    ///
    /// `event` names the step (`msg1 received`, `msg1 rejected`, `msg2
    /// timeout`, `promoted`, ...) and `reason` says why it ended there. `from`
    /// is the packet's source address when there is one. A no-op for every
    /// transport that was not adopted from a traversal.
    pub(in crate::node) fn log_adopted_handshake(
        &self,
        transport_id: TransportId,
        from: Option<&TransportAddr>,
        event: &str,
        reason: &str,
    ) {
        let Some(peer) = self
            .supervisor
            .nostr_rendezvous
            .bootstrap_peer(&transport_id)
        else {
            return;
        };
        let local_addr = self
            .transports
            .get(&transport_id)
            .and_then(|t| t.local_addr())
            .map(|a| a.to_string())
            .unwrap_or_else(|| "-".into());
        let from = from.map(|a| a.to_string()).unwrap_or_else(|| "-".into());
        info!(
            peer_npub = %peer.npub,
            transport_id = %transport_id,
            local_addr = %local_addr,
            remote_addr = %peer.remote_addr,
            from = %from,
            event,
            reason,
            "adopted link handshake: {event}"
        );
    }
}

impl Node {
    /// Log the end of a handshake leg on an adopted traversal socket, with
    /// its direction and how many times our msg1 went out. Call it before the
    /// leg's machine is disposed; a no-op for any other transport.
    pub(in crate::node) fn log_adopted_leg_end(
        &self,
        link: crate::transport::LinkId,
        event: &str,
        reason: &str,
    ) {
        let Some(machine) = self.peer_machines.get(&link) else {
            return;
        };
        let Some(transport_id) = machine.conn_transport_id() else {
            return;
        };
        if !self.is_adopted_transport(transport_id) {
            return;
        }
        let detail = format!(
            "{reason}; direction={} msg1_resends={} failed={}",
            machine.conn_direction(),
            machine.resend_count(),
            machine.is_failed()
        );
        self.log_adopted_handshake(transport_id, machine.conn_source_addr(), event, &detail);
    }
}
