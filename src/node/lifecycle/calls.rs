//! Call grants on the node: the control commands that add and remove them,
//! and the teardown of a call peer's link when its grant ends.
//!
//! The grant itself lives in the Nostr rendezvous runtime, where the offer
//! gate and the candidate choice read it (see `crate::nostr::CallGrants`).

use std::time::Duration;

use nostr::nips::nip19::ToBech32;
use nostr::prelude::PublicKey;
use tracing::{debug, info};

use crate::node::Node;
use crate::nostr::NostrRendezvous;
use crate::{NodeAddr, PeerIdentity};

impl Node {
    /// Allow `npub` to punch a direct link with us for `call_id`, for
    /// `ttl_s` seconds. Calling it again with the same npub and call id
    /// refreshes the expiry. With `dial`, this node also starts the punch
    /// (the caller side); without it, it only answers the peer's offer.
    pub(crate) async fn api_call_allow(
        &mut self,
        npub: &str,
        call_id: &str,
        ttl_s: u64,
        dial: bool,
    ) -> Result<serde_json::Value, String> {
        let Some(engine) = self.supervisor.nostr_rendezvous.engine_arc() else {
            return Err("nostr rendezvous is not running".into());
        };
        let key = PublicKey::parse(npub).map_err(|e| format!("invalid npub: {e}"))?;
        let outcome = engine
            .call_allow(key, call_id, Duration::from_secs(ttl_s))
            .map_err(|e| e.to_string())?;
        info!(
            peer = %short(npub),
            call = %call_id,
            ttl_s,
            dial,
            outcome = ?outcome,
            "call grant set"
        );
        let mut dialed = serde_json::Value::Null;
        if dial {
            let addr = *PeerIdentity::from_npub(npub)
                .map_err(|e| format!("invalid npub: {e}"))?
                .node_addr();
            let already = self.runtime_peers.iter().any(|(a, _)| *a == addr)
                || self.config().peers().iter().any(|p| {
                    PeerIdentity::from_npub(&p.npub).is_ok_and(|id| *id.node_addr() == addr)
                });
            match self.api_add_nostr_peer(npub).await {
                Ok(value) => {
                    if !already {
                        self.call_dialed.insert(addr);
                    }
                    dialed = value;
                }
                Err(err) => {
                    // A grant that cannot dial is no use to the caller; take
                    // it back so nothing answers for a call that never set up.
                    engine.call_revoke(call_id);
                    return Err(err);
                }
            }
        }
        Ok(serde_json::json!({
            "call_id": call_id,
            "npub": npub,
            "refreshed": matches!(outcome, crate::nostr::CallGrantOutcome::Refreshed),
            "dial": dialed,
        }))
    }

    /// Remove `call_id`'s grants and drop each peer's link.
    pub(crate) async fn api_call_revoke(
        &mut self,
        call_id: &str,
    ) -> Result<serde_json::Value, String> {
        let Some(engine) = self.supervisor.nostr_rendezvous.engine_arc() else {
            return Err("nostr rendezvous is not running".into());
        };
        let keys = engine.call_revoke(call_id);
        let mut dropped = 0usize;
        for key in &keys {
            if self.drop_call_peer(&engine, key).await {
                dropped += 1;
            }
        }
        info!(call = %call_id, grants = keys.len(), dropped, "call grant revoked");
        Ok(serde_json::json!({
            "call_id": call_id,
            "revoked": keys.len(),
            "disconnected": dropped,
        }))
    }

    /// `{"calls": [{"call_id", "npub", "expires_in_s"}]}`.
    pub(crate) fn api_call_grants(&self) -> serde_json::Value {
        let rows = self
            .supervisor
            .nostr_rendezvous
            .engine_arc()
            .map(|engine| engine.call_grant_rows())
            .unwrap_or_default();
        serde_json::json!({
            "calls": rows
                .into_iter()
                .map(|(call_id, npub, left)| serde_json::json!({
                    "call_id": call_id,
                    "npub": npub,
                    "expires_in_s": left,
                }))
                .collect::<Vec<_>>(),
        })
    }

    /// Drop the links of call grants that expired. Run once per tick.
    pub(in crate::node) async fn sweep_expired_call_grants(
        &mut self,
        engine: &std::sync::Arc<NostrRendezvous>,
    ) {
        for (key, call_id) in engine.sweep_call_grants() {
            let dropped = self.drop_call_peer(engine, &key).await;
            info!(call = %call_id, dropped, "call grant expired");
        }
        self.prune_call_peers();
    }

    /// Whether `addr` is linked only through a call grant (see
    /// `Node::call_peers`).
    pub(in crate::node) fn is_call_peer(&self, addr: &NodeAddr) -> bool {
        self.call_peers.contains(addr)
    }

    /// Mark a newly promoted peer as a call peer when it holds a live grant
    /// and is not one of our own devices. Only ever adds: a peer marked when
    /// its punch was adopted stays marked even if its grant ended since.
    pub(in crate::node) fn note_call_peer(&mut self, addr: NodeAddr, npub: &str) {
        let granted = self
            .supervisor
            .nostr_rendezvous
            .engine_arc()
            .is_some_and(|engine| engine.is_call_grant_only(npub));
        if granted && self.call_peers.insert(addr) {
            debug!(peer = %short(npub), "call peer linked: tree, filters and transit closed to it");
        }
    }

    /// Forget call peers with neither a link nor a handshake in flight.
    fn prune_call_peers(&mut self) {
        let stale: Vec<NodeAddr> = self
            .call_peers
            .iter()
            .filter(|addr| !self.peers.contains_key(addr) && !self.is_connecting_to_peer(addr))
            .copied()
            .collect();
        for addr in stale {
            self.call_peers.remove(&addr);
        }
    }

    /// Forget a call peer whose grant ended: take it off the runtime peer
    /// list and close its link. Returns whether a link was closed.
    ///
    /// Left alone: one of our own devices (named in `offer_allowlist`), a
    /// start-time configured peer and a runtime peer the app added before the
    /// grant, since none of them needed the grant to be reached; and a key
    /// that still holds another live grant.
    async fn drop_call_peer(&mut self, engine: &NostrRendezvous, key: &PublicKey) -> bool {
        if engine.is_allowlisted(key) {
            return false;
        }
        let npub = key.to_bech32().unwrap_or_default();
        let Ok(identity) = PeerIdentity::from_npub(&npub) else {
            return false;
        };
        let addr = *identity.node_addr();
        let is = |p: &crate::config::PeerConfig| {
            PeerIdentity::from_npub(&p.npub).is_ok_and(|id| *id.node_addr() == addr)
        };
        let runtime_pos = self.runtime_peers.iter().position(|(a, _)| *a == addr);
        if runtime_pos.is_some() && !self.call_dialed.contains(&addr) {
            // The app added this peer itself, before the grant: it does not
            // end with the call.
            return false;
        }
        self.call_dialed.remove(&addr);
        if let Some(pos) = runtime_pos {
            self.runtime_peers.remove(pos);
            let peers: Vec<_> = self
                .config()
                .peers()
                .iter()
                .filter(|p| !is(p))
                .cloned()
                .collect();
            if let Err(err) = self.update_peers_with(peers, false).await {
                debug!(peer = %short(&npub), error = %err, "call peer not removed from peer list");
            }
        } else if self.config().peers().iter().any(is) {
            return false;
        }
        self.peering.reconciler.retry_pending.remove(&addr);
        if self.get_peer(&addr).is_none() {
            return false;
        }
        self.api_disconnect(&npub).await.is_ok()
    }
}

fn short(npub: &str) -> String {
    npub.strip_prefix("npub1")
        .filter(|s| s.len() >= 8)
        .map(|s| format!("npub1{}..{}", &s[..4], &s[s.len() - 4..]))
        .unwrap_or_else(|| npub.to_string())
}
