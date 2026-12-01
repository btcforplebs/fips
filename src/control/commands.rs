//! Mutating control socket commands.
//!
//! Commands that modify node state (connect, disconnect) are handled here,
//! separate from read-only queries in `queries.rs`.

use super::protocol::Response;
use crate::node::Node;
use serde_json::Value;
use tracing::debug;

/// Dispatch a mutating command to the appropriate handler.
pub async fn dispatch(node: &mut Node, command: &str, params: Option<&Value>) -> Response {
    match command {
        "connect" => connect(node, params).await,
        "disconnect" => disconnect(node, params).await,
        "add_peer" => add_peer(node, params).await,
        "probe_start" => probe_start(node, params).await,
        "probe_poll" => probe_poll(node, params),
        "probe_cancel" => probe_cancel(node, params).await,
        "cache_identity" => cache_identity(node, params),
        "tree_parent" => tree_parent(node),
        "call_allow" => call_allow(node, params).await,
        "call_revoke" => call_revoke(node, params).await,
        // `{"calls": [...]}`: the live call grants. Read-only.
        "call_grants" => Response::ok(node.api_call_grants()),
        // `{"peers": [...]}`: the rows `show_peers` gives on the control
        // socket, rendered on the loop (the socket's snapshot render is
        // byte-identical). Read-only; here for the same reason as
        // `tree_parent`: an embedder's only channel reaches this dispatch.
        "peers" => Response::ok(super::queries::show_peers(node)),
        // `{"sessions": [...]}`: `show_sessions`, rendered on the loop. An
        // end-to-end session can run through another node (a public seed)
        // when no direct link exists; `peers` lists only the direct links.
        "sessions" => Response::ok(super::queries::show_sessions(node)),
        _ => Response::error(format!("unknown command: {command}")),
    }
}

/// Put a node's public key in the identity cache, and do nothing else: no
/// peer entry, no dial, no traversal offer, no lookup, no session.
///
/// A mesh address is a hash prefix of the key, so FIPS cannot route to an
/// address whose key it has never seen: a TUN packet to it is ICMPv6
/// no-route, and a lookup answer for it cannot be verified. An embedder that
/// opens a session to an npub over the tree (without dialing it, so the far
/// end never learns this node's transport address) seeds the key here
/// first, as the native API does for a flow (`cache_flow_key`).
///
/// Params: `{"npub": "npub1..."}`
fn cache_identity(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(npub) = params.and_then(|p| p.get("npub")).and_then(|v| v.as_str()) else {
        return Response::error("missing 'npub' parameter");
    };
    let identity = match crate::PeerIdentity::from_npub(npub) {
        Ok(id) => id,
        Err(e) => return Response::error(format!("invalid peer npub: {e}")),
    };
    if identity.node_addr() == node.node_addr() {
        return Response::error("cannot cache this node's own identity");
    }
    node.register_identity(*identity.node_addr(), identity.pubkey_full());
    debug!(npub = %npub, "API cached identity");
    Response::ok(serde_json::json!({ "node_addr": identity.node_addr().to_string() }))
}

/// Allow one device key to punch a direct link with this node for one call.
///
/// Params: `{"npub": "npub1...", "call_id": "...", "ttl_s": 90, "dial": true}`.
/// `dial` (default false) also starts the punch from this side. The same
/// npub and call id again refreshes the expiry. The peer is shown this
/// node's public (reflexive) address only, never a local one.
async fn call_allow(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(params) = params else {
        return Response::error("missing params for call_allow");
    };
    let Some(npub) = params.get("npub").and_then(|v| v.as_str()) else {
        return Response::error("missing 'npub' parameter");
    };
    let Some(call_id) = params.get("call_id").and_then(|v| v.as_str()) else {
        return Response::error("missing 'call_id' parameter");
    };
    let Some(ttl_s) = params.get("ttl_s").and_then(|v| v.as_u64()) else {
        return Response::error("missing 'ttl_s' parameter");
    };
    let dial = params
        .get("dial")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match node.api_call_allow(npub, call_id, ttl_s, dial).await {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}

/// Remove a call's grants and drop the call peer's link.
///
/// Params: `{"call_id": "..."}`
async fn call_revoke(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(call_id) = params
        .and_then(|p| p.get("call_id"))
        .and_then(|v| v.as_str())
    else {
        return Response::error("missing 'call_id' parameter");
    };
    match node.api_call_revoke(call_id).await {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}

/// Whether this node hangs off a spanning tree: `{"is_root": bool, "depth": n}`.
///
/// An embedder has only the embedded control channel, which reaches this
/// dispatch and not the off-loop `show_*` queries. It asks this before it
/// sends a read over the tree: a node that is its own root (no parent yet,
/// or the parent just dropped) has no route to anyone it is not peered
/// with, so a read then only times out. Read-only; it is here because it is
/// the one dispatch the embedded channel has.
fn tree_parent(node: &Node) -> Response {
    let tree = node.tree_state();
    Response::ok(serde_json::json!({
        "is_root": tree.is_root(),
        "depth": tree.my_coords().depth(),
    }))
}

/// Connect to a peer.
///
/// Params: `{"npub": "npub1...", "address": "host:port", "transport": "udp"}`
async fn connect(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(params) = params else {
        return Response::error("missing params for connect");
    };

    let npub = match params.get("npub").and_then(|v| v.as_str()) {
        Some(v) => v,
        None => return Response::error("missing 'npub' parameter"),
    };
    let address = match params.get("address").and_then(|v| v.as_str()) {
        Some(v) => v,
        None => return Response::error("missing 'address' parameter"),
    };
    let transport = match params.get("transport").and_then(|v| v.as_str()) {
        Some(v) => v,
        None => return Response::error("missing 'transport' parameter"),
    };

    debug!(npub = %npub, address = %address, transport = %transport, "API connect requested");

    match node.api_connect(npub, address, transport).await {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}

/// Disconnect a peer.
///
/// Params: `{"npub": "npub1..."}`
async fn disconnect(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(params) = params else {
        return Response::error("missing params for disconnect");
    };

    let npub = match params.get("npub").and_then(|v| v.as_str()) {
        Some(v) => v,
        None => return Response::error("missing 'npub' parameter"),
    };

    debug!(npub = %npub, "API disconnect requested");

    match node.api_disconnect(npub).await {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}

/// Add a peer reached through its Nostr advert, keeping the rest of the
/// runtime peer list. Adding a peer already in the list changes nothing.
///
/// Params: `{"npub": "npub1..."}`
async fn add_peer(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(npub) = params.and_then(|p| p.get("npub")).and_then(|v| v.as_str()) else {
        return Response::error("missing 'npub' parameter");
    };

    debug!(npub = %npub, "API add_peer requested");

    match node.api_add_nostr_peer(npub).await {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}

/// Start a diagnostic probe. Returns as soon as the job is admitted; the
/// stages run on the tick and the client polls for the report.
///
/// Params: `{"npub": "npub1..."}`
async fn probe_start(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(params) = params else {
        return Response::error("missing params for probe_start");
    };

    let npub = match params.get("npub").and_then(|v| v.as_str()) {
        Some(v) => v,
        None => return Response::error("missing 'npub' parameter"),
    };

    debug!(npub = %npub, "API probe requested");

    match node.api_probe_start(npub).await {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}

/// Read a probe's progress.
///
/// Params: `{"probe_id": 7}`
fn probe_poll(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(id) = probe_id(params) else {
        return Response::error("missing 'probe_id' parameter");
    };

    match node.api_probe_poll(id) {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}

/// Cancel a probe.
///
/// Params: `{"probe_id": 7}`
async fn probe_cancel(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(id) = probe_id(params) else {
        return Response::error("missing 'probe_id' parameter");
    };

    match node.api_probe_cancel(id).await {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}

fn probe_id(params: Option<&Value>) -> Option<u64> {
    params?.get("probe_id").and_then(|v| v.as_u64())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use serde_json::json;

    fn test_node() -> Node {
        Node::new(Config::new()).expect("default config is valid")
    }

    /// A known-good npub that is not this node's own.
    const OTHER_NPUB: &str = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6";

    #[tokio::test]
    async fn cache_identity_seeds_the_cache_and_nothing_else() {
        let mut node = test_node();
        let id = crate::PeerIdentity::from_npub(OTHER_NPUB).unwrap();
        assert!(
            !node.has_cached_identity(id.node_addr()),
            "control: not cached before"
        );
        let peers_before = node.peer_count();
        let resp = dispatch(
            &mut node,
            "cache_identity",
            Some(&json!({"npub": OTHER_NPUB})),
        )
        .await;
        assert_eq!(resp.status, "ok", "{:?}", resp.message);
        assert!(node.has_cached_identity(id.node_addr()));
        // No peer added and nothing dialed.
        assert_eq!(node.peer_count(), peers_before);
        // No cap: many in a row all land, each under its own key's prefix,
        // and none displaces another.
        let mut seeded = vec![*id.node_addr()];
        for _ in 0..16 {
            let other = crate::Identity::generate();
            let resp = dispatch(
                &mut node,
                "cache_identity",
                Some(&json!({"npub": other.npub()})),
            )
            .await;
            assert_eq!(resp.status, "ok");
            seeded.push(*other.node_addr());
        }
        for addr in &seeded {
            assert!(node.has_cached_identity(addr), "{addr} was displaced");
        }
        assert_eq!(node.peer_count(), peers_before);
    }

    #[tokio::test]
    async fn peers_on_a_lone_node_is_an_empty_list() {
        let mut node = test_node();
        let resp = dispatch(&mut node, "peers", None).await;
        assert_eq!(resp.status, "ok", "{:?}", resp.message);
        let data = resp.data.expect("peers answers with data");
        assert_eq!(data["peers"], json!([]), "no peers yet");
    }

    #[tokio::test]
    async fn tree_parent_reports_a_lone_node_as_its_own_root() {
        let mut node = test_node();
        let resp = dispatch(&mut node, "tree_parent", None).await;
        assert_eq!(resp.status, "ok", "{:?}", resp.message);
        let data = resp.data.expect("tree_parent answers with data");
        assert_eq!(data["is_root"], true, "no peers: this node is the root");
        assert_eq!(data["depth"], 0);
    }

    #[tokio::test]
    async fn cache_identity_rejects_bad_input() {
        let mut node = test_node();
        let resp = dispatch(
            &mut node,
            "cache_identity",
            Some(&json!({"npub": "npub1nonsense"})),
        )
        .await;
        assert_eq!(resp.status, "error");
        let resp = dispatch(&mut node, "cache_identity", None).await;
        assert_eq!(resp.status, "error");
        let own = node.npub();
        let resp = dispatch(&mut node, "cache_identity", Some(&json!({"npub": own}))).await;
        assert_eq!(resp.status, "error");
    }

    #[tokio::test]
    async fn probe_poll_unknown_id_errors() {
        let mut node = test_node();
        let resp = dispatch(&mut node, "probe_poll", Some(&json!({"probe_id": 999}))).await;
        assert_eq!(resp.status, "error");
    }

    #[tokio::test]
    async fn probe_start_rejects_bad_npub() {
        let mut node = test_node();
        let resp = dispatch(
            &mut node,
            "probe_start",
            Some(&json!({"npub": "npub1nonsense"})),
        )
        .await;
        assert_eq!(resp.status, "error");
        assert!(
            resp.message
                .as_deref()
                .is_some_and(|m| m.contains("invalid peer npub")),
            "message was {:?}",
            resp.message
        );
    }

    #[tokio::test]
    async fn probe_start_missing_npub_errors() {
        let mut node = test_node();
        let resp = dispatch(&mut node, "probe_start", Some(&json!({}))).await;
        assert_eq!(resp.status, "error");
    }

    #[tokio::test]
    async fn probe_start_rejects_self() {
        // The most natural first thing a user tries. Unguarded it produces an
        // uninterpretable result, since routing returns no next hop for the
        // local address.
        let mut node = test_node();
        let own = node.identity().npub();
        let resp = dispatch(&mut node, "probe_start", Some(&json!({"npub": own}))).await;
        assert_eq!(resp.status, "error");
        assert_eq!(resp.message.as_deref(), Some("cannot probe this node"));
    }

    #[tokio::test]
    async fn probe_start_admits_a_valid_target() {
        let mut node = test_node();
        let resp = dispatch(&mut node, "probe_start", Some(&json!({"npub": OTHER_NPUB}))).await;
        assert_eq!(resp.status, "ok", "message: {:?}", resp.message);
        let data = resp.data.expect("probe_start returns data");
        assert_eq!(data["probe_id"], 1);
        assert!(data["budget_ms"].as_u64().is_some_and(|b| b > 0));
    }

    #[tokio::test]
    async fn probe_cancel_missing_id_errors() {
        let mut node = test_node();
        let resp = dispatch(&mut node, "probe_cancel", None).await;
        assert_eq!(resp.status, "error");
    }
}
