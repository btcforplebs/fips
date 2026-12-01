//! Call grants on the node: control commands, and the call peer's link
//! dropped when its grant is revoked or expires.

use super::*;
use crate::config::{NostrRendezvousConfig, PeerAddress, PeerConfig};
use crate::nostr::{NostrRendezvous, OverlayEndpointAdvert, OverlayTransportKind};
use std::sync::Arc;

fn engine_with_allowlist(own: &[String]) -> Arc<NostrRendezvous> {
    let config = NostrRendezvousConfig {
        offer_allowlist: own.to_vec(),
        ..Default::default()
    };
    Arc::new(NostrRendezvous::new_for_test_with_config(config))
}

fn dispatch_json(
    command: &'static str,
    params: serde_json::Value,
) -> (&'static str, serde_json::Value) {
    (command, params)
}

async fn run(
    node: &mut Node,
    (command, params): (&str, serde_json::Value),
) -> crate::control::protocol::Response {
    crate::control::commands::dispatch(node, command, Some(&params)).await
}

fn has_peer(node: &Node, npub: &str) -> bool {
    node.config().peers().iter().any(|p| p.npub == npub)
}

/// Without a running Nostr engine there is nothing to grant through.
#[tokio::test]
async fn call_allow_needs_the_nostr_engine() {
    let mut node = make_node();
    let peer = Identity::generate();
    let response = run(
        &mut node,
        dispatch_json(
            "call_allow",
            serde_json::json!({"npub": peer.npub(), "call_id": "c1", "ttl_s": 60}),
        ),
    )
    .await;
    assert_eq!(response.status, "error");
}

/// The caller side dials the granted peer as a runtime peer; revoking the
/// call takes it off the peer list and the grant is gone.
#[tokio::test]
async fn call_allow_with_dial_adds_the_peer_and_revoke_removes_it() {
    let mut node = make_node();
    let engine = engine_with_allowlist(&[]);
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    let peer = Identity::generate();

    let response = run(
        &mut node,
        dispatch_json(
            "call_allow",
            serde_json::json!({"npub": peer.npub(), "call_id": "c1", "ttl_s": 60, "dial": true}),
        ),
    )
    .await;
    assert_eq!(response.status, "ok", "{:?}", response.message);
    assert!(has_peer(&node, &peer.npub()), "dial adds a runtime peer");
    let grants = node.api_call_grants();
    assert_eq!(grants["calls"][0]["call_id"], "c1");
    assert_eq!(grants["calls"][0]["npub"], peer.npub());

    // The same call again refreshes; a different call for the key is refused.
    let again = run(
        &mut node,
        dispatch_json(
            "call_allow",
            serde_json::json!({"npub": peer.npub(), "call_id": "c1", "ttl_s": 60}),
        ),
    )
    .await;
    assert_eq!(again.data.unwrap()["refreshed"], true);
    let other = run(
        &mut node,
        dispatch_json(
            "call_allow",
            serde_json::json!({"npub": peer.npub(), "call_id": "c2", "ttl_s": 60}),
        ),
    )
    .await;
    assert_eq!(other.status, "error");

    let response = run(
        &mut node,
        dispatch_json("call_revoke", serde_json::json!({"call_id": "c1"})),
    )
    .await;
    assert_eq!(response.status, "ok");
    assert_eq!(response.data.unwrap()["revoked"], 1);
    assert!(
        !has_peer(&node, &peer.npub()),
        "revoke removes the runtime peer"
    );
    assert!(node.runtime_peers.is_empty());
    assert_eq!(node.api_call_grants()["calls"], serde_json::json!([]));
}

/// A linked call peer loses its link on revoke.
#[tokio::test]
async fn revoke_drops_the_call_peers_link() {
    let mut node = make_node();
    let engine = engine_with_allowlist(&[]);
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    let link_id = LinkId::new(1);
    let linked = seed_completed_connection(&mut node, link_id, TransportId::new(1), 1000);
    node.promote_connection(link_id, linked, 2000).unwrap();
    assert!(node.get_peer(linked.node_addr()).is_some());

    node.api_call_allow(&linked.npub(), "c1", 60, false)
        .await
        .unwrap();
    let data = node.api_call_revoke("c1").await.unwrap();
    assert_eq!(data["disconnected"], 1);
    assert!(
        node.get_peer(linked.node_addr()).is_none(),
        "call peer's link closed"
    );
}

/// One of our own devices that also held a grant keeps its link: it never
/// needed the grant.
#[tokio::test]
async fn revoke_leaves_an_own_device_alone() {
    let mut node = make_node();
    let link_id = LinkId::new(1);
    let linked = seed_completed_connection(&mut node, link_id, TransportId::new(1), 1000);
    node.promote_connection(link_id, linked, 2000).unwrap();
    let engine = engine_with_allowlist(&[linked.npub()]);
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());

    node.api_call_allow(&linked.npub(), "c1", 60, false)
        .await
        .unwrap();
    let data = node.api_call_revoke("c1").await.unwrap();
    assert_eq!(data["revoked"], 1);
    assert_eq!(data["disconnected"], 0);
    assert!(
        node.get_peer(linked.node_addr()).is_some(),
        "own device kept"
    );
}

/// An expired grant is swept on the next tick and its link dropped.
#[tokio::test]
async fn expired_grant_drops_the_link_on_the_next_tick() {
    let mut node = make_node();
    let engine = engine_with_allowlist(&[]);
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    let link_id = LinkId::new(1);
    let linked = seed_completed_connection(&mut node, link_id, TransportId::new(1), 1000);
    node.promote_connection(link_id, linked, 2000).unwrap();

    node.api_call_allow(&linked.npub(), "c1", 1, false)
        .await
        .unwrap();
    node.poll_nostr_rendezvous().await;
    assert!(
        node.get_peer(linked.node_addr()).is_some(),
        "live grant: link kept"
    );

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    node.poll_nostr_rendezvous().await;
    assert!(
        node.get_peer(linked.node_addr()).is_none(),
        "expired grant: link closed"
    );
    assert_eq!(node.api_call_grants()["calls"], serde_json::json!([]));
}

/// A peer reached only through a call grant is never dialed at an address
/// its advert names (a LAN address, perhaps ours); an own device still is.
#[tokio::test]
async fn call_peer_is_never_dialed_at_its_advert_addresses() {
    let caller = nostr::Keys::generate();
    let device = nostr::Keys::generate();
    use nostr::ToBech32;
    let caller_npub = caller.public_key().to_bech32().unwrap();
    let device_npub = device.public_key().to_bech32().unwrap();
    let engine = engine_with_allowlist(std::slice::from_ref(&device_npub));
    for npub in [&caller_npub, &device_npub] {
        let advert = NostrRendezvous::cached_advert_for_test(
            npub.clone(),
            OverlayEndpointAdvert {
                transport: OverlayTransportKind::Udp,
                addr: "192.168.1.1:2121".into(),
            },
            1,
        );
        engine.insert_advert_for_test(npub.clone(), advert).await;
    }
    let mut driver = crate::nostr::RendezvousDriver::default();
    driver.set_engine(engine.clone());
    let cfg = NostrRendezvousConfig {
        enabled: true,
        ..Default::default()
    };
    let peer = |npub: &str| PeerConfig {
        npub: npub.to_string(),
        alias: None,
        addresses: vec![PeerAddress::new("udp", "nat")],
        connect_policy: crate::config::ConnectPolicy::AutoConnect,
        auto_reconnect: false,
        via_nostr: true,
    };
    let existing = [PeerAddress::new("udp", "nat")];

    engine
        .call_allow(
            caller.public_key(),
            "c1",
            std::time::Duration::from_secs(60),
        )
        .unwrap();
    let got = driver
        .nostr_peer_fallback_addresses(&peer(&caller_npub), &existing, &cfg, 1)
        .await;
    assert!(got.is_empty(), "call peer: no advert address, got {got:?}");

    // Positive control: the same advert is used for an own device, and for
    // the caller once the grant is gone (then it is just a configured peer).
    let got = driver
        .nostr_peer_fallback_addresses(&peer(&device_npub), &existing, &cfg, 1)
        .await;
    assert!(got.iter().any(|a| a.addr == "192.168.1.1:2121"), "{got:?}");
    engine.call_revoke("c1");
    let got = driver
        .nostr_peer_fallback_addresses(&peer(&caller_npub), &existing, &cfg, 1)
        .await;
    assert!(got.iter().any(|a| a.addr == "192.168.1.1:2121"), "{got:?}");
}
