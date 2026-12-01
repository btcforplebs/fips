//! Call grants on the node: control commands, and the call peer's link
//! dropped when its grant is revoked or expires.

use super::*;
use crate::config::{NostrRendezvousConfig, PeerAddress, PeerConfig};
use crate::nostr::{BootstrapEvent, NostrRendezvous, OverlayEndpointAdvert, OverlayTransportKind};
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

/// A node that adopts sockets: running, with a packet channel.
fn running_node() -> (Node, crate::transport::PacketRx) {
    let mut node = make_node();
    let (tx, rx) = packet_channel(64);
    node.supervisor.packet_tx = Some(tx);
    node.supervisor.state = NodeState::Running;
    (node, rx)
}

fn call_traversal(npub: String) -> crate::nostr::EstablishedTraversal {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    crate::nostr::EstablishedTraversal::new(
        "call-sess",
        npub,
        "127.0.0.1:9".parse().unwrap(),
        socket,
    )
    .with_transport_name("nostr-nat")
    .with_call_grant(true)
}

/// A grant revoked while its punch runs leaves nothing behind: the punch
/// that lands afterwards is not adopted, so no transport, no link and no
/// handshake to the stranger.
#[tokio::test]
async fn a_grant_revoked_during_the_punch_adopts_nothing() {
    let (mut node, _rx) = running_node();
    let own = Identity::generate();
    let engine = engine_with_allowlist(&[own.npub()]);
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    let stranger = Identity::generate();
    let addr = *PeerIdentity::from_npub(&stranger.npub())
        .unwrap()
        .node_addr();

    // Positive control: with the grant live, the same punch is adopted.
    node.api_call_allow(&stranger.npub(), "c1", 60, false)
        .await
        .unwrap();
    let transports = node.transports.len();
    let connections = node.connection_count();
    engine.push_event_for_test(BootstrapEvent::Established {
        traversal: call_traversal(stranger.npub()),
    });
    node.poll_nostr_rendezvous().await;
    assert_eq!(node.transports.len(), transports + 1, "live grant: adopted");
    assert_eq!(
        node.connection_count(),
        connections + 1,
        "live grant: handshake starts"
    );
    assert!(
        node.is_call_peer(&addr),
        "adopted under a grant: a call peer"
    );

    let mut node = running_node().0;
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    node.api_call_allow(&stranger.npub(), "c2", 60, false)
        .await
        .unwrap_err(); // still held by c1
    engine.call_revoke("c1");
    node.api_call_allow(&stranger.npub(), "c2", 60, false)
        .await
        .unwrap();
    // The punch starts under the grant, then the call ends before it lands.
    let data = node.api_call_revoke("c2").await.unwrap();
    assert_eq!(data["disconnected"], 0, "no peer yet to drop");
    let transports = node.transports.len();
    let links = node.link_count();
    let connections = node.connection_count();
    engine.push_event_for_test(BootstrapEvent::Established {
        traversal: call_traversal(stranger.npub()),
    });
    node.poll_nostr_rendezvous().await;
    assert_eq!(node.transports.len(), transports, "no transport adopted");
    assert_eq!(node.link_count(), links, "no link");
    assert_eq!(node.connection_count(), connections, "no handshake");
    assert!(node.get_peer(&addr).is_none(), "no peer");
    assert!(!node.is_call_peer(&addr));
}

/// An expired grant does the same as a revoked one.
#[tokio::test]
async fn a_grant_expired_during_the_punch_adopts_nothing() {
    let (mut node, _rx) = running_node();
    let engine = engine_with_allowlist(&[Identity::generate().npub()]);
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    let stranger = Identity::generate();
    node.api_call_allow(&stranger.npub(), "c1", 1, false)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let transports = node.transports.len();
    engine.push_event_for_test(BootstrapEvent::Established {
        traversal: call_traversal(stranger.npub()),
    });
    node.poll_nostr_rendezvous().await;
    assert_eq!(node.transports.len(), transports, "no transport adopted");
}

/// A link promoted under a live grant is a call peer; one of our own
/// devices holding a grant is not.
#[tokio::test]
async fn promotion_under_a_grant_marks_a_call_peer() {
    let mut node = make_node();
    let link_a = LinkId::new(1);
    let stranger = seed_completed_connection(&mut node, link_a, TransportId::new(1), 1000);
    let link_b = LinkId::new(2);
    let device = seed_completed_connection(&mut node, link_b, TransportId::new(1), 1000);
    let engine = engine_with_allowlist(&[device.npub()]);
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    node.api_call_allow(&stranger.npub(), "c1", 60, false)
        .await
        .unwrap();
    node.api_call_allow(&device.npub(), "c2", 60, false)
        .await
        .unwrap();
    node.promote_connection(link_a, stranger, 2000).unwrap();
    node.promote_connection(link_b, device, 2000).unwrap();
    assert!(node.is_call_peer(stranger.node_addr()));
    assert!(!node.may_send_tree_announce(stranger.node_addr()));
    assert!(!node.is_call_peer(device.node_addr()), "own device");
    assert!(node.may_send_tree_announce(device.node_addr()));
}

/// The app added the peer itself before the call: a revoke ends the grant
/// but leaves the app's runtime peer and its link.
#[tokio::test]
async fn revoke_leaves_a_runtime_peer_the_app_added() {
    let mut node = make_node();
    let engine = engine_with_allowlist(&[]);
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
    let peer = Identity::generate();
    node.api_add_nostr_peer(&peer.npub()).await.unwrap();
    node.api_call_allow(&peer.npub(), "c1", 60, true)
        .await
        .unwrap();
    let data = node.api_call_revoke("c1").await.unwrap();
    assert_eq!(data["revoked"], 1);
    assert!(has_peer(&node, &peer.npub()), "app's runtime peer kept");
    assert_eq!(node.runtime_peers.len(), 1);
}

/// On M in P -- M -- C, with C a call peer: C's tree, filter and lookup
/// messages are dropped, C is sent M's own address as its whole filter and
/// never M's tree position, and nothing C sends goes past M.
#[tokio::test]
async fn a_call_peer_reaches_this_node_and_nothing_else() {
    use crate::node::tests::spanning_tree::{cleanup_nodes, run_tree_test};
    use crate::proto::bloom::{BloomFilter, FilterAnnounce};
    use crate::proto::link::SessionDatagram;

    let mut nodes = run_tree_test(3, &[(0, 1), (1, 2)], false).await;
    let p = *nodes[0].node.node_addr();
    let m = *nodes[1].node.node_addr();
    let c = *nodes[2].node.node_addr();
    let node = &mut nodes[1].node;
    assert!(node.get_peer(&c).is_some() && node.get_peer(&p).is_some());

    // Positive control before C is marked: its datagram to P is forwarded.
    let dg = SessionDatagram::new(c, p, vec![0u8; 16]).encode();
    let fwd = node.metrics().forwarding.forwarded_packets.get();
    node.dispatch_link_message(&c, &dg, false).await;
    assert_eq!(
        node.metrics().forwarding.forwarded_packets.get(),
        fwd + 1,
        "control: C's transit is forwarded while C is a normal peer"
    );

    node.call_peers.insert(c);
    assert!(!node.may_send_tree_announce(&c), "no tree position to C");

    // Transit from C, or a datagram claiming another source, stops at M.
    let fwd = node.metrics().forwarding.forwarded_packets.get();
    let dropped = node.metrics().forwarding.drop_no_route_packets.get();
    node.dispatch_link_message(&c, &dg, false).await;
    let spoofed = SessionDatagram::new(p, m, vec![0u8; 16]).encode();
    node.dispatch_link_message(&c, &spoofed, false).await;
    assert_eq!(node.metrics().forwarding.forwarded_packets.get(), fwd);
    assert_eq!(
        node.metrics().forwarding.drop_no_route_packets.get(),
        dropped + 2
    );

    // Tree, filter and lookup messages from C never reach their handlers.
    let tree_rx = node.metrics().tree.received.get();
    let bloom_rx = node.metrics().bloom.received.get();
    let lookup_rx = node.metrics().lookup.req_received.get();
    for msg_type in [0x10u8, 0x30, 0x31] {
        node.dispatch_link_message(&c, &[msg_type, 0, 0, 0], false)
            .await;
    }
    let seq = node.get_peer(&c).unwrap().filter_sequence() + 1;
    let mut big = BloomFilter::new();
    big.insert(&make_node_addr(0xcd));
    let announce = FilterAnnounce::new(big.clone(), seq).encode().unwrap();
    let before = node.get_peer(&c).unwrap().inbound_filter().cloned();
    node.dispatch_link_message(&c, &announce, false).await;
    assert_eq!(node.metrics().tree.received.get(), tree_rx);
    assert_eq!(node.metrics().bloom.received.get(), bloom_rx);
    assert_eq!(node.metrics().lookup.req_received.get(), lookup_rx);
    assert_eq!(
        node.get_peer(&c).unwrap().inbound_filter().cloned(),
        before,
        "C's filter is not stored"
    );
    // Positive control: P's tree messages still reach the handler.
    node.dispatch_link_message(&p, &[0x10, 0, 0, 0], false)
        .await;
    assert_eq!(node.metrics().tree.received.get(), tree_rx + 1);

    // The filter sent to C names M alone, whatever M reaches.
    let other = make_node_addr(0xee);
    node.bloom_state.add_leaf_dependent(other);
    node.bloom_state.set_update_debounce_ms(0);
    node.bloom_state.mark_update_needed(c);
    let full = node.bloom_state.base_filter();
    assert!(
        full.contains(&other),
        "control: the merged filter names more"
    );
    node.send_filter_announce_to_peer(&c, full).await.unwrap();
    let sent = node.bloom_state.last_sent_filter(&c).unwrap().clone();
    let mut own = BloomFilter::new();
    own.insert(&m);
    assert_eq!(sent, own, "C is told M's own address only");

    cleanup_nodes(&mut nodes).await;
}

/// Two call peers (each marked on the other side, with no cached coords for
/// each other) still set up an end-to-end session over their direct link,
/// and TUN packets addressed to each node reach its TUN both ways: the gate
/// drops only what is meant for someone else.
#[tokio::test]
async fn call_peers_still_carry_a_session_and_tun_traffic_both_ways() {
    use crate::node::tests::spanning_tree::{
        cleanup_nodes, process_available_packets, run_tree_test,
    };
    use std::time::Duration;

    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let a = *nodes[0].node.node_addr();
    let b = *nodes[1].node.node_addr();
    nodes[0].node.call_peers.insert(b);
    nodes[1].node.call_peers.insert(a);
    let b_key = nodes[1].node.identity().pubkey_full();

    nodes[0].node.initiate_session(b, b_key).await.unwrap();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    assert!(
        nodes[0]
            .node
            .get_session(&b)
            .unwrap()
            .state()
            .is_established()
    );
    assert!(
        nodes[1]
            .node
            .get_session(&a)
            .unwrap()
            .state()
            .is_established()
    );

    let (a_fips, b_fips) = (
        crate::FipsAddress::from_node_addr(&a),
        crate::FipsAddress::from_node_addr(&b),
    );
    for (from, to, src, dst) in [(0, 1, &a_fips, &b_fips), (1, 0, &b_fips, &a_fips)] {
        let (tun_tx, tun_rx) = std::sync::mpsc::channel();
        nodes[to].node.supervisor.tun_tx = Some(tun_tx);
        let packet = super::session::build_ipv6_packet(src, dst, b"call-media");
        nodes[from].node.handle_tun_outbound(packet.clone()).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
        let got: Vec<Vec<u8>> = std::iter::from_fn(|| tun_rx.try_recv().ok()).collect();
        assert_eq!(
            got,
            vec![packet],
            "node {from} -> node {to} reaches the TUN"
        );
    }

    cleanup_nodes(&mut nodes).await;
}
