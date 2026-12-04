//! `node.limits.reserved_npubs`: an owner's device stays reachable however
//! full the session table is and whatever a forger claims.
//!
//! A setup claiming a reserved address proves nothing, and owner npubs are
//! public, so the reservation is no exemption for the setup: it meets the
//! table cap, the half-open share and the candidate places like any other.
//! When one is refused, the node initiates to the reserved key itself, which
//! only the key's holder can complete, at most once per resend interval.

use super::*;
use crate::node::tests::session::{
    candidates_at, deliver_forged_setup_naming, deliver_forged_setup_over_link,
    drain_to_quiescence, forge_setup_from_stranger, forge_setup_naming, lose_queued,
};
use crate::node::tests::spanning_tree::{
    TestNode, cleanup_nodes, converge_nodes, make_test_node_from, populate_all_coord_caches,
};

/// A rekey-disabled pair where the victim lists the owner's npub in
/// `node.limits.reserved_npubs`. The owner has the smaller address when
/// `owner_smaller`, so it wins the simultaneous-initiation tie-break. Returns
/// the nodes and `(owner, victim)` indices.
async fn make_reserving_pair(
    owner_smaller: bool,
    max_sessions: usize,
) -> (Vec<TestNode>, usize, usize) {
    let mut ids = [Identity::generate(), Identity::generate()];
    ids.sort_by(|a, b| a.node_addr().cmp(b.node_addr()));
    let (owner, victim) = if owner_smaller { (0, 1) } else { (1, 0) };
    let owner_npub = ids[owner].npub();
    let nodes = ids
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            let mut config = Config::new();
            config.node.limits.max_sessions = max_sessions;
            config.node.rate_limit.session_setup_burst = 10_000;
            config.node.rate_limit.session_setup_rate = 10_000.0;
            if i == victim {
                config.node.limits.reserved_npubs = vec![owner_npub.clone()];
            }
            make_test_node_from(Node::with_identity(id, config).unwrap(), 1280)
        })
        .collect();
    let mut nodes = converge_nodes(nodes, &[(0, 1)]).await;
    populate_all_coord_caches(&mut nodes);
    assert!(
        nodes[victim]
            .node
            .is_reserved_session_addr(nodes[owner].node.node_addr()),
        "precondition: the victim reserves the owner"
    );
    (nodes, owner, victim)
}

fn established_both_ways(nodes: &[TestNode], owner: usize, victim: usize) -> bool {
    let owner_addr = *nodes[owner].node.node_addr();
    let victim_addr = *nodes[victim].node.node_addr();
    nodes[owner]
        .node
        .get_session(&victim_addr)
        .is_some_and(|e| e.is_established())
        && nodes[victim]
            .node
            .get_session(&owner_addr)
            .is_some_and(|e| e.is_established())
}

fn initiating_at(nodes: &[TestNode], i: usize, addr: &NodeAddr) -> bool {
    nodes[i]
        .node
        .get_session(addr)
        .is_some_and(|e| e.is_initiating())
}

/// A forger keeps both candidate places of the owner's link at the victim
/// full of setups too young to evict, refreshing them before every resend of
/// the owner's, and the victim has no traffic of its own for the owner. The
/// owner's setups are refused; the victim must reach it anyway.
async fn reserved_owner_completes_against_a_forger_holding_its_candidate_places(
    owner_smaller: bool,
) {
    let (mut nodes, owner, victim) = make_reserving_pair(owner_smaller, 1024).await;
    let owner_addr = *nodes[owner].node.node_addr();
    let victim_addr = *nodes[victim].node.node_addr();
    let victim_pubkey = nodes[victim].node.identity().pubkey_full();
    let resend = Duration::from_millis(
        nodes[victim]
            .node
            .config()
            .node
            .rate_limit
            .handshake_resend_interval_ms,
    );
    crate::time::freeze();

    let refresh = |nodes: &[TestNode]| {
        [
            forge_setup_naming(&nodes[owner], &nodes[victim]),
            forge_setup_naming(&nodes[owner], &nodes[victim]),
        ]
    };
    for setup in refresh(&nodes) {
        nodes[victim]
            .node
            .handle_session_payload(&owner_addr, &owner_addr, &setup, 1280, false)
            .await;
    }
    lose_queued(&mut nodes, owner);
    assert_eq!(
        candidates_at(&nodes, victim, &owner_addr),
        2,
        "precondition: the forger holds both of the link's candidate places"
    );

    nodes[owner]
        .node
        .initiate_session(victim_addr, victim_pubkey)
        .await
        .expect("the owner's initiation must start");
    drain_to_quiescence(&mut nodes).await;

    // Time passes in resend steps, and the forger refreshes its setups
    // each step, so that two too young to evict always hold the places. The
    // acks they draw reach the owner, which cannot read them; nothing is
    // dropped, since a resend may leave inside a setup's own handling.
    for _ in 0..25 {
        if established_both_ways(&nodes, owner, victim) {
            break;
        }
        crate::time::advance(resend);
        let now = Node::session_now();
        for i in [victim, owner] {
            nodes[i].node.poll_session_rekeys(now).await;
        }
        for setup in refresh(&nodes) {
            nodes[victim]
                .node
                .handle_session_payload(&owner_addr, &owner_addr, &setup, 1280, false)
                .await;
        }
        drain_to_quiescence(&mut nodes).await;
    }

    assert!(
        established_both_ways(&nodes, owner, victim),
        "a forger holding a reserved address's candidate places must not lock \
         the owner out"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_reserved_owner_with_the_larger_address_completes_against_a_forger_holding_its_candidate_places()
 {
    reserved_owner_completes_against_a_forger_holding_its_candidate_places(false).await;
}

#[tokio::test]
async fn a_reserved_owner_with_the_smaller_address_completes_against_a_forger_holding_its_candidate_places()
 {
    reserved_owner_completes_against_a_forger_holding_its_candidate_places(true).await;
}

#[tokio::test]
async fn a_forged_setup_claiming_a_reserved_npub_at_a_full_table_gets_no_candidate() {
    // A full table must not admit a setup just because it claims a reserved
    // address: that would hand a forger guaranteed admission on the owner's
    // address.
    let (mut nodes, owner, victim) = make_reserving_pair(true, 1).await;
    assert_eq!(
        (owner, victim),
        (0, 1),
        "the over-link helper forges at node 1"
    );
    let owner_addr = *nodes[owner].node.node_addr();

    // A stranger's setup fills the victim's one-entry table.
    deliver_forged_setup_over_link(&mut nodes).await;
    lose_queued(&mut nodes, owner);
    assert_eq!(
        nodes[victim].node.sessions.len(),
        1,
        "precondition: the table is full"
    );
    let full_before = nodes[victim].node.stats().session.table_full;

    let forged = forge_setup_naming(&nodes[owner], &nodes[victim]);
    nodes[victim]
        .node
        .handle_session_payload(&owner_addr, &owner_addr, &forged, 1280, false)
        .await;
    assert_eq!(
        candidates_at(&nodes, victim, &owner_addr),
        0,
        "a setup claiming a reserved address must meet the table cap"
    );
    assert_eq!(
        nodes[victim].node.stats().session.table_full - full_before,
        1,
        "the refusal must be counted"
    );
    assert!(
        initiating_at(&nodes, victim, &owner_addr),
        "the refusal must start the victim's own attempt to the reserved key"
    );
    assert_eq!(
        nodes[victim].node.sessions.len(),
        2,
        "only this node's own session to a reserved key may pass the cap"
    );

    // The forger's claim can only get the real owner a session.
    drain_to_quiescence(&mut nodes).await;
    assert!(established_both_ways(&nodes, owner, victim));
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_refused_setup_claiming_an_unreserved_address_starts_nothing() {
    // The control for the test above: the same refusal for an address that
    // is not reserved leaves no entry and sends nothing.
    let (mut nodes, owner, victim) = make_reserving_pair(true, 1).await;
    deliver_forged_setup_over_link(&mut nodes).await;
    lose_queued(&mut nodes, owner);
    let full_before = nodes[victim].node.stats().session.table_full;

    deliver_forged_setup_over_link(&mut nodes).await;
    assert_eq!(
        nodes[victim].node.stats().session.table_full - full_before,
        1,
        "precondition: the setup is refused at the cap"
    );
    assert_eq!(
        nodes[victim].node.sessions.len(),
        1,
        "a refused setup for an unreserved address must start nothing"
    );
    assert_eq!(lose_queued(&mut nodes, owner), 0, "nor send anything");
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn candidates_claiming_a_reserved_npub_count_toward_the_half_open_share() {
    // A half-open share of two.
    let (mut nodes, owner, victim) = make_reserving_pair(true, 4).await;
    let owner_addr = *nodes[owner].node.node_addr();

    deliver_forged_setup_naming(&mut nodes, owner, victim).await;
    deliver_forged_setup_naming(&mut nodes, owner, victim).await;
    assert_eq!(
        candidates_at(&nodes, victim, &owner_addr),
        2,
        "precondition: two candidates fill the half-open share"
    );
    let refused_before = nodes[victim].node.stats().session.half_open_full;

    // A third, over another link, so the link's own quota of two is not
    // what refuses it.
    let forged = forge_setup_naming(&nodes[owner], &nodes[victim]);
    let other_link = NodeAddr::from_bytes([0xCC; 16]);
    nodes[victim]
        .node
        .handle_session_payload(&owner_addr, &other_link, &forged, 1280, false)
        .await;

    assert_eq!(
        candidates_at(&nodes, victim, &owner_addr),
        2,
        "a reserved address's candidates must be metered like any other"
    );
    assert_eq!(
        nodes[victim].node.stats().session.half_open_full - refused_before,
        1,
        "the refusal must be counted"
    );
    assert!(
        initiating_at(&nodes, victim, &owner_addr),
        "the refusal must start the victim's own attempt to the reserved key"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_replayed_setup_claiming_an_unroutable_reserved_npub_initiates_once_per_resend_interval()
{
    // The cap refusal is free and comes before the setup limiter, so one
    // captured setup replayed must not buy a Noise msg1 and a discovery pass
    // each time. The reserved key has no route, so a failed initiation
    // leaves no attempt behind to stop the next one.
    crate::time::freeze();
    let absent = Identity::generate();
    let absent_addr = *absent.node_addr();
    let configs = (0..2)
        .map(|i| {
            let mut config = Config::new();
            if i == 1 {
                config.node.limits.max_sessions = 1;
                config.node.limits.reserved_npubs = vec![absent.npub()];
            }
            config
        })
        .collect();
    let mut nodes =
        crate::node::tests::spanning_tree::run_tree_test_with_configs(configs, &[(0, 1)]).await;
    populate_all_coord_caches(&mut nodes);
    let link_peer = *nodes[0].node.node_addr();

    // A stranger's setup fills the victim's one-entry table.
    deliver_forged_setup_over_link(&mut nodes).await;
    assert_eq!(
        nodes[1].node.sessions.len(),
        1,
        "precondition: the table is full"
    );

    let captured = forge_setup_from_stranger(&nodes);
    let lookup_passes = |node: &Node| {
        let lookup = &node.metrics().lookup;
        lookup.req_bloom_miss.get()
            + lookup.req_initiated.get()
            + lookup.req_deduplicated.get()
            + lookup.req_backoff_suppressed.get()
    };
    let full_before = nodes[1].node.stats().session.table_full;
    let passes_before = lookup_passes(&nodes[1].node);
    const REPLAYS: u64 = 20;
    for _ in 0..REPLAYS {
        nodes[1]
            .node
            .handle_session_payload(&absent_addr, &link_peer, &captured, 1280, false)
            .await;
    }

    assert_eq!(
        nodes[1].node.stats().session.table_full - full_before,
        REPLAYS,
        "precondition: every replay is refused at the cap"
    );
    assert!(
        nodes[1].node.get_session(&absent_addr).is_none(),
        "precondition: no route, so no attempt is registered"
    );
    assert_eq!(
        lookup_passes(&nodes[1].node) - passes_before,
        1,
        "replays inside one resend interval must initiate once"
    );

    // Past the interval, the next replay initiates again.
    let resend = nodes[1]
        .node
        .config()
        .node
        .rate_limit
        .handshake_resend_interval_ms;
    crate::time::advance(Duration::from_millis(resend));
    nodes[1]
        .node
        .handle_session_payload(&absent_addr, &link_peer, &captured, 1280, false)
        .await;
    assert_eq!(
        lookup_passes(&nodes[1].node) - passes_before,
        2,
        "a replay after the interval must initiate again"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn this_nodes_own_traffic_to_a_reserved_npub_opens_a_session_at_a_full_table() {
    // Only this node's own initiation may pass the cap: it names the key it
    // expects. A native flow to a reserved key at a full table starts one,
    // and the same flow to anyone else is refused.
    let (mut nodes, owner, victim) = make_reserving_pair(true, 1).await;
    let owner_addr = *nodes[owner].node.node_addr();
    deliver_forged_setup_over_link(&mut nodes).await;
    lose_queued(&mut nodes, owner);
    assert_eq!(
        nodes[victim].node.sessions.len(),
        1,
        "precondition: the table is full"
    );

    let stranger = Identity::generate();
    let flow = |peer: NodeAddr| crate::native::registry::FlowKey {
        peer,
        remote: 7000,
        local: 7001,
    };
    nodes[victim]
        .node
        .handle_native_outbound(
            flow(*stranger.node_addr()),
            stranger.pubkey(),
            b"x".to_vec(),
        )
        .await;
    assert_eq!(
        nodes[victim].node.metrics().native.drop_not_admitted.get(),
        1,
        "precondition: an unreserved destination is refused at the cap"
    );

    let owner_key = nodes[owner].node.identity().pubkey();
    nodes[victim]
        .node
        .handle_native_outbound(flow(owner_addr), owner_key, b"hello".to_vec())
        .await;
    assert!(
        initiating_at(&nodes, victim, &owner_addr),
        "this node's own flow to a reserved key must start a session past the cap"
    );
    assert_eq!(
        nodes[victim].node.metrics().native.drop_not_admitted.get(),
        1
    );
    cleanup_nodes(&mut nodes).await;
}
