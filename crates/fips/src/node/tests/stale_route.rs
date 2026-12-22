//! A destination that moves to a new place in the tree while another node
//! keeps sending to it.
//!
//! The sender is left with the coordinates the destination had before it
//! moved. Nothing is written into a cache by hand: every route is learned,
//! lost and learned again by the nodes themselves, with each node's whole tick
//! run once per simulated second and one host packet sent per second.

use super::discovery::install_tun_channel;
use super::session::build_ipv6_packet;
use super::spanning_tree::{
    TestNode, cleanup_nodes, converge_nodes, initiate_handshake, node_as, silence_link,
};
use super::*;

/// The nodes by role, in node-address order, so `R` is the root.
const R: usize = 0;
/// The destination's parent before it moves.
const A: usize = 1;
/// Its parent after.
const B: usize = 2;
/// The sender.
const S: usize = 3;
/// The destination.
const D: usize = 4;

/// One move, and what the sender's packets did across it.
struct Run {
    nodes: Vec<TestNode>,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    /// Seconds simulated since the nodes converged.
    now: u32,
    /// The second each delivered packet was sent in.
    delivered: Vec<u32>,
}

impl Run {
    async fn new(edges: &[(usize, usize)]) -> Self {
        let mut ids: Vec<Identity> = (0..5).map(|_| Identity::generate()).collect();
        ids.sort_by_key(|id| *id.node_addr());
        let mut nodes = Vec::new();
        for id in ids {
            nodes.push(node_as(id, crate::config::Config::new(), 1280).await);
        }
        let mut nodes = converge_nodes(nodes, edges).await;
        let key = nodes[D].node.identity().pubkey_full();
        let dest = *nodes[D].node.node_addr();
        nodes[S].node.register_identity(dest, key);
        let rx = install_tun_channel(&mut nodes[D].node);
        Self {
            nodes,
            rx,
            now: 0,
            delivered: Vec::new(),
        }
    }

    fn addr(&self, i: usize) -> NodeAddr {
        *self.nodes[i].node.node_addr()
    }

    fn parent(&self, i: usize) -> Option<usize> {
        let state = self.nodes[i].node.tree_state();
        let parent = *state.my_declaration().parent_id();
        (!state.is_root())
            .then(|| (0..self.nodes.len()).find(|&j| self.addr(j) == parent))
            .flatten()
    }

    /// Deliver everything in flight. The yields run the forwarders
    /// `silence_link` puts in front of a node.
    async fn settle(&mut self) {
        let mut quiet = 0;
        while quiet < 3 {
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            let n = super::spanning_tree::process_available_packets(&mut self.nodes).await;
            quiet = if n == 0 { quiet + 1 } else { 0 };
        }
    }

    /// One second: the clocks move, S's host sends a packet when `send`, and
    /// every node ticks.
    async fn second(&mut self, send: bool) {
        crate::time::advance(Duration::from_secs(1));
        crate::time::step_wall(1000);
        self.now += 1;
        if send {
            let packet = build_ipv6_packet(
                &fips_core::identity::Ipv6Address::from_node_addr(&self.addr(S)),
                &fips_core::identity::Ipv6Address::from_node_addr(&self.addr(D)),
                &self.now.to_be_bytes(),
            );
            self.nodes[S].node.handle_tun_outbound(packet).await;
        }
        self.settle().await;
        for i in 0..self.nodes.len() {
            self.nodes[i].node.tick(false).await;
        }
        self.settle().await;
        while let Ok(packet) = self.rx.try_recv() {
            let sent: [u8; 4] = packet[packet.len() - 4..].try_into().unwrap();
            self.delivered.push(u32::from_be_bytes(sent));
        }
    }

    async fn seconds(&mut self, n: u32, send: bool) {
        for _ in 0..n {
            self.second(send).await;
        }
    }

    /// The first second from `since` on whose packet, and the four after it,
    /// all arrived.
    fn back_at(&self, since: u32) -> Option<u32> {
        (since..self.now.saturating_sub(4))
            .find(|t| (*t..t + 5).all(|s| self.delivered.contains(&s)))
    }
}

/// What D's move looks like from S.
struct Move {
    name: &'static str,
    edges: &'static [(usize, usize)],
    /// The links that go silent when D moves.
    silent: &'static [(usize, usize)],
    /// Whether D dials B only once it has moved.
    dial: bool,
    /// Whether S's host keeps sending through the move, or is quiet for this
    /// many seconds after it.
    quiet: u32,
    /// Seconds S's host is quiet before the move.
    rest: u32,
}

const MOVES: &[Move] = &[
    Move {
        name: "relay lost, new parent dialled",
        edges: &[(R, A), (R, B), (A, S), (A, D)],
        silent: &[(A, D)],
        dial: true,
        quiet: 0,
        rest: 0,
    },
    Move {
        name: "relay lost, second link already up",
        edges: &[(R, A), (R, B), (A, S), (A, D), (B, D)],
        silent: &[(A, D)],
        dial: false,
        quiet: 0,
        rest: 0,
    },
    Move {
        name: "direct link lost, second link already up",
        edges: &[(R, A), (R, B), (A, S), (S, D), (B, D)],
        silent: &[(S, D)],
        dial: false,
        quiet: 0,
        rest: 0,
    },
    Move {
        name: "direct and relay links lost, second link already up",
        edges: &[(R, A), (R, B), (A, S), (A, D), (S, D), (B, D)],
        silent: &[(S, D), (A, D)],
        dial: false,
        quiet: 0,
        rest: 0,
    },
    Move {
        name: "relay lost, sender quiet past the link timeout",
        edges: &[(R, A), (R, B), (A, S), (A, D), (B, D)],
        silent: &[(A, D)],
        dial: false,
        quiet: 45,
        rest: 0,
    },
    Move {
        name: "relay lost, sender quiet past the session idle time",
        edges: &[(R, A), (R, B), (A, S), (A, D), (B, D)],
        silent: &[(A, D)],
        dial: false,
        quiet: 120,
        rest: 0,
    },
    Move {
        name: "sender on the root, relay lost",
        edges: &[(R, A), (R, B), (R, S), (A, D), (B, D)],
        silent: &[(A, D)],
        dial: false,
        quiet: 0,
        rest: 0,
    },
    Move {
        name: "session idled out, opened again as the relay is lost",
        edges: &[(R, A), (R, B), (A, S), (A, D), (B, D)],
        silent: &[(A, D)],
        dial: false,
        quiet: 0,
        rest: 100,
    },
    Move {
        name: "same, sender also on the root",
        edges: &[(R, A), (R, B), (R, S), (A, S), (A, D), (B, D)],
        silent: &[(A, D)],
        dial: false,
        quiet: 0,
        rest: 100,
    },
];

/// Every sender gets through again without help: the relay that lost D
/// reports the broken path, and the lookup that starts finds D's new place.
/// The bound is the link timeout, before which nobody knows the old link is
/// gone, and 10 s for the report, the lookup and a new session.
#[tokio::test]
async fn a_sender_reaches_a_destination_that_moved_soon_after_the_old_link_times_out() {
    let bound =
        u32::try_from(crate::config::NodeConfig::default().link_dead_timeout_secs).unwrap() + 10;
    for m in MOVES {
        let mut run = Run::new(m.edges).await;
        run.seconds(20, true).await;
        assert!(
            run.delivered.contains(&20),
            "{}: precondition: S reaches D before the move",
            m.name
        );
        run.seconds(m.rest, false).await;
        for &(a, b) in m.silent {
            let _ = silence_link(&run.nodes[a], &run.nodes[b]);
        }
        if m.dial {
            initiate_handshake(&mut run.nodes, D, B).await;
        }
        let moved = run.now;
        run.seconds(m.quiet, false).await;
        let sending = run.now;

        let dest = run.addr(D);
        let (mut opening, mut open_timeouts) = (false, 0);
        for _ in 0..bound + 10 {
            run.second(true).await;
            let session = run.nodes[S].node.get_session(&dest);
            if opening && session.is_none() {
                open_timeouts += 1;
            }
            opening = session.is_some_and(|e| !e.is_established());
        }

        assert_eq!(run.parent(D), Some(B), "{}: precondition: D moved", m.name);
        if m.rest > 0 {
            assert_eq!(
                open_timeouts, 1,
                "{}: precondition: S's first setup went to D's old place and timed out",
                m.name
            );
        }
        let back = run.back_at(sending + 1);
        assert!(
            back.is_some_and(|t| t <= moved.max(sending) + bound),
            "{}: S must reach D again within {bound} s of the move at {moved}; back at {back:?}",
            m.name
        );
        cleanup_nodes(&mut run.nodes).await;
    }
}
