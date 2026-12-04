//! Shared immutable context bundle.
//!
//! [`NodeContext`] groups the [`Node`](super::Node)'s effectively-immutable
//! fields behind a single `Arc` so that handlers can borrow a cheap
//! `&NodeContext` clone instead of `&self`.
//!
//! It is the **sole store** of these fields: the `Node` no longer keeps
//! duplicate copies. The bundle itself is immutable; the rare mutation of a
//! bundled field (the constructors, [`leaf_only`](super::Node::leaf_only),
//! and [`update_peers`](super::Node::update_peers)) is done by building a fresh
//! `NodeContext` and swapping the whole `Arc` via
//! [`Node::replace_context`](super::Node::replace_context). Readers reach the
//! fields through the `Node` accessors (`config()`, `identity()`,
//! `startup_epoch()`, `is_leaf_only()`, `max_*()`, `uptime()`).
//!
//! It also caches `keys`, the static keypair and startup epoch as the rekey
//! machines take them, derived from `identity` and `startup_epoch`, so the
//! receive paths lend a reference instead of copying the keypair for every
//! frame. [`NodeContext::new`] builds it, and `replace_context` rebuilds it
//! after every change, so it always names the identity and epoch beside it.

use std::collections::HashMap;
use std::sync::Arc;

use fips_core::proto::rekey::NodeKeys;
use secp256k1::PublicKey;

use crate::{Config, Identity};
use fips_core::identity::{NodeAddr, PeerIdentity};

/// Effectively-immutable `Node` state, shared via `Arc<NodeContext>`.
#[derive(Clone)]
pub(crate) struct NodeContext {
    /// Loaded configuration. A static snapshot: replaced wholesale (never
    /// interior-mutated) when `update_peers` rebuilds the runtime peer list.
    pub config: Arc<Config>,

    /// This node's cryptographic identity.
    pub identity: Identity,

    /// Random epoch generated at startup for peer restart detection.
    pub startup_epoch: [u8; 8],

    /// Instant when the node was created, for uptime reporting.
    pub started_at: std::time::Instant,

    /// Whether this is a leaf-only node.
    pub is_leaf_only: bool,

    /// Maximum connections (0 = unlimited).
    pub max_connections: usize,

    /// Maximum peers (0 = unlimited).
    pub max_peers: usize,

    /// Maximum links (0 = unlimited).
    pub max_links: usize,

    /// The static keypair and startup epoch as the rekey machines take
    /// them: derived from `identity` and `startup_epoch` by
    /// [`NodeContext::rekeyed`], never set on its own.
    pub keys: Arc<NodeKeys>,
    /// The keys of `node.limits.reserved_npubs` by address: this node
    /// initiates to one when a setup claiming its address is refused.
    /// Derived from `config` here, so a context rebuilt with a new `config`
    /// gets the map that config lists.
    pub reserved_session_keys: HashMap<NodeAddr, PublicKey>,
}

impl NodeContext {
    /// Build a context bundle from the individual values.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Arc<Config>,
        identity: Identity,
        startup_epoch: [u8; 8],
        started_at: std::time::Instant,
        is_leaf_only: bool,
        max_connections: usize,
        max_peers: usize,
        max_links: usize,
    ) -> Self {
        let keys = Arc::new(NodeKeys::new(identity.keypair(), startup_epoch));
        let reserved_session_keys = reserved_keys(&config.node.limits.reserved_npubs);
        Self {
            config,
            identity,
            startup_epoch,
            started_at,
            is_leaf_only,
            max_connections,
            max_peers,
            max_links,
            keys,
            reserved_session_keys,
        }
    }

    /// Rebuild `keys` from `identity` and `startup_epoch`, after either may
    /// have changed.
    pub fn rekeyed(&mut self) {
        self.keys = Arc::new(NodeKeys::new(self.identity.keypair(), self.startup_epoch));
    }
}

/// The keys of the entries that parse, by node address; `Config::validate`
/// rejects the ones that do not.
fn reserved_keys(entries: &[String]) -> HashMap<NodeAddr, PublicKey> {
    entries
        .iter()
        .filter_map(|entry| crate::config::reserved_npub_key(entry))
        .map(|key| {
            let peer = PeerIdentity::from_pubkey(key);
            (*peer.node_addr(), peer.pubkey_full())
        })
        .collect()
}
