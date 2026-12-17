//! What the node reads of rendezvous without waiting: the per-peer failure
//! state and the relays of origin of the cached adverts, as of the last
//! change to them. The shell keeps the latest
//! [`Status`] where the node's synchronous queries (the open-discovery
//! sweep's cooldown check, `show peers`) read it.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use fips_core::time::Instant;

use super::super::adverts::cache::Cache;
use super::super::traversal::failures::{FailureState, NpubFailureRecord};
use super::super::types::{AdvertRelaySeen, NostrPeerFailureView};

/// The rendezvous state the node reads synchronously.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// Each peer's failure record, by canonical npub.
    pub failures: BTreeMap<String, NpubFailureRecord>,
    /// The relays that delivered each cached advert, newest first, by
    /// author npub; authors no relay delivered are left out.
    pub advert_relays: BTreeMap<String, Vec<AdvertRelaySeen>>,
}

impl Status {
    /// The status `failures` and the advert `cache` give.
    pub fn of<I: Instant>(failures: &FailureState, cache: &Cache<I>) -> Self {
        Self {
            failures: failures.snapshot().into_iter().collect(),
            advert_relays: cache.relay_origins(),
        }
    }

    /// When `npub`'s extended cooldown ends, if it is in one at `now_ms`.
    pub fn cooldown_until(&self, npub: &str, now_ms: u64) -> Option<u64> {
        self.failures
            .get(npub)
            .and_then(|record| record.cooldown_until_ms)
            .filter(|&until| until > now_ms)
    }

    /// One row per peer for `show peers`.
    pub fn failure_views(&self) -> Vec<NostrPeerFailureView> {
        self.failures
            .iter()
            .map(|(npub, record)| NostrPeerFailureView {
                npub: npub.clone(),
                consecutive_failures: record.consecutive_failures,
                cooldown_until_ms: record.cooldown_until_ms,
                last_observed_skew_ms: record.last_observed_skew_ms,
            })
            .collect()
    }
}
