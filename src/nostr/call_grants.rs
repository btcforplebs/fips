//! Call grants: short-lived permission for one device key to swap traversal
//! offers with this node, for one call.
//!
//! The offer allowlist is fixed at start and names the node's own devices.
//! A call needs a direct link to someone outside that list, only while the
//! call is up. A grant is that permission: one device key, one call id, an
//! expiry. While it is live, an offer from that key is answered and an
//! offer to it may be sent; once it expires or is revoked, neither happens.
//!
//! A grant never makes the key an own device: offers and answers exchanged
//! under a grant carry the reflexive (public) address only, never a local
//! (LAN) candidate, and the peer's local candidates are not punched.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nostr::prelude::PublicKey;

/// The most grants held at once. A call is one peer; a few cover a call
/// being set up while the last one is torn down. A grant beyond this is
/// refused rather than evicting a live one.
pub const MAX_CALL_GRANTS: usize = 4;

/// The longest a single grant may run before it must be refreshed.
pub const MAX_CALL_GRANT_TTL: Duration = Duration::from_secs(600);

/// The longest call id accepted. Ids come from the app (a NIP-AC call id is
/// a UUID or a hex event id), so anything longer is a caller bug.
pub const MAX_CALL_ID_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Grant {
    call_id: String,
    expires_at: Instant,
}

/// Why `allow` refused a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallGrantError {
    /// The call id is empty or longer than [`MAX_CALL_ID_LEN`].
    BadCallId,
    /// A ttl of zero.
    ZeroTtl,
    /// [`MAX_CALL_GRANTS`] other grants are live.
    Full,
    /// The key is already granted to a different call id.
    KeyInOtherCall,
    /// This node's own key.
    OwnKey,
}

impl std::fmt::Display for CallGrantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::BadCallId => "call_id must be 1-128 characters",
            Self::ZeroTtl => "ttl_s must be at least 1",
            Self::Full => "too many call grants",
            Self::KeyInOtherCall => "this device key is granted to another call",
            Self::OwnKey => "cannot grant this node's own key",
        };
        f.write_str(text)
    }
}

/// What `allow` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallGrantOutcome {
    Added,
    Refreshed,
}

/// The live call grants, keyed by device key.
#[derive(Debug)]
pub struct CallGrants {
    own: PublicKey,
    grants: Mutex<HashMap<PublicKey, Grant>>,
}

impl CallGrants {
    pub fn new(own: PublicKey) -> Self {
        Self {
            own,
            grants: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PublicKey, Grant>> {
        // A panic while holding this lock leaves only a map of grants
        // behind, which is still coherent.
        self.grants.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Grant `key` for `call_id` until `now + ttl` (capped at
    /// [`MAX_CALL_GRANT_TTL`]). The same key and call id again refreshes the
    /// expiry.
    pub fn allow(
        &self,
        key: PublicKey,
        call_id: &str,
        ttl: Duration,
        now: Instant,
    ) -> Result<CallGrantOutcome, CallGrantError> {
        if call_id.is_empty() || call_id.len() > MAX_CALL_ID_LEN {
            return Err(CallGrantError::BadCallId);
        }
        if ttl.is_zero() {
            return Err(CallGrantError::ZeroTtl);
        }
        if key == self.own {
            return Err(CallGrantError::OwnKey);
        }
        let expires_at = now + ttl.min(MAX_CALL_GRANT_TTL);
        let mut grants = self.lock();
        grants.retain(|_, g| g.expires_at > now);
        if let Some(existing) = grants.get_mut(&key) {
            if existing.call_id != call_id {
                return Err(CallGrantError::KeyInOtherCall);
            }
            existing.expires_at = expires_at;
            return Ok(CallGrantOutcome::Refreshed);
        }
        if grants.len() >= MAX_CALL_GRANTS {
            return Err(CallGrantError::Full);
        }
        grants.insert(
            key,
            Grant {
                call_id: call_id.to_string(),
                expires_at,
            },
        );
        Ok(CallGrantOutcome::Added)
    }

    /// Remove every grant for `call_id` and return their keys.
    pub fn revoke(&self, call_id: &str) -> Vec<PublicKey> {
        let mut grants = self.lock();
        let keys: Vec<PublicKey> = grants
            .iter()
            .filter(|(_, g)| g.call_id == call_id)
            .map(|(k, _)| *k)
            .collect();
        for key in &keys {
            grants.remove(key);
        }
        keys
    }

    /// Whether `key` holds a live grant at `now`.
    pub fn is_granted(&self, key: &PublicKey, now: Instant) -> bool {
        self.lock().get(key).is_some_and(|g| g.expires_at > now)
    }

    /// Remove the grants that expired by `now` and return their keys and
    /// call ids, so the node can drop their links.
    pub fn sweep(&self, now: Instant) -> Vec<(PublicKey, String)> {
        let mut grants = self.lock();
        let expired: Vec<(PublicKey, String)> = grants
            .iter()
            .filter(|(_, g)| g.expires_at <= now)
            .map(|(k, g)| (*k, g.call_id.clone()))
            .collect();
        for (key, _) in &expired {
            grants.remove(key);
        }
        expired
    }

    /// `(call_id, key, seconds left)` for each live grant, for status.
    pub fn snapshot(&self, now: Instant) -> Vec<(String, PublicKey, u64)> {
        let mut rows: Vec<(String, PublicKey, u64)> = self
            .lock()
            .iter()
            .filter(|(_, g)| g.expires_at > now)
            .map(|(k, g)| {
                (
                    g.call_id.clone(),
                    *k,
                    g.expires_at.saturating_duration_since(now).as_secs(),
                )
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> PublicKey {
        nostr::Keys::generate().public_key()
    }

    #[test]
    fn grant_is_live_until_expiry_then_gone() {
        let grants = CallGrants::new(key());
        let peer = key();
        let t0 = Instant::now();
        assert_eq!(
            grants.allow(peer, "c1", Duration::from_secs(30), t0),
            Ok(CallGrantOutcome::Added)
        );
        assert!(grants.is_granted(&peer, t0 + Duration::from_secs(29)));
        assert!(!grants.is_granted(&peer, t0 + Duration::from_secs(30)));
        assert_eq!(
            grants.sweep(t0 + Duration::from_secs(31)),
            vec![(peer, "c1".to_string())]
        );
        assert!(grants.snapshot(t0).is_empty());
    }

    #[test]
    fn refresh_extends_and_other_call_is_refused() {
        let grants = CallGrants::new(key());
        let peer = key();
        let t0 = Instant::now();
        grants
            .allow(peer, "c1", Duration::from_secs(10), t0)
            .unwrap();
        assert_eq!(
            grants.allow(
                peer,
                "c1",
                Duration::from_secs(60),
                t0 + Duration::from_secs(5)
            ),
            Ok(CallGrantOutcome::Refreshed)
        );
        assert!(grants.is_granted(&peer, t0 + Duration::from_secs(40)));
        assert_eq!(
            grants.allow(peer, "c2", Duration::from_secs(60), t0),
            Err(CallGrantError::KeyInOtherCall)
        );
    }

    #[test]
    fn revoke_removes_only_that_call() {
        let grants = CallGrants::new(key());
        let (a, b) = (key(), key());
        let t0 = Instant::now();
        grants.allow(a, "c1", Duration::from_secs(60), t0).unwrap();
        grants.allow(b, "c2", Duration::from_secs(60), t0).unwrap();
        assert_eq!(grants.revoke("c1"), vec![a]);
        assert!(!grants.is_granted(&a, t0));
        assert!(grants.is_granted(&b, t0));
        assert!(grants.revoke("c1").is_empty());
    }

    #[test]
    fn caps_and_bad_input_refused() {
        let own = key();
        let grants = CallGrants::new(own);
        let t0 = Instant::now();
        let ttl = Duration::from_secs(60);
        assert_eq!(grants.allow(own, "c", ttl, t0), Err(CallGrantError::OwnKey));
        assert_eq!(
            grants.allow(key(), "", ttl, t0),
            Err(CallGrantError::BadCallId)
        );
        let long = "x".repeat(MAX_CALL_ID_LEN + 1);
        assert_eq!(
            grants.allow(key(), &long, ttl, t0),
            Err(CallGrantError::BadCallId)
        );
        assert_eq!(
            grants.allow(key(), "c", Duration::ZERO, t0),
            Err(CallGrantError::ZeroTtl)
        );
        for i in 0..MAX_CALL_GRANTS {
            grants.allow(key(), &format!("c{i}"), ttl, t0).unwrap();
        }
        assert_eq!(
            grants.allow(key(), "more", ttl, t0),
            Err(CallGrantError::Full)
        );
        // An expired grant frees its slot.
        let later = t0 + ttl;
        assert_eq!(
            grants.allow(key(), "more", ttl, later),
            Ok(CallGrantOutcome::Added)
        );
    }

    #[test]
    fn ttl_is_capped() {
        let grants = CallGrants::new(key());
        let peer = key();
        let t0 = Instant::now();
        grants
            .allow(peer, "c", Duration::from_secs(86_400), t0)
            .unwrap();
        assert!(!grants.is_granted(&peer, t0 + MAX_CALL_GRANT_TTL));
    }
}
