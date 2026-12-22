//! When a UDP socket whose receives fail is read again.
//!
//! A socket the system has closed under the process, as iOS does to an app
//! asleep, fails every receive at once and for good, so a loop that retries
//! at once spins. A receive can also fail once for a datagram sent earlier,
//! such as an ICMP error answering it, and the next one work. [`RecvPause`]
//! tells the two apart by whether the receive had to wait: failures straight
//! after one another are paused for longer each time, and any other starts
//! the pause over.

use std::time::Duration;
use tokio::time::Instant;

/// How long a socket is left unread after a receive on it fails. Each
/// failure straight after the last doubles it, up to [`RECV_PAUSE_MAX`].
const RECV_PAUSE: Duration = Duration::from_millis(10);

/// The longest a failing socket is left unread, and so the most a failure
/// that has passed can delay the next datagram.
const RECV_PAUSE_MAX: Duration = Duration::from_millis(250);

/// The pause of one socket's receive loop.
pub(crate) struct RecvPause {
    /// How long the next failure leaves the socket unread.
    next: Duration,
    /// When the socket may be read, or was last allowed to be.
    until: Instant,
}

impl RecvPause {
    /// No failure yet. A receive that works starts the pause over with this.
    pub(crate) fn new() -> Self {
        Self {
            next: RECV_PAUSE,
            until: Instant::now(),
        }
    }

    /// A receive failed: when the socket may be read again. One that had
    /// waited first is a fresh failure, and not the same one again, so the
    /// pause starts over.
    pub(crate) fn failed(&mut self) -> Instant {
        let now = Instant::now();
        if now.duration_since(self.until) >= RECV_PAUSE {
            self.next = RECV_PAUSE;
        }
        self.until = now + self.next;
        self.next = (self.next * 2).min(RECV_PAUSE_MAX);
        self.until
    }
}

#[cfg(test)]
#[path = "tests/recv_pause.rs"]
mod tests;
