//! Utility modules.
//!
//! Shared infrastructure that doesn't belong to a specific protocol layer:
//! session index allocation, Unix socket binding and its permission
//! primitives, the control clients' check of who serves a socket, the accept
//! loops' pause after an error, the receive loops' pause after one, and
//! other cross-cutting concerns.

pub(crate) mod accept;
pub mod index;
pub mod logfile;
pub mod onlink;
pub(crate) mod recv_pause;
pub mod sockbind;
#[cfg(unix)]
pub mod sockpeer;
#[cfg(unix)]
pub mod sockperm;
