//! `fgdb-bolt`: the Bolt-compat subset, `BoltCompatProfileV1` (plan §13.5).
//!
//! The server exposes authenticated reads, bounded autocommit writes and
//! explicit read and write transactions. Signed capabilities govern execution.
//!
//! This crate is the pure protocol: PackStream values, chunk framing,
//! version negotiation and the typed messages of Bolt 5.0 through 5.4. It performs no
//! I/O and owns no database state; `fgdb-server` hosts the listener and maps
//! each message onto the same execution path as every other surface.

#![forbid(unsafe_code)]

pub mod message;
pub mod metadata;
pub mod packstream;

/// The negotiated profile, published in HELLO's SUCCESS metadata.
pub const PROFILE: &str = "BoltCompatProfileV1";
