//! The node, as a library: the program is `main.rs`, and the tools use
//! what is here too.

// No code of the node is unsafe, but for the one call that the system
// asks for where there is no other way: that one says so where it is.
#![deny(unsafe_code)]

pub mod blake3;
pub mod config;
pub mod display;
pub mod error;
pub mod free;
pub mod logger;
pub mod message;
pub mod peers;
pub mod platform;
pub mod random;
pub mod request;
pub mod server;
pub mod stats;
pub mod store;
#[cfg(test)]
pub(crate) mod testing;
pub mod time;
pub mod trie;
