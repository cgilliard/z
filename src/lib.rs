pub mod blake3;
pub mod config;
pub mod display;
pub mod error;
pub mod heap;
pub mod logger;
pub mod message;
pub mod peers;
pub mod platform;
pub mod random;
pub mod request;
pub mod server;
pub mod stats;
pub mod store;
pub mod trie;

/// Every allocation of the node is counted: see `heap`.
#[global_allocator]
static ALLOCATOR: heap::Counting = heap::Counting;
