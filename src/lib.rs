//! The node, as a library: the program is `main.rs`, and the tools use
//! what is here too.

// No code of the node is unsafe, but for the few calls that cannot be
// made otherwise: to the system, where it has no other way of being
// asked, and to an instruction that not every processor has, for the
// speed of whoever makes proofs. Each says so where it is.
#![deny(unsafe_code)]
// A lint of the newest toolchains would have every `chunks_exact` of a
// length known as the node is built written as `as_chunks`: seventy of
// them, through all that makes and checks proofs, for the look of it
// alone. They are left as they are. (And an older toolchain, which does
// not know the lint, is not to say so.)
#![allow(unknown_lints)]
#![allow(clippy::chunks_exact_to_as_chunks)]

pub mod address;
pub mod aead;
pub mod alg;
pub mod argument;
pub mod ask;
pub mod auxiliary;
pub mod backend;
pub mod blake3;
pub mod block;
pub mod body;
pub mod chain;
pub mod chained;
pub mod chains;
pub mod circuit;
pub mod climb;
pub mod code;
pub mod commit;
pub mod compression;
pub mod config;
pub mod consensus;
pub mod console;
pub mod crc32c;
#[cfg(any(test, feature = "dev"))]
pub mod dev;
pub mod display;
pub mod error;
pub mod field;
#[cfg(any(test, feature = "dev"))]
pub mod fill;
pub mod free;
pub mod freemap;
pub mod genesis;
pub mod hash;
pub mod hashes;
pub mod header;
pub mod items;
pub mod keccak;
pub mod kept;
pub mod leaf;
pub mod logger;
pub mod logic;
pub mod machine;
pub mod merkle;
pub mod message;
pub mod mlkem;
pub mod multilinear;
pub mod name;
pub mod names;
pub mod node;
pub mod onion;
pub mod online;
pub mod outputs;
pub mod pagefile;
pub mod pagereceive;
pub mod pagestate;
#[cfg(test)]
pub(crate) mod pagetest;
pub mod pagetrie;
pub mod pagewindow;
pub mod par;
pub mod payment;
pub mod payments;
pub mod peers;
pub mod phrase;
pub mod platform;
pub mod policy;
pub mod pool;
pub mod product;
pub mod proofs;
pub mod proven;
pub mod random;
pub mod reach;
pub mod recursion;
pub mod relay;
pub mod request;
pub mod routed;
pub mod scrypt;
pub mod sealed;
pub mod serve;
pub mod server;
pub mod shares;
pub mod signature;
pub mod signed;
pub mod slate;
pub mod slhdsa;
pub mod sparse;
pub mod stats;
pub mod store;
pub mod subname;
pub mod sumcheck;
pub mod switch;
pub mod sync;
pub mod table;
pub mod target;
pub mod terminal;
pub mod terms;
#[cfg(test)]
pub(crate) mod testing;
pub mod time;
pub mod transcript;
pub mod tree;
pub mod trie;
pub mod wallet;
pub mod way;
pub mod weights;
pub mod work;
pub mod worked;
