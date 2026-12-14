//! What the node's network begins from: the same in every node of it,
//! and so no setting of any node's.
//!
//! A chain is of one network, and a network is its first header and
//! the rules that the headers after it are held to: when it began, how
//! hard the first blocks are to mine, the bytes that its first header
//! holds, and the work. A node that was started with any of these
//! otherwise would be of another network, whose first header is
//! another, and would hear nothing of this one. So they are here, and
//! are changed only by building the node again: which every node of
//! the network is to do, and start again from an empty data path.
//!
//! The first header commits to [`NONCE`], which is to be what nobody
//! could have known before the network began: the hash of a block of
//! Bitcoin's chain that is new then, as Bitcoin's own first block
//! has the words of that day's newspaper. That is what shows that no
//! block of this chain was made before then.

use crate::chain::Network;
use crate::hash::Digest;
use crate::target::{Schedule, Target};
use crate::work::Params;

/// When the network began, in seconds since the start of 1970: the
/// time of its first header. No block is of an earlier time, and
/// how hard a block is to mine goes by how far the chain is ahead of
/// a block every ten minutes since then, or behind.
pub const TIMESTAMP: u64 = 1_796_590_594;

/// How many of its highest bits are nothing in the target of the
/// first blocks: and the target is never more than that, however far
/// the chain falls behind.
pub const INITIAL_DIFFICULTY_ZEROS: u32 = 6;

/// What the first header holds for its miner's bytes: which is what
/// tells one network from another that began at the same time.
pub const NAMED: Digest = *b"tabminer: a network for trying..";

/// What the first header commits to as its nonce: the hash of a
/// Bitcoin block that is new when the network begins, as a block
/// explorer writes it. (It is no nonce that meets a target: the first
/// header is asked to meet none.) Nothing yet: the network that there
/// is is for trying the node out.
pub const NONCE: Digest = hex("0000000000000000000000000000000000000000000000000000000000000000");

/// The work of the network: the chain's. Where this crate is built
/// for its own tests, which are not built to be quick, it is work that
/// is: the chain's cache alone is some millions of compressions to
/// make, and every node makes it to know its first header.
pub const WORK: Params = match cfg!(test) {
	false => Params::MAIN,
	true => Params {
		steps: 2,
		reads: 2,
		log_items: 6,
		log_most: 8,
		epoch: 10,
		log_cache: 6,
	},
};

/// The nodes that a node of the network makes itself known to when it
/// starts, unless it is told not to: by name, looked up as it starts.
/// They are where a new node first hears of others, and they stand in
/// for relays while no consensus file lists any
/// ([`crate::consensus`]).
pub const SEEDS: [&str; 2] = ["tabernacle1.root.sx:3737", "tabernacle2.root.sx:3737"];

/// The seeds that a node uses: none, where this crate is built for its
/// own tests, whose nodes are to hear of nobody but each other.
pub fn seeds() -> &'static [&'static str] {
	match cfg!(test) {
		false => &SEEDS,
		true => &[],
	}
}

/// What the work of the network's first header comes to
/// ([`Network::beginning`]), and what the network that it is of is
/// known by ([`Network::identity`]).
///
/// The first header holds what its work comes to, and a node is to
/// know that header before it does anything: but the work takes the
/// making of the cache that all work is done with, which is some
/// seconds on a machine that is slow, every time that a node starts
/// with a store that is new. It is the same for every node of the
/// network, so it is here, and no node does it.
///
/// It is used only for the network that it is of: were anything above
/// changed and this not, the network would be known by another hash,
/// this would be of no network that there is, and a node would do the
/// work as it did before. (A test does the work and holds this to it,
/// and says what this is to be where it is not.)
pub const FIRST_WORKED: (Digest, Digest) = (
	hex("497dc6517ef2b844257178d56c08d97b98a04327a6be625645e48b0f916638f7"),
	hex("b4d54b84a1473fc5a17f11929d02dab36b4af51867c580cf47ee693d83c2a41b"),
);

/// What the work of the first header of `network` comes to, if it is
/// the network whose first header's work is known here
/// ([`FIRST_WORKED`]).
pub fn first_worked(network: &Network) -> Option<Digest> {
	(network.identity() == FIRST_WORKED.0).then_some(FIRST_WORKED.1)
}

/// The network: from all of the above, with a block every ten minutes
/// and a target that is never more than the first.
pub fn network() -> Network {
	let first = Target::of_zeros(INITIAL_DIFFICULTY_ZEROS);
	Network {
		start: None,
		began: TIMESTAMP,
		named: NAMED,
		nonce: NONCE,
		schedule: Schedule::main(first, first),
		work: WORK,
	}
}

/// The 32 bytes that the 64 digits of base sixteen `digits` are, the
/// first two digits the first byte. Anything else is no network: the
/// node is not built.
const fn hex(digits: &str) -> Digest {
	let digits = digits.as_bytes();
	assert!(digits.len() == 64, "a hash is 64 digits");
	let mut bytes = [0; 32];
	let mut at = 0;
	while at < 32 {
		bytes[at] = digit(digits[2 * at]) << 4 | digit(digits[2 * at + 1]);
		at += 1;
	}
	bytes
}

/// What the digit of base sixteen `byte` is worth.
const fn digit(byte: u8) -> u8 {
	match byte {
		b'0'..=b'9' => byte - b'0',
		b'a'..=b'f' => byte - b'a' + 10,
		b'A'..=b'F' => byte - b'A' + 10,
		_ => panic!("a digit of base sixteen"),
	}
}

#[cfg(test)]
mod test {
	use crate::chain::Network;
	use crate::genesis::{FIRST_WORKED, first_worked};
	use crate::genesis::{INITIAL_DIFFICULTY_ZEROS, NAMED, NONCE, TIMESTAMP, WORK, hex, network};
	use crate::target::Target;
	use crate::work::Params;

	#[test]
	fn genesis_first_worked() {
		// What is here for the work of the first header is what the work
		// comes to, of the network as nodes have it: with the chain's
		// work, which this crate's tests are not built with. And it is
		// of that network alone.
		let main = Network {
			work: Params::MAIN,
			..network()
		};
		let (known_by, mix) = (main.identity(), main.beginning().mix);
		let hex = crate::display::hex;
		assert_eq!(
			(hex(&FIRST_WORKED.0), hex(&FIRST_WORKED.1)),
			(hex(&known_by), hex(&mix)),
			"FIRST_WORKED is to be the second of these"
		);
		assert_eq!(first_worked(&main), Some(mix));
		assert_eq!(first_worked(&network()), None);
		let other = Network {
			began: main.began + 1,
			..main
		};
		assert_eq!(first_worked(&other), None);
	}

	#[test]
	fn genesis_network() {
		// The network is what is here, and its first header commits to
		// all of it: another nonce is another first header, and so
		// another network.
		let network = network();
		assert_eq!(
			(network.began, network.named, network.nonce),
			(TIMESTAMP, NAMED, NONCE)
		);
		assert_eq!(network.work, WORK);
		let first = Target::of_zeros(INITIAL_DIFFICULTY_ZEROS);
		assert_eq!(network.schedule.after(TIMESTAMP, 0, TIMESTAMP), first);
		let header = network.beginning();
		assert_eq!(
			(header.time, header.aux, header.nonce),
			(TIMESTAMP, NAMED, NONCE)
		);
		// The first header commits to each of them: another of any is
		// another first header, and so another network, whose chain
		// has nothing of this one's.
		let mut others = [network; 4];
		others[0].began += 1;
		others[1].named[0] ^= 1;
		others[2].nonce[31] ^= 1;
		others[3].work.steps += 1;
		for other in others {
			assert_ne!(other.beginning().id(), header.id());
		}
		// But not to what of the work is of later heights alone: how
		// many blocks the cache is kept for, and how large the items
		// grow to. Nodes that differ in those have one first header,
		// and part at the first header whose work is other for them.
		for change in [
			|work: &mut Params| work.epoch += 1,
			|work: &mut Params| work.log_most += 1,
		] {
			let mut other = network;
			change(&mut other.work);
			assert_eq!(other.beginning().id(), header.id());
		}
		// Nor to the first target: that is a rule of the nodes, and is
		// in no header and no proof. Nodes of other first targets have
		// one first header, and part at the first block that one takes
		// and the other does not.
		let mut harder = network;
		let twelve = Target::of_zeros(12);
		harder.schedule = crate::target::Schedule::main(twelve, twelve);
		assert_eq!(harder.beginning().id(), header.id());
		// A hash, as it is written: the first two digits the first
		// byte.
		let bitcoin = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
		let bytes = hex(bitcoin);
		assert_eq!((bytes[0], bytes[8], bytes[31]), (0, 0x9c, 0x6f));
		assert_eq!(crate::display::hex(&bytes), bitcoin);
		assert_eq!(hex(&"AB".repeat(32)), [0xab; 32]);
	}
}
