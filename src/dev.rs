//! The dev networks: networks that nobody uses, for trying a node at the
//! size of a chain that has run for years without running one for years.
//! They are built only with the `dev` feature (and for the crate's own
//! tests), and a node is of one only where it is told so (`--network
//! dev`): a build without the feature has none of this, and a node of the
//! main network is held to all that it ever was, whatever it is told.
//!
//! A dev network is its own first header, and so its own chain, of which
//! no node of the main network would take a block. What a node of one may
//! be told to do besides, and no other node:
//!
//! - begin with a state of many outputs, made by their numbers alone
//!   ([`crate::fill`]): written to the state's file before the chain is
//!   read (`--debug-fill-outputs`); or only its root, for a node that is
//!   to take the state from another (`--debug-genesis-outputs`);
//! - mine full blocks, each of as many spends of those outputs and as
//!   many new ones as fit, which are of no transactions and so of no
//!   signatures (`--debug-fill`);
//! - make the chain long at once, of empty blocks (`--debug-blocks`);
//! - mine to a height and no further (`--blocks`).
//!
//! The blocks of a dev network have no proofs. In the place of each is a
//! stand-in, a hash of the block ([`Stamps`]): so that a node takes the
//! chain from another by its proof, and the state with it, as a node of
//! the main network does by the real one. It shows nothing of the block
//! but that it is the one it is of: whoever runs a dev network trusts its
//! nodes.
//!
//! There are two. `dev` has work that is quick, and a target that a block
//! meets in some tries. `dev-main-work` has the main network's work, and a
//! target that every result meets: so that every header's work is still
//! done again in full, from the seed's text, by whoever takes it, and what
//! that costs a node is what it costs on the main network.

use crate::backend::{FileBackend, sync_dir};
use crate::body::{self, Body, MADE, SPENT};
use crate::chain::{self, Network, Proofs};
use crate::display;
use crate::error::{Code, Error};
use crate::fill::{self, AMOUNT, Fill};
use crate::hash::{Digest, Domain, hash_in};
use crate::header::Header;
use crate::kept::STATE_FILE;
use crate::logic::CAPACITY;
use crate::names::Names;
use crate::outputs::Outputs;
use crate::payment::{self, Input, MEMO, Output, Transaction};
use crate::signature::Secret;
use crate::sync;
use crate::target::{Schedule, Target};
use crate::work::Params;
use std::fs;
use std::path::Path;
use std::time::Instant;

/// When the dev networks began: the beginning of 2025. A chain of a
/// block every ten minutes since then is well behind its time, and so of
/// the greatest target that its network has: and a chain of a year of
/// such blocks, made at once (`--debug-blocks`), has room before now.
pub const BEGAN: u64 = 1_735_689_600;

/// The work of `dev`: as the crate's tests have it, so that a header's is
/// done in some microseconds.
pub const QUICK: Params = Params {
	steps: 2,
	reads: 2,
	log_items: 6,
	log_most: 8,
	epoch: 10,
	log_cache: 6,
};

/// The flags that only a node of a dev network may be given, each with
/// a value.
pub const FLAGS: [&str; 9] = [
	"--network",
	"--debug-fill-outputs",
	"--debug-genesis-outputs",
	"--debug-fill",
	"--debug-blocks",
	"--blocks",
	"--debug-load",
	"--debug-block-every",
	"--debug-blocks-after",
];

/// The file in the directory of the data that the root of the state
/// that a dev network begins with is kept in, once it is made: so that a
/// node started again does not make it again.
pub const ROOT_FILE: &str = "fill.root";

/// The file in the directory of the data that such a state is written to,
/// before it is the state's: so that one that was not finished is never
/// taken for one.
pub const FILLING_FILE: &str = "state.filling";

/// A dev network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dev {
	/// `dev`: work that is quick, and a target that some tries meet.
	Quick,
	/// `dev-main-work`: the main network's work, and a target that every
	/// result meets.
	MainWork,
}

impl Dev {
	/// The dev network of the name `name`, if there is one.
	pub fn named(name: &str) -> Option<Self> {
		match name {
			"dev" => Some(Self::Quick),
			"dev-main-work" => Some(Self::MainWork),
			_ => None,
		}
	}

	pub fn name(&self) -> &'static str {
		match self {
			Self::Quick => "dev",
			Self::MainWork => "dev-main-work",
		}
	}

	/// The network, which begins with the outputs `start` if it is given:
	/// their root, and the next position after them.
	pub fn network(&self, start: Option<(Digest, u64)>) -> Network {
		let (named, work, target) = match self {
			Self::Quick => (
				*b"tabminer: the dev network.......",
				QUICK,
				Target::of_zeros(4),
			),
			Self::MainWork => (
				*b"tabminer: dev, the main's work..",
				Params::MAIN,
				Target::MOST,
			),
		};
		Network {
			start,
			began: BEGAN,
			named,
			nonce: [0; 32],
			schedule: Schedule::main(target, target),
			work,
		}
	}
}

/// What a node of a dev network is told besides ([`FLAGS`]): nothing, of
/// a node of the main network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
	/// The dev network that the node is of (`--network`).
	pub network: Option<Dev>,
	/// The state that the chain begins with, written to the state's file
	/// (`--debug-fill-outputs`); or of which the node has only the root,
	/// to take the rest from a peer (`--debug-genesis-outputs`).
	pub fill_outputs: Option<Fill>,
	pub genesis_outputs: Option<Fill>,
	/// How many outputs and how many spends of those that the chain began
	/// with each block that is mined here has, at the most: as many of
	/// both as fit (`--debug-fill`).
	pub fill: Option<(u64, u64)>,
	/// How long the chain is made at once, of empty blocks, before
	/// anything else (`--debug-blocks`).
	pub debug_blocks: Option<u32>,
	/// The height above which no block is mined here (`--blocks`).
	pub blocks: Option<u32>,
	/// How many transactions a second the node makes, each spending an
	/// output of those to be spent ([`Fill::load`]) that the chain began
	/// with, and tells its peers of, as a node's own are (`--debug-load`).
	pub load: Option<u64>,
	/// How long, in milliseconds, after the last block one is mined here,
	/// at the least (`--debug-block-every`); and after the pool first
	/// holds a transaction, before the first is (`--debug-blocks-after`).
	pub block_every: Option<u64>,
	pub blocks_after: Option<u64>,
}

impl Settings {
	/// Whether the flag `flag` ([`FLAGS`]) was given.
	pub fn has(&self, flag: &str) -> bool {
		match flag {
			"--network" => self.network.is_some(),
			"--debug-fill-outputs" => self.fill_outputs.is_some(),
			"--debug-genesis-outputs" => self.genesis_outputs.is_some(),
			"--debug-fill" => self.fill.is_some(),
			"--debug-blocks" => self.debug_blocks.is_some(),
			"--blocks" => self.blocks.is_some(),
			"--debug-load" => self.load.is_some(),
			"--debug-block-every" => self.block_every.is_some(),
			"--debug-blocks-after" => self.blocks_after.is_some(),
			_ => false,
		}
	}

	/// The flags that were given.
	pub fn given(&self) -> Vec<&'static str> {
		FLAGS.into_iter().filter(|flag| self.has(flag)).collect()
	}
}

/// Whether `network` is a dev network, by what its first header holds
/// for its miner's bytes: and so whether a node of it tells, in its main
/// log, what each block that it applies costs it.
pub fn of(network: &Network) -> bool {
	[Dev::Quick, Dev::MainWork]
		.iter()
		.any(|dev| dev.network(None).named == network.named)
}

/// The stand-in for the proof of a block of a dev network: a hash of the
/// header before it, its height, and its body. Whoever checks it makes it
/// again from the block.
pub fn stamp(before: &Header, height: u32, body: &Body) -> Vec<u8> {
	let height = height.to_le_bytes();
	hash_in(Domain::Fill, &[&before.id(), &height, &body.encode()]).to_vec()
}

/// The proofs of a dev network's blocks, which are stand-ins ([`stamp`]).
/// A block that is made here is given one; one that comes is taken if it
/// has the one that it would be given.
pub struct Stamps;

impl Proofs for Stamps {
	fn make(
		&self,
		_: &Outputs,
		_: &Names,
		before: &Header,
		body: &[Transaction],
		_: Option<&[u8]>,
	) -> Option<Vec<u8>> {
		Some(stamp(before, before.height + 1, &Body::of(body)))
	}

	fn check(
		&self,
		_: &Outputs,
		before: &Header,
		header: &Header,
		body: &Body,
		proof: &[u8],
	) -> bool {
		header.before == before.id() && proof == stamp(before, header.height, body)
	}
}

/// The root of the outputs of `fill`, if it was kept in the directory
/// `dir` ([`ROOT_FILE`]): as `n spacing load root`.
fn kept_root(dir: &Path, fill: &Fill) -> Option<Digest> {
	let text = fs::read_to_string(dir.join(ROOT_FILE)).ok()?;
	let mut words = text.split_whitespace();
	let (n, spacing) = (words.next()?, words.next()?);
	let (load, root) = (words.next()?, words.next()?);
	let same = n.parse() == Ok(fill.n)
		&& spacing.parse() == Ok(fill.spacing)
		&& load.parse() == Ok(fill.load);
	let digit = |at: usize| u8::from_str_radix(root.get(2 * at..2 * at + 2)?, 16).ok();
	let bytes: Vec<u8> = (0..32).map_while(digit).collect();
	let root: Digest = bytes.try_into().ok()?;
	same.then_some(root)
}

/// Keeps the root `root` of the outputs of `fill` in the directory `dir`.
fn keep_root(dir: &Path, fill: &Fill, root: &Digest) -> Result<(), Error> {
	let text = format!(
		"{} {} {} {}\n",
		fill.n,
		fill.spacing,
		fill.load,
		display::hex(root)
	);
	fs::write(dir.join(ROOT_FILE), text)?;
	Ok(())
}

/// The network `dev`, begun with the outputs of `fill`, for a node whose
/// data are in the directory `dir`. If `write` is set and the directory
/// has no state yet, the outputs are written to it, as the state after
/// the first header, with a window of `keep` blocks: as a state is that
/// was taken from a peer ([`fill::write_by`]), and kept as the state once
/// it is all written. Otherwise only their root is made, or read where it
/// was kept. What is done is told to `tell`.
pub fn begin(
	dev: Dev,
	dir: &Path,
	fill: &Fill,
	(write, keep): (bool, usize),
	tell: &mut dyn FnMut(&str),
) -> Result<Network, Error> {
	let state = dir.join(STATE_FILE);
	let written = fs::metadata(&state).is_ok_and(|file| file.len() > 0);
	let (n, spacing) = (display::commas(fill.n), display::commas(fill.spacing));
	if !write || written {
		let root = match kept_root(dir, fill) {
			Some(root) => root,
			None => {
				let began = Instant::now();
				let root = fill::made(fill);
				keep_root(dir, fill, &root)?;
				tell(&format!(
					"debug fill: the root of {} outputs, one each {} positions, made in {:.1} s",
					n,
					spacing,
					began.elapsed().as_secs_f64()
				));
				root
			}
		};
		return Ok(dev.network(Some((root, fill.next()))));
	}
	tell(&format!(
		"debug fill: writing {} outputs, one each {} positions, to the state",
		n, spacing
	));
	let began = Instant::now();
	let roots = fill::roots(fill);
	let root = sync::top_root(&roots);
	let made = began.elapsed();
	let network = dev.network(Some((root, fill.next())));
	let first = network.beginning().id();
	// Written to a file of its own, and then given the state's name: a
	// state that was not all written is begun again.
	let filling = dir.join(FILLING_FILE);
	let _ = fs::remove_file(&filling);
	let (state_made, said) =
		fill::write_by(FileBackend::open(&filling)?, fill, &roots, &first, keep)?;
	if said != root {
		return Err(Code::Fault.into());
	}
	drop(state_made);
	fs::rename(&filling, &state)?;
	sync_dir(dir)?;
	keep_root(dir, fill, &root)?;
	tell(&format!(
		"debug fill: {} outputs written in {:.1} s, the root made in {:.1} s of it: {}",
		n,
		began.elapsed().as_secs_f64(),
		made.as_secs_f64(),
		display::hex(&root[..8])
	));
	Ok(network)
}

/// How many outputs and how many spends a block has that is to have
/// `outputs` and `spends` at the most, as many of both as fit a body
/// ([`body::MOST`]): as many of the two together as fit, and then more
/// of whichever there are to be more of.
pub fn plan(outputs: u64, spends: u64) -> (usize, usize) {
	// What a body is besides: the counts of what it spends, makes and
	// names.
	let room = (body::MOST - 10) as u64;
	let both = outputs.min(spends).min(room / (SPENT + MADE) as u64);
	let left = room - both * (SPENT + MADE) as u64;
	let more_outputs = (outputs - both).min(left / MADE as u64);
	let more_spends = (spends - both).min(left / SPENT as u64);
	match outputs > spends {
		true => ((both + more_outputs) as usize, both as usize),
		false => (both as usize, (both + more_spends) as usize),
	}
}

/// A prime, more than any count of outputs that there can be. Of `n`
/// outputs, the `k`th that the blocks spend is the one numbered `k` times
/// this, less as many `n` as that holds (and a third of `n` on): which, as
/// `k` goes from nothing to `n`, is each of them once, and goes all over
/// them.
const STRIDE: u128 = (1 << 61) - 1;

/// The body of a full block of the height `height`, of a chain that began
/// with the outputs of `fill`: `spends` of them spent, and `outputs` made.
/// The outputs that it spends are scattered over all of them, as if at
/// random, and are none that a block of another height spends: each
/// height has its own of the numbers that they are spent by. (Once all
/// are spent, it spends none.) What it makes comes to what it spends, and
/// what the block is given ([`chain::subsidy`]).
pub fn body(fill: &Fill, (outputs, spends): (usize, usize), height: u32) -> Body {
	let n = u128::from(fill.n);
	let first = u128::from(height.saturating_sub(1)) * spends as u128;
	let spent: Vec<u64> = (first..(first + spends as u128).min(n))
		.map(|number| ((number * STRIDE + n / 3) % n) as u64 * fill.spacing.max(1))
		.collect();
	let given = spent.len() as u64 * AMOUNT + chain::subsidy(height);
	let outputs = (outputs as u64).min(given) as usize;
	let each = given.checked_div(outputs as u64).unwrap_or(0);
	let output = |at: usize| Output {
		key: hash_in(
			Domain::Fill,
			&[b"made", &height.to_le_bytes(), &(at as u64).to_le_bytes()],
		),
		amount: match at + 1 == outputs {
			true => given - each * (outputs as u64 - 1),
			false => each,
		},
		memo: [0; MEMO],
	};
	Body {
		spent,
		made: (0..outputs).map(output).collect(),
		named: Vec::new(),
	}
}

/// What a transaction that spends an output to be spent ([`Fill::load`])
/// leaves for whoever mines it: for ten units of weight, at four times
/// the least a unit. (One of an input and two outputs weighs seven, by a
/// node's weights unless it is told otherwise.)
pub const LOAD_FEE: u64 = 10 * 4 * crate::pool::MIN_FEE_PER_UNIT;

/// The transaction that spends the output to be spent of the number
/// `number` of `fill` ([`Fill::load`]), signed by the one-time key of
/// `key` that it was paid to, `key` being the key of that number divided
/// by [`fill::LOAD_LEAVES`] ([`fill::load_key`]): as a payment of one
/// input and two outputs is, to keys that nobody has, leaving `fee`.
pub fn load_spend(fill: &Fill, number: u64, key: &Secret, fee: u64) -> Transaction {
	let public = key.public();
	let position = fill.loaded() + number;
	let half = (fill::LOAD_AMOUNT - fee) / 2;
	let to = |which: u8| Output {
		key: hash_in(Domain::Fill, &[b"paid", &number.to_le_bytes(), &[which]]),
		amount: half,
		memo: [0; MEMO],
	};
	let outputs = vec![to(0), to(1)];
	let left = fill::LOAD_AMOUNT - 2 * half;
	debug_assert!(left >= fee);
	let spent = [(
		payment::commitment(&public.hash(), fill::LOAD_AMOUNT),
		position,
	)];
	let id = Transaction::id_with(&spent, &outputs, &[]);
	let leaf = (number % fill::LOAD_LEAVES) as u32;
	Transaction {
		inputs: vec![Input {
			key: public,
			amount: fill::LOAD_AMOUNT,
			position,
			signature: key.sign(leaf, &id),
		}],
		outputs,
		..Transaction::default()
	}
}

/// How many outputs to be spent ([`Fill::load`]) there are at the most:
/// of a thousand and twenty-four keys ([`fill::LOAD_LEAVES`] each), which
/// a node that makes the load holds all of in mind, each a tree of its
/// one-time keys ([`fill::load_keys`]), and which every node of the
/// network makes the hashes of. Four million and more: seven minutes of
/// the most that `--debug-load` makes, and hours of less.
pub const LOAD_MOST: u64 = 1024 * fill::LOAD_LEAVES;

/// Whether the outputs of `fill` can be: some, and no more positions than
/// the tree of the outputs has; and no more to be spent than so many
/// ([`LOAD_MOST`]).
pub fn sound(fill: &Fill) -> bool {
	fill.n > 0
		&& fill.spacing > 0
		&& fill.load <= LOAD_MOST
		&& fill
			.n
			.checked_mul(fill.spacing)
			.and_then(|all| all.checked_add(fill.load))
			.is_some_and(|all| all <= CAPACITY)
}

#[cfg(test)]
mod test {
	use crate::body::{Body, MOST};
	use crate::chain::{self, Proofs, test::network};
	use crate::dev::{
		self, Dev, FLAGS, Settings, Stamps, body, keep_root, kept_root, plan, sound, stamp,
	};
	use crate::fill::{AMOUNT, Fill};
	use crate::genesis;
	use crate::names::Names;
	use crate::outputs::Outputs;
	use std::collections::HashSet;
	use std::fs;

	#[test]
	fn dev_networks() {
		// Each is its own first header, and none is the main network's.
		// (The first header of the one of the main network's work is long
		// to make, and is not made here: it is another for its work.)
		let main = genesis::network().beginning().id();
		let fill = Some(([5; 32], 100));
		let (quick, filled) = (Dev::Quick.network(None), Dev::Quick.network(fill));
		let firsts = [quick.beginning().id(), filled.beginning().id()];
		assert!(firsts[0] != firsts[1] && !firsts.contains(&main));
		let main_work = Dev::MainWork.network(None);
		assert_eq!(main_work.work, crate::work::Params::MAIN);
		assert_ne!(main_work.named, quick.named);
		assert_ne!(main_work.named, genesis::network().named);
		for dev in [Dev::Quick, Dev::MainWork] {
			assert_eq!(Dev::named(dev.name()), Some(dev));
		}
		assert_eq!(Dev::named("main"), None);
		assert!(dev::of(&quick) && dev::of(&filled) && dev::of(&main_work));
		assert!(!dev::of(&genesis::network()) && !dev::of(&network()));
		// What was given is told of.
		let settings = Settings {
			blocks: Some(3),
			..Settings::default()
		};
		assert_eq!(settings.given(), vec!["--blocks"]);
		assert!(FLAGS.iter().all(|flag| !Settings::default().has(flag)));
	}

	#[test]
	fn dev_stamps() {
		// A block's stand-in is taken for its own block and no other.
		let before = network().beginning();
		let body = Body {
			spent: vec![1, 2],
			..Body::default()
		};
		let mut header = before;
		(header.before, header.height) = (before.id(), 1);
		let made = Stamps.make(&Outputs::new(), &Names::new(), &before, &[], None);
		let empty = Body::default();
		assert_eq!(made, Some(stamp(&before, 1, &empty)));
		let check = |body: &Body, proof: &[u8]| {
			Stamps.check(&Outputs::new(), &before, &header, body, proof)
		};
		assert!(check(&empty, &made.unwrap()));
		assert!(!check(&body, &stamp(&before, 1, &empty)));
		assert!(check(&body, &stamp(&before, 1, &body)));
		assert!(!check(&body, &stamp(&before, 2, &body)));
	}

	#[test]
	fn dev_full_blocks() {
		// As many as fit, of both: and then of whichever there are more of.
		let (outputs, spends) = plan(100_000, 100_000);
		assert_eq!(outputs, 30_302);
		assert!(spends >= outputs && spends < outputs + 10);
		let fill = Fill {
			n: 200_000,
			spacing: 5,
			load: 0,
		};
		let full = body(&fill, (outputs, spends), 1);
		assert!(
			full.len() <= MOST && full.len() > MOST - 66,
			"{}",
			full.len()
		);
		let (more, fewer) = plan(100_000, 10);
		assert_eq!(fewer, 10);
		assert!(body(&fill, (more, fewer), 1).len() > MOST - 60);
		assert_eq!(plan(7, 3), (7, 3));
		// The outputs spent are the fill's, each once, over blocks of
		// every height: until there are none left.
		let small = Fill {
			n: 1_000,
			spacing: 3,
			load: 0,
		};
		let mut seen = HashSet::new();
		for height in 1..=12 {
			let block = body(&small, (50, 90), height);
			let given = block.spent.len() as u64 * AMOUNT + chain::subsidy(height);
			assert_eq!(
				block.made.iter().map(|output| output.amount).sum::<u64>(),
				given
			);
			assert!(block.made.iter().all(|output| output.amount > 0));
			for position in &block.spent {
				assert!(small.record(*position).is_some(), "{}", position);
				assert!(seen.insert(*position), "{} twice", position);
			}
		}
		assert_eq!(seen.len(), 1_000);
		assert!(
			sound(&fill)
				&& !sound(&Fill {
					n: 0,
					spacing: 1,
					load: 0
				})
		);
		assert!(!sound(&Fill {
			n: 1 << 40,
			spacing: 4,
			load: 0,
		}));
		// (Those to be spent are of the room there is too.)
		let full = Fill {
			n: crate::logic::CAPACITY / 4,
			spacing: 4,
			load: 0,
		};
		assert!(sound(&full) && !sound(&Fill { load: 1, ..full }));
		// Nor are there more of them than so many: each key of theirs is
		// made, and held, by a node that makes the load.
		let loaded = Fill {
			n: 1,
			spacing: 1,
			load: dev::LOAD_MOST,
		};
		assert!(
			sound(&loaded)
				&& !sound(&Fill {
					load: dev::LOAD_MOST + 1,
					..loaded
				})
		);
	}

	#[test]
	fn dev_root_kept() {
		let dir = crate::testing::scratch("dev_root_kept");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let fill = Fill {
			n: 10,
			spacing: 2,
			load: 0,
		};
		assert_eq!(kept_root(&dir, &fill), None);
		keep_root(&dir, &fill, &[7; 32]).unwrap();
		assert_eq!(kept_root(&dir, &fill), Some([7; 32]));
		// Of another fill, it is not that fill's.
		assert_eq!(
			kept_root(
				&dir,
				&Fill {
					n: 11,
					spacing: 2,
					load: 0
				}
			),
			None
		);
		let _ = fs::remove_dir_all(&dir);
	}
}
