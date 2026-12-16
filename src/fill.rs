//! A state of many outputs, made at once, for a chain of a network that is
//! not the main one: so that what a node does with a state of the size of
//! a chain that has run for years (sync, full blocks) can be seen without
//! running one for years.
//!
//! The outputs are made by their numbers alone, the same by every node
//! that is told the same two numbers ([`Fill`]): the `n` outputs, one each
//! `spacing` positions, the positions between as if spent. So a node that
//! is to have the state writes it to its state's file ([`write`]), and one
//! that is to take it from another, as a new node of a network does, makes
//! only its root ([`made`]): the network's first header says that root,
//! which is what the state is held to.
//!
//! It is made a piece at a time ([`crate::sync::PIECE`]), and put in the
//! state as a node that takes the state from another has it come
//! ([`crate::pagereceive`]): never all of it in mind.
//!
//! # Outputs to be spent
//!
//! Those outputs are paid to no key: their keys are hashes of their
//! numbers, which nothing signs for. So after them, one after another,
//! there may be `load` more that are paid to keys that can sign: keys of
//! [`LOAD_LEAVES`] one-time keys each, made from their numbers too
//! ([`load_key`]), an output to each one-time key. They are for a node
//! that is to make transactions as fast as a network of full blocks has
//! them (`--debug-load`): each spends one.

use crate::backend::Backend;
use crate::error::Error;
use crate::hash::{Digest, Domain, hash_in};
use crate::names::Names;
use crate::outputs::Record;
use crate::pagereceive::{Receiving, Target};
use crate::pagestate::State;
use crate::par;
use crate::payment::{self, MEMO};
use crate::signature::Secret;
use crate::sync::{self, PIECE};

/// What each output made so is of: so that a block may spend some and
/// make as many, and what it gives and takes come out even.
pub const AMOUNT: u64 = 1_000_000;

/// What each output that is to be spent is of ([`Fill::load`]): enough
/// to pay a fee and make two outputs.
pub const LOAD_AMOUNT: u64 = 100_000_000;

/// How many levels the keys of those outputs have: so that each key has
/// [`LOAD_LEAVES`] one-time keys.
pub const LOAD_HEIGHT: usize = 12;
pub const LOAD_LEAVES: u64 = 1 << LOAD_HEIGHT;

/// A state of `n` outputs, one each `spacing` positions; and after them,
/// one after another, `load` outputs that are to be spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fill {
	pub n: u64,
	pub spacing: u64,
	pub load: u64,
}

/// The key of the outputs to be spent of the number `number` divided by
/// [`LOAD_LEAVES`]: of whose one-time keys, by the remainder, each signs.
/// Made of its number alone, as the outputs are.
pub fn load_key(key: u64) -> Secret {
	let from = hash_in(Domain::Fill, &[b"load", &key.to_le_bytes()]);
	Secret::new(&from, LOAD_HEIGHT)
}

/// The first `count` keys of the outputs to be spent ([`load_key`]), in
/// their order: made on as many threads as work is divided among
/// ([`par::threads`]), and no more, however many keys there are.
pub fn load_keys(count: u64) -> Vec<Secret> {
	let count = usize::try_from(count).expect("no more keys than there is memory for");
	let made = par::ranges(count, 1, |part| {
		let key = |key: usize| load_key(key as u64);
		part.map(key).collect::<Vec<Secret>>()
	});
	made.into_iter().flatten().collect()
}

/// The hashes of the first `count` keys of the outputs to be spent
/// ([`load_key`]): made once, on as many threads as there are, and kept.
fn load_hashes(count: u64) -> Vec<Digest> {
	use std::sync::Mutex;
	static MADE: Mutex<Vec<Digest>> = Mutex::new(Vec::new());
	let mut made = MADE
		.lock()
		.unwrap_or_else(std::sync::PoisonError::into_inner);
	let had = made.len() as u64;
	if had < count {
		let more = (count - had) as usize;
		let hash = |at: usize| load_key(had + at as u64).public().hash();
		made.extend(par::made(more, 1, hash));
	}
	made[..count as usize].to_vec()
}

impl Fill {
	/// The next position, after the last output: what the network's first
	/// header says it is.
	pub fn next(&self) -> u64 {
		self.loaded().saturating_add(self.load)
	}

	/// The position of the first output that is to be spent: after the
	/// rest.
	pub fn loaded(&self) -> u64 {
		self.n.saturating_mul(self.spacing.max(1))
	}

	/// The output at `position`, if there is one there: made of its number
	/// alone.
	pub fn record(&self, position: u64) -> Option<Record> {
		if position >= self.loaded() {
			return self.load_record(position, &load_hashes(self.keys()));
		}
		let spacing = self.spacing.max(1);
		if !position.is_multiple_of(spacing) {
			return None;
		}
		let number = position / spacing;
		let key = hash_in(Domain::Fill, &[&number.to_le_bytes()]);
		Some(Record {
			commitment: payment::commitment(&key, AMOUNT),
			memo: [0; MEMO],
			amount: AMOUNT,
			made: 0,
		})
	}

	/// How many keys the outputs that are to be spent are paid to.
	fn keys(&self) -> u64 {
		self.load.div_ceil(LOAD_LEAVES)
	}

	/// The output to be spent at `position`, which is one of theirs, of
	/// the keys whose hashes are `hashes`.
	fn load_record(&self, position: u64, hashes: &[Digest]) -> Option<Record> {
		let number = position.checked_sub(self.loaded())?;
		let key = hashes.get(usize::try_from(number / LOAD_LEAVES).ok()?)?;
		(number < self.load).then(|| Record {
			commitment: payment::commitment(key, LOAD_AMOUNT),
			memo: [0; MEMO],
			amount: LOAD_AMOUNT,
			made: 0,
		})
	}

	/// The outputs of the piece `piece`, in the order of their positions.
	fn piece(&self, piece: u64) -> Vec<(u64, Record)> {
		let size = 1u64 << PIECE;
		let (from, until) = (piece * size, ((piece + 1) * size).min(self.next()));
		let spacing = self.spacing.max(1);
		let first = from.div_ceil(spacing) * spacing;
		let filled = (first..until.min(self.loaded())).step_by(spacing as usize);
		let mut records: Vec<(u64, Record)> = filled
			.filter_map(|position| Some((position, self.record(position)?)))
			.collect();
		if until > self.loaded() {
			let hashes = load_hashes(self.keys());
			let load = from.max(self.loaded())..until;
			records.extend(load.filter_map(|at| Some((at, self.load_record(at, &hashes)?))));
		}
		records
	}

	/// How many pieces the outputs are in.
	fn pieces(&self) -> u64 {
		self.next().div_ceil(1 << PIECE)
	}
}

/// How few pieces a thread is begun for, where they are made on
/// threads: a piece is hundreds of outputs, each hashed.
const LEAST: usize = 16;

/// The root of each piece of the outputs of `fill`, made a piece at a
/// time, on as many threads as there are.
pub fn roots(fill: &Fill) -> Vec<Digest> {
	let root = |piece: usize| sync::piece_root(&fill.piece(piece as u64));
	par::made(fill.pieces() as usize, LEAST, root)
}

/// The root of the outputs of `fill`: made, and nothing kept.
pub fn made(fill: &Fill) -> Digest {
	sync::top_root(&roots(fill))
}

/// Writes the state of `fill` to `backend`, which holds nothing, as the
/// state after the first header of the network, whose id is `first`: so
/// many pieces at a time, as they would come from another node. The
/// state is given, with a window of `keep` blocks, and the root of its
/// outputs, which the first header is to say.
pub fn write<B: Backend + 'static>(
	backend: B,
	fill: &Fill,
	first: &Digest,
	keep: usize,
) -> Result<(State<B>, Digest), Error> {
	write_by(backend, fill, &roots(fill), first, keep)
}

/// The same, where the roots of the pieces of the outputs of `fill` are
/// made already, and are `roots` ([`roots`]): as they are by whoever
/// must know the root before the first header, which says it.
pub fn write_by<B: Backend + 'static>(
	backend: B,
	fill: &Fill,
	roots: &[Digest],
	first: &Digest,
	keep: usize,
) -> Result<(State<B>, Digest), Error> {
	/// How many pieces are put at a time: each made on a thread of its
	/// own, and put one after another.
	const AT_ONCE: u64 = 256;
	let target = Target {
		height: 0,
		id: *first,
		next: fill.next(),
		outputs: sync::top_root(roots),
		names: Names::new().root(),
	};
	let mut receiving = Receiving::create(backend, target, roots, &[])?;
	for from in (0..fill.pieces()).step_by(AT_ONCE as usize) {
		let count = AT_ONCE.min(fill.pieces() - from) as usize;
		let made = par::made(count, LEAST, |at| fill.piece(from + at as u64));
		// A piece with nothing in it is not wanted: its root says so.
		let some: Vec<(u32, &[(u64, Record)])> = (from..)
			.zip(&made)
			.filter(|(_, records)| !records.is_empty())
			.map(|(piece, records)| (piece as u32, &records[..]))
			.collect();
		receiving.put_pieces(&some)?;
	}
	Ok((receiving.finish(keep)?, target.outputs))
}

#[cfg(test)]
mod test {
	use crate::backend::FileBackend;
	use crate::body::{self, Body};
	use crate::chain::{self, Network};
	use crate::error::{Code, Error};
	use crate::fill::{AMOUNT, Fill, made, roots, write};
	use crate::hash::{Domain, hash_in};
	use crate::header::Header;
	use crate::kept::{self, Files, Kept, STATE_FILE};
	use crate::outputs::Outputs;
	use crate::pagestate::{self, Opened};
	use crate::pagetest::Slow;
	use crate::payment::{MEMO, Output};
	use crate::store::Store;
	use crate::sync::Keep;
	use std::fs;
	use std::sync::Arc;
	use std::time::{Duration, Instant};

	#[test]
	fn fill_loaded() {
		// The outputs to be spent come after the rest, one after another,
		// paid to keys that sign: and a transaction that spends one, as a
		// node that makes them does, holds on the state that has them.
		let dir = crate::testing::scratch("fill_loaded");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let fill = Fill {
			n: 3_000,
			spacing: 5,
			load: 20,
		};
		let plain = Fill { load: 0, ..fill };
		assert_eq!((fill.loaded(), fill.next()), (15_000, 15_020));
		assert_ne!(made(&fill), made(&plain));
		let key = super::load_key(0);
		let record = fill.record(15_007).unwrap();
		let paid = crate::payment::commitment(&key.public().hash(), super::LOAD_AMOUNT);
		assert_eq!(
			(record.commitment, record.amount),
			(paid, super::LOAD_AMOUNT)
		);
		assert_eq!(
			(fill.record(15_001), fill.record(15_020)),
			(fill.record(15_001), None)
		);
		assert!(fill.record(15_001).is_some() && plain.record(15_007).is_none());
		let network = Network {
			start: Some((made(&fill), fill.next())),
			..chain::test::network()
		};
		let first = network.beginning().id();
		let backend = FileBackend::open(&dir.join(STATE_FILE)).unwrap();
		let (state, root) = write(backend, &fill, &first, chain::UNDO).unwrap();
		assert_eq!(Some((root, fill.next())), network.start);
		drop(state);
		let store = Store::open(&dir.join("store")).unwrap();
		let kept = kept::open(&dir, first, chain::UNDO).unwrap();
		let proofs: Arc<dyn chain::Proofs> = chain::test::Stamped::new(true);
		let loaded = chain::load(&store, kept.state(), network, Some(proofs)).unwrap();
		let chain = &loaded.chain;
		let spend = crate::dev::load_spend(&fill, 7, &key, crate::dev::LOAD_FEE);
		let state = (chain.outputs(), chain.names());
		assert_eq!(crate::pool::holds(&spend, state, 1), Ok(()));
		assert!(spend.fee() >= 7 * crate::pool::MIN_FEE_PER_UNIT);
		// Not with a signature of anything else.
		let mut forged = spend.clone();
		forged.inputs[0].signature = key.sign(8, &[9; 32]);
		assert!(crate::pool::holds(&forged, state, 1).is_err());
		drop(loaded);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn fill_load_keys() {
		// The keys of the outputs to be spent, made on so many threads
		// and no more: each as it is made alone, in their order.
		let _alone = crate::par::test::alone();
		crate::par::set_threads(2);
		let keys = super::load_keys(3);
		let hashes: Vec<_> = keys.iter().map(|key| key.public().hash()).collect();
		let alone: Vec<_> = (0..3)
			.map(|key| super::load_key(key).public().hash())
			.collect();
		assert_eq!(hashes, alone);
		assert!(super::load_keys(0).is_empty());
	}

	#[test]
	fn fill_written() {
		// A state that a fill is written to is of a chain at the
		// beginning of the network whose first header says its root:
		// whose outputs are those of the fill, read where they are kept.
		let dir = crate::testing::scratch("fill_written");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let fill = Fill {
			n: 3_000,
			spacing: 5,
			load: 0,
		};
		let network = Network {
			start: Some((made(&fill), fill.next())),
			..chain::test::network()
		};
		let first = network.beginning().id();
		let store = Store::open(&dir.join("store")).unwrap();
		let backend = FileBackend::open(&dir.join(STATE_FILE)).unwrap();
		let (state, root) = write(backend, &fill, &first, chain::UNDO).unwrap();
		assert_eq!(Some((root, fill.next())), network.start);
		assert_eq!((state.tip(), state.next()), ((0, first), fill.next()));
		drop(state);
		let kept = kept::open(&dir, first, chain::UNDO).unwrap();
		let proofs: Arc<dyn chain::Proofs> = chain::test::Stamped::new(true);
		let loaded = chain::load(&store, kept.state(), network, Some(proofs)).unwrap();
		let chain = &loaded.chain;
		assert_eq!(
			(chain.height(), chain.best(), loaded.state),
			(0, first, Some(0))
		);
		let outputs = chain.outputs();
		assert_eq!((outputs.root(), outputs.next()), (root, fill.next()));
		for position in [0, 5, 1_234, 14_995] {
			assert_eq!(
				outputs.record(position),
				fill.record(position),
				"{}",
				position
			);
		}
		assert_eq!(outputs.record(3), None);
		// Nothing of it in mind.
		assert_eq!(chain.in_mind().0, 0);
		let _ = fs::remove_dir_all(&dir);
	}

	/// The files of a state that nothing comes to: for a test that only
	/// applies blocks to the state that it has.
	struct NoFiles;

	impl<B> Files<B> for NoFiles {
		fn fresh(&self) -> Result<B, Error> {
			Err(Code::Fault.into())
		}

		fn adopt(&self) -> Result<(), Error> {
			Err(Code::Fault.into())
		}

		fn clear(&self) -> Result<(), Error> {
			Ok(())
		}
	}

	/// How long a full block takes on a state of many outputs: the state
	/// written, and the block checked and applied by the chain, and kept.
	/// So many outputs as `FILL_OUTPUTS` says, or a million; best run in
	/// release, with `--ignored fill_block_timed --nocapture`.
	///
	/// With `FILL_LATENCY` set, every read of the state's file waits so
	/// many microseconds ([`Slow`]): as a node's does whose pages are not
	/// in mind, on a disk of the cloud, which the system cannot be made
	/// to show where it holds the whole file.
	#[test]
	#[ignore]
	fn fill_block_timed() {
		let dir = crate::testing::scratch("fill_block_timed");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let var = |name: &str| std::env::var(name).ok().and_then(|n| n.parse().ok());
		let fill = Fill {
			n: var("FILL_OUTPUTS").unwrap_or(1_000_000),
			spacing: 1,
			load: 0,
		};
		let latency = Duration::from_micros(var("FILL_LATENCY").unwrap_or(0));
		let took = |what: &str, since: Instant| {
			eprintln!("{what}: {:.3} s", since.elapsed().as_secs_f64());
		};
		let since = Instant::now();
		let root = made(&fill);
		took("the root of the fill made", since);
		let network = Network {
			start: Some((root, fill.next())),
			..chain::test::network()
		};
		let first = network.beginning().id();
		let since = Instant::now();
		let backend = FileBackend::open(&dir.join(STATE_FILE)).unwrap();
		let (state, _) = write(backend, &fill, &first, chain::UNDO).unwrap();
		took("the fill written", since);
		drop(state);
		let mut store = Store::open(&dir.join("store")).unwrap();
		let file = Slow::new(FileBackend::open(&dir.join(STATE_FILE)).unwrap(), latency);
		let Ok(Opened::State(state)) = pagestate::open(file, chain::UNDO) else {
			panic!("the state that was written");
		};
		let mut kept = Kept::new(state, Box::new(NoFiles));
		kept.state().wait_ready().unwrap();
		let reads = |kept: &Kept<Slow<FileBackend>>| kept.state().file().backend().reads();
		let read = |what: &str, kept: &Kept<Slow<FileBackend>>, was: u64| {
			eprintln!("{what}: {} pages read", reads(kept) - was);
		};
		let mut chain = chain::load(&store, kept.state(), network, None)
			.unwrap()
			.chain;
		// A block of thirty thousand spends and as many outputs, made
		// as a block of a full body is: the state that it comes to made
		// once, as whoever makes it does, and then taken by the chain,
		// which checks and applies it.
		let most = 30_000u64;
		let spent: Vec<u64> = (0..most).map(|at| at * (fill.n / most)).collect();
		let output = |at: u64| Output {
			key: hash_in(Domain::Fill, &[b"made", &at.to_le_bytes()]),
			amount: AMOUNT,
			memo: [0; MEMO],
		};
		let body = Body {
			spent,
			made: (0..most).map(output).collect(),
			named: Vec::new(),
		};
		assert!(body.len() <= body::MOST);
		let (since, was) = (Instant::now(), reads(&kept));
		let (mut outputs, mut names) = (chain.outputs().clone(), chain.names().clone());
		outputs.apply_body(&mut names, 1, &body).unwrap();
		let before = chain.header(&first).copied().unwrap();
		let (spends, makes) = body.hashes();
		let mut header = Header {
			before: first,
			height: 1,
			time: before.time + 600,
			body: chain::body_of(&spends, &makes),
			state: chain::state_of(&outputs.root(), &names.root()),
			statement: [0; 32],
			aux: [0; 32],
			mix: [0; 32],
			nonce: [0; 32],
		};
		header.statement = chain::reached(&header, &outputs, &names.root()).hash();
		took("the block made", since);
		read("the block made", &kept, was);
		assert!(chain.mine(&mut header, 0, 1 << 20));
		let id = chain.take_header(&header, header.time).unwrap();
		let (since, was) = (Instant::now(), reads(&kept));
		assert_eq!(chain.take_body(&id, body), Ok(true));
		took("the block checked and applied by the chain", since);
		read("the block checked and applied by the chain", &kept, was);
		let since = Instant::now();
		let changes: Vec<Keep> = chain.changes().into_iter().map(Keep::State).collect();
		let mut txn = store.begin();
		chain::save_header(&mut txn, &header).unwrap();
		txn.commit().unwrap();
		kept.keep(changes).unwrap();
		took("the block kept in the state", since);
		assert_eq!(kept.state().root(), header.state);
		let since = Instant::now();
		let blocks = chain::Stored::of(&store);
		let state = kept.snapshot();
		chain.rebase((state.clone(), state), blocks, 1);
		took("the chain set over the state", since);
		assert_eq!(chain.outputs().root(), outputs.root());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn fill_made() {
		// The outputs of a fill are where it says, and its root is that of
		// a tree that has them: made a piece at a time, as one is that is
		// put in, an output at a time.
		let fill = Fill {
			n: 3000,
			spacing: 5,
			load: 0,
		};
		assert_eq!(fill.next(), 15_000);
		assert!(fill.record(10).is_some() && fill.record(11).is_none());
		assert!(fill.record(15_000).is_none());
		assert_eq!(fill.record(0).unwrap().amount, AMOUNT);
		let mut outputs = Outputs::new();
		let records: Vec<_> = (0..fill.next())
			.filter_map(|p| Some((p, fill.record(p)?)))
			.collect();
		assert_eq!(records.len(), 3000);
		// (As a block taken back puts what it spent back.)
		outputs.undo(&records, fill.next());
		assert_eq!(made(&fill), outputs.root());
		// Fifteen pieces of the outputs, each its part of the tree.
		let roots = roots(&fill);
		assert_eq!(roots.len(), 15);
		for (piece, root) in roots.iter().enumerate() {
			assert_eq!(outputs.node(crate::sync::PIECE, piece as u64), Some(*root));
		}
	}
}
