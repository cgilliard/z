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

use crate::backend::Backend;
use crate::error::Error;
use crate::hash::{Digest, Domain, hash_in};
use crate::names::Names;
use crate::outputs::Record;
use crate::pagereceive::{Receiving, Target};
use crate::pagestate::State;
use crate::par;
use crate::payment::{self, MEMO};
use crate::sync::{self, PIECE};

/// What each output made so is of: so that a block may spend some and
/// make as many, and what it gives and takes come out even.
pub const AMOUNT: u64 = 1_000_000;

/// A state of `n` outputs, one each `spacing` positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fill {
	pub n: u64,
	pub spacing: u64,
}

impl Fill {
	/// The next position, after the last output: what the network's first
	/// header says it is.
	pub fn next(&self) -> u64 {
		self.n.saturating_mul(self.spacing.max(1))
	}

	/// The output at `position`, if there is one there: made of its number
	/// alone.
	pub fn record(&self, position: u64) -> Option<Record> {
		let spacing = self.spacing.max(1);
		if position >= self.next() || !position.is_multiple_of(spacing) {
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

	/// The outputs of the piece `piece`, in the order of their positions.
	fn piece(&self, piece: u64) -> Vec<(u64, Record)> {
		let size = 1u64 << PIECE;
		let (from, until) = (piece * size, ((piece + 1) * size).min(self.next()));
		let spacing = self.spacing.max(1);
		let first = from.div_ceil(spacing) * spacing;
		(first..until)
			.step_by(spacing as usize)
			.filter_map(|position| Some((position, self.record(position)?)))
			.collect()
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
