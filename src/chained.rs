//! The proof of a chain: one proof, of all its blocks, which goes on
//! by a block at a time.
//!
//! The first block's proof ([`crate::leaf`]) is wrapped, which makes a
//! node of it ([`crate::node`]). Each block after is a **step**: a
//! node that checks the block's proof and the chain's proof as it was,
//! and finds the first to begin where the second ends. So the proof
//! with a block in states where every chain begins
//! ([`crate::reach::Reach::beginning`]) and how far this one has come
//! with that block: which is what the block's header states.
//!
//! A block that is more than one leaf holds is several leaves, each
//! of a run of its items, and the chain's proof takes them in one
//! after another, a step for each: part way through, it states how
//! far the block has come, which is what no header states, and when
//! the last is in, how far the chain has come with the block.
//!
//! # The programs
//!
//! A wrap and a step each go by the size of the leaf that they check,
//! so there are two programs for each size that a block begins with,
//! and a step for each size of the parts that follow (a chain begins
//! with no part, so there is no wrap of one). Their names are the
//! set that every node of a chain's proof is held to. Whoever takes a
//! chain's proof has the set, finds the proof to be of a program in
//! it, and to state that set. The names are made from shapes alone,
//! with nothing proven: here, when a prover is made, which takes some
//! seconds.
//!
//! # The setup
//!
//! That is all a setup is: the names, which are three hashes for each
//! size of leaf. They are the same for every node of the chain, and
//! to make them is some twenty seconds and a gigabyte: so they are
//! built into the node ([`Setup::built_in`]), from a file of text
//! that is made by a tool when the circuits are other than they were
//! (`scripts/setup.sh`), and a prover is made from them at once
//! ([`Prover::kept`]).
//!
//! They are right only for the circuits and the code that they were
//! made from, and for the work that the chain goes by. A prover that
//! is made from names that are not its programs' proves nothing that
//! anyone takes, and takes no proof that anyone makes: it finds that
//! out with the first proof that it makes ([`Unproven::Named`]). So
//! names that were not made again after a circuit changed stop a
//! node, and do not have it go another way than the others.
//!
//! # Taking a chain by its proof
//!
//! Whoever has a header and the chain's proof with that header's block
//! in ([`Prover::verify`]) knows, of every block up to it, that it
//! held, and of every header before it, that it was worked and went on
//! from the header before. What the proof does not say is the last
//! header's own work, which is checked as it is; and that each
//! header's work met its target, which is seen from the headers.

use crate::argument::{Proof, Timed};
use crate::body::Body;
use crate::chain::{Proofs, subsidy};
use crate::commit::Params as Commitment;
use crate::hash::{Digest, Domain, hash_in};
use crate::header::Header;
use crate::leaf::{self, Circuits, SIZES, Size, Unfit};
use crate::logic::Refused;
use crate::names::Names;
use crate::node::{Child, Nodes, Said, Set};
use crate::outputs::Outputs;
use crate::payment::Transaction;
use crate::payments::public;
use crate::proven::{self, LEVEL};
use crate::reach::Reach;
use crate::work::Params;
use std::sync::OnceLock;

/// How many levels the set of a chain's programs has: room for
/// thirty-two.
const SET: usize = 5;

/// A chain's proof, with a block in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chained {
	pub proof: Proof,
	/// The name of the program that the proof is of: a wrap's, or a
	/// step's.
	pub name: Digest,
}

impl Chained {
	/// The proof as it is sent and kept: the name, and then the proof
	/// ([`proven::to_bytes`]).
	pub fn to_bytes(&self) -> Vec<u8> {
		[&self.name[..], &proven::to_bytes(&self.proof)].concat()
	}

	/// The proof that `bytes` are: none, if they are not one as it is
	/// written.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let (name, proof) = bytes.split_at_checked(32)?;
		Some(Self {
			name: name.try_into().ok()?,
			proof: proven::from_bytes(proof)?,
		})
	}
}

/// The names of a chain's programs, as they are built into the node:
/// so that they are not made each time that a node starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
	/// The work that the chain goes by, which the names are of: for
	/// a chain of other work, they are not its programs' names.
	pub work: Params,
	/// For each size of leaf: the root of its programs, the name of
	/// the wrap that checks a leaf of it, and of the step. A size of
	/// part has no programs and no wrap, and nothing for their names.
	pub names: Vec<[Digest; 3]>,
}

/// The setup that is built in, as text: the file is made by the tool
/// `tabsetup` (`scripts/setup.sh`), and is not written by hand.
const BUILT_IN: &str = include_str!("../resources/setup.txt");

/// What the file of a setup begins with: each line is passed over
/// when the file is read.
const HEADING: &str = "\
# The names of the chain's programs, as they are built into the node.
# After the work that they are of, a line for each size of leaf: the
# root of its programs, the name of the wrap that checks a leaf of
# it, and the name of the step. A size of part has no programs and no
# wrap, and nothing for their names. The last line is the hash of all
# of it.
#
# This file is made, and not written: by scripts/setup.sh, which is
# to be run whenever a circuit is other than it was, with the node
# built again after it. See 'The setup is built in', in docs/proof.md.
";

impl Setup {
	/// The numbers of the work, in the order that they are written.
	fn work_words(&self) -> [u32; 6] {
		let work = &self.work;
		[
			work.steps,
			work.reads,
			work.log_items,
			work.log_most,
			work.epoch,
			work.log_cache,
		]
	}

	/// The hash of all that the setup says: of the numbers of the
	/// work, each in four bytes, the lowest first, and the names.
	fn hash(&self) -> Digest {
		let words = self.work_words();
		let mut bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
		bytes.extend(self.names.iter().flatten().flatten());
		hash_in(Domain::Setup, &[&bytes])
	}

	/// The setup as text: lines that say what it is, which begin with
	/// `#`; the work, as its six numbers; a line for each size, of its
	/// three names as digits of base sixteen; and the hash of all of
	/// that.
	pub fn to_text(&self) -> String {
		let hex = |bytes: &Digest| -> String {
			bytes.iter().map(|byte| format!("{:02x}", byte)).collect()
		};
		let words: Vec<String> = self.work_words().iter().map(u32::to_string).collect();
		let mut text = format!("{}work {}\n", HEADING, words.join(" "));
		for names in &self.names {
			text += &format!("{}\n", names.each_ref().map(hex).join(" "));
		}
		text + &format!("check {}\n", hex(&self.hash()))
	}

	/// The setup that `text` is: none, if it is not one as it is
	/// written, whole.
	pub fn from_text(text: &str) -> Option<Self> {
		let digest = |text: &str| -> Option<Digest> {
			if text.len() != 64 || !text.is_ascii() {
				return None;
			}
			let byte = |at: usize| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).ok();
			let bytes: Option<Vec<u8>> = (0..32).map(byte).collect();
			bytes?.try_into().ok()
		};
		let said = |line: &&str| !line.is_empty() && !line.starts_with('#');
		let lines: Vec<&str> = text.lines().map(str::trim).filter(said).collect();
		let (work, lines) = lines.split_first()?;
		let (check, lines) = lines.split_last()?;
		let words: Option<Vec<u32>> = (work.strip_prefix("work ")?.split(' '))
			.map(|word| word.parse().ok())
			.collect();
		let [steps, reads, log_items, log_most, epoch, log_cache] = words?[..] else {
			return None;
		};
		let three = |line: &&str| -> Option<[Digest; 3]> {
			let names: Option<Vec<Digest>> = line.split(' ').map(digest).collect();
			names?.try_into().ok()
		};
		let names: Option<Vec<[Digest; 3]>> = lines.iter().map(three).collect();
		let setup = Self {
			work: Params {
				steps,
				reads,
				log_items,
				log_most,
				epoch,
				log_cache,
			},
			names: names?,
		};
		(digest(check.strip_prefix("check ")?)? == setup.hash()).then_some(setup)
	}

	/// The setup that is built into the node: none, if the file that
	/// it was built from is not one.
	pub fn built_in() -> Option<Self> {
		Self::from_text(BUILT_IN)
	}
}

/// Why a chain's proof is not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unproven {
	/// The block is refused, by this rule.
	Refused(Refused),
	/// There is no size of leaf for the block: an item of it is more
	/// than a leaf of any size holds.
	TooLarge,
	/// There is no proof of the chain before the block, and it is not
	/// the first: or there is one, and it is.
	NoChain,
	/// The chain's proof before the block is not one, or is not of the
	/// chain that the block goes on from.
	NotChained,
	/// The proof that was made is of a program that the prover has
	/// not the name of: so its names are not its programs', and were
	/// made for other circuits than these ([`Prover::kept`]).
	Named,
	/// Whoever asked for the proof wants it no more ([`stop_with`]).
	Stopped,
}

thread_local! {
	/// What says, on the thread that proves, that the proof is wanted no
	/// more ([`stop_with`]).
	static STOP: std::cell::RefCell<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>> =
		const { std::cell::RefCell::new(None) };
}

/// Has a proof that is made on this thread from now be given up between
/// one leaf and the next, once `stop` is set: as a miner's is, once the
/// chain has another last block, and the proof of its own is of no use.
pub fn stop_with(stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
	STOP.with(|held| *held.borrow_mut() = Some(stop));
}

/// Whether the proof made on this thread is wanted no more.
fn stopped() -> bool {
	STOP.with(|held| {
		(held.borrow().as_ref()).is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed))
	})
}

impl From<Unfit> for Unproven {
	fn from(unfit: Unfit) -> Self {
		match unfit {
			Unfit::Refused(refused) => Unproven::Refused(refused),
			Unfit::TooLarge => Unproven::TooLarge,
		}
	}
}

/// What a size of leaf is known by: the root of its programs, and the
/// names of the wrap and of the step that check a leaf of it. A size
/// of part has no programs, and no wrap.
struct Sized {
	size: Size,
	programs: Option<Digest>,
	wrap: Option<Digest>,
	step: Digest,
}

/// Who makes the proofs of a chain, and checks them.
///
/// To check one wants the names and the nodes, and nothing of a
/// block's circuits. Those are some forty megabytes, most of it the
/// work's cache and the text as tables to prove from: so a prover
/// that is made from names has none of them until it first proves,
/// or is first asked how much a block's proof holds
/// ([`Prover::circuits`]). A node that only follows never has them.
pub struct Prover {
	/// The circuits of a block, once they are wanted: and the work
	/// that they are made for.
	circuits: OnceLock<Circuits>,
	work: Params,
	pub nodes: Nodes,
	template: Commitment,
	sizes: Vec<Sized>,
	/// The sizes alone, in the same order.
	shapes: Vec<Size>,
	pub set: Set,
}

impl Prover {
	/// For a chain whose work is of the kind that `work` says, at the
	/// level that the chain is held to, with leaves of the chain's
	/// sizes and nodes of the chain's size.
	pub fn new(work: &Params) -> Self {
		let template = Commitment::proven(0, 2, LEVEL);
		Self::sized(work, template, Nodes::new(template, 19, 16, SET), &SIZES)
	}

	/// The same, with the names of its programs as they were kept,
	/// and none of them made: nothing, if they are not names for the
	/// chain's sizes. That they are the names of these programs is
	/// for whoever kept them to know.
	pub fn kept(work: &Params, names: &[[Digest; 3]]) -> Option<Self> {
		if names.len() != SIZES.len() {
			return None;
		}
		let template = Commitment::proven(0, 2, LEVEL);
		let sized = |(size, names): (&Size, &[Digest; 3])| Sized {
			size: *size,
			programs: size.rooted.then_some(names[0]),
			wrap: size.rooted.then_some(names[1]),
			step: names[2],
		};
		let sizes = SIZES.iter().zip(names).map(sized).collect();
		let nodes = Nodes::new(template, 19, 16, SET);
		Some(Self::of(work, None, template, nodes, sizes))
	}

	/// The circuits of a block: made when they are first asked for,
	/// if the prover was made without them.
	pub fn circuits(&self) -> &Circuits {
		self.circuits.get_or_init(|| Circuits::new(&self.work))
	}

	/// Whether the circuits of a block are made.
	pub fn compiled(&self) -> bool {
		self.circuits.get().is_some()
	}

	/// The names of its programs, as a setup has them ([`Setup`]).
	pub fn names(&self) -> Vec<[Digest; 3]> {
		let name = |name: Option<Digest>| name.unwrap_or([0; 32]);
		let names = |sized: &Sized| [name(sized.programs), name(sized.wrap), sized.step];
		self.sizes.iter().map(names).collect()
	}

	/// The same, with leaves proven as `template` says, of the sizes
	/// `sizes`, and with the nodes `nodes`.
	pub fn sized(work: &Params, template: Commitment, nodes: Nodes, sizes: &[Size]) -> Self {
		let circuits = Circuits::new(work);
		let nothing = [0; 16];
		let known = |size: &Size| {
			let programs = circuits.programs(&template, size);
			let stated = circuits.stated(size, &nothing);
			let kind = Circuits::kind(&template, &stated, programs);
			let wrap = size.rooted.then(|| {
				let wrap = nodes.wrap(&kind, None).expect("the tables of a wrap");
				nodes.name(&wrap)
			});
			let step = nodes.step(&kind, None).expect("the tables of a step");
			Sized {
				size: *size,
				programs,
				wrap,
				step: nodes.name(&step),
			}
		};
		let sizes: Vec<Sized> = sizes.iter().map(known).collect();
		Self::of(work, Some(circuits), template, nodes, sizes)
	}

	/// A prover whose sizes of leaf are known by `sizes`: with the
	/// circuits of a block for the work `work`, if they are made
	/// already.
	fn of(
		work: &Params,
		circuits: Option<Circuits>,
		template: Commitment,
		nodes: Nodes,
		sizes: Vec<Sized>,
	) -> Self {
		let names: Vec<Digest> = sizes
			.iter()
			.flat_map(|sized| sized.wrap.into_iter().chain([sized.step]))
			.collect();
		Self {
			set: Set::new(SET, &names),
			circuits: circuits.map_or_else(OnceLock::new, OnceLock::from),
			work: *work,
			nodes,
			template,
			shapes: sizes.iter().map(|sized| sized.size).collect(),
			sizes,
		}
	}

	/// The chain's proof with the block of `transactions` in, which is
	/// after the header `before`, when the outputs and the names
	/// before it are `state`, and `was` is the chain's proof with the
	/// block of `before` in: none, if that header is the beginning.
	/// How long each part took is put in `timed`.
	pub fn extend(
		&self,
		state: (&Outputs, &Names),
		before: &Header,
		transactions: &[Transaction],
		was: Option<&Chained>,
		timed: &mut Vec<Timed>,
	) -> Result<Chained, Unproven> {
		if was.is_some() == (before.height == 0) {
			return Err(Unproven::NoChain);
		}
		// The block's leaves: one, at the least size that it fits, or
		// one for each run of its items.
		let began = std::time::Instant::now();
		let leaves = leaf::leaves(self.circuits(), &self.shapes, state, before, transactions);
		let mut leaves = leaves.map_err(Unproven::from)?;
		timed.push(("the block's runs", began.elapsed()));
		// The chain's proof takes each in: and so comes to where the
		// leaf ends.
		let mut chained: Option<Chained> = None;
		let mut end = before.statement;
		loop {
			if stopped() {
				return Err(Unproven::Stopped);
			}
			let began = std::time::Instant::now();
			let Some((at, leaf)) = leaves.following().map_err(Unproven::from)? else {
				break;
			};
			let sized = &self.sizes[at];
			timed.push(("the block's rows", began.elapsed()));
			let began = std::time::Instant::now();
			let proof = leaf::prove(
				self.circuits(),
				&self.template,
				&sized.size,
				&leaf,
				&mut Vec::new(),
			);
			let said = leaf.said;
			drop(leaf);
			timed.push(("the block's proof", began.elapsed()));
			// And the node that takes it in: a wrap, for the first leaf
			// of the first block, or a step from the chain's proof as
			// it was.
			let began = std::time::Instant::now();
			let stated = public(&said);
			let stated = self.circuits().stated(&sized.size, &stated);
			let kind = Circuits::kind(&self.template, &stated, sized.programs);
			let (made, named) = match chained.as_ref().or(was) {
				None => {
					let shown = Some((&proof, &self.set.root()));
					(self.nodes.wrap(&kind, shown), sized.wrap)
				}
				Some(was) => {
					let child = Child {
						proof: &was.proof,
						name: was.name,
						begin: Reach::beginning().hash(),
						end,
					};
					let shown = Some((&self.set, child, &proof));
					(self.nodes.step(&kind, shown), Some(sized.step))
				}
			};
			let made = made.ok_or(Unproven::NotChained)?;
			timed.push(("the node's rows", began.elapsed()));
			let began = std::time::Instant::now();
			let (proof, name) = self.nodes.prove(&made);
			timed.push(("the node's proof", began.elapsed()));
			// The name is made with the proof, from the program itself:
			// and is the one that this prover has for it, unless its
			// names were kept by something else.
			if Some(name) != named {
				return Err(Unproven::Named);
			}
			(chained, end) = (Some(Chained { proof, name }), said[1]);
		}
		chained.ok_or(Unproven::NoChain)
	}

	/// Whether `chained` is the proof of a chain whose last header
	/// states `statement`: of a program of the set, stating the set,
	/// from where every chain begins, to how far that header says the
	/// chain has come.
	pub fn verify(&self, chained: &Chained, statement: &Digest) -> bool {
		let said = Said {
			set: self.set.root(),
			begin: Reach::beginning().hash(),
			end: *statement,
		};
		let known = self.set.way(&chained.name).is_some();
		known && self.nodes.verify(&chained.name, &said, &chained.proof)
	}

	/// Whether `proof`, as it is sent and kept, is of a program that
	/// this prover has the name of. One that is not is not taken,
	/// whatever else it is: and where no proof that comes is, the
	/// names are not those of the programs that the others run.
	pub fn knows(&self, proof: &[u8]) -> bool {
		let chained = Chained::from_bytes(proof);
		chained.is_some_and(|chained| self.set.way(&chained.name).is_some())
	}

	/// What a block of the height `height` is given: which is no
	/// matter of the proof's making, and is here for whoever makes a
	/// block to prove.
	pub fn given(height: u32) -> u64 {
		subsidy(height)
	}
}

/// A block's proof is the chain's, with the block in: made from the
/// proof that the block before has, and checked against what the
/// block's own header states. Nothing of the block itself is looked at
/// to check it: that the header states how far the chain has come
/// with the block is for whoever applies the block to see.
impl Prover {
	/// The chain's proof with the block of `body` in, as it is sent
	/// and kept, when the proof before it is `was` as it is sent and
	/// kept: or why there is none ([`Prover::extend`]).
	pub fn proven(
		&self,
		outputs: &Outputs,
		names: &Names,
		before: &Header,
		body: &[Transaction],
		was: Option<&[u8]>,
	) -> Result<Vec<u8>, Unproven> {
		let was = match was {
			Some(bytes) => Some(Chained::from_bytes(bytes).ok_or(Unproven::NotChained)?),
			None => None,
		};
		let state = (outputs, names);
		let chained = self.extend(state, before, body, was.as_ref(), &mut Vec::new());
		chained.map(|chained| chained.to_bytes())
	}
}

impl Proofs for Prover {
	fn make(
		&self,
		outputs: &Outputs,
		names: &Names,
		before: &Header,
		body: &[Transaction],
		was: Option<&[u8]>,
	) -> Option<Vec<u8>> {
		self.proven(outputs, names, before, body, was).ok()
	}

	fn check(&self, _: &Outputs, _: &Header, header: &Header, _: &Body, proof: &[u8]) -> bool {
		Chained::from_bytes(proof).is_some_and(|chained| self.verify(&chained, &header.statement))
	}

	// A chain's proof is checked against what a header states, and
	// against nothing else.
	fn apart(&self) -> bool {
		true
	}

	fn verify(&self, header: &Header, proof: &[u8]) -> Option<bool> {
		let chained = Chained::from_bytes(proof);
		Some(chained.is_some_and(|chained| Prover::verify(self, &chained, &header.statement)))
	}

	fn room(
		&self,
		outputs: &Outputs,
		names: &Names,
		before: &Header,
		pooled: &[Transaction],
		last: Option<&Transaction>,
		most: usize,
	) -> Option<usize> {
		let chain = (outputs, names, before);
		leaf::room(self.circuits(), &self.shapes, chain, pooled, last, most).ok()
	}

	fn plan(
		&self,
		outputs: &Outputs,
		names: &Names,
		before: &Header,
		body: &[Transaction],
	) -> Option<Vec<usize>> {
		let chain = (outputs, names, before);
		leaf::planned(self.circuits(), &self.shapes, chain, body).ok()
	}
}

#[cfg(test)]
mod test {
	use crate::body::Body;
	use crate::chain::{Chain, Network, Proofs, subsidy};
	use crate::chained::{Chained, Prover, Setup, Unproven};
	use crate::header::Header;
	use crate::leaf::SIZES;
	use crate::logic::Refused;
	use crate::name::{Name, Op, Record};
	use crate::names::Names;
	use crate::node::Set;
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::policy::{self, Condition, Policy, Shown, Spend};
	use crate::reach::Reach;
	use crate::signature::Secret;
	use crate::target::{Schedule, Target};
	use crate::work::Params;
	use std::sync::OnceLock;
	use std::time::Instant;

	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 2))
	}

	fn paid(amount: u64, memo: u8) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [memo; 20],
		}
	}

	fn reward(height: u32) -> Transaction {
		Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(subsidy(height), height as u8)],
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// A transaction that spends the outputs at the positions
	/// `spent`, each of what a block is given, and makes one of all
	/// of it.
	fn spending(spent: &[u64]) -> Transaction {
		let (public, amount) = (key().public(), subsidy(1));
		let named: Vec<_> = spent
			.iter()
			.map(|position| (commitment(&public.hash(), amount), *position))
			.collect();
		let outputs = vec![paid(amount * spent.len() as u64, 99)];
		let id = Transaction::id_of(&named, &outputs);
		let signature = key().sign(0, &id);
		let input = |position: &u64| Input {
			key: public,
			amount,
			position: *position,
			signature: signature.clone(),
		};
		Transaction {
			inputs: spent.iter().map(input).collect(),
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// Work of a kind that is small, for what makes no proof.
	fn work() -> Params {
		Params {
			steps: 2,
			reads: 2,
			log_items: 6,
			log_most: 8,
			epoch: 10,
			log_cache: 6,
		}
	}

	#[test]
	fn chained_fuzz() {
		// A chain's proof as it comes with a block, the name of its
		// program before it, and a great many things that are nearly
		// one: nothing that is read brings the node to a stop, and what
		// is read is written as the bytes that it was read from.
		let chained = |name: u8, nonces: Vec<u64>| Chained {
			name: [name; 32],
			proof: crate::argument::Proof {
				root: [name; 32],
				nonces,
				..Default::default()
			},
		};
		let samples = [
			chained(1, vec![1, 2]).to_bytes(),
			chained(2, vec![]).to_bytes(),
		];
		let read = crate::testing::fuzz_decoder("Chained::from_bytes", &samples, 20_000, |bytes| {
			Some(Some(Chained::from_bytes(bytes)?.to_bytes()))
		});
		assert!(read > 0);
	}

	#[test]
	fn chained_setup() {
		// The names of the programs are written and read as they
		// were: and what is not a setup as it is written, whole, is
		// none.
		let names = vec![
			[[1; 32], [2; 32], [3; 32]],
			[[4; 32], [5; 32], [6; 32]],
			[[0; 32], [0; 32], [8; 32]],
			[[0; 32], [0; 32], [9; 32]],
			[[0; 32], [0; 32], [10; 32]],
		];
		let setup = Setup {
			work: work(),
			names: names.clone(),
		};
		let text = setup.to_text();
		assert_eq!(Setup::from_text(&text), Some(setup.clone()));
		let said: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
		assert_eq!((said.len(), said[0]), (7, "work 2 2 6 8 10 6"));
		let first = format!(
			"{} {} {}",
			"01".repeat(32),
			"02".repeat(32),
			"03".repeat(32)
		);
		assert_eq!(said[1], first);
		assert!(said[6].starts_with("check ") && said[6].len() == 6 + 64);
		assert!(text.starts_with("# The names of the chain's programs"));
		// With the ends of lines that another system gives them.
		assert_eq!(
			Setup::from_text(&text.replace('\n', "\r\n")),
			Some(setup.clone())
		);
		// Any of it other than it was: the work, a name, the hash.
		for (was, is) in [("work 2", "work 3"), ("0101", "0102"), ("0a0a", "0a0b")] {
			assert_eq!(
				Setup::from_text(&text.replacen(was, is, 1)),
				None,
				"{}",
				was
			);
		}
		let check = said[6];
		let other = check.replacen(
			&check[6..8],
			if &check[6..8] == "00" { "01" } else { "00" },
			1,
		);
		assert_eq!(Setup::from_text(&text.replace(check, &other)), None);
		// A line less, a name less, and nothing.
		let less = text.replace(&format!("{}\n", first), "");
		assert_eq!(Setup::from_text(&less), None);
		assert_eq!(Setup::from_text(&text.replace(&"03".repeat(32), "")), None);
		assert_eq!(Setup::from_text(&text.replace("work ", "")), None);
		assert_eq!(Setup::from_text(""), None);
		assert_eq!(Setup::from_text("# nothing\n"), None);
		let none = Setup {
			work: work(),
			names: Vec::new(),
		};
		assert_eq!(Setup::from_text(&none.to_text()), Some(none));
		// What is built in is one: of the work that the chain goes
		// by, with names for each of the chain's sizes, as they are
		// written. (That they are the names of this build's programs
		// is seen by making them, which is long: `chained_built_in`.)
		let built = Setup::built_in().expect("a setup that is built in");
		assert_eq!((built.work, built.names.len()), (Params::MAIN, SIZES.len()));
		assert_eq!(built.to_text(), super::BUILT_IN);
		for (size, names) in SIZES.iter().zip(&built.names) {
			let none = [names[0], names[1]].map(|name| name == [0; 32]);
			assert_eq!(none, [!size.rooted; 2]);
			assert_ne!(names[2], [0; 32]);
		}
		assert!(Prover::kept(&Params::MAIN, &built.names).is_some());
		// A prover from names that were kept has those names, with
		// none of them made: and its set is of the wraps and steps. A
		// size of part has a step, and no wrap.
		let prover = Prover::kept(&work(), &names).unwrap();
		assert_eq!(prover.names(), names);
		// It has nothing of a block's circuits, which checking a
		// proof does not want: they are made when they are asked for.
		assert!(!prover.compiled());
		assert!(!prover.knows(b"no proof") && !prover.compiled());
		assert_eq!(prover.circuits().work, work());
		assert!(prover.compiled());
		let named = [
			[2; 32], [3; 32], [5; 32], [6; 32], [8; 32], [9; 32], [10; 32],
		];
		assert_eq!(prover.set.root(), Set::new(5, &named).root());
		assert!(prover.set.way(&[5; 32]).is_some() && prover.set.way(&[4; 32]).is_none());
		assert!(prover.set.way(&[9; 32]).is_some() && prover.set.way(&[0; 32]).is_none());
		// Names that are not for the chain's sizes are for no prover.
		assert!(Prover::kept(&work(), &names[..1]).is_none());
		assert!(Prover::kept(&work(), &names[..2]).is_none());
		let more = [&names[..], &names[..1]].concat();
		assert!(Prover::kept(&work(), &more).is_none());
	}

	#[test]
	#[ignore = "slow: a chain's proof over four blocks, at the level of the chain"]
	fn chained_blocks() {
		// A chain of four blocks, the third of which spends, and the
		// fourth of which is more than one leaf holds: its proof with
		// each block in, made from the proof before, and checked
		// against what the block's header states.
		let network = Network {
			start: None,
			began: 1_000_000,
			named: [0xaa; 32],
			nonce: [0; 32],
			schedule: Schedule::main(Target::of_zeros(2), Target::MOST),
			work: Params::MAIN,
		};
		let began = Instant::now();
		let prover = Prover::new(&network.work);
		println!("the programs' names made in {:.2?}", began.elapsed());
		let mut chain = Chain::new(network);
		let mut proofs: Vec<(Chained, Header)> = Vec::new();
		// The fourth takes what it is given in forty outputs, of one
		// transaction: thirty-two of which are a leaf's, with the
		// transaction's head, and the rest a part's.
		let mut many = reward(4);
		let each = many.outputs[0].amount / 40;
		many.outputs = (0..40).map(|memo| paid(each, memo)).collect();
		many.outputs[0].amount += subsidy(4) - 40 * each;
		let blocks = [
			vec![reward(1)],
			vec![reward(2)],
			vec![spending(&[0, 1]), reward(3)],
			vec![many],
		];
		for (at, transactions) in blocks.iter().enumerate() {
			let height = at as u32 + 1;
			let before = *chain.header(&chain.best()).unwrap();
			let was = proofs.last().map(|(chained, _)| chained);
			// The proof is made before the block's nonce is found: of
			// the block, and of the header before.
			let began = Instant::now();
			let mut timed = Vec::new();
			let chained = prover
				.extend(
					(chain.outputs(), &Names::new()),
					&before,
					transactions,
					was,
					&mut timed,
				)
				.unwrap();
			println!(
				"block {height}: the chain's proof made in {:.2?}, an opening of {} bytes",
				began.elapsed(),
				chained.proof.opening.size()
			);
			for (part, took) in &timed {
				println!("  {part}: {took:.2?}");
			}
			let time = network.began + 600 * u64::from(height);
			let mut block = chain.build(transactions.clone(), time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain.take_header(&block.header, time).unwrap();
			assert_eq!(chain.take_body(&id, block.body), Ok(true));
			// It is the proof of the chain with that block in, by what
			// the block's header states: and of no other.
			let began = Instant::now();
			assert!(prover.verify(&chained, &block.header.statement));
			println!("  checked in {:.2?}", began.elapsed());
			assert!(!prover.verify(&chained, &before.statement));
			assert!(!prover.verify(&chained, &Reach::beginning().hash()));
			let other = Chained {
				name: [7; 32],
				..chained.clone()
			};
			assert!(!prover.verify(&other, &block.header.statement));
			// As bytes, and back: and as a block's proof is made and
			// checked by whoever keeps a chain.
			let bytes = chained.to_bytes();
			assert_eq!(Chained::from_bytes(&bytes).as_ref(), Some(&chained));
			assert_eq!(Chained::from_bytes(&bytes[..40]), None);
			assert!(bytes.len() <= crate::body::PROOF_MOST);
			let outputs = crate::outputs::Outputs::new();
			assert!(prover.check(&outputs, &before, &block.header, &Body::default(), &bytes));
			assert!(!prover.check(&outputs, &before, &before, &Body::default(), &bytes));
			assert!(!prover.check(
				&outputs,
				&before,
				&block.header,
				&Body::default(),
				b"no proof"
			));
			println!("  {} bytes in all", bytes.len());
			proofs.push((chained, block.header));
		}
		// Each is of a program of the set: the first a wrap, and the
		// others steps, the third of a larger leaf, and the fourth of
		// a part, which was the last that its proof took in.
		let names: Vec<_> = proofs.iter().map(|(chained, _)| chained.name).collect();
		assert!(names[0] != names[1] && names[1] != names[2] && names[0] != names[2]);
		let known = prover.names();
		assert_eq!((names[0], names[1]), (known[0][1], known[0][2]));
		assert_eq!((names[2], names[3]), (known[1][2], known[2][2]));
		assert_eq!(
			(known[2][0], known[2][1], known[3][1]),
			([0; 32], [0; 32], [0; 32])
		);
		// What cannot be proven: a first block with a proof before it,
		// a later one with none, a block that is refused, and a chain's
		// proof that is not of the chain before the block.
		let last = *chain.header(&chain.best()).unwrap();
		let first = *chain.header(&chain.at(0).unwrap()).unwrap();
		let mut timed = Vec::new();
		// A prover from the names as they are kept, with none of them
		// made, is the same prover: it takes the same proofs.
		let began = Instant::now();
		let kept = Prover::kept(&network.work, &prover.names()).unwrap();
		println!(
			"a prover from names that were kept made in {:.2?}",
			began.elapsed()
		);
		assert_eq!(kept.set.root(), prover.set.root());
		for (chained, header) in &proofs {
			assert!(kept.verify(chained, &header.statement));
		}
		// And has made nothing of a block's circuits to do it.
		assert!(!kept.compiled() && prover.compiled());
		// One whose names are not its programs' finds that out with
		// the first proof that it makes.
		let mut wrong = prover.names();
		wrong[0].swap(1, 2);
		let wrong = Prover::kept(&network.work, &wrong).unwrap();
		let outputs = crate::outputs::Outputs::new();
		let named = wrong.extend(
			(&outputs, &Names::new()),
			&first,
			&[reward(1)],
			None,
			&mut timed,
		);
		assert_eq!(named.err(), Some(Unproven::Named));
		assert!(!wrong.verify(&proofs[0].0, &proofs[0].1.statement));
		// And one that has other names altogether, as a build of
		// other circuits has, knows that a proof is of a program
		// that it has no name for.
		let mut other = prover.names();
		other.iter_mut().flatten().for_each(|name| name[0] ^= 1);
		let other = Prover::kept(&network.work, &other).unwrap();
		let sent = proofs[0].0.to_bytes();
		assert!(kept.knows(&sent) && !other.knows(&sent));
		assert!(!other.verify(&proofs[0].0, &proofs[0].1.statement));
		assert!(!kept.knows(b"no proof"));
		let none = prover.extend(
			(chain.outputs(), &Names::new()),
			&last,
			&[reward(5)],
			None,
			&mut timed,
		);
		assert_eq!(none.err(), Some(Unproven::NoChain));
		let early = prover.extend(
			(&crate::outputs::Outputs::new(), &Names::new()),
			&first,
			&[reward(1)],
			Some(&proofs[0].0),
			&mut timed,
		);
		assert_eq!(early.err(), Some(Unproven::NoChain));
		let mut more = reward(5);
		more.outputs[0].amount += 1;
		let refused = prover.extend(
			(chain.outputs(), &Names::new()),
			&last,
			&[more],
			Some(&proofs[3].0),
			&mut timed,
		);
		assert_eq!(refused.err(), Some(Unproven::Refused(Refused::Amounts)));
		// With the proof of the chain two blocks back, in the place of
		// the one before: what is made, if anything is, is not taken.
		let stale = prover.extend(
			(chain.outputs(), &Names::new()),
			&last,
			&[reward(5)],
			Some(&proofs[2].0),
			&mut timed,
		);
		let block = chain
			.build(vec![reward(5)], network.began + 3000, [0; 32])
			.unwrap();
		assert!(stale.is_err() || !prover.verify(&stale.unwrap(), &block.header.statement));
		assert_eq!(Prover::given(1), subsidy(1));
	}

	#[test]
	#[ignore = "slow: a chain's proof over two blocks, at the level of the chain, and many things nearly it"]
	fn chained_proof_fuzz() {
		// The proof of a chain of one block, and of two, as each comes
		// with its block: made as a node makes them, at the level of the
		// chain, and taken by what each block's header states. And then
		// a great many things that are nearly one of them: a bit
		// turned, bytes made others, cut short, made longer, the end of
		// the other put after. Nothing that is read as a chain's proof
		// and is not the very proof that was made is taken, for what
		// either header states: and neither proof is taken for anything
		// but what its own header states.
		let network = Network {
			start: None,
			began: 1_000_000,
			named: [0xaa; 32],
			nonce: [0; 32],
			schedule: Schedule::main(Target::of_zeros(2), Target::MOST),
			work: Params::MAIN,
		};
		let prover = Prover::new(&network.work);
		let mut chain = Chain::new(network);
		let mut proofs: Vec<(Chained, Header)> = Vec::new();
		for height in 1..=2u32 {
			let transactions = vec![reward(height)];
			let before = *chain.header(&chain.best()).unwrap();
			let was = proofs.last().map(|(chained, _)| chained);
			let state = (chain.outputs(), &Names::new());
			let chained = prover
				.extend(state, &before, &transactions, was, &mut Vec::new())
				.unwrap();
			let time = network.began + 600 * u64::from(height);
			let mut block = chain.build(transactions, time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain.take_header(&block.header, time).unwrap();
			assert_eq!(chain.take_body(&id, block.body), Ok(true));
			assert!(prover.verify(&chained, &block.header.statement));
			proofs.push((chained, block.header));
		}
		let samples: Vec<Vec<u8>> = proofs
			.iter()
			.map(|(chained, _)| chained.to_bytes())
			.collect();
		let began = Instant::now();
		let read = std::cell::Cell::new(0u64);
		crate::testing::fuzz_decoder("Prover::verify", &samples, 2_000, |bytes| {
			let chained = Chained::from_bytes(bytes)?;
			read.set(read.get() + 1);
			let mut any = None;
			for ((_, header), sample) in proofs.iter().zip(&samples) {
				if prover.verify(&chained, &header.statement) {
					assert_eq!(bytes, &sample[..], "a proof that was not made is taken");
					any = Some(None);
				}
			}
			any
		});
		println!(
			"{} read as proofs, and checked, in {:.2?}",
			read.get(),
			began.elapsed()
		);
		// And each for what its header states alone: not the other's,
		// and not what is a bit from its own.
		let (first, second) = (&proofs[0], &proofs[1]);
		assert!(!prover.verify(&first.0, &second.1.statement));
		assert!(!prover.verify(&second.0, &first.1.statement));
		let (tries, seed) = crate::testing::fuzz_params(64, 0xc4a1);
		let mut chance = crate::testing::Tries(seed | 1);
		for n in 0..tries {
			let (chained, header) = &proofs[chance.under(2)];
			let mut statement = header.statement;
			statement[chance.under(32)] ^= 1 << chance.under(8);
			assert!(
				!prover.verify(chained, &statement),
				"seed {} try {}",
				seed,
				n
			);
			let mut other = chained.clone();
			other.name[chance.under(32)] ^= 1 << chance.under(8);
			assert!(
				!prover.verify(&other, &header.statement),
				"seed {} try {}",
				seed,
				n
			);
		}
	}

	#[test]
	#[ignore = "slow: a chain's proof over three blocks with operations on names, at the level of the chain"]
	fn chained_named() {
		// A chain of three blocks, in which a name is committed to,
		// revealed, and handed to another owner: its proof with each
		// block in, which is of two leaves, the second a part with
		// the operation.
		let work = Params::MAIN;
		let prover = Prover::new(&work);
		let network = Network {
			start: None,
			began: 1_000_000,
			named: [0xaa; 32],
			nonce: [0; 32],
			schedule: Schedule::main(Target::of_zeros(2), Target::MOST),
			work,
		};
		let chain = Chain::new(network);
		let mut before = *chain.header(&chain.best()).unwrap();
		let owner = key().public();
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: owner.hash(),
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let later = Record {
			owner: [9; 32],
			..alice
		}
		.with_serial(1);
		let (salt, memo) = ([8; 32], [6; 20]);
		let blocks = [
			vec![Op::Commit {
				commit: alice.commit(&salt),
				memo,
			}],
			// (As many blocks between them as a name may be revealed
			// after its commitment.)
			Vec::new(),
			Vec::new(),
			Vec::new(),
			Vec::new(),
			Vec::new(),
			vec![Op::Reveal {
				record: alice,
				salt,
				position: 1,
			}],
			vec![Op::Update {
				record: later,
				was: alice.hash(),
				key: owner,
				signature: key().sign(0, &later.to_sign(&alice.hash())),
			}],
		];
		let (mut outputs, mut names) = (crate::outputs::Outputs::new(), Names::new());
		let mut was: Option<Chained> = None;
		let known = prover.names();
		for (at, operations) in blocks.into_iter().enumerate() {
			let height = at as u32 + 1;
			let mut transaction = reward(height);
			transaction.operations = operations;
			let block = [transaction];
			let began = Instant::now();
			let mut timed = Vec::new();
			let state = (&outputs, &names);
			let chained = prover
				.extend(state, &before, &block, was.as_ref(), &mut timed)
				.unwrap();
			println!(
				"block {height}: the chain's proof made in {:.2?}, an opening of {} bytes",
				began.elapsed(),
				chained.proof.opening.size()
			);
			for (part, took) in &timed {
				println!("  {part}: {took:.2?}");
			}
			// How far the chain has come with it: which a header
			// states, and the proof is of.
			let came = crate::chain::reached(&before, &outputs, &names.root());
			outputs
				.apply_with(&mut names, height, subsidy(height), [0; 32], &block)
				.unwrap();
			let reach = came.after(before.id(), outputs.next(), outputs.root(), names.root());
			assert!(prover.verify(&chained, &reach.hash()));
			assert!(!prover.verify(&chained, &came.hash()));
			let other = Reach {
				names: Names::new().root(),
				..reach
			};
			assert!(at < 6 || !prover.verify(&chained, &other.hash()));
			// The last leaf that it took in was a part: the small one,
			// or for the update, which is signed, the one with room
			// for a signature.
			// (Of the blocks with something done to a name in them: the
			// blocks between are of nothing but what they are given.)
			let part = if at == 7 { known[4][2] } else { known[2][2] };
			assert!((1..6).contains(&at) || chained.name == part);
			// The header of that block: which states that, and was
			// worked.
			let mut header = Header {
				before: before.id(),
				height,
				time: network.began + 600 * u64::from(height),
				body: [2; 32],
				state: [3; 32],
				statement: reach.hash(),
				aux: [0; 32],
				mix: [0; 32],
				nonce: [height as u8; 32],
			};
			header.mix = crate::work::work(&work, height, &header.work(), &header.nonce).mix;
			(before, was) = (header, Some(chained));
		}
		assert_eq!(names.record(&alice.name), Some(later));
		assert_eq!((names.minded().0.len(), outputs.record(1)), (1, None));
	}

	#[test]
	#[ignore = "slow: a chain's proof over three blocks with inputs under policies, at the level of the chain"]
	fn chained_policies() {
		// A chain of three blocks: outputs made under three policies;
		// two of them spent, by two keys of three, and by what opens
		// a lock into the outputs that a covenant names; and a
		// channel's output spent by its next state. Its proof with
		// each block in: of the last two, two leaves, the second a
		// part with the inputs under policies.
		let work = Params::MAIN;
		let prover = Prover::new(&work);
		let network = Network {
			start: None,
			began: 1_000_000,
			named: [0xaa; 32],
			nonce: [0; 32],
			schedule: Schedule::main(Target::of_zeros(2), Target::MOST),
			work,
		};
		let chain = Chain::new(network);
		let mut before = *chain.header(&chain.best()).unwrap();
		let other = Secret::new(&[7; 32], 2);
		let keys = vec![key().public().hash(), [5; 32], other.public().hash()];
		let (opens, channel) = ([9; 32], [8; 32]);
		let multi = Policy(vec![
			vec![Condition::After(1000)],
			vec![Condition::Signed { by: 2, keys }, Condition::Older(1)],
		]);
		// (The swap is not held to the outputs: an input that is, by a
		// covenant or as a channel's, is to be the only one under a
		// policy of its transaction, and the swap is spent beside
		// another. The channel's update, which is held to them, is.)
		let to = paid(700, 8);
		let swap = Policy(vec![vec![
			Condition::Lock(policy::lock(&opens)),
			Condition::After(1),
		]]);
		let pair = vec![key().public().hash(), other.public().hash()];
		let state = |above: u32| {
			Policy(vec![vec![
				Condition::Rebind {
					by: 2,
					keys: pair.clone(),
					channel,
				},
				Condition::State(above),
			]])
		};
		let under = |policy: &Policy, amount: u64| Output {
			key: policy.root(),
			amount,
			memo: [1; 20],
		};
		// A transaction that spends by `spends` and makes `made`, of
		// which the first `covered` are covered: with what `shown`
		// gives each input, for the id and the hash of what is
		// covered.
		type Showing<'a> = &'a dyn Fn(usize, &[u8; 32], &[u8; 32]) -> Vec<Shown>;
		let spending = |spends: Vec<Spend>, made: Vec<Output>, covered: u32, shown: Showing| {
			let mut transaction = Transaction {
				outputs: made,
				policies: spends,
				covered,
				..Transaction::default()
			};
			let (id, cover) = (transaction.id(), transaction.cover());
			for (at, spend) in transaction.policies.iter_mut().enumerate() {
				spend.shown = shown(at, &id, &cover);
			}
			assert!(transaction.signed());
			transaction
		};
		let rest = subsidy(1) - 3000;
		let first = Transaction {
			outputs: vec![
				under(&multi, 1000),
				under(&swap, 2000),
				under(&state(0), rest),
			],
			..Transaction::default()
		};
		let shown = |at: usize, id: &[u8; 32], _: &[u8; 32]| match at {
			0 => {
				let signers = vec![
					Some((key().public(), key().sign(0, id))),
					None,
					Some((other.public(), other.sign(0, id))),
				];
				vec![Shown::Signers(signers), Shown::Nothing]
			}
			_ => vec![Shown::Opened(opens), Shown::Nothing],
		};
		let spends = vec![
			Spend::of(&multi, 1, 1000, 0).unwrap(),
			Spend::of(&swap, 0, 2000, 1).unwrap(),
		];
		let second = spending(spends, vec![to, paid(2300, 9)], 1, &shown);
		let rebound = |_: usize, _: &[u8; 32], cover: &[u8; 32]| {
			let message = policy::rebind(&channel, cover, 1);
			let signers = vec![
				Some((key().public(), key().sign(1, &message))),
				Some((other.public(), other.sign(1, &message))),
			];
			vec![Shown::Signers(signers), Shown::Nothing]
		};
		let update = Spend {
			state: 1,
			..Spend::of(&state(0), 0, rest, 2).unwrap()
		};
		let third = spending(vec![update], vec![under(&state(1), rest)], 1, &rebound);
		let blocks = [vec![first], vec![second, reward(2)], vec![third, reward(3)]];
		let (mut outputs, names) = (crate::outputs::Outputs::new(), Names::new());
		let mut was: Option<Chained> = None;
		let known = prover.names();
		for (at, block) in blocks.iter().enumerate() {
			let height = at as u32 + 1;
			let began = Instant::now();
			let mut timed = Vec::new();
			let state = (&outputs, &names);
			let chained = prover
				.extend(state, &before, block, was.as_ref(), &mut timed)
				.unwrap();
			println!(
				"block {height}: the chain's proof made in {:.2?}, an opening of {} bytes",
				began.elapsed(),
				chained.proof.opening.size()
			);
			for (part, took) in &timed {
				println!("  {part}: {took:.2?}");
			}
			let came = crate::chain::reached(&before, &outputs, &names.root());
			outputs
				.apply(height, subsidy(height), [0; 32], block)
				.unwrap();
			let reach = came.after(before.id(), outputs.next(), outputs.root(), names.root());
			assert!(prover.verify(&chained, &reach.hash()));
			assert!(!prover.verify(&chained, &came.hash()));
			// The last leaf that it took in: of the first block, the
			// one that is rooted, which is wrapped; and of the
			// others, the part that has room for signatures.
			let last = if at == 0 { known[0][1] } else { known[4][2] };
			assert_eq!(chained.name, last);
			let mut header = Header {
				before: before.id(),
				height,
				time: network.began + 600 * u64::from(height),
				body: [2; 32],
				state: [3; 32],
				statement: reach.hash(),
				aux: [0; 32],
				mix: [0; 32],
				nonce: [height as u8; 32],
			};
			header.mix = crate::work::work(&work, height, &header.work(), &header.nonce).mix;
			(before, was) = (header, Some(chained));
		}
		// What was under the three policies is spent: and the
		// channel's next state is there.
		assert!((0..3).all(|position| outputs.record(position).is_none()));
		let next = outputs
			.records()
			.into_iter()
			.find(|(_, record)| record.amount == rest);
		let paid_to = crate::payment::commitment(&state(1).root(), rest);
		assert_eq!(next.map(|(_, record)| record.commitment), Some(paid_to));
	}

	#[test]
	#[ignore = "slow: makes the names of the chain's programs"]
	fn chained_built_in() {
		// The names that are built in are those of this build's
		// programs: made again here, as the tool makes them. If a
		// circuit is other than it was they are not, and are to be
		// made again: scripts/setup.sh.
		let built = Setup::built_in().expect("a setup that is built in");
		let made = Setup {
			work: Params::MAIN,
			names: Prover::new(&Params::MAIN).names(),
		};
		assert!(
			built == made,
			"the names that are built in are not this build's: run scripts/setup.sh, which makes \
			resources/setup.txt as:\n{}",
			made.to_text()
		);
	}
}
