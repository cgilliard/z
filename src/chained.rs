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
//! # The programs
//!
//! A wrap and a step each go by the size of the leaf that they check,
//! so there are two programs for each size, and their names are the
//! set that every node of a chain's proof is held to. Whoever takes a
//! chain's proof has the set, finds the proof to be of a program in
//! it, and to state that set. The names are made from shapes alone,
//! with nothing proven: here, when a prover is made, which takes some
//! seconds.
//!
//! # The setup
//!
//! That is all a setup is: the names, which are three hashes for each
//! size of leaf. They can be kept ([`Setup`]) and a prover made from
//! them at once ([`Prover::kept`]). They are right only for the
//! circuits and the code that they were made from, so whoever keeps
//! them says what that was, and uses none that were kept under
//! anything else. A prover that is made from names that are not its
//! programs' proves nothing that anyone takes, and takes no proof that
//! anyone makes: it finds that out with the first proof that it makes
//! ([`Unproven::Named`]).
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
use crate::chain::{Proofs, subsidy};
use crate::commit::Params as Commitment;
use crate::hash::{Digest, Domain, hash_in};
use crate::header::Header;
use crate::leaf::{self, Circuits, SIZES, Size};
use crate::logic::Refused;
use crate::node::{Child, Nodes, Said, Set};
use crate::outputs::Outputs;
use crate::payment::Transaction;
use crate::payments::public;
use crate::proven::{self, LEVEL};
use crate::reach::Reach;
use crate::work::Params;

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

/// The names of a chain's programs, as they are kept: so that they
/// are not made again each time that a node starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
	/// What the names were made from, as whoever keeps them says it:
	/// names that are kept under anything else are not these.
	pub of: Digest,
	/// For each size of leaf: the root of its programs, the name of
	/// the wrap that checks a leaf of it, and of the step.
	pub names: Vec<[Digest; 3]>,
}

impl Setup {
	/// The setup as it is kept: what it is of, how many sizes there
	/// are (in four bytes, the lowest first), the three names of each,
	/// and the hash of all that.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = self.of.to_vec();
		bytes.extend((self.names.len() as u32).to_le_bytes());
		bytes.extend(self.names.iter().flatten().flatten());
		let hash = hash_in(Domain::Setup, &[&bytes]);
		bytes.extend(hash);
		bytes
	}

	/// The setup that `bytes` are: none, if they are not one as it is
	/// written, whole.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let (kept, hash) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
		if hash_in(Domain::Setup, &[kept])[..] != *hash {
			return None;
		}
		let (of, rest) = kept.split_at_checked(32)?;
		let (count, names) = rest.split_at_checked(4)?;
		let count = u32::from_le_bytes(count.try_into().ok()?) as usize;
		if names.len() != count.checked_mul(96)? {
			return None;
		}
		let name = |bytes: &[u8]| -> Digest { bytes.try_into().expect("thirty-two bytes") };
		let three = |names: &[u8]| [name(&names[..32]), name(&names[32..64]), name(&names[64..])];
		Some(Self {
			of: of.try_into().ok()?,
			names: names.chunks_exact(96).map(three).collect(),
		})
	}
}

/// Why a chain's proof is not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unproven {
	/// The block is refused, by this rule.
	Refused(Refused),
	/// The block is more than a leaf of any size holds.
	TooLarge,
	/// There is no proof of the chain before the block, and it is not
	/// the first: or there is one, and it is.
	NoChain,
	/// The chain's proof before the block is not one, or is not of the
	/// chain that the block goes on from.
	NotChained,
	/// The proof that was made is of a program that the prover has
	/// not the name of: so its names are not its programs', and were
	/// kept by something else ([`Prover::kept`]).
	Named,
}

/// What a size of leaf is known by: the root of its programs, and the
/// names of the wrap and of the step that check a leaf of it.
struct Sized {
	size: Size,
	programs: Digest,
	wrap: Digest,
	step: Digest,
}

/// Who makes the proofs of a chain, and checks them.
pub struct Prover {
	pub circuits: Circuits,
	pub nodes: Nodes,
	template: Commitment,
	sizes: Vec<Sized>,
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
			programs: names[0],
			wrap: names[1],
			step: names[2],
		};
		let sizes = SIZES.iter().zip(names).map(sized).collect();
		let nodes = Nodes::new(template, 19, 16, SET);
		Some(Self::of(Circuits::new(work), template, nodes, sizes))
	}

	/// The names of its programs, to be kept ([`Setup`]).
	pub fn names(&self) -> Vec<[Digest; 3]> {
		let names = |sized: &Sized| [sized.programs, sized.wrap, sized.step];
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
			let wrap = nodes.wrap(&kind, None).expect("the tables of a wrap");
			let step = nodes.step(&kind, None).expect("the tables of a step");
			Sized {
				size: *size,
				programs,
				wrap: nodes.name(&wrap),
				step: nodes.name(&step),
			}
		};
		let sizes: Vec<Sized> = sizes.iter().map(known).collect();
		Self::of(circuits, template, nodes, sizes)
	}

	/// A prover whose sizes of leaf are known by `sizes`.
	fn of(circuits: Circuits, template: Commitment, nodes: Nodes, sizes: Vec<Sized>) -> Self {
		let names: Vec<Digest> = sizes
			.iter()
			.flat_map(|sized| [sized.wrap, sized.step])
			.collect();
		Self {
			set: Set::new(SET, &names),
			circuits,
			nodes,
			template,
			sizes,
		}
	}

	/// The chain's proof with the block of `transactions` in, which is
	/// after the header `before`, when the outputs before it are
	/// `outputs`, and `was` is the chain's proof with the block of
	/// `before` in: none, if that header is the beginning. How long
	/// each part took is put in `timed`.
	pub fn extend(
		&self,
		outputs: &Outputs,
		before: &Header,
		transactions: &[Transaction],
		was: Option<&Chained>,
		timed: &mut Vec<Timed>,
	) -> Result<Chained, Unproven> {
		if was.is_some() == (before.height == 0) {
			return Err(Unproven::NoChain);
		}
		// The block's own proof, at the least size that it fits.
		let began = std::time::Instant::now();
		let mut fitted = None;
		for sized in &self.sizes {
			let leaf = leaf::gather(&self.circuits, &sized.size, outputs, before, transactions);
			if let Some(leaf) = leaf.map_err(Unproven::Refused)? {
				fitted = Some((sized, leaf));
				break;
			}
		}
		let (sized, leaf) = fitted.ok_or(Unproven::TooLarge)?;
		timed.push(("the block's rows", began.elapsed()));
		let began = std::time::Instant::now();
		let proof = leaf::prove(
			&self.circuits,
			&self.template,
			&sized.size,
			&leaf,
			&mut Vec::new(),
		);
		timed.push(("the block's proof", began.elapsed()));
		// And the node that takes it in: a wrap, for the first block,
		// or a step from the chain's proof as it was.
		let began = std::time::Instant::now();
		let said = public(&leaf.said);
		let stated = self.circuits.stated(&sized.size, &said);
		let kind = Circuits::kind(&self.template, &stated, sized.programs);
		let made = match was {
			None => self.nodes.wrap(&kind, Some((&proof, &self.set.root()))),
			Some(was) => {
				let child = Child {
					proof: &was.proof,
					name: was.name,
					begin: Reach::beginning().hash(),
					end: before.statement,
				};
				self.nodes.step(&kind, Some((&self.set, child, &proof)))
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
		let named = match was {
			None => sized.wrap,
			Some(_) => sized.step,
		};
		if name != named {
			return Err(Unproven::Named);
		}
		Ok(Chained { proof, name })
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
impl Proofs for Prover {
	fn make(
		&self,
		outputs: &Outputs,
		before: &Header,
		body: &[Transaction],
		was: Option<&[u8]>,
	) -> Option<Vec<u8>> {
		let was = match was {
			Some(bytes) => Some(Chained::from_bytes(bytes)?),
			None => None,
		};
		let chained = self.extend(outputs, before, body, was.as_ref(), &mut Vec::new());
		chained.ok().map(|chained| chained.to_bytes())
	}

	fn check(
		&self,
		_: &Outputs,
		_: &Header,
		header: &Header,
		_: &[Transaction],
		proof: &[u8],
	) -> bool {
		Chained::from_bytes(proof).is_some_and(|chained| self.verify(&chained, &header.statement))
	}
}

#[cfg(test)]
mod test {
	use crate::chain::{Chain, Network, Proofs, subsidy};
	use crate::chained::{Chained, Prover, Setup, Unproven};
	use crate::header::Header;
	use crate::logic::Refused;
	use crate::node::Set;
	use crate::payment::{Input, Output, Transaction, commitment};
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
	fn chained_setup() {
		// The names of the programs are kept and read as they were:
		// and what is not a setup as it is written, whole, is none.
		let names = vec![[[1; 32], [2; 32], [3; 32]], [[4; 32], [5; 32], [6; 32]]];
		let setup = Setup {
			of: [7; 32],
			names: names.clone(),
		};
		let bytes = setup.to_bytes();
		assert_eq!(bytes.len(), 32 + 4 + 2 * 96 + 32);
		assert_eq!(
			(&bytes[..32], &bytes[32..36]),
			(&[7; 32][..], &[2, 0, 0, 0][..])
		);
		assert_eq!(Setup::from_bytes(&bytes), Some(setup));
		assert_eq!(Setup::from_bytes(&bytes[..bytes.len() - 1]), None);
		assert_eq!(Setup::from_bytes(&[&bytes[..], &[0]].concat()), None);
		assert_eq!(Setup::from_bytes(&[]), None);
		assert_eq!(Setup::from_bytes(&[0; 68]), None);
		for at in [0, 33, 40, bytes.len() - 1] {
			let mut other = bytes.clone();
			other[at] ^= 1;
			assert_eq!(Setup::from_bytes(&other), None, "byte {}", at);
		}
		let none = Setup {
			of: [7; 32],
			names: Vec::new(),
		};
		assert_eq!(Setup::from_bytes(&none.to_bytes()), Some(none));
		// A prover from names that were kept has those names, with
		// none of them made: and its set is of the wraps and steps.
		let prover = Prover::kept(&work(), &names).unwrap();
		assert_eq!(prover.names(), names);
		let named = [[2; 32], [3; 32], [5; 32], [6; 32]];
		assert_eq!(prover.set.root(), Set::new(5, &named).root());
		assert!(prover.set.way(&[5; 32]).is_some() && prover.set.way(&[4; 32]).is_none());
		// Names that are not for the chain's sizes are for no prover.
		assert!(Prover::kept(&work(), &names[..1]).is_none());
		assert!(Prover::kept(&work(), &[names[0], names[1], names[0]]).is_none());
	}

	#[test]
	#[ignore = "slow: a chain's proof over three blocks, at the level of the chain"]
	fn chained_blocks() {
		// A chain of three blocks, the third of which spends: its
		// proof with each block in, made from the proof before, and
		// checked against what the block's header states.
		let network = Network {
			began: 1_000_000,
			named: [0xaa; 32],
			schedule: Schedule::main(Target::of_zeros(2), Target::MOST),
			work: Params::MAIN,
		};
		let began = Instant::now();
		let prover = Prover::new(&network.work);
		println!("the programs' names made in {:.2?}", began.elapsed());
		let mut chain = Chain::new(network);
		let mut proofs: Vec<(Chained, Header)> = Vec::new();
		let blocks = [
			vec![reward(1)],
			vec![reward(2)],
			vec![spending(&[0, 1]), reward(3)],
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
				.extend(chain.outputs(), &before, transactions, was, &mut timed)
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
			assert!(prover.check(&outputs, &before, &block.header, &[], &bytes));
			assert!(!prover.check(&outputs, &before, &before, &[], &bytes));
			assert!(!prover.check(&outputs, &before, &block.header, &[], b"no proof"));
			println!("  {} bytes in all", bytes.len());
			proofs.push((chained, block.header));
		}
		// Each is of a program of the set: the first a wrap, and the
		// others steps, the third of a larger leaf.
		let names: Vec<_> = proofs.iter().map(|(chained, _)| chained.name).collect();
		assert!(names[0] != names[1] && names[1] != names[2] && names[0] != names[2]);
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
		// One whose names are not its programs' finds that out with
		// the first proof that it makes.
		let mut wrong = prover.names();
		wrong[0].swap(1, 2);
		let wrong = Prover::kept(&network.work, &wrong).unwrap();
		let outputs = crate::outputs::Outputs::new();
		let named = wrong.extend(&outputs, &first, &[reward(1)], None, &mut timed);
		assert_eq!(named.err(), Some(Unproven::Named));
		assert!(!wrong.verify(&proofs[0].0, &proofs[0].1.statement));
		let none = prover.extend(chain.outputs(), &last, &[reward(4)], None, &mut timed);
		assert_eq!(none.err(), Some(Unproven::NoChain));
		let early = prover.extend(
			&crate::outputs::Outputs::new(),
			&first,
			&[reward(1)],
			Some(&proofs[0].0),
			&mut timed,
		);
		assert_eq!(early.err(), Some(Unproven::NoChain));
		let mut more = reward(4);
		more.outputs[0].amount += 1;
		let refused = prover.extend(
			chain.outputs(),
			&last,
			&[more],
			Some(&proofs[2].0),
			&mut timed,
		);
		assert_eq!(refused.err(), Some(Unproven::Refused(Refused::Amounts)));
		// With the proof of the chain two blocks back, in the place of
		// the one before: what is made, if anything is, is not taken.
		let stale = prover.extend(
			chain.outputs(),
			&last,
			&[reward(4)],
			Some(&proofs[1].0),
			&mut timed,
		);
		let block = chain
			.build(vec![reward(4)], network.began + 2400, [0; 32])
			.unwrap();
		assert!(stale.is_err() || !prover.verify(&stale.unwrap(), &block.header.statement));
		assert_eq!(Prover::given(1), subsidy(1));
	}
}
