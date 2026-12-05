//! The transcript of a proof: what turns a proof in which a verifier
//! would answer the prover with challenges, at random, into one that a
//! prover makes alone (Fiat and Shamir's way).
//!
//! A transcript is 32 bytes, the state. Each step puts in its place
//! the hash of the state and of what the step has to add, in the
//! domain of the kind of step that it is ([`crate::hash`]):
//!
//! | step | adds | gives |
//! |---|---|---|
//! | absorb | what the prover sends, 992 bytes at most | |
//! | challenge | nothing | the new state, as a challenge |
//! | ground challenge | a number of 8 bytes | the new state, if it ends in enough zero bits |
//!
//! A challenge is the state that its step leaves. So it is a hash of
//! all that went before, which no prover can choose: and the step
//! after begins from it. A prover and a verifier that take the same
//! steps with the same bytes have the same challenges.
//!
//! # What is absorbed is told apart
//!
//! To absorb is one step, however many bytes there are, unless there
//! are more than 992: then all but the last 992 or fewer go in steps of
//! their own, in a domain that says that more is to come. So what is
//! absorbed in one call is never what is absorbed in two, whatever the
//! lengths: and to absorb nothing is a step as well. A proof whose
//! parts were of other lengths than they are said to be gives other
//! challenges.
//!
//! # For a circuit
//!
//! A proof is checked inside another by a circuit that takes these
//! steps again, each a row or a few. The lengths are for that. A step
//! hashes one chunk of BLAKE3 at most, which is a chain of the
//! function that the circuit has, with no tree of them: and the state
//! is half a block, so two elements of the field fill the block out,
//! and four the block after. A challenge is one use of that function;
//! so is to absorb two elements, or a hash.
//!
//! # Grinding
//!
//! Where one challenge alone would let a false proof by more often
//! than is to be allowed, the prover is made to work for it: it has to
//! find a number with which the step leaves a state that ends in so
//! many zero bits ([`Transcript::grind`]). Each new challenge that it
//! would try then costs it twice as many hashes for each bit, on
//! average. The number goes in the step that gives the challenge and
//! not in one before it, so a challenge that is worked for costs
//! whoever checks it no more hashing than one that is not.
//!
//! The challenge is the first half of the state and the zeros are at
//! the end of the second, so no bit of a challenge is one that the
//! work fixed.

use crate::field::F;
use crate::hash::{Digest, Domain, hash_in};
use crate::par;

/// The most bytes that one step adds: with the state before them, they
/// are one chunk of BLAKE3.
pub const STEP: usize = 1024 - 32;

/// The transcript of one proof, as far as it has come.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transcript {
	state: Digest,
}

impl Transcript {
	/// A transcript of a proof of `what`: the kind of proof that it is
	/// and all that is fixed for it before the prover says anything.
	/// Two that begin from unlike bytes share no challenge.
	pub fn new(what: &[u8]) -> Self {
		let state = hash_in(Domain::Transcript, &[what]);
		Self { state }
	}

	/// One step: the state gives way to the hash of itself and `adds`.
	fn step(&mut self, domain: Domain, adds: &[u8]) {
		self.state = hash_in(domain, &[&self.state, adds]);
	}

	/// Takes in `bytes` that the prover sends.
	pub fn absorb(&mut self, bytes: &[u8]) {
		let mut left = bytes;
		while left.len() > STEP {
			let (part, rest) = left.split_at(STEP);
			self.step(Domain::AbsorbMore, part);
			left = rest;
		}
		self.step(Domain::Absorb, left);
	}

	/// Takes in `elements` that the prover sends: their bytes, one
	/// after another.
	pub fn absorb_elements(&mut self, elements: &[F]) {
		let bytes: Vec<u8> = elements.iter().flat_map(|e| e.to_bytes()).collect();
		self.absorb(&bytes);
	}

	/// The first half of the state, as an element.
	fn element(&self) -> F {
		let mut half = [0; F::BYTES];
		half.copy_from_slice(&self.state[..F::BYTES]);
		F::from_bytes(&half)
	}

	/// A challenge: an element that nothing absorbed so far was chosen
	/// in the knowledge of.
	pub fn challenge(&mut self) -> F {
		self.step(Domain::Challenge, &[]);
		self.element()
	}

	/// A challenge that is a number below `2^bits`: a place among so
	/// many, each as likely as another.
	pub fn index(&mut self, bits: u32) -> u64 {
		assert!(bits <= 64, "more bits than a number has");
		self.step(Domain::Challenge, &[]);
		let mut low = [0; 8];
		low.copy_from_slice(&self.state[..8]);
		match bits {
			64 => u64::from_le_bytes(low),
			bits => u64::from_le_bytes(low) & ((1 << bits) - 1),
		}
	}

	/// The state: what all that was taken in has come to.
	pub fn state(&self) -> Digest {
		self.state
	}

	/// The state that a ground challenge leaves, when `nonce` is the
	/// number that is tried: if it ends in `bits` zero bits.
	fn worked(&self, bits: u32, nonce: u64) -> Option<Digest> {
		assert!(bits <= 64, "more bits than a number has");
		let state = hash_in(Domain::Ground, &[&self.state, &nonce.to_le_bytes()]);
		let mut end = [0; 8];
		end.copy_from_slice(&state[24..]);
		// The end of the state is its last bytes, the last of them the
		// highest: so the last bits of all are the highest of this.
		let zeros = u64::from_le_bytes(end).leading_zeros();
		(zeros >= bits).then_some(state)
	}

	/// A challenge that is worked for, as its maker has it: finds the
	/// first number with which the state ends in `bits` zero bits, and
	/// gives it, to be sent with the proof, and the challenge. It takes
	/// `2^bits` hashes, more or less.
	pub fn grind(&mut self, bits: u32) -> (u64, F) {
		// The numbers are tried some at a time, each thread a run of
		// them, and the least that does the work is taken: so what is
		// found is what one thread would find. The first are few, as
		// little work is soon done, and then they are more.
		let (mut from, mut some) = (0u64, 1usize << 10);
		let (nonce, state) = loop {
			let tried = par::ranges(some, 1 << 11, |run| {
				let own = run.map(|at| from + at as u64);
				own.into_iter()
					.find_map(|nonce| Some((nonce, self.worked(bits, nonce)?)))
			});
			if let Some(found) = tried.into_iter().flatten().next() {
				break found;
			}
			from = from
				.checked_add(some as u64)
				.expect("no number in 2^64 does the work");
			some = (2 * some).min(1 << 20);
		};
		self.state = state;
		(nonce, self.element())
	}

	/// A challenge that is worked for, as whoever checks it has it: the
	/// challenge that `nonce` gives, if with it the state ends in
	/// `bits` zero bits. If not there is none, the proof is not one to
	/// accept, and the transcript is as it was.
	pub fn ground(&mut self, bits: u32, nonce: u64) -> Option<F> {
		self.state = self.worked(bits, nonce)?;
		Some(self.element())
	}
}

#[cfg(test)]
mod test {
	use crate::blake3;
	use crate::field::F;
	use crate::hash::Domain;
	use crate::testing::elements;
	use crate::transcript::{STEP, Transcript};

	/// What a step makes of `state`, in `domain`, adding `adds`: by
	/// BLAKE3 and nothing of the transcript's own.
	fn step(domain: Domain, state: [u8; 32], adds: &[u8]) -> [u8; 32] {
		blake3::keyed_hash(&domain.key(), &[&state[..], adds].concat())
	}

	#[test]
	fn transcript_steps() {
		// Each step is the hash that it is said to be.
		let begun = blake3::keyed_hash(&Domain::Transcript.key(), b"a proof");
		let mut t = Transcript::new(b"a proof");
		assert_eq!(t.state, begun);

		t.absorb(b"sent");
		let absorbed = step(Domain::Absorb, begun, b"sent");
		assert_eq!(t.state, absorbed);

		let challenge = t.challenge();
		let challenged = step(Domain::Challenge, absorbed, b"");
		assert_eq!(t.state, challenged);
		// The challenge is the first half of the state, its lowest
		// byte first.
		let mut half = [0u8; 16];
		half.copy_from_slice(&challenged[..16]);
		assert_eq!(challenge, F(u128::from_le_bytes(half)));

		// And it is what it was when this was written.
		assert_eq!(challenge, F(0xaeb1_2d66_9446_de3c_ab03_a49a_3cbe_e5c2));
	}

	#[test]
	fn transcript_same() {
		// The same steps, the same challenges: and no challenge twice.
		let run = |what: &[u8], sent: &[u8]| {
			let mut t = Transcript::new(what);
			t.absorb(sent);
			(t.challenge(), t.challenge(), t.index(20))
		};
		let (first, second, index) = run(b"proof", b"sent");
		assert_eq!(run(b"proof", b"sent"), (first, second, index));
		assert_ne!(first, second);
		// Other bytes, anywhere before, and they are others.
		assert_ne!(run(b"proof", b"sent!").0, first);
		assert_ne!(run(b"prooF", b"sent").0, first);
		// And what is absorbed after a challenge does not change it,
		// but changes the next.
		let mut a = Transcript::new(b"proof");
		let mut b = a.clone();
		assert_eq!(a.challenge(), b.challenge());
		a.absorb(b"more");
		assert_ne!(a.challenge(), b.challenge());
	}

	#[test]
	fn transcript_absorb_lengths() {
		let begun = Transcript::new(b"lengths");
		let state = |parts: &[&[u8]]| {
			let mut t = begun.clone();
			for part in parts {
				t.absorb(part);
			}
			t.state
		};
		// To absorb nothing is a step.
		assert_eq!(state(&[b""]), step(Domain::Absorb, begun.state, b""));
		assert_ne!(state(&[b""]), begun.state);
		assert_ne!(state(&[b"", b""]), state(&[b""]));
		// One call is not two, wherever the bytes are cut.
		assert_ne!(state(&[b"abcd"]), state(&[b"ab", b"cd"]));
		assert_ne!(state(&[b"abcd"]), state(&[b"abcd", b""]));
		assert_ne!(state(&[b"abcd"]), state(&[b"", b"abcd"]));

		// As many bytes as a step adds are one step.
		let bytes: Vec<u8> = (0..2 * STEP + 5).map(|i| i as u8).collect();
		let whole = step(Domain::Absorb, begun.state, &bytes[..STEP]);
		assert_eq!(state(&[&bytes[..STEP]]), whole);
		// One more, and the first of them go in a step that says so.
		let more = step(Domain::AbsorbMore, begun.state, &bytes[..STEP]);
		let last = step(Domain::Absorb, more, &bytes[STEP..STEP + 1]);
		assert_eq!(state(&[&bytes[..STEP + 1]]), last);
		// Which is not what the two parts are when each is absorbed.
		assert_ne!(last, state(&[&bytes[..STEP], &bytes[STEP..STEP + 1]]));
		// Twice as many are two steps, and the last is not empty.
		let last = step(Domain::Absorb, more, &bytes[STEP..2 * STEP]);
		assert_eq!(state(&[&bytes[..2 * STEP]]), last);
		// And five more are three.
		let more = step(Domain::AbsorbMore, more, &bytes[STEP..2 * STEP]);
		let last = step(Domain::Absorb, more, &bytes[2 * STEP..]);
		assert_eq!(state(&[&bytes]), last);
	}

	#[test]
	fn transcript_elements() {
		// Elements are absorbed as their bytes.
		let all = elements(1, 5);
		let bytes: Vec<u8> = all.iter().flat_map(|e| e.to_bytes()).collect();
		let (mut a, mut b) = (Transcript::new(b"e"), Transcript::new(b"e"));
		a.absorb_elements(&all);
		b.absorb(&bytes);
		assert_eq!(a, b);
		// Two of them, with the state before, are one block.
		assert_eq!(32 + 2 * F::BYTES, 64);
	}

	#[test]
	fn transcript_index() {
		let mut t = Transcript::new(b"index");
		// The low bits of the first eight bytes of the state.
		let mut u = t.clone();
		u.challenge();
		let first = u64::from_le_bytes(u.state[..8].try_into().unwrap());
		assert_eq!(t.clone().index(64), first);
		assert_eq!(t.clone().index(10), first & 0x3ff);
		assert_eq!(t.clone().index(1), first & 1);
		assert_eq!(u.state(), u.state);
		// Of no bits there is one place: and it is a step all the same.
		let before = t.clone();
		assert_eq!(t.index(0), 0);
		assert_eq!(t, u);
		assert_ne!(t, before);
		// Each is below what it is to be below, and they are not all
		// one.
		let all: Vec<u64> = (0..200).map(|_| t.index(4)).collect();
		assert!(all.iter().all(|index| *index < 16));
		for place in 0..16 {
			assert!(all.contains(&place), "{} of {:?}", place, all);
		}
	}

	#[test]
	#[should_panic(expected = "more bits than a number has")]
	fn transcript_index_bits() {
		Transcript::new(b"index").index(65);
	}

	#[test]
	fn transcript_grind() {
		let begun = Transcript::new(b"work");
		// The last is more work than the numbers that are tried first:
		// so more are tried, and on more threads than one.
		for bits in [0, 1, 5, 10, 13] {
			let mut prover = begun.clone();
			let (nonce, challenge) = prover.grind(bits);
			// The state is the step's, and ends in the zeros.
			let state = step(Domain::Ground, begun.state, &nonce.to_le_bytes());
			assert_eq!(prover.state, state);
			let end = u64::from_le_bytes(state[24..].try_into().unwrap());
			assert!(end.leading_zeros() >= bits, "{} bits: {:x}", bits, end);
			// They are the last bits of the state: of its last byte, and
			// then of the one before.
			if bits >= 8 {
				assert_eq!(state[31], 0);
			}
			// It is the first number that does the work.
			let sooner = (0..nonce).filter(|n| begun.clone().ground(bits, *n).is_some());
			assert_eq!(sooner.count(), 0);
			// Whoever checks has the same challenge and the same state.
			let mut verifier = begun.clone();
			assert_eq!(verifier.ground(bits, nonce), Some(challenge));
			assert_eq!(verifier, prover);
			assert_eq!(verifier.challenge(), prover.challenge());
		}
		// With no work asked, the first number does it.
		assert_eq!(begun.clone().grind(0).0, 0);
	}

	#[test]
	fn transcript_ground_refused() {
		// A number that does not do the work gives no challenge, and
		// leaves the transcript as it was.
		let begun = Transcript::new(b"work");
		let (nonce, _) = begun.clone().grind(8);
		let wrong = (0..).find(|n| *n != nonce && begun.clone().ground(8, *n).is_none());
		let mut t = begun.clone();
		assert_eq!(t.ground(8, wrong.unwrap()), None);
		assert_eq!(t, begun);
		// The number that does it for some bits may not for more.
		let more = (9..=64).find(|bits| begun.clone().ground(*bits, nonce).is_none());
		assert!(more.is_some());
		// And a challenge that is worked for is not the one that would
		// be had for nothing.
		let mut plain = begun.clone();
		assert_ne!(begun.clone().ground(8, nonce), Some(plain.challenge()));
	}

	#[test]
	#[should_panic(expected = "more bits than a number has")]
	fn transcript_ground_bits() {
		Transcript::new(b"work").ground(65, 0);
	}
}
