//! A way through relays that none of them can follow: the agreeing of
//! a key with each, and the layers that what is sent is wrapped in.
//!
//! A wallet that is not to be seen where it is reached goes there by
//! way of relays ([`crate::way`]): it speaks to one, has that one pass
//! what it says to a second, and that one to the node it is reached at.
//! With each of them it agrees keys of their own ([`Opening`],
//! [`answer`]), the further ones through the nearer, which pass on what
//! they cannot read. What it then sends it seals for the last relay and
//! wraps once for each on the way to it ([`wrap`]): each takes its
//! wrapping off ([`Hop::peel`]) and passes on what is left, which looks
//! like nothing that it was given, and the last opens it ([`open`]).
//! What comes back is sealed by the last ([`seal_back`]), wrapped once
//! more at each relay nearer ([`Hop::cover`]), and unwrapped by whoever
//! opened the way alone ([`unwrap`]). So a relay knows who gave it a
//! thing and whom it gives it to, and nothing else: not what it says,
//! not where it began, not where it ends.
//!
//! A relay is known by the hash of its key that signs (ML-DSA-65), as a
//! wallet is ([`crate::sealed::id_of`]): it is the key of the wallet of
//! the node that relays, and the consensus file lists it by that and
//! where it is. In agreeing keys the relay signs the exchange, so that
//! whoever opens a way through it knows that it is the relay that the
//! list names, and not whoever answers at its address. Whoever opens
//! the way signs nothing, and is nobody to the relay.
//!
//! The keys agreed are of the way alone, and gone with it: what went
//! along it cannot be read afterwards by anyone who then takes a relay,
//! or a wallet.

use crate::aead;
use crate::hash::Digest;
use crate::keccak::Sponge;
use crate::sealed::id_of;
use crate::{mldsa, mlkem};
use std::fmt;

/// What whoever opens a way sends a relay: a key to seal to (ML-KEM-768)
/// made for it, and 32 bytes for the relay to sign with the rest.
pub const HELLO_LEN: usize = mlkem::EK_LEN + 32;

/// What the relay answers: its key that signs, what it sealed to the
/// key that it was sent, and its signature over the exchange.
pub const ANSWER_LEN: usize = mldsa::PK_LEN + mlkem::CT_LEN + mldsa::SIG_LEN;

/// What the relay's signature is under.
const CONTEXT: &[u8] = b"tab way";

/// How much longer what is sent is than what it says: so that the relay
/// that it is for knows that it is what was sent, whole.
pub const SEAL: usize = aead::TAG_LEN;

/// Whoever opens a way's half of the agreeing of keys with a relay,
/// until the relay has answered.
pub struct Opening {
	key: mlkem::SecretKey,
	hello: [u8; HELLO_LEN],
}

impl Opening {
	/// Begins: `chance` is 96 random bytes.
	pub fn new(chance: &[u8; 96]) -> Self {
		let key = mlkem::keygen(chance[..64].try_into().expect("64 bytes"));
		let mut hello = [0; HELLO_LEN];
		hello[..mlkem::EK_LEN].copy_from_slice(key.public_key());
		hello[mlkem::EK_LEN..].copy_from_slice(&chance[64..]);
		Self { key, hello }
	}

	/// What is sent to the relay.
	pub fn hello(&self) -> &[u8; HELLO_LEN] {
		&self.hello
	}

	/// The relay's answer, `answer`: the keys agreed with it, if it is
	/// the relay of the id `relay` that answered, and to this opening.
	pub fn agreed(&self, relay: &Digest, answer: &[u8]) -> Option<Hop> {
		if answer.len() != ANSWER_LEN {
			return None;
		}
		let (key, rest) = answer.split_at(mldsa::PK_LEN);
		let (sealed, signature) = rest.split_at(mlkem::CT_LEN);
		let signs = mldsa::verify(key, &signed(&self.hello, sealed), CONTEXT, signature);
		if id_of(key) != *relay || !signs {
			return None;
		}
		Some(Hop::of(&self.key.decapsulate(sealed)?, &self.hello, sealed))
	}
}

/// What a relay signs: the hello that it answers and what it sealed to
/// it, so that its answer is to that opening and no other.
fn signed(hello: &[u8], sealed: &[u8]) -> [u8; 64] {
	let mut sponge = Sponge::shake256();
	sponge.absorb(hello).absorb(sealed);
	sponge.squeezed()
}

/// A relay's answer to `hello`: its side of the keys, and what is sent
/// back. `identity` is the relay's key that signs; `chance` is 32 random
/// bytes. None, if the hello is none.
pub fn answer(
	identity: &mldsa::SecretKey,
	hello: &[u8],
	chance: &[u8; 32],
) -> Option<(Hop, Vec<u8>)> {
	if hello.len() != HELLO_LEN {
		return None;
	}
	let (secret, sealed) = mlkem::encapsulate_with(&hello[..mlkem::EK_LEN], chance)?;
	let mut out = Vec::with_capacity(ANSWER_LEN);
	out.extend_from_slice(identity.public_key());
	out.extend_from_slice(&sealed);
	out.extend_from_slice(&identity.sign(&signed(hello, &sealed), CONTEXT));
	Some((Hop::of(&secret, hello, &sealed), out))
}

/// The keys agreed with one relay of a way, which both ends have: one
/// for the wrapping that the relay takes off what goes out, and one for
/// what it puts on what comes back; and one for each way of the seal of
/// what is said to the relay, or by it. No two uses share a key, so none
/// meets another's stream.
#[derive(Clone, PartialEq, Eq)]
pub struct Hop {
	out: [u8; aead::KEY_LEN],
	out_seal: [u8; aead::KEY_LEN],
	back: [u8; aead::KEY_LEN],
	back_seal: [u8; aead::KEY_LEN],
}

impl fmt::Debug for Hop {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("Hop(..)")
	}
}

impl Hop {
	/// Of the secret agreed, and of the whole exchange.
	fn of(secret: &[u8; mlkem::SS_LEN], hello: &[u8], sealed: &[u8]) -> Self {
		let mut sponge = Sponge::shake256();
		sponge.absorb(secret).absorb(hello).absorb(sealed);
		let keys: [u8; 128] = sponge.squeezed();
		let key = |at: usize| keys[32 * at..32 * at + 32].try_into().expect("32 bytes");
		Self {
			out: key(0),
			out_seal: key(1),
			back: key(2),
			back_seal: key(3),
		}
	}

	/// A number that both ends of these keys know, and nobody else: so
	/// that what a wallet says along the way to the relay at its end is
	/// made for that way alone, by carrying it.
	pub fn bind(&self) -> u64 {
		let mut sponge = Sponge::shake256();
		sponge
			.absorb(b"bind")
			.absorb(&self.out_seal)
			.absorb(&self.back_seal);
		u64::from_le_bytes(sponge.squeezed())
	}

	/// The relay takes its wrapping off what goes out, the `count`-th
	/// thing sent along the way: what is left is the next relay's to
	/// peel, or, of the last, what was sent.
	pub fn peel(&self, count: u64, bytes: &mut [u8]) {
		aead::xor_stream(&self.out, 0, &nonce(count), bytes);
	}

	/// The relay puts its wrapping on what comes back, the `count`-th
	/// thing sent back along the way.
	pub fn cover(&self, count: u64, bytes: &mut [u8]) {
		aead::xor_stream(&self.back, 0, &nonce(count), bytes);
	}
}

/// The nonce of the `count`-th thing of a way, either way.
fn nonce(count: u64) -> [u8; aead::NONCE_LEN] {
	let mut nonce = [0; aead::NONCE_LEN];
	nonce[..8].copy_from_slice(&count.to_le_bytes());
	nonce
}

/// Wraps `said` for the last of `hops` (the nearest first), as the
/// `count`-th thing sent out: sealed for it, then wrapped for each relay
/// before it, the furthest first. Each of those peels its wrapping, and
/// the last opens what is left ([`open`]).
pub fn wrap(hops: &[Hop], count: u64, said: &[u8]) -> Vec<u8> {
	let (last, before) = hops.split_last().expect("a way of a relay at the least");
	let mut bytes = aead::seal(&last.out_seal, &nonce(count), b"sent", said);
	for hop in before.iter().rev() {
		hop.peel(count, &mut bytes);
	}
	bytes
}

/// The last relay of a way opens what came to it: what was said, if it
/// is whole, and was sent along the way as the `count`-th.
pub fn open(hop: &Hop, count: u64, came: &[u8]) -> Option<Vec<u8>> {
	aead::open(&hop.out_seal, &nonce(count), b"sent", came)
}

/// The last relay of a way seals what it says back, the `count`-th that
/// it says back: each relay nearer then covers it ([`Hop::cover`]).
pub fn seal_back(hop: &Hop, count: u64, said: &[u8]) -> Vec<u8> {
	aead::seal(&hop.back_seal, &nonce(count), b"back", said)
}

/// Whoever opened the way takes every wrapping off what came back, the
/// `count`-th that its last relay said, and opens it: what that relay
/// said, if it is whole.
pub fn unwrap(hops: &[Hop], count: u64, came: &[u8]) -> Option<Vec<u8>> {
	let (last, before) = hops.split_last()?;
	let mut bytes = came.to_vec();
	for hop in before {
		hop.cover(count, &mut bytes);
	}
	aead::open(&last.back_seal, &nonce(count), b"back", &bytes)
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::mldsa;
	use crate::mlkem;
	use crate::onion::{ANSWER_LEN, Hop, Opening, SEAL, answer, open, seal_back, unwrap, wrap};
	use crate::sealed::id_of;

	fn relay(seed: u8) -> (mldsa::SecretKey, Digest) {
		let key = mldsa::keygen(&[seed; 32]);
		let id = id_of(key.public_key());
		(key, id)
	}

	/// The hops of a way through relays of these seeds: as whoever
	/// opened it has them, and as the relays have them.
	fn way(seeds: &[u8]) -> (Vec<Hop>, Vec<Hop>) {
		let mut both = (Vec::new(), Vec::new());
		for (at, seed) in seeds.iter().enumerate() {
			let (key, id) = relay(*seed);
			let opening = Opening::new(&[at as u8 + 40; 96]);
			let (theirs, answered) = answer(&key, opening.hello(), &[at as u8 + 60; 32]).unwrap();
			both.0.push(opening.agreed(&id, &answered).unwrap());
			both.1.push(theirs);
		}
		both
	}

	#[test]
	fn onion_agreed() {
		// Keys are agreed with the relay that the list names, and with
		// nobody who answers in its place; and an answer to one opening
		// is no answer to another.
		let ((key, id), (other, other_id)) = (relay(1), relay(2));
		let opening = Opening::new(&[7; 96]);
		let (theirs, answered) = answer(&key, opening.hello(), &[8; 32]).unwrap();
		assert_eq!(answered.len(), ANSWER_LEN);
		assert_eq!(opening.agreed(&id, &answered), Some(theirs.clone()));
		let (_, forged) = answer(&other, opening.hello(), &[8; 32]).unwrap();
		assert_eq!(opening.agreed(&id, &forged), None);
		assert!(opening.agreed(&other_id, &forged).is_some());
		let elsewhere = Opening::new(&[9; 96]);
		let (_, to_another) = answer(&key, elsewhere.hello(), &[8; 32]).unwrap();
		assert_eq!(opening.agreed(&id, &to_another), None);
		// Changed on the way, anywhere, or cut short.
		for at in [
			0,
			mldsa::PK_LEN,
			mldsa::PK_LEN + mlkem::CT_LEN,
			ANSWER_LEN - 1,
		] {
			let mut changed = answered.clone();
			changed[at] ^= 1;
			assert_eq!(opening.agreed(&id, &changed), None, "byte {}", at);
		}
		assert_eq!(opening.agreed(&id, &answered[1..]), None);
		assert!(answer(&key, &opening.hello()[1..], &[8; 32]).is_none());
		// Another opening, other keys.
		let (again, _) = answer(&key, elsewhere.hello(), &[8; 32]).unwrap();
		assert_ne!(again, theirs);
		assert_ne!(again.bind(), theirs.bind());
	}

	#[test]
	fn onion_through() {
		// What is sent through three relays is peeled once by each, and is
		// to none of them what it was to the one before: the last opens
		// it. What comes back is covered by each, and opened by whoever
		// opened the way, and by nobody on it.
		let (mine, theirs) = way(&[1, 2, 3]);
		let said = b"a slate, or anything else";
		let sent = wrap(&mine, 5, said);
		assert_eq!(sent.len(), said.len() + SEAL);
		let mut bytes = sent.clone();
		let mut seen = vec![sent.clone()];
		for hop in &theirs[..2] {
			hop.peel(5, &mut bytes);
			assert!(!seen.contains(&bytes));
			seen.push(bytes.clone());
		}
		assert_eq!(open(&theirs[2], 5, &bytes).as_deref(), Some(&said[..]));
		for stage in &seen {
			assert!(!stage.windows(said.len()).any(|window| window == said));
			assert_eq!(open(&theirs[0], 5, stage), None);
			assert_eq!(open(&theirs[1], 5, stage), None);
		}
		// Not as another thing of the way, nor changed.
		assert_eq!(open(&theirs[2], 6, &bytes), None);
		let mut changed = sent.clone();
		changed[3] ^= 1;
		theirs[..2].iter().for_each(|hop| hop.peel(5, &mut changed));
		assert_eq!(open(&theirs[2], 5, &changed), None);
		// Back: sealed by the last, covered by the second and the first.
		let answered = b"its answer";
		let mut back = seal_back(&theirs[2], 9, answered);
		theirs[1].cover(9, &mut back);
		theirs[0].cover(9, &mut back);
		assert_eq!(unwrap(&mine, 9, &back).as_deref(), Some(&answered[..]));
		assert_eq!(unwrap(&mine, 10, &back), None);
		assert_eq!(unwrap(&mine[..2], 9, &back), None);
		back[0] ^= 1;
		assert_eq!(unwrap(&mine, 9, &back), None);
		// A way of one relay; and a way that grows: what was for the
		// second of two is not the third's to open.
		let (one, its) = way(&[4]);
		assert_eq!(
			open(&its[0], 0, &wrap(&one, 0, said)).as_deref(),
			Some(&said[..])
		);
		let mut for_second = wrap(&mine[..2], 1, said);
		theirs[0].peel(1, &mut for_second);
		assert_eq!(open(&theirs[1], 1, &for_second).as_deref(), Some(&said[..]));
		assert_eq!(open(&theirs[2], 1, &for_second), None);
		let mut back = seal_back(&theirs[1], 3, answered);
		theirs[0].cover(3, &mut back);
		assert_eq!(unwrap(&mine[..2], 3, &back).as_deref(), Some(&answered[..]));
	}
}
