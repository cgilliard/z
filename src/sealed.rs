//! What wallets say to each other through the nodes between them, and
//! how it is kept from those nodes.
//!
//! # A wallet's id
//!
//! A wallet that is to be reached has a key that signs (SLH-DSA,
//! [`crate::slhdsa`]), made from its seed: so a wallet made again from
//! its seed has the same one. Its **id** is the hash of that key
//! ([`id_of`]), and is what whoever pays it is given. The id has
//! nothing to do with the keys that outputs are paid to, and says
//! nothing of them.
//!
//! # An announcement
//!
//! To be reached, a wallet says to each node that stands between it
//! and whoever would reach it an [`Announced`]: its key that signs, a
//! key to seal to (ML-KEM-768, [`crate::mlkem`]) made for the
//! purpose, a number that only rises, the time it holds until, and its
//! signature over the rest. Whoever has the wallet's id asks such a
//! node for the announcement, checks the key against the id and the
//! signature against the key, and so has a key to seal to that the
//! wallet alone opens.
//!
//! # A sealed message
//!
//! What is sent to a wallet is [`seal`]ed: encapsulated to the key that
//! it announced, and under the secret so agreed (ChaCha20-Poly1305,
//! [`crate::aead`]) a key to seal the answer to, made for this message
//! alone, what kind of thing is said, and the thing. Nothing in it says
//! who sent it. The node that passes it on learns whom it is for and
//! how long it is, and nothing else.
//!
//! The answer ([`seal_answer`]) is sealed to the key that the message
//! carried, names the message that it answers, and is signed by the
//! wallet that answers: so whoever sent the message knows that the
//! answer is of the wallet it was sent to, and takes it from no other.
//! It goes back the way that the message came, by the node that passed
//! the message on, which knows whom it took the message from: so the
//! wallet that answers knows nothing of where whoever sent it is.
//!
//! The keys to seal to are made anew often, and the old ones dropped:
//! what was sealed to one cannot be opened once it is gone, by anyone.
//!
//! # Where a wallet is reached
//!
//! At up to three of the nodes that stand between wallets: chosen by a
//! hash of its id and of the epoch of the chain, so that whoever has
//! the id finds the same, and they are others in each epoch
//! ([`reached_points`]). While no consensus file names relays, the
//! nodes are the seeds ([`crate::consensus`]).

use crate::aead;
use crate::consensus::EPOCH;
use crate::hash::{Digest, Domain, hash_in};
use crate::keccak::{Sponge, sha3_256};
use crate::{mlkem, slhdsa};

/// The bytes of an announcement: the key that signs, the key to seal
/// to, the number, the time it holds until, the number of the way that
/// it is said along (nothing, of one said from an address), and the
/// signature.
pub const ANNOUNCE_LEN: usize = slhdsa::PK_LEN + mlkem::EK_LEN + 24 + slhdsa::SIG_LEN;
/// The most a message may say: what it carries, not what carries it.
pub const MAX_BODY: usize = 16 << 10;
/// The bytes a sealed message is longer than what it says by: one sent
/// to a wallet, which says nothing of who sends it, and its answer,
/// which is signed.
pub const OVERHEAD: usize = 1 + 32 + mlkem::CT_LEN + mlkem::EK_LEN + 1 + aead::TAG_LEN;
pub const ANSWER_OVERHEAD: usize =
	1 + 32 + mlkem::CT_LEN + slhdsa::PK_LEN + 1 + slhdsa::SIG_LEN + aead::TAG_LEN;
/// The longest sealed message.
pub const MAX_SEALED: usize = ANSWER_OVERHEAD + MAX_BODY;
/// The first byte of a sealed message: one sent to a wallet, or the
/// answer to one.
const SENT: u8 = 0;
const ANSWER: u8 = 1;

/// What a message says: a slate, of a payment being made
/// ([`crate::slate`]).
pub const KIND_SLATE: u8 = 1;
/// Or a certificate of a name under a name, for the wallet it names
/// ([`crate::subname`]).
pub const KIND_NAME: u8 = 2;

/// What an announcement is signed under, and an answer.
const CTX_ANNOUNCE: &[u8] = b"tab announce";
const CTX_MESSAGE: &[u8] = b"tab message";

/// What of an announcement is signed: the two keys and the numbers.
const SIGNED: std::ops::Range<usize> = 0..slhdsa::PK_LEN + mlkem::EK_LEN + 24;

/// The id of the wallet whose key that signs is `key`.
pub fn id_of(key: &[u8]) -> Digest {
	hash_in(Domain::Wallet, &[key])
}

/// The key that signs of the wallet whose seed is `seed`: the same
/// each time.
pub fn identity(seed: &[u8; 32]) -> slhdsa::SecretKey {
	identity_of(&identity_seed(seed))
}

/// What the key that signs of the wallet whose seed is `seed` is made
/// of ([`identity_of`]).
pub fn identity_seed(seed: &[u8; 32]) -> [u8; 32] {
	hash_in(Domain::Identity, &[seed])
}

/// The key that signs, made of `seed` ([`identity_seed`]). It is kept
/// once made, so that it is made once ([`slhdsa::keygen`]).
pub fn identity_of(seed: &[u8; 32]) -> slhdsa::SecretKey {
	slhdsa::keygen(seed)
}

/// An announcement of the wallet whose key that signs is `identity`:
/// that `kyber` is the key to seal to it with, from now until
/// `expires` (in seconds since 1970), unless one of a higher `seq` is
/// seen; said along the way of the number `bind`, or from an address
/// (nothing).
pub fn announce(
	identity: &slhdsa::SecretKey,
	kyber: &[u8; mlkem::EK_LEN],
	(seq, expires): (u64, u64),
	bind: u64,
) -> Vec<u8> {
	let mut out = Vec::with_capacity(ANNOUNCE_LEN);
	out.extend_from_slice(identity.public_key());
	out.extend_from_slice(kyber);
	out.extend_from_slice(&seq.to_le_bytes());
	out.extend_from_slice(&expires.to_le_bytes());
	out.extend_from_slice(&bind.to_le_bytes());
	let signature = identity.sign(&out[SIGNED], CTX_ANNOUNCE);
	out.extend_from_slice(&signature[..]);
	out
}

/// The signature of an announcement, `bytes`, to be checked: if they
/// are as long as one.
pub fn announce_check(bytes: &[u8]) -> Option<slhdsa::Check> {
	let whole = bytes.len() == ANNOUNCE_LEN;
	whole.then(|| {
		let (key, signature) = (&bytes[..slhdsa::PK_LEN], &bytes[SIGNED.end..]);
		slhdsa::Check::of(key, &bytes[SIGNED], CTX_ANNOUNCE, signature)
	})
}

/// What an announcement is known by, and asked for by.
pub fn announce_hash(bytes: &[u8]) -> Digest {
	hash_in(Domain::Announced, &[bytes])
}

/// An announcement that was checked: of the right length, signed by the
/// key it carries, and not yet past its time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Announced<'a>(&'a [u8]);

impl<'a> Announced<'a> {
	/// Reads and checks an announcement, at `now` (in seconds since
	/// 1970).
	pub fn read(bytes: &'a [u8], now: u64) -> Option<Announced<'a>> {
		if bytes.len() != ANNOUNCE_LEN {
			return None;
		}
		let said = Announced(bytes);
		let signature = &bytes[SIGNED.end..];
		let sound = said.expires() > now
			&& mlkem::valid_public_key(said.kyber())
			&& slhdsa::verify(said.key(), &bytes[SIGNED], CTX_ANNOUNCE, signature);
		sound.then_some(said)
	}

	pub fn bytes(&self) -> &'a [u8] {
		self.0
	}

	/// The key that signs, of whoever said it.
	pub fn key(&self) -> &'a [u8] {
		&self.0[..slhdsa::PK_LEN]
	}

	/// Whose it is: the hash of that key.
	pub fn id(&self) -> Digest {
		id_of(self.key())
	}

	/// The key to seal to.
	pub fn kyber(&self) -> &'a [u8] {
		&self.0[slhdsa::PK_LEN..slhdsa::PK_LEN + mlkem::EK_LEN]
	}

	fn number(&self, at: usize) -> u64 {
		let from = slhdsa::PK_LEN + mlkem::EK_LEN + 8 * at;
		let bytes = self.0[from..from + 8].try_into().expect("eight bytes");
		u64::from_le_bytes(bytes)
	}

	pub fn seq(&self) -> u64 {
		self.number(0)
	}

	pub fn expires(&self) -> u64 {
		self.number(1)
	}

	/// The number of the way that it is said along, which the wallet
	/// and the node at the end of the way know and nobody else
	/// ([`crate::onion::Hop::bind`]): so that nobody who has it says it
	/// along a way of their own, to be taken for the wallet. Nothing, of
	/// one said from an address.
	pub fn bind(&self) -> u64 {
		self.number(2)
	}
}

/// The id of a sealed message: what it is asked for by, and what its
/// answer names.
pub fn sealed_id(sealed: &[u8]) -> Digest {
	hash_in(Domain::Sealed, &[sealed])
}

/// Whom a sealed message is for, if it is one sent to a wallet.
pub fn sealed_to(sealed: &[u8]) -> Option<Digest> {
	sealed.strip_prefix(&[SENT])?.get(..32)?.try_into().ok()
}

/// The id of the message a sealed message answers, if it is an answer.
pub fn sealed_answers(sealed: &[u8]) -> Option<Digest> {
	sealed.strip_prefix(&[ANSWER])?.get(..32)?.try_into().ok()
}

/// The key a message is sealed under: of the secret agreed and of whom
/// it is for.
fn key_of(secret: &[u8; mlkem::SS_LEN], to: &[u8]) -> [u8; aead::KEY_LEN] {
	let mut input = [0u8; mlkem::SS_LEN + 32];
	input[..mlkem::SS_LEN].copy_from_slice(secret);
	input[mlkem::SS_LEN..].copy_from_slice(to);
	sha3_256(&input)
}

/// What whoever answers signs: the message it answers, the
/// encapsulation the answer is sealed under, its kind and what it
/// says. (So that it is this answer to that message, and no other.)
fn signed_of(answers: &[u8], ct: &[u8], kind: u8, body: &[u8]) -> [u8; 32] {
	let mut h = Sponge::shake256();
	h.absorb(answers).absorb(ct).absorb(&[kind]).absorb(body);
	h.squeezed()
}

/// Seals `body`, of `kind`, to the wallet that announced `to`. Nothing
/// in it says who sends it: it carries `reply`, a key to seal to made
/// for this message alone, which its answer is sealed to. `chance` is
/// 32 random bytes. None if `body` is longer than a message may be.
pub fn seal(
	to: &Announced<'_>,
	reply: &[u8],
	kind: u8,
	body: &[u8],
	chance: &[u8; 32],
) -> Option<Vec<u8>> {
	seal_for(to, &to.id(), reply, kind, body, chance)
}

/// The same, for `id`: the wallet's own, or a name under a name that the
/// wallet is reached by ([`crate::subname::point`]), which the node it is
/// given to passes it on by, and the wallet opens it as.
pub fn seal_for(
	to: &Announced<'_>,
	id: &Digest,
	reply: &[u8],
	kind: u8,
	body: &[u8],
	chance: &[u8; 32],
) -> Option<Vec<u8>> {
	if body.len() > MAX_BODY || reply.len() != mlkem::EK_LEN {
		return None;
	}
	let (secret, ct) = mlkem::encapsulate_with(to.kyber(), chance)?;
	let id = *id;
	let mut inner = Vec::with_capacity(mlkem::EK_LEN + 1 + body.len());
	inner.extend_from_slice(reply);
	inner.push(kind);
	inner.extend_from_slice(body);
	let mut out = Vec::with_capacity(OVERHEAD + body.len());
	out.push(SENT);
	out.extend_from_slice(&id);
	out.extend_from_slice(&ct);
	// (No nonce but nothing: the key is of this encapsulation alone.)
	let key = key_of(&secret, &id);
	let sealed = aead::seal(&key, &[0; aead::NONCE_LEN], &out, &inner);
	out.extend_from_slice(&sealed);
	Some(out)
}

/// Seals the answer to the message of id `answers`, to the key that
/// message carried for it (`reply`), signed by `signer`, the wallet
/// the message was for.
pub fn seal_answer(
	signer: &slhdsa::SecretKey,
	reply: &[u8],
	answers: &Digest,
	kind: u8,
	body: &[u8],
	chance: &[u8; 32],
) -> Option<Vec<u8>> {
	if body.len() > MAX_BODY {
		return None;
	}
	let (secret, ct) = mlkem::encapsulate_with(reply, chance)?;
	let mut inner = Vec::with_capacity(slhdsa::PK_LEN + 1 + body.len() + slhdsa::SIG_LEN);
	inner.extend_from_slice(signer.public_key());
	inner.push(kind);
	inner.extend_from_slice(body);
	let signed = signed_of(answers, &ct, kind, body);
	inner.extend_from_slice(&signer.sign(&signed, CTX_MESSAGE)[..]);
	let mut out = Vec::with_capacity(ANSWER_OVERHEAD + body.len());
	out.push(ANSWER);
	out.extend_from_slice(answers);
	out.extend_from_slice(&ct);
	let key = key_of(&secret, answers);
	let sealed = aead::seal(&key, &[0; aead::NONCE_LEN], &out, &inner);
	out.extend_from_slice(&sealed);
	Some(out)
}

/// A message opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
	/// The message's own id ([`sealed_id`]): what its answer names.
	pub id: Digest,
	/// Who sent it, by a key that was checked: of an answer, the
	/// wallet that answers. Of a message sent to a wallet, nobody: it
	/// does not say.
	pub from: Option<Digest>,
	/// Of an answer: the id of the message it answers.
	pub answers: Option<Digest>,
	/// Of a message sent to a wallet: the key its answer is sealed to.
	pub reply: Vec<u8>,
	pub kind: u8,
	pub body: Vec<u8>,
}

/// Opens a message sealed to the wallet of id `own`, with the key to
/// seal to that it was sealed to. None if it is not for this wallet,
/// was not sealed to this key, or was changed on the way.
pub fn open(kyber: &mlkem::SecretKey, own: &Digest, sealed: &[u8]) -> Option<Opened> {
	if sealed.len() < OVERHEAD || sealed.len() > MAX_SEALED || sealed[0] != SENT {
		return None;
	}
	let (head, rest) = sealed.split_at(1 + 32 + mlkem::CT_LEN);
	let (to, ct) = head[1..].split_at(32);
	if to != own {
		return None;
	}
	let secret = kyber.decapsulate(ct)?;
	let inner = aead::open(&key_of(&secret, to), &[0; aead::NONCE_LEN], head, rest)?;
	let (reply, said) = inner.split_at_checked(mlkem::EK_LEN)?;
	let (kind, body) = said.split_first()?;
	if !mlkem::valid_public_key(reply) {
		return None;
	}
	Some(Opened {
		id: sealed_id(sealed),
		from: None,
		answers: None,
		reply: reply.to_vec(),
		kind: *kind,
		body: body.to_vec(),
	})
}

/// Opens the answer to the message of id `answers`, with the key that
/// message carried for it. None if it is not an answer to that
/// message, was not sealed to that key, was changed on the way, or is
/// not signed by the key it carries: whose that key is, is
/// [`Opened::from`], for whoever sent the message to hold against whom
/// it sent it to.
pub fn open_answer(reply: &mlkem::SecretKey, answers: &Digest, sealed: &[u8]) -> Option<Opened> {
	let (opened, check) = answer_opened(reply, answers, sealed)?;
	check.run().then_some(opened)
}

/// The signature of the answer to the message of id `answers`, to be
/// checked: once it is opened with the key that message carried for it.
/// None, if it is no answer to that message, or does not open.
pub fn answer_check(
	reply: &mlkem::SecretKey,
	answers: &Digest,
	sealed: &[u8],
) -> Option<slhdsa::Check> {
	Some(answer_opened(reply, answers, sealed)?.1)
}

/// The answer opened, and its signature, to be checked.
fn answer_opened(
	reply: &mlkem::SecretKey,
	answers: &Digest,
	sealed: &[u8],
) -> Option<(Opened, slhdsa::Check)> {
	let short = sealed.len() < ANSWER_OVERHEAD;
	if short || sealed.len() > MAX_SEALED || sealed[0] != ANSWER {
		return None;
	}
	let (head, rest) = sealed.split_at(1 + 32 + mlkem::CT_LEN);
	let (of, ct) = head[1..].split_at(32);
	if of != answers {
		return None;
	}
	let secret = reply.decapsulate(ct)?;
	let inner = aead::open(&key_of(&secret, of), &[0; aead::NONCE_LEN], head, rest)?;
	let (key, said) = inner.split_at_checked(slhdsa::PK_LEN)?;
	let at = said.len().checked_sub(slhdsa::SIG_LEN)?;
	let (said, signature) = said.split_at_checked(at)?;
	let (kind, body) = said.split_first()?;
	let signed = signed_of(of, ct, *kind, body);
	let check = slhdsa::Check::of(key, &signed, CTX_MESSAGE, signature);
	let opened = Opened {
		id: sealed_id(sealed),
		from: Some(id_of(key)),
		answers: Some(*answers),
		reply: Vec::new(),
		kind: *kind,
		body: body.to_vec(),
	};
	Some((opened, check))
}

/// Which of `nodes` nodes a wallet of id `id` is to be reached at in
/// the epoch `epoch` (the chain's height over the length of one): up
/// to three of them, each chosen by a hash of the id, the epoch and a
/// count, none twice. Whoever has the id and the nodes finds the same,
/// and at every epoch they are others.
pub fn points(id: &Digest, epoch: u32, nodes: usize) -> Vec<usize> {
	let mut chosen: Vec<usize> = Vec::with_capacity(3);
	let mut k = 0u32;
	while chosen.len() < nodes.min(3) {
		let drawn = hash_in(Domain::Point, &[id, &epoch.to_le_bytes(), &k.to_le_bytes()]);
		let drawn = u32::from_le_bytes(drawn[..4].try_into().expect("four bytes"));
		let index = drawn as usize % nodes;
		if !chosen.contains(&index) {
			chosen.push(index);
		}
		k += 1;
	}
	chosen
}

/// For how many blocks either side of where one epoch gives way to
/// the next a wallet is reached by the nodes of both: so that whoever
/// sends may be a block or two ahead or behind.
pub const OVERLAP: u32 = 2;

/// The epochs a wallet is to be reached by the nodes of, when the
/// chain is `height` blocks high: the one that height is of, and for
/// [`OVERLAP`] blocks either side of where one epoch gives way to the
/// next, the other too.
pub fn reached_epochs(height: u32) -> Vec<u32> {
	let (epoch, into) = (height / EPOCH, height % EPOCH);
	let mut epochs = vec![epoch];
	if into < OVERLAP && epoch > 0 {
		epochs.push(epoch - 1);
	}
	if into >= EPOCH - OVERLAP {
		epochs.push(epoch + 1);
	}
	epochs
}

/// Which of `nodes` nodes a wallet of id `id` is to be reached at when
/// the chain is `height` blocks high: those of each epoch it is to be
/// reached by the nodes of, none twice, those of its own epoch first.
pub fn reached_points(id: &Digest, height: u32, nodes: usize) -> Vec<usize> {
	let mut all: Vec<usize> = Vec::new();
	for epoch in reached_epochs(height) {
		for point in points(id, epoch, nodes) {
			if !all.contains(&point) {
				all.push(point);
			}
		}
	}
	all
}

#[cfg(test)]
mod test {
	use crate::consensus::EPOCH;
	use crate::mlkem;
	use crate::sealed::{
		ANNOUNCE_LEN, ANSWER_OVERHEAD, Announced, KIND_SLATE, MAX_BODY, OVERHEAD, OVERLAP, SIGNED,
		announce, announce_hash, id_of, identity, open, open_answer, points, reached_epochs,
		reached_points, seal, seal_answer, sealed_answers, sealed_id, sealed_to,
	};
	use crate::slhdsa;

	type Wallet = (slhdsa::SecretKey, mlkem::SecretKey);

	fn wallet(seed: u8) -> Wallet {
		(
			slhdsa::keygen(&[seed; 32]),
			mlkem::keygen(&[seed.wrapping_add(100); 64]),
		)
	}

	fn said(w: &Wallet, seq: u64, expires: u64) -> Vec<u8> {
		let kyber = w.1.public_key().try_into().unwrap();
		announce(&w.0, kyber, (seq, expires), 0)
	}

	#[test]
	fn sealed_identity() {
		// A wallet's key that signs is of its seed: the same each time,
		// and another of another seed.
		let one = identity(&[1; 32]);
		assert_eq!(one.public_key(), identity(&[1; 32]).public_key());
		assert_ne!(one.public_key(), identity(&[2; 32]).public_key());
		assert_eq!(
			id_of(one.public_key()),
			id_of(identity(&[1; 32]).public_key())
		);
	}

	#[test]
	fn sealed_epochs() {
		// Where one epoch gives way to the next a wallet is reached by
		// the nodes of both: whoever sends, a few blocks ahead of it or
		// behind, finds it at the nodes its own chain says.
		assert_eq!(reached_epochs(0), [0]);
		assert_eq!(reached_epochs(OVERLAP), [0]);
		assert_eq!(reached_epochs(EPOCH - OVERLAP - 1), [0]);
		assert_eq!(reached_epochs(EPOCH - OVERLAP), [0, 1]);
		assert_eq!(reached_epochs(EPOCH - 1), [0, 1]);
		assert_eq!(reached_epochs(EPOCH), [1, 0]);
		assert_eq!(reached_epochs(EPOCH + OVERLAP - 1), [1, 0]);
		assert_eq!(reached_epochs(EPOCH + OVERLAP), [1]);
		assert_eq!(reached_epochs(7 * EPOCH + 70), [7]);
		let id = id_of(slhdsa::keygen(&[5; 32]).public_key());
		for height in 0..3 * EPOCH {
			let reached = reached_points(&id, height, 50);
			let near = height.saturating_sub(OVERLAP)..=height + OVERLAP;
			for theirs in near {
				let looked = points(&id, theirs / EPOCH, 50);
				let found = looked.iter().all(|point| reached.contains(point));
				assert!(found, "at {}, a sender at {}", height, theirs);
			}
			assert!(reached.len() <= 6);
			assert_eq!(reached[..3], points(&id, height / EPOCH, 50)[..]);
		}
		// Mostly it is three nodes, and never one twice: and of two
		// nodes, both.
		assert_eq!(reached_points(&id, 70, 50).len(), 3);
		let mut of_two = reached_points(&id, EPOCH, 2);
		of_two.sort_unstable();
		assert_eq!(of_two, [0, 1]);
	}

	#[test]
	fn sealed_fuzz() {
		// What a wallet announces, and a great many things that are
		// nearly that: nothing that is read brings a relay to a stop,
		// and nothing is taken for an announcement but what was signed.
		let alice = wallet(1);
		let bytes = said(&alice, 7, 2000);
		crate::testing::fuzz_decoder(
			"Announced::read",
			std::slice::from_ref(&bytes),
			300,
			|tried| {
				let read = Announced::read(tried, 1000)?;
				let _ = (read.seq(), read.expires(), read.bind());
				assert_eq!(tried, &bytes[..], "an announcement that was not signed");
				Some(None)
			},
		);
		// A message sealed to a wallet, and the answer to it: opened by
		// whom each is for, as it was sealed and as nothing else.
		let bob = wallet(2);
		let bob_said_bytes = said(&bob, 1, 5000);
		let bob_said = Announced::read(&bob_said_bytes, 1000).unwrap();
		let reply = mlkem::keygen(&[7; 64]);
		let sent = seal(
			&bob_said,
			reply.public_key(),
			KIND_SLATE,
			b"a slate",
			&[9; 32],
		)
		.unwrap();
		let got = open(&bob.1, &bob_said.id(), &sent).unwrap();
		crate::testing::fuzz_decoder(
			"sealed::open",
			std::slice::from_ref(&sent),
			2_000,
			|tried| {
				let _ = (sealed_to(tried), sealed_id(tried), sealed_answers(tried));
				open(&bob.1, &bob_said.id(), tried)?;
				assert_eq!(tried, &sent[..], "a message that was not sealed so");
				Some(None)
			},
		);
		let answer =
			seal_answer(&bob.0, &got.reply, &got.id, KIND_SLATE, b"yes", &[4; 32]).unwrap();
		crate::testing::fuzz_decoder("open_answer", std::slice::from_ref(&answer), 300, |tried| {
			let opened = open_answer(&reply, &got.id, tried)?;
			let _ = opened.kind;
			Some(None)
		});
		let _ = (sealed_to(&bytes), sealed_id(&bytes), announce_hash(&bytes));
		crate::testing::fuzz_decoder("sealed_to", &[bytes], 2_000, |tried| {
			let _ = (sealed_to(tried), sealed_id(tried), sealed_answers(tried));
			Some(None)
		});
	}

	#[test]
	fn sealed_announced() {
		// An announcement is taken from the key that signed it, while it
		// holds; changed anywhere, or past its time, it is nothing.
		let alice = wallet(1);
		let bytes = said(&alice, 7, 2000);
		assert_eq!(bytes.len(), ANNOUNCE_LEN);
		let read = Announced::read(&bytes, 1000).unwrap();
		assert_eq!((read.seq(), read.expires(), read.bind()), (7, 2000, 0));
		let kyber = alice.1.public_key().try_into().unwrap();
		let bound = announce(&alice.0, kyber, (7, 2000), 99);
		assert_eq!(
			Announced::read(&bound, 1000).map(|read| read.bind()),
			Some(99)
		);
		assert_eq!(read.id(), id_of(alice.0.public_key()));
		assert_eq!(read.kyber(), alice.1.public_key());
		assert_eq!(read.bytes(), &bytes[..]);
		assert_eq!(Announced::read(&bytes, 2000), None);
		assert_eq!(Announced::read(&bytes[1..], 1000), None);
		assert_ne!(announce_hash(&bytes), announce_hash(&said(&alice, 8, 2000)));
		// Each part of it is under the signature: the key to seal to
		// and the numbers; and the key that signs is the id.
		let places = [
			0,
			slhdsa::PK_LEN,
			SIGNED.end - 20,
			SIGNED.end - 12,
			SIGNED.end - 4,
		];
		for at in places.into_iter().chain([SIGNED.end, ANNOUNCE_LEN - 1]) {
			let mut changed = bytes.clone();
			changed[at] ^= 1;
			assert_eq!(Announced::read(&changed, 1000), None, "byte {}", at);
		}
	}

	#[test]
	fn sealed_sent() {
		// A message sealed to a wallet is opened by it and by nobody
		// else, and changed on the way it is nothing. It says nothing
		// of who sent it: only a key to answer to.
		let (alice, bob, carol) = (wallet(1), wallet(2), wallet(3));
		let to_bob = said(&bob, 1, 5000);
		let bob_said = Announced::read(&to_bob, 1000).unwrap();
		let reply = mlkem::keygen(&[7; 64]);
		let key = reply.public_key();
		let sealed = seal(&bob_said, key, KIND_SLATE, b"a slate", &[9; 32]).unwrap();
		assert_eq!(sealed.len(), OVERHEAD + 7);
		let whom = (sealed_to(&sealed), sealed_answers(&sealed));
		assert_eq!(whom, (Some(bob_said.id()), None));
		let opened = open(&bob.1, &bob_said.id(), &sealed).unwrap();
		let what = (opened.from, opened.kind, &opened.body[..]);
		assert_eq!(what, (None, KIND_SLATE, &b"a slate"[..]));
		assert_eq!((opened.id, &opened.reply[..]), (sealed_id(&sealed), key));
		// Nothing of Alice is in it, sealed or opened.
		let hers = alice.0.public_key();
		assert!(!sealed.windows(32).any(|w| w == &hers[..32]));
		// Not for Carol, nor to be opened with her key; nor with a key
		// of Bob's that it was not sealed to.
		let carol_id = id_of(carol.0.public_key());
		assert_eq!(open(&carol.1, &carol_id, &sealed), None);
		assert_eq!(open(&carol.1, &bob_said.id(), &sealed), None);
		let other = mlkem::keygen(&[50; 64]);
		assert_eq!(open(&other, &bob_said.id(), &sealed), None);
		// Changed anywhere, or cut short.
		let places = [0, 1, 20, 40, 1 + 32 + mlkem::CT_LEN, sealed.len() - 1];
		for at in places {
			let mut changed = sealed.clone();
			changed[at] ^= 1;
			assert_eq!(open(&bob.1, &bob_said.id(), &changed), None, "byte {}", at);
		}
		let cut = &sealed[..sealed.len() - 1];
		assert_eq!(open(&bob.1, &bob_said.id(), cut), None);
		// No longer than a message may be; and a key to answer to that
		// is one.
		let long = vec![0; MAX_BODY + 1];
		assert_eq!(seal(&bob_said, key, KIND_SLATE, &long, &[9; 32]), None);
		assert!(seal(&bob_said, key, KIND_SLATE, &long[1..], &[9; 32]).is_some());
		assert_eq!(seal(&bob_said, &key[1..], KIND_SLATE, b"x", &[9; 32]), None);
	}

	#[test]
	fn sealed_answered() {
		// The answer to a message goes to the key the message carried,
		// and says who answers, by a key that is checked: whoever sent
		// the message takes it from the wallet it sent to, and from no
		// other. It answers that message and no other.
		let (bob, carol) = (wallet(2), wallet(3));
		let bob_said_bytes = said(&bob, 1, 5000);
		let bob_said = Announced::read(&bob_said_bytes, 1000).unwrap();
		let reply = mlkem::keygen(&[7; 64]);
		let key = reply.public_key();
		let sent = seal(&bob_said, key, KIND_SLATE, b"a slate", &[9; 32]).unwrap();
		let got = open(&bob.1, &bob_said.id(), &sent).unwrap();
		let body = b"its answer";
		let answer = seal_answer(&bob.0, &got.reply, &got.id, KIND_SLATE, body, &[4; 32]).unwrap();
		assert_eq!(answer.len(), ANSWER_OVERHEAD + 10);
		let whom = (sealed_answers(&answer), sealed_to(&answer));
		assert_eq!(whom, (Some(got.id), None));
		let back = open_answer(&reply, &got.id, &answer).unwrap();
		let bobs = Some(id_of(bob.0.public_key()));
		assert_eq!((back.from, back.answers), (bobs, Some(got.id)));
		let what = (back.kind, &back.body[..], back.reply.len());
		assert_eq!(what, (KIND_SLATE, &body[..], 0));
		// Carol, who saw the message pass, answers in Bob's place: it
		// opens, and is Carol's. (Whoever sent the message holds that
		// against whom it sent it to.)
		let forged = seal_answer(&carol.0, key, &got.id, KIND_SLATE, b"pay me", &[4; 32]).unwrap();
		let forger = open_answer(&reply, &got.id, &forged).unwrap().from;
		assert_eq!(forger, Some(id_of(carol.0.public_key())));
		// Not the answer to another message; not to be opened with
		// another key; not changed; and no message sent to a wallet.
		let other = sealed_id(b"another message");
		assert_eq!(open_answer(&reply, &other, &answer), None);
		let wrong = mlkem::keygen(&[8; 64]);
		assert_eq!(open_answer(&wrong, &got.id, &answer), None);
		for at in [0, 5, 1 + 32 + mlkem::CT_LEN + 3, answer.len() - 1] {
			let mut changed = answer.clone();
			changed[at] ^= 1;
			assert_eq!(open_answer(&reply, &got.id, &changed), None, "byte {}", at);
		}
		assert_eq!(open_answer(&reply, &got.id, &sent), None);
		assert_eq!(open(&bob.1, &bob_said.id(), &answer), None);
	}

	#[test]
	fn sealed_points() {
		// A wallet's points are of its id and the epoch: the same for
		// whoever reckons them, others at another epoch, as many as
		// there are nodes up to three, and none twice.
		let id = id_of(slhdsa::keygen(&[1; 32]).public_key());
		let other = id_of(slhdsa::keygen(&[2; 32]).public_key());
		assert_eq!(points(&id, 5, 2).len(), 2);
		assert_eq!(points(&id, 5, 1), [0]);
		assert_eq!(points(&id, 5, 0), [] as [usize; 0]);
		let at = points(&id, 5, 50);
		assert_eq!(at.len(), 3);
		assert_eq!(at, points(&id, 5, 50));
		assert!(at[0] != at[1] && at[1] != at[2] && at[0] != at[2]);
		assert!(at.iter().all(|i| *i < 50));
		assert_ne!(at, points(&id, 6, 50));
		assert_ne!(at, points(&other, 5, 50));
	}
}
