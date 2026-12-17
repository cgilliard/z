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
//! # Who a relay is
//!
//! A relay is known by the hash of its key that signs (SLH-DSA), as a
//! wallet is ([`crate::sealed::id_of`]): it is the key of the wallet of
//! the node that relays, and the consensus file lists it by that and
//! where it is. A signature of that key is a third of a second to
//! make, so a relay signs nothing as a way is opened. About once a day
//! it makes a **handshake key** (ML-KEM-768) and signs a certificate of
//! it ([`Handshakes`]): and it shows that it is the relay by opening
//! what was sealed to that key.
//!
//! # Agreeing keys
//!
//! Whoever opens a way sends a key made for this relay of this way
//! alone, and the serial of the relay's certificate, if it holds one
//! ([`Opening`]). The relay seals a secret to that key and answers with
//! what it sealed, and with its certificate if another serial came than
//! its last ([`answer`]). Of that secret both have the **first keys**,
//! which anyone at the relay's address would have too.
//!
//! Whoever opens the way then checks the certificate, seals a second
//! secret to the handshake key, and sends what it sealed with the next
//! thing that it says ([`Agreed::keyed`], [`Pending::keyed`]): under
//! the first keys, and what it says under the **keys** of both secrets,
//! which only the relay that the list names can have. Everything after
//! is under those. Whoever answers in the relay's stead reads nothing
//! and answers nothing that is taken. Whoever opens the way signs
//! nothing, and is nobody to the relay.
//!
//! The keys agreed are of the way alone, and gone with it: what went
//! along it cannot be read afterwards by anyone who then takes a relay,
//! its handshake key, or a wallet.

use crate::aead;
use crate::hash::Digest;
use crate::keccak::Sponge;
use crate::sealed::id_of;
use crate::{mlkem, slhdsa};
use std::fmt;

/// What whoever opens a way sends a relay: a key to seal to (ML-KEM-768)
/// made for it, 32 bytes of chance, and the serial of the certificate
/// of the relay's that it holds (nothing, if it holds none).
pub const HELLO_LEN: usize = mlkem::EK_LEN + 32 + 8;
/// What the relay answers: what it sealed to the key that it was sent,
/// and a tag of the keys so agreed. And after it, its certificate, where
/// whoever opens the way does not hold the last.
pub const SEALED_LEN: usize = mlkem::CT_LEN + 32;
/// (Which is one datagram.)
const _: () = assert!(SEALED_LEN <= crate::way::STEPPED);
/// A certificate: the relay's key that signs, its handshake key, the
/// serial, the time it holds until (in seconds), and the signature.
pub const CERT_LEN: usize = slhdsa::PK_LEN + mlkem::EK_LEN + 16 + slhdsa::SIG_LEN;
/// The longest answer.
pub const ANSWER_LEN: usize = SEALED_LEN + CERT_LEN;
/// What whoever opens the way sends next: the serial of the handshake
/// key that it sealed its second secret to, and what it sealed.
pub const KEYED_LEN: usize = 8 + mlkem::CT_LEN;

/// What a certificate's signature is under.
const CONTEXT: &[u8] = b"tab way key";

/// How long a handshake key is the relay's last, and how much longer
/// its certificate holds: in seconds. A way opened to a key that is no
/// more the last is opened still.
pub const HANDSHAKE_FOR: u64 = 24 * 3600;
pub const HANDSHAKE_OVER: u64 = 3600;
/// How long a certificate is to hold yet, for a way to be opened by it.
const HOLDS_YET: u64 = 60;

/// How much longer what is sent is than what it says: so that the relay
/// that it is for knows that it is what was sent, whole.
pub const SEAL: usize = aead::TAG_LEN;

/// A relay's handshake key, as whoever opens a way through it holds it:
/// of a certificate that was checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert {
	key: Vec<u8>,
	pub serial: u64,
	pub until: u64,
}

impl Cert {
	/// Whether it holds long enough yet, at `now` (in seconds), for a way
	/// to be opened by it.
	pub fn holds(&self, now: u64) -> bool {
		self.until > now + HOLDS_YET
	}
}

/// The handshake key that `cert` is a certificate of, if it is one of
/// the relay of the id `relay` and holds at `now` (in seconds).
pub fn certified(relay: &Digest, cert: &[u8], now: u64) -> Option<Cert> {
	if cert.len() != CERT_LEN {
		return None;
	}
	let (signed, signature) = cert.split_at(CERT_LEN - slhdsa::SIG_LEN);
	let (signer, rest) = signed.split_at(slhdsa::PK_LEN);
	let (key, numbers) = rest.split_at(mlkem::EK_LEN);
	let number = |at: usize| u64::from_le_bytes(numbers[at..at + 8].try_into().expect("8 bytes"));
	let cert = Cert {
		key: key.to_vec(),
		serial: number(0),
		until: number(8),
	};
	// (Nor one that holds until later than any does that was made by
	// now, with an hour for a clock that is ahead: a key is not held to
	// for longer than a relay keeps it.)
	let most = now + HANDSHAKE_FOR + HANDSHAKE_OVER + HANDSHAKE_OVER;
	let holds = id_of(signer) == *relay && cert.serial > 0 && cert.holds(now);
	let holds = holds && cert.until <= most;
	(holds && slhdsa::verify(signer, signed, CONTEXT, signature)).then_some(cert)
}

/// One handshake key of a relay's: the key, its serial, since when and
/// until when it holds, and its certificate.
#[derive(Clone)]
pub struct Held {
	key: mlkem::SecretKey,
	serial: u64,
	since: u64,
	until: u64,
	cert: Vec<u8>,
}

impl Held {
	/// A handshake key of the relay whose key that signs is `identity`,
	/// from `now` (in seconds): made and signed, which is a third of a
	/// second's work. `chance` is 64 random bytes. Its serial is the time,
	/// so that a relay that begins again has a later one.
	pub fn new(identity: &slhdsa::SecretKey, chance: &[u8; 64], now: u64) -> Self {
		let key = mlkem::keygen(chance);
		let (serial, until) = (now.max(1), now + HANDSHAKE_FOR + HANDSHAKE_OVER);
		let mut cert = Vec::with_capacity(CERT_LEN);
		cert.extend_from_slice(identity.public_key());
		cert.extend_from_slice(key.public_key());
		cert.extend_from_slice(&serial.to_le_bytes());
		cert.extend_from_slice(&until.to_le_bytes());
		let signature = identity.sign(&cert, CONTEXT);
		cert.extend_from_slice(&signature[..]);
		Self {
			key,
			serial,
			since: now,
			until,
			cert,
		}
	}
}

impl Held {
	/// As it is kept in a file, for the relay to have it when it begins
	/// again: its serial, since when and until when it holds, the key,
	/// and its certificate.
	pub fn to_bytes(&self) -> Vec<u8> {
		let numbers = [self.serial, self.since, self.until];
		let mut bytes: Vec<u8> = numbers
			.iter()
			.flat_map(|number| number.to_le_bytes())
			.collect();
		bytes.extend_from_slice(self.key.to_bytes());
		bytes.extend_from_slice(&self.cert);
		bytes
	}

	/// The handshake key that was kept as `bytes`: if it is whole, its
	/// certificate is of the relay of the id `relay` and of this key, and
	/// it holds yet at `now` (in seconds).
	pub fn from_bytes(bytes: &[u8], relay: &Digest, now: u64) -> Option<Self> {
		let (numbers, rest) = bytes.split_at_checked(24)?;
		let (key, cert) = rest.split_at_checked(mlkem::DK_LEN)?;
		let number = |at: usize| u64::from_le_bytes(numbers[at..at + 8].try_into().expect("8"));
		let key = mlkem::SecretKey::from_bytes(key)?;
		let certified = certified(relay, cert, now)?;
		let (serial, since, until) = (number(0), number(8), number(16));
		// (And the key opens what is sealed to it: it is the one that
		// the certificate is of, whole.)
		let (secret, sealed) = mlkem::encapsulate_with(&certified.key, &[0; 32])?;
		let same = certified.key == key.public_key()
			&& key.decapsulate(&sealed) == Some(secret)
			&& (certified.serial, certified.until) == (serial, until)
			&& since <= now;
		same.then(|| Self {
			key,
			serial,
			since,
			until,
			cert: cert.to_vec(),
		})
	}
}

/// The handshake keys of a relay: its last, and those before it whose
/// certificates hold yet.
#[derive(Clone)]
pub struct Handshakes {
	held: Vec<Held>,
}

impl fmt::Debug for Handshakes {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("Handshakes(..)")
	}
}

impl Handshakes {
	pub fn new(first: Held) -> Self {
		Self { held: vec![first] }
	}

	fn last(&self) -> &Held {
		self.held.last().expect("a key at the least")
	}

	/// Whether another key is to be made, at `now` (in seconds).
	pub fn due(&self, now: u64) -> bool {
		now >= self.last().since + HANDSHAKE_FOR
	}

	/// `next` is the last key from now on; and those that hold no more,
	/// at `now`, are dropped.
	pub fn renew(&mut self, next: Held, now: u64) {
		self.held.retain(|held| held.until > now);
		self.held.push(next);
	}

	/// The serial of the last key.
	pub fn serial(&self) -> u64 {
		self.last().serial
	}

	/// The last key, as it is kept in a file ([`Held::to_bytes`]).
	pub fn kept(&self) -> Vec<u8> {
		self.last().to_bytes()
	}
}

/// Keys, a number to go on from, and a tag: of what both ends have, in
/// that order.
fn derived(label: &[u8], parts: &[&[u8]]) -> (Hop, [u8; 32], [u8; 32]) {
	let mut sponge = Sponge::shake256();
	sponge.absorb(label);
	parts.iter().for_each(|part| {
		sponge.absorb(part);
	});
	let keys: [u8; 224] = sponge.squeezed();
	let key = |at: usize| keys[32 * at..32 * at + 32].try_into().expect("32 bytes");
	let (turns, jump) = counted(&key(5));
	let hop = Hop {
		out: key(0),
		out_seal: key(1),
		back: key(2),
		back_seal: key(3),
		turns,
		jump,
	};
	(hop, key(5), key(6))
}

/// How a relay turns counts, going out and coming back, each with a key
/// and a number of its own ([`Turn`]); and how far further on than it
/// must it begins what it says back, less than [`JUMP`]
/// ([`Hop::begun_back`]): of what both ends have, `chain`, and nobody
/// else, so that they are the same of the first keys as of the keys,
/// which are of it. (What is sent to a relay with the first keys, as the
/// keys are, and then with the keys, is of one count, held to one window
/// by the relays before it.)
fn counted(chain: &[u8; 32]) -> ([Turn; 2], u64) {
	let mut sponge = Sponge::shake256();
	sponge.absorb(b"tab way count").absorb(chain);
	let mut turn = || {
		let key: [u8; 32] = sponge.squeezed();
		let offset: [u8; 8] = sponge.squeezed();
		Turn {
			key,
			offset: u64::from_le_bytes(offset) % SPAN,
		}
	};
	let turns = [turn(), turn()];
	let jump: [u8; 8] = sponge.squeezed();
	(turns, u64::from_le_bytes(jump) % JUMP)
}

/// The first keys: of the secret sealed to the key of whoever opens
/// the way, and of the exchange.
fn first_keys(secret: &[u8], hello: &[u8], sealed: &[u8]) -> (Hop, [u8; 32], [u8; 32]) {
	derived(b"tab way 1", &[secret, hello, sealed])
}

/// The keys: of the first, and of the secret sealed to the relay's
/// handshake key.
fn keys(chain: &[u8; 32], secret: &[u8], keyed: &[u8]) -> Hop {
	let (turns, jump) = counted(chain);
	Hop {
		turns,
		jump,
		..derived(b"tab way 2", &[chain, secret, keyed]).0
	}
}

/// Whoever opens a way's half of the agreeing of keys with a relay,
/// until the relay has answered.
#[derive(Clone)]
pub struct Opening {
	key: mlkem::SecretKey,
	hello: [u8; HELLO_LEN],
}

/// What whoever opens a way has of a relay that answered: the first
/// keys, the keys, and what is to be sent to the relay for it to have
/// the keys too ([`KEYED_LEN`]). And the relay's certificate, if it
/// sent one: to be kept.
#[derive(Debug)]
pub struct Agreed {
	pub first: Hop,
	pub hop: Hop,
	pub keyed: [u8; KEYED_LEN],
	pub cert: Option<Cert>,
}

impl Opening {
	/// Begins: `chance` is 96 random bytes, and `serial` that of the
	/// certificate of the relay's that is held, or nothing.
	pub fn new(chance: &[u8; 96], serial: u64) -> Self {
		let key = mlkem::keygen(chance[..64].try_into().expect("64 bytes"));
		Self::with(key, chance[64..].try_into().expect("32 bytes"), serial)
	}

	/// Begins with a key that was made already, for this alone: `chance`
	/// is 32 random bytes.
	pub fn with(key: mlkem::SecretKey, chance: &[u8; 32], serial: u64) -> Self {
		let mut hello = [0; HELLO_LEN];
		hello[..mlkem::EK_LEN].copy_from_slice(key.public_key());
		hello[mlkem::EK_LEN..mlkem::EK_LEN + 32].copy_from_slice(chance);
		hello[mlkem::EK_LEN + 32..].copy_from_slice(&serial.to_le_bytes());
		Self { key, hello }
	}

	/// What is sent to the relay.
	pub fn hello(&self) -> &[u8; HELLO_LEN] {
		&self.hello
	}

	/// The relay's answer, `answer`: what is agreed with it, if it
	/// answered this opening, and its handshake key is known: by the
	/// certificate that it sent, which is to be of the relay of the id
	/// `relay` and to hold at `now` (in seconds), or else by `held`, the
	/// one that is held. `chance` is 32 random bytes.
	pub fn agreed(
		&self,
		relay: &Digest,
		answer: &[u8],
		held: Option<&Cert>,
		chance: &[u8; 32],
		now: u64,
	) -> Option<Agreed> {
		let (sealed, cert) = answer.split_at_checked(SEALED_LEN)?;
		let (sealed, tag) = sealed.split_at(mlkem::CT_LEN);
		let (first, chain, tagged) =
			first_keys(&self.key.decapsulate(sealed)?, &self.hello, sealed);
		if tagged != tag {
			return None;
		}
		let sent = match cert.is_empty() {
			true => None,
			false => Some(certified(relay, cert, now)?),
		};
		let cert = sent.as_ref().or(held.filter(|held| held.holds(now)))?;
		let (secret, to_key) = mlkem::encapsulate_with(&cert.key, chance)?;
		let mut keyed = [0; KEYED_LEN];
		keyed[..8].copy_from_slice(&cert.serial.to_le_bytes());
		keyed[8..].copy_from_slice(&to_key);
		Some(Agreed {
			first,
			hop: keys(&chain, &secret, &keyed),
			keyed,
			cert: sent,
		})
	}
}

/// What a relay has of a way that was opened through it, until whoever
/// opened it has sent its second secret: the first keys, and what the
/// keys are made of with that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
	pub first: Hop,
	chain: [u8; 32],
}

impl Pending {
	/// The keys, of what whoever opened the way sent for them, `keyed`:
	/// none, if it is sealed to no handshake key that the relay holds.
	pub fn keyed(&self, handshakes: &Handshakes, keyed: &[u8]) -> Option<Hop> {
		if keyed.len() != KEYED_LEN {
			return None;
		}
		let serial = u64::from_le_bytes(keyed[..8].try_into().expect("8 bytes"));
		let held = handshakes.held.iter().find(|held| held.serial == serial)?;
		Some(keys(
			&self.chain,
			&held.key.decapsulate(&keyed[8..])?,
			keyed,
		))
	}
}

/// A relay's answer to `hello`: its side of the first keys, and what is
/// sent back. `chance` is 32 random bytes. None, if the hello is none.
pub fn answer(
	handshakes: &Handshakes,
	hello: &[u8],
	chance: &[u8; 32],
) -> Option<(Pending, Vec<u8>)> {
	if hello.len() != HELLO_LEN {
		return None;
	}
	let (secret, sealed) = mlkem::encapsulate_with(&hello[..mlkem::EK_LEN], chance)?;
	let (first, chain, tag) = first_keys(&secret, hello, &sealed);
	let last = handshakes.last();
	let serial = u64::from_le_bytes(hello[HELLO_LEN - 8..].try_into().expect("8 bytes"));
	let mut out = Vec::with_capacity(ANSWER_LEN);
	out.extend_from_slice(&sealed);
	out.extend_from_slice(&tag);
	if serial != last.serial {
		out.extend_from_slice(&last.cert);
	}
	Some((Pending { first, chain }, out))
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
	/// And how the count of a thing is turned as it passes the relay:
	/// going out, and coming back, each its own ([`Hop::turn`],
	/// [`Hop::turn_back`]). And how far on the relay begins what it says
	/// back ([`Hop::begun_back`]).
	turns: [Turn; 2],
	jump: u64,
}

/// How a count is turned at a relay, one way of a way: the key that the
/// places of a block are shuffled by, and the number that its block is
/// moved by ([`Hop::turn`]).
#[derive(Clone, PartialEq, Eq)]
struct Turn {
	key: [u8; 32],
	offset: u64,
}

impl Turn {
	/// One of nothing, for the tests.
	#[cfg(test)]
	fn blank() -> Self {
		Self {
			key: [0; 32],
			offset: 0,
		}
	}

	/// How the places of the block `block` are shuffled, for each round:
	/// of eight places each, for each half of a place.
	fn rounds(&self, block: u64) -> [u8; 32] {
		let mut sponge = Sponge::shake256();
		sponge.absorb(&self.key).absorb(&block.to_le_bytes());
		sponge.squeezed()
	}

	/// The count `count` on the nearer side, of what it is on the
	/// further ([`Hop::turn`]).
	fn turn(&self, count: u64) -> u64 {
		let (block, slot) = (count >> SLOT_BITS, count as u8 & 63);
		let rounds = self.rounds(block);
		let (mut left, mut right) = (slot >> 3, slot & 7);
		for round in 0..4 {
			(left, right) = (right, left ^ (rounds[round * 8 + right as usize] & 7));
		}
		let block = (block + self.offset) % BLOCKS;
		block << SLOT_BITS | u64::from(left << 3 | right)
	}

	/// The same, undone.
	fn turned(&self, count: u64) -> u64 {
		let (block, slot) = (count >> SLOT_BITS, count as u8 & 63);
		let block = (block + BLOCKS - self.offset) % BLOCKS;
		let rounds = self.rounds(block);
		let (mut left, mut right) = (slot >> 3, slot & 7);
		for round in (0..4).rev() {
			(left, right) = (right ^ (rounds[round * 8 + left as usize] & 7), left);
		}
		block << SLOT_BITS | u64::from(left << 3 | right)
	}

	/// Where a stretch of counts that this turns is to begin, on its
	/// further side, to come after `after` on its nearer: of a block that,
	/// turned, is later than that of `after` by one, and by [`SPAN`], and
	/// by `further` more.
	fn begun(&self, after: u64, further: u64) -> u64 {
		let block = (after >> SLOT_BITS) + 1 + SPAN - self.offset + further;
		(block % BLOCKS) << SLOT_BITS
	}
}

/// How many of the last bits of a count are its place in its block: the
/// rest is the block ([`Hop::turn`]).
pub const SLOT_BITS: u32 = 6;
/// How much a relay moves a block by, at the most ([`Hop::turn`]); and
/// how much further on than that, by chance, at the most, a stretch of
/// counts is begun ([`Hop::begun`]). Each is wide against what the other
/// hides. The jumps are wide against all that two relays of a way see of
/// where stretches begin and end: so that by those they narrow what the
/// relay between them moves blocks by to no less than a quarter of all
/// that it may be. And what a relay moves blocks by is wider still
/// against the jumps, by four times: so that two relays that would test
/// whether a stretch of each is of one way, by whether one is moved from
/// the other by no more than a relay moves, find that as much of ways
/// that are not one as of ways that are, by half. (What they learn is a
/// bit or two for each pair that they test; and that it holds over
/// time; and timing, which no count hides.) Three relays, each moving
/// and jumping by as much as may be, come nowhere near the last block
/// there is, nor what the count of an opening holds
/// ([`crate::way`]).
pub const SPAN: u64 = 1 << 52;
pub const JUMP: u64 = 1 << 50;
const _: () = assert!(4 * (SPAN + JUMP) < BLOCKS >> 2);
/// How many blocks there are.
const BLOCKS: u64 = 1 << (64 - SLOT_BITS);

impl fmt::Debug for Hop {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("Hop(..)")
	}
}

impl Hop {
	/// Keys of nothing, for the tests: of a way that is held, where
	/// nothing is to be sealed or opened along it.
	#[cfg(test)]
	pub(crate) fn blank() -> Hop {
		Hop {
			out: [0; aead::KEY_LEN],
			out_seal: [0; aead::KEY_LEN],
			back: [0; aead::KEY_LEN],
			back_seal: [0; aead::KEY_LEN],
			turns: [Turn::blank(), Turn::blank()],
			jump: 0,
		}
	}

	/// What its blocks are moved by, going out and coming back: for the
	/// tests, which play two relays that would know them.
	#[cfg(test)]
	pub(crate) fn offsets(&self) -> (u64, u64) {
		(self.turns[0].offset, self.turns[1].offset)
	}

	/// The count of a thing going out, as it is on the side of the relay
	/// that is nearer whoever opened the way, of what it is on the
	/// further side: its block ([`SLOT_BITS`]) moved by a number that only
	/// the two who have these keys know, and its place in the block
	/// shuffled, by a keyed permutation (four rounds of halves) of that
	/// block's own. So no two relays of a way, and nobody who watches two
	/// stretches of it, know it for one way by the counts that pass: not
	/// by the number of either, nor by the order that what goes in a block
	/// goes in. What comes back is turned by another key and number
	/// ([`Hop::turn_back`]): so that what goes out and what comes back,
	/// seen on two stretches, are not moved alike either.
	///
	/// But what is of a later block on the further side is of a later
	/// block on the nearer, and of no earlier one on any stretch: so that
	/// a relay holds what passes it to a window of the blocks of late,
	/// and nothing passes it twice with one count, as it would be peeled
	/// or covered with one stream twice ([`crate::way`]). (Blocks are of
	/// so many things each that what is so seen to rise together on two
	/// stretches is no more than what is seen by counting what passes, or
	/// timing it, which no count hides.)
	pub fn turn(&self, count: u64) -> u64 {
		self.turns[0].turn(count)
	}

	/// The count on the further side, of what it is on the nearer:
	/// [`Hop::turn`], undone.
	pub fn turned(&self, count: u64) -> u64 {
		self.turns[0].turned(count)
	}

	/// The same of what comes back: the count of it on the nearer side, of
	/// what it is on the further.
	pub fn turn_back(&self, count: u64) -> u64 {
		self.turns[1].turn(count)
	}

	/// [`Hop::turn_back`], undone.
	pub fn turned_back(&self, count: u64) -> u64 {
		self.turns[1].turned(count)
	}

	/// Where the counts of what goes out to this relay are to begin, of
	/// whoever opens a way that it is added to: of a block that, turned,
	/// is later than that of `after`, the last that went out to the relay
	/// before it, and further on by `chance` ([`JUMP`] of it, at the
	/// most). So that what passes each relay before it rises still, block
	/// by block, though the way goes on; and the count that comes to the
	/// last tells it nothing of how much was sent before it was, nor how
	/// far along it is.
	pub fn begun(&self, after: u64, chance: u64) -> u64 {
		self.turns[0].begun(after, chance % JUMP)
	}

	/// Where the counts of what this relay says back are to begin, after
	/// `after`, the last that the relay before it said back, of its own: so
	/// that what passes that one rises still. Further on by a number of the
	/// keys, which only whoever opened the way knows beside, and which no
	/// relay sees: so that the relays before it and after it, knowing
	/// where it began and where the one before it ended, cannot tell by
	/// them what it moves blocks by.
	pub fn begun_back(&self, after: u64) -> u64 {
		self.turns[1].begun(after, self.jump)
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

	/// The relay takes its wrapping off what goes out, which came to it
	/// with the count `count`: what is left is the next relay's to peel,
	/// with that count turned ([`Hop::turned`]), or, of the last, what was
	/// sent.
	pub fn peel(&self, count: u64, bytes: &mut [u8]) {
		aead::xor_stream(&self.out, 0, &nonce(count), bytes);
	}

	/// The relay puts its wrapping on what comes back, which goes on from
	/// it with the count `count`: the count that it came with, turned
	/// ([`Hop::turn`]).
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

/// How many keys are kept ready for the ways that a node opens
/// ([`Bench::stock`]); and how long what was made beside is kept to be
/// taken, in milliseconds.
const READY: usize = 16;
const MADE_FOR: u64 = 30_000;

/// Something of the agreeing of keys to be made beside: by whoever has
/// let go of the ways, for whoever is to go on once it is made
/// ([`Bench`]). Each is a tenth of a millisecond's work and more, which
/// a relay that many open ways through at once does not do with its
/// chain held.
pub enum Work {
	/// A relay's answer to an opening.
	Answer(Handshakes, Vec<u8>, [u8; 32]),
	/// A relay's keys, of what whoever opened the way sent for them.
	Keyed(Box<Pending>, Handshakes, Vec<u8>),
	/// What whoever opens a way agrees with a relay that answered.
	Agree(Box<Agree>),
}

/// What [`Opening::agreed`] is given.
pub struct Agree {
	opening: Opening,
	relay: Digest,
	answer: Vec<u8>,
	held: Option<Cert>,
	chance: [u8; 32],
	now: u64,
}

/// What was made ([`Work::made`]).
pub enum Made {
	Answer(Option<(Pending, Vec<u8>)>),
	Keyed(Option<Hop>),
	Agreed(Option<Box<Agreed>>),
}

/// What something to be made, or made, is known by: a hash of what it
/// is made of.
fn mark(kind: &[u8], parts: &[&[u8]]) -> [u8; 32] {
	let mut sponge = Sponge::shake256();
	sponge.absorb(b"tab way made").absorb(kind);
	for part in parts {
		sponge
			.absorb(&(part.len() as u64).to_le_bytes())
			.absorb(part);
	}
	sponge.squeezed()
}

impl Work {
	fn mark(&self) -> [u8; 32] {
		match self {
			Work::Answer(_, hello, _) => mark(b"answer", &[hello]),
			Work::Keyed(pending, _, keyed) => mark(b"keyed", &[&pending.chain, keyed]),
			Work::Agree(agree) => mark(b"agree", &[&agree.opening.hello, &agree.answer]),
		}
	}

	/// Makes it: what it is known by, and what was made.
	pub fn made(self) -> ([u8; 32], Made) {
		let mark = self.mark();
		let made = match self {
			Work::Answer(handshakes, hello, chance) => {
				Made::Answer(answer(&handshakes, &hello, &chance))
			}
			Work::Keyed(pending, handshakes, keyed) => {
				Made::Keyed(pending.keyed(&handshakes, &keyed))
			}
			Work::Agree(agree) => {
				let Agree {
					opening,
					relay,
					answer,
					held,
					chance,
					now,
				} = *agree;
				let agreed = opening.agreed(&relay, &answer, held.as_ref(), &chance, now);
				Made::Agreed(agreed.map(Box::new))
			}
		};
		(mark, made)
	}
}

/// Where the agreeing of keys is done for a node's ways: as it is
/// asked for; or, of a node that does it beside ([`Bench::beside`]), by
/// whoever takes what is to be made ([`Bench::take_wanted`]), makes it
/// with the ways let go of ([`Work::made`]), and gives it back
/// ([`Bench::made`]). What asked for it is then asked for again, and
/// finds it made. With the keys that are kept ready for the ways that
/// the node opens, made beside likewise ([`Bench::stock`]).
#[derive(Default)]
pub struct Bench {
	beside: bool,
	made: Vec<([u8; 32], Made, u64)>,
	wanted: Vec<Work>,
	keys: Vec<mlkem::SecretKey>,
}

impl Bench {
	pub fn new() -> Self {
		Self::default()
	}

	/// Keys are agreed beside from now on.
	pub fn beside(&mut self) {
		self.beside = true;
	}

	/// What is to be made, since this was last asked.
	pub fn take_wanted(&mut self) -> Vec<Work> {
		std::mem::take(&mut self.wanted)
	}

	/// What was made, `made`, at `now` (in milliseconds): kept for
	/// whatever asked for it to take, and what was made long ago and
	/// never taken let go of.
	pub fn made(&mut self, made: Vec<([u8; 32], Made)>, now: u64) {
		self.made
			.retain(|(_, _, at)| now.saturating_sub(*at) < MADE_FOR);
		let made = made.into_iter();
		self.made.extend(made.map(|(mark, made)| (mark, made, now)));
	}

	/// How many keys more are to be made, for as many to be ready as are
	/// kept: of a node that agrees keys beside.
	pub fn keys_wanted(&self) -> usize {
		match self.beside {
			true => READY.saturating_sub(self.keys.len()),
			false => 0,
		}
	}

	/// Keys made, each for one opening.
	pub fn stock(&mut self, keys: Vec<mlkem::SecretKey>) {
		self.keys.extend(keys);
		self.keys.truncate(READY);
	}

	/// An opening: with a key that is ready, if there is one, or else
	/// one made now of `chance` (96 random bytes).
	pub fn opening(&mut self, chance: &[u8; 96], serial: u64) -> Opening {
		match self.keys.pop() {
			Some(key) => Opening::with(key, chance[64..].try_into().expect("32"), serial),
			None => Opening::new(chance, serial),
		}
	}

	/// What `work` makes: made now; or, where it is made beside, taken,
	/// if it was made, and else wanted (nothing).
	fn done(&mut self, work: Work) -> Option<Made> {
		if !self.beside {
			return Some(work.made().1);
		}
		let mark = work.mark();
		let Some(at) = self.made.iter().position(|(made, _, _)| *made == mark) else {
			self.wanted.push(work);
			return None;
		};
		Some(self.made.swap_remove(at).1)
	}

	/// [`answer`]: or nothing, where it is to be made beside first.
	pub fn answer(
		&mut self,
		handshakes: &Handshakes,
		hello: &[u8],
		chance: &[u8; 32],
	) -> Option<Option<(Pending, Vec<u8>)>> {
		let work = Work::Answer(handshakes.clone(), hello.to_vec(), *chance);
		match self.done(work)? {
			Made::Answer(made) => Some(made),
			_ => Some(None),
		}
	}

	/// [`Pending::keyed`]: or nothing, where it is to be made beside
	/// first.
	pub fn keyed(
		&mut self,
		pending: &Pending,
		handshakes: &Handshakes,
		keyed: &[u8],
	) -> Option<Option<Hop>> {
		let work = Work::Keyed(
			Box::new(pending.clone()),
			handshakes.clone(),
			keyed.to_vec(),
		);
		match self.done(work)? {
			Made::Keyed(made) => Some(made),
			_ => Some(None),
		}
	}

	/// [`Opening::agreed`]: or nothing, where it is to be made beside
	/// first.
	pub fn agreed(
		&mut self,
		opening: &Opening,
		(relay, answer): (&Digest, &[u8]),
		held: Option<&Cert>,
		chance: &[u8; 32],
		now: u64,
	) -> Option<Option<Agreed>> {
		let agree = Agree {
			opening: opening.clone(),
			relay: *relay,
			answer: answer.to_vec(),
			held: held.cloned(),
			chance: *chance,
			now,
		};
		match self.done(Work::Agree(Box::new(agree)))? {
			Made::Agreed(made) => Some(made.map(|made| *made)),
			_ => Some(None),
		}
	}
}

/// Wraps `said` for the last of `hops` (the nearest first), as the
/// `count`-th thing sent out: sealed for it, then wrapped for each relay
/// before it, the furthest first. Each of those peels its wrapping, and
/// the last opens what is left ([`open`]). With it, the count that it
/// goes to the first relay with: each relay has another, and the last
/// alone has `count` of its own ([`Hop::turned`]).
pub fn wrap(hops: &[Hop], count: u64, said: &[u8]) -> (u64, Vec<u8>) {
	let (last, before) = hops.split_last().expect("a way of a relay at the least");
	let mut wire = last.turn(count);
	let mut bytes = seal_out(last, wire, said);
	for hop in before.iter().rev() {
		wire = hop.turn(wire);
		hop.peel(wire, &mut bytes);
	}
	(wire, bytes)
}

/// `said`, sealed for the relay that these keys are agreed with, which
/// it comes to with the count `wire`.
pub fn seal_out(hop: &Hop, wire: u64, said: &[u8]) -> Vec<u8> {
	aead::seal(&hop.out_seal, &nonce(wire), b"sent", said)
}

/// The last relay of a way opens what came to it with the count
/// `wire`: what was said, if it is whole, and was sent along the way
/// with that count.
pub fn open(hop: &Hop, wire: u64, came: &[u8]) -> Option<Vec<u8>> {
	aead::open(&hop.out_seal, &nonce(wire), b"sent", came)
}

/// The last relay of a way seals what it says back, the `count`-th that
/// it says back, which it sends turned ([`Hop::turn`]): each relay
/// nearer then turns the count again and covers it ([`Hop::cover`]).
pub fn seal_back(hop: &Hop, count: u64, said: &[u8]) -> Vec<u8> {
	aead::seal(&hop.back_seal, &nonce(count), b"back", said)
}

/// Whoever opened the way takes every wrapping off what came back to
/// it with the count `count`, and opens it: what its last relay said,
/// if it is whole.
pub fn unwrap(hops: &[Hop], count: u64, came: &[u8]) -> Option<Vec<u8>> {
	let (last, before) = hops.split_last()?;
	let (mut bytes, mut count) = (came.to_vec(), count);
	for hop in before {
		hop.cover(count, &mut bytes);
		count = hop.turned_back(count);
	}
	let count = last.turned_back(count);
	aead::open(&last.back_seal, &nonce(count), b"back", &bytes)
}

/// For tests, here and elsewhere: the id and the handshake keys of the
/// relay whose key that signs is of the seed `seed`, made at `now` (in
/// seconds). Made once, and kept: a certificate is a signature.
#[cfg(test)]
pub(crate) fn relay_of(seed: u8, now: u64) -> (Digest, Handshakes) {
	use std::sync::{Mutex, PoisonError};
	type Made = Vec<((u8, u64), (Digest, Handshakes))>;
	static MADE: Mutex<Made> = Mutex::new(Vec::new());
	let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
	if let Some((_, relay)) = made.iter().find(|(of, _)| *of == (seed, now)) {
		return relay.clone();
	}
	let key = slhdsa::keygen(&[seed; 32]);
	let held = Held::new(&key, &[seed.wrapping_add(90); 64], now);
	let relay = (id_of(key.public_key()), Handshakes::new(held));
	made.push(((seed, now), relay.clone()));
	relay
}

#[cfg(test)]
mod test {
	use crate::mlkem;
	use crate::onion::{
		ANSWER_LEN, CERT_LEN, HANDSHAKE_FOR, HANDSHAKE_OVER, Handshakes, Held, Hop, KEYED_LEN,
		Opening, SEAL, SEALED_LEN, SLOT_BITS, answer, certified, open, relay_of, seal_back, unwrap,
		wrap,
	};
	use crate::slhdsa;

	const NOW: u64 = 1_000_000;

	/// The hops of a way through relays of these seeds: as whoever
	/// opened it has them, and as the relays have them.
	fn way(seeds: &[u8]) -> (Vec<Hop>, Vec<Hop>) {
		let mut both = (Vec::new(), Vec::new());
		for (at, seed) in seeds.iter().enumerate() {
			let (id, keys) = relay_of(*seed, NOW);
			let opening = Opening::new(&[at as u8 + 40; 96], 0);
			let (pending, answered) = answer(&keys, opening.hello(), &[at as u8 + 60; 32]).unwrap();
			let agreed = opening
				.agreed(&id, &answered, None, &[at as u8 + 80; 32], NOW)
				.unwrap();
			both.0.push(agreed.hop);
			both.1.push(pending.keyed(&keys, &agreed.keyed).unwrap());
		}
		both
	}

	#[test]
	fn onion_agreed() {
		// Keys are agreed with the relay that the list names, and with
		// nobody who answers in its place; and an answer to one opening
		// is no answer to another.
		let ((id, keys), (other_id, other)) = (relay_of(1, NOW), relay_of(2, NOW));
		let opening = Opening::new(&[7; 96], 0);
		let (pending, answered) = answer(&keys, opening.hello(), &[8; 32]).unwrap();
		assert_eq!(answered.len(), ANSWER_LEN);
		let agreed = opening.agreed(&id, &answered, None, &[9; 32], NOW).unwrap();
		// The first keys are both ends' at once: the keys, once the relay
		// has what they are made of. And they are others.
		assert_eq!(agreed.first, pending.first);
		assert_eq!(
			pending.keyed(&keys, &agreed.keyed),
			Some(agreed.hop.clone())
		);
		assert_ne!(agreed.hop, agreed.first);
		assert_eq!(
			agreed.cert.as_ref().map(|cert| cert.serial),
			Some(keys.serial())
		);
		// Whoever answers in its place has the first keys, and not the
		// keys: with its own certificate it is not the relay, and with the
		// relay's it cannot open what is sealed to the relay's key.
		let (_, forged) = answer(&other, opening.hello(), &[8; 32]).unwrap();
		assert!(opening.agreed(&id, &forged, None, &[9; 32], NOW).is_none());
		assert!(
			opening
				.agreed(&other_id, &forged, None, &[9; 32], NOW)
				.is_some()
		);
		let posed = [&forged[..SEALED_LEN], &answered[SEALED_LEN..]].concat();
		let (posing, _) = answer(&other, opening.hello(), &[8; 32]).unwrap();
		let taken = opening.agreed(&id, &posed, None, &[9; 32], NOW).unwrap();
		assert_eq!(taken.first, posing.first);
		assert_ne!(posing.keyed(&other, &taken.keyed), Some(taken.hop));
		// An answer to another opening is none to this.
		let elsewhere = Opening::new(&[10; 96], 0);
		let (again, to_another) = answer(&keys, elsewhere.hello(), &[8; 32]).unwrap();
		assert!(
			opening
				.agreed(&id, &to_another, None, &[9; 32], NOW)
				.is_none()
		);
		assert_ne!(again.first, pending.first);
		// Changed on the way, anywhere, or cut short.
		for at in [
			0,
			mlkem::CT_LEN,
			SEALED_LEN,
			SEALED_LEN + 40,
			ANSWER_LEN - 1,
		] {
			let mut changed = answered.clone();
			changed[at] ^= 1;
			let agreed = opening.agreed(&id, &changed, None, &[9; 32], NOW);
			assert!(agreed.is_none(), "byte {}", at);
		}
		assert!(
			opening
				.agreed(&id, &answered[1..], None, &[9; 32], NOW)
				.is_none()
		);
		assert!(answer(&keys, &opening.hello()[1..], &[8; 32]).is_none());
		// What the keys are made of, changed or cut short, makes none: nor
		// what is sealed to a key that the relay does not hold.
		let mut changed = agreed.keyed;
		changed[KEYED_LEN - 1] ^= 1;
		assert_ne!(pending.keyed(&keys, &changed), Some(agreed.hop.clone()));
		changed = agreed.keyed;
		changed[0] ^= 1;
		assert_eq!(pending.keyed(&keys, &changed), None);
		assert_eq!(pending.keyed(&keys, &agreed.keyed[1..]), None);
		assert_ne!(agreed.hop.bind(), agreed.first.bind());
	}

	#[test]
	fn onion_fuzz() {
		// A relay's answer to whoever opens a way, with the certificate
		// of its handshake key, and a great many things that are nearly
		// that: nothing that is read brings whoever opened the way to a
		// stop, and nothing is taken for a certificate but what the
		// relay signed.
		let (id, keys) = relay_of(1, NOW);
		let opening = Opening::new(&[7; 96], 0);
		let (_, answered) = answer(&keys, opening.hello(), &[8; 32]).unwrap();
		let cert = answered[SEALED_LEN..].to_vec();
		crate::testing::fuzz_decoder(
			"onion::certified",
			std::slice::from_ref(&cert),
			300,
			|tried| {
				certified(&id, tried, NOW)?;
				assert_eq!(tried, &cert[..], "a certificate that was not signed");
				Some(None)
			},
		);
		crate::testing::fuzz_decoder("Opening::agreed", &[answered], 300, |tried| {
			opening
				.agreed(&id, tried, None, &[9; 32], NOW)
				.map(|_| None)
		});
		// And what opens a way, as a relay takes it.
		let hello = opening.hello().to_vec();
		crate::testing::fuzz_decoder("onion::answer", &[hello], 2_000, |tried| {
			super::answer(&keys, tried, &[8; 32]).map(|_| None)
		});
	}

	#[test]
	fn onion_certified() {
		// Whoever holds a relay's certificate says so, and is sent none:
		// and agrees the same keys by the one that it holds. One that
		// holds another, or one that has run out, is sent the last.
		let (id, keys) = relay_of(1, NOW);
		let opening = Opening::new(&[7; 96], 0);
		let (_, answered) = answer(&keys, opening.hello(), &[8; 32]).unwrap();
		let first = opening.agreed(&id, &answered, None, &[9; 32], NOW).unwrap();
		let cert = first.cert.unwrap();
		assert_eq!(
			certified(&id, &answered[SEALED_LEN..], NOW),
			Some(cert.clone())
		);
		let holding = Opening::new(&[7; 96], cert.serial);
		let (pending, short) = answer(&keys, holding.hello(), &[8; 32]).unwrap();
		assert_eq!(short.len(), SEALED_LEN);
		let agreed = holding
			.agreed(&id, &short, Some(&cert), &[9; 32], NOW)
			.unwrap();
		assert_eq!(agreed.cert, None);
		assert_eq!(pending.keyed(&keys, &agreed.keyed), Some(agreed.hop));
		assert!(holding.agreed(&id, &short, None, &[9; 32], NOW).is_none());
		let stale = Opening::new(&[7; 96], cert.serial + 1);
		let (_, whole) = answer(&keys, stale.hello(), &[8; 32]).unwrap();
		assert_eq!(whole.len(), ANSWER_LEN);
		// A certificate holds until its time, less a little; is of the
		// relay that signed it and no other; and is whole.
		let until = NOW + HANDSHAKE_FOR + HANDSHAKE_OVER;
		assert_eq!(cert.until, until);
		assert!(cert.holds(until - 61) && !cert.holds(until - 60));
		let late = holding.agreed(&id, &short, Some(&cert), &[9; 32], until);
		assert!(late.is_none());
		let sent = &answered[SEALED_LEN..];
		assert_eq!(sent.len(), CERT_LEN);
		assert_eq!(certified(&id, sent, until), None);
		assert_eq!(certified(&relay_of(2, NOW).0, sent, NOW), None);
		assert_eq!(certified(&id, &sent[1..], NOW), None);
		for at in [
			0,
			slhdsa::PK_LEN,
			CERT_LEN - slhdsa::SIG_LEN - 1,
			CERT_LEN - 1,
		] {
			let mut changed = sent.to_vec();
			changed[at] ^= 1;
			assert_eq!(certified(&id, &changed, NOW), None, "byte {}", at);
		}
	}

	#[test]
	fn onion_renewed() {
		// A relay makes its key anew when it is due. A way opened to the
		// key before is opened still, while that key's certificate holds:
		// and not after.
		let key = slhdsa::keygen(&[1; 32]);
		let id = crate::sealed::id_of(key.public_key());
		let mut keys = Handshakes::new(Held::new(&key, &[2; 64], NOW));
		let before = keys.serial();
		let opening = Opening::new(&[7; 96], 0);
		let (pending, answered) = answer(&keys, opening.hello(), &[8; 32]).unwrap();
		let agreed = opening.agreed(&id, &answered, None, &[9; 32], NOW).unwrap();
		assert!(!keys.due(NOW + HANDSHAKE_FOR - 1) && keys.due(NOW + HANDSHAKE_FOR));
		let then = NOW + HANDSHAKE_FOR;
		keys.renew(Held::new(&key, &[3; 64], then), then);
		assert!(keys.serial() > before && !keys.due(then));
		assert_eq!(
			pending.keyed(&keys, &agreed.keyed),
			Some(agreed.hop.clone())
		);
		// Whoever holds the one before is sent the last.
		let holding = Opening::new(&[7; 96], before);
		assert_eq!(
			answer(&keys, holding.hello(), &[8; 32]).unwrap().1.len(),
			ANSWER_LEN
		);
		let later = then + HANDSHAKE_FOR;
		keys.renew(Held::new(&key, &[4; 64], later), later);
		assert_eq!(pending.keyed(&keys, &agreed.keyed), None);
		// A key that is kept is the same key when it is read again: while
		// it holds, and for the relay that it is of, and whole.
		let kept = keys.kept();
		let read = Held::from_bytes(&kept, &id, later + 5).unwrap();
		assert_eq!(read.to_bytes(), kept);
		let read = Handshakes::new(read);
		assert_eq!(read.serial(), keys.serial());
		let opening = Opening::new(&[7; 96], 0);
		let (pending, answered) = answer(&read, opening.hello(), &[8; 32]).unwrap();
		let agreed = opening
			.agreed(&id, &answered, None, &[9; 32], later)
			.unwrap();
		assert_eq!(pending.keyed(&keys, &agreed.keyed), Some(agreed.hop));
		let over = later + HANDSHAKE_FOR + HANDSHAKE_OVER;
		assert!(Held::from_bytes(&kept, &id, over).is_none());
		assert!(Held::from_bytes(&kept, &relay_of(2, NOW).0, later).is_none());
		assert!(Held::from_bytes(&kept[1..], &id, later).is_none());
		assert!(Held::from_bytes(&kept, &id, later - 1).is_none());
		let mut changed = kept.clone();
		changed[30] ^= 1;
		assert!(Held::from_bytes(&changed, &id, later).is_none());
	}

	#[test]
	fn onion_through() {
		// What is sent through three relays is peeled once by each, and is
		// to none of them what it was to the one before, nor of the count
		// that it had there: the last opens it. What comes back is
		// covered by each, and opened by whoever opened the way, and by
		// nobody on it.
		let (mine, theirs) = way(&[1, 2, 3]);
		let said = b"a slate, or anything else";
		let (first, sent) = wrap(&mine, 5, said);
		assert_eq!(sent.len(), said.len() + SEAL);
		let (mut bytes, mut wire) = (sent.clone(), first);
		let mut seen = vec![sent.clone()];
		let mut counts = vec![first];
		for hop in &theirs[..2] {
			hop.peel(wire, &mut bytes);
			wire = hop.turned(wire);
			assert!(!seen.contains(&bytes) && !counts.contains(&wire));
			seen.push(bytes.clone());
			counts.push(wire);
		}
		assert_eq!(open(&theirs[2], wire, &bytes).as_deref(), Some(&said[..]));
		assert_eq!(theirs[2].turned(wire), 5);
		assert!(!counts.contains(&5));
		for stage in &seen {
			assert!(!stage.windows(said.len()).any(|window| window == said));
			assert_eq!(open(&theirs[0], wire, stage), None);
			assert_eq!(open(&theirs[1], wire, stage), None);
		}
		// Not as another thing of the way, nor changed.
		assert_eq!(open(&theirs[2], wire + 1, &bytes), None);
		let (mut changed, mut wire) = (sent.clone(), first);
		changed[3] ^= 1;
		for hop in &theirs[..2] {
			hop.peel(wire, &mut changed);
			wire = hop.turned(wire);
		}
		assert_eq!(open(&theirs[2], wire, &changed), None);
		// The counts of the things of one block go to the first relay in
		// another order than they were sent in, of a block that is another:
		// of a later block, of a later one. And a count is turned back to
		// what it was.
		let wires: Vec<u64> = (64..128).map(|count| wrap(&mine, count, said).0).collect();
		assert!(wires.windows(2).any(|pair| pair[0] > pair[1]));
		assert!(
			wires
				.iter()
				.all(|wire| wire >> SLOT_BITS == wires[0] >> SLOT_BITS)
		);
		assert_ne!(wires[0] >> SLOT_BITS, 1);
		let mut sorted = wires.clone();
		sorted.sort();
		sorted.dedup();
		assert_eq!(sorted.len(), 64);
		assert!(wrap(&mine, 128, said).0 > *wires.iter().max().unwrap());
		for count in [0, 1, 5, u64::MAX, 1 << 40] {
			assert_eq!(theirs[0].turned(theirs[0].turn(count)), count);
			assert_ne!(theirs[0].turn(count), theirs[1].turn(count));
		}
		// A relay that begins counting after another: what it turns is of a
		// later block.
		let begun = theirs[1].begun(5 << SLOT_BITS, 7);
		assert!(theirs[1].turn(begun) >> SLOT_BITS > 5);
		// Back: sealed by the last, covered by the second and the first,
		// each with the count turned.
		let answered = b"its answer";
		let mut back = seal_back(&theirs[2], 9, answered);
		let second = theirs[1].turn_back(theirs[2].turn_back(9));
		theirs[1].cover(second, &mut back);
		let first = theirs[0].turn_back(second);
		theirs[0].cover(first, &mut back);
		assert!(first != 9 && second != 9 && first != second);
		assert_eq!(unwrap(&mine, first, &back).as_deref(), Some(&answered[..]));
		assert_eq!(unwrap(&mine, first + 1, &back), None);
		assert_eq!(unwrap(&mine, 9, &back), None);
		assert_eq!(unwrap(&mine[..2], first, &back), None);
		back[0] ^= 1;
		assert_eq!(unwrap(&mine, first, &back), None);
		// A way of one relay; and a way that grows: what was for the
		// second of two is not the third's to open.
		let (one, its) = way(&[4]);
		let (wire, sent) = wrap(&one, 0, said);
		assert_eq!(open(&its[0], wire, &sent).as_deref(), Some(&said[..]));
		let (wire, mut for_second) = wrap(&mine[..2], 1, said);
		theirs[0].peel(wire, &mut for_second);
		let wire = theirs[0].turned(wire);
		assert_eq!(
			open(&theirs[1], wire, &for_second).as_deref(),
			Some(&said[..])
		);
		assert_eq!(open(&theirs[2], wire, &for_second), None);
		let mut back = seal_back(&theirs[1], 3, answered);
		let count = theirs[0].turn_back(theirs[1].turn_back(3));
		theirs[0].cover(count, &mut back);
		assert_eq!(
			unwrap(&mine[..2], count, &back).as_deref(),
			Some(&answered[..])
		);
	}
}
