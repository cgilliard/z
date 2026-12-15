//! Names under names: `label@name`.
//!
//! The chain keeps a few names a block, not one for everybody. The wallet
//! whose address a name stands for (the name's value) gives out names
//! under it, as many as it likes, and the chain knows nothing of them:
//! it signs a **certificate** ([`certify`]) that `label@name` is the
//! wallet of some address, the **holder**, of a number that only rises
//! and a time that it holds until, and sends it to the holder. The
//! holder is then reached by the name as by its address.
//!
//! # Being reached by one
//!
//! A name under a name is reached as a wallet is, by an id: its
//! **point**, the hash of the label and the name ([`point`]), which
//! says where it is reached ([`crate::sealed::reached_points`]). The
//! holder says there that it is there, with its announcement and the
//! certificate after it ([`reached`]): and the node holds it as the
//! announcement of the point, if the certificate is the holder's, holds,
//! and is signed by the key whose id the name's value is on the chain.
//! Whoever pays `label@name` asks for the point's announcement, checks
//! the same, and seals the slate to the holder's key, for the point. A
//! certificate ends when it runs out, when a later one is given, or
//! when the name stands for another address.
//!
//! A certificate holds a week ([`HOLDS`]), and is signed again each day
//! ([`RENEWED`]) by the wallet that gave it, while it runs.

use crate::hash::{Digest, Domain, hash_in};
use crate::name::Name;
use crate::sealed::{self, ANNOUNCE_LEN, Announced};
use crate::slhdsa;

/// How long a certificate holds, in seconds; how long after it was
/// signed it is signed again; and how far ahead of the time it is read
/// one may hold, at the most.
pub const HOLDS: u64 = 7 * 86_400;
pub const RENEWED: u64 = 86_400;
pub const MOST_HOLDS: u64 = 90 * 86_400;

/// How many names under names a wallet is reached by, unless it is told
/// otherwise.
pub const DEFAULT_MAX_NAMES: usize = 5;
/// And under any one name, at the most: so that one who owns a name
/// cannot fill them all with names under it that the wallet did not
/// ask for.
pub const EACH_NAME: usize = 2;

/// Where in a certificate the name that it is under lies.
pub const UNDER: std::ops::Range<usize> = 32..64;

/// What a certificate's signature is of: so that nothing else that the
/// key signs is taken for one.
const CTX_CERT: &[u8] = b"tab subname";

/// The bytes of a certificate: the label and the name (32 each, as a
/// name is held), the holder's id, the number and the time it holds
/// until (8 each, the lowest byte first), the key that signs, and its
/// signature over all before it.
pub const CERT_LEN: usize = 3 * 32 + 16 + slhdsa::PK_LEN + slhdsa::SIG_LEN;
const SIGNED: usize = 3 * 32 + 16 + slhdsa::PK_LEN;

/// What `label@name` is reached by: its point.
pub fn point(label: &Name, name: &Name) -> Digest {
	hash_in(Domain::Subname, &[label.bytes(), name.bytes()])
}

/// The label and the name that `text` is, as `label@name`: none, if it
/// is not one.
pub fn split(text: &str) -> Option<(Name, Name)> {
	let (label, name) = text.split_once('@')?;
	Some((Name::new(label)?, Name::new(name)?))
}

/// A certificate, as it was read and checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cert {
	pub label: Name,
	pub name: Name,
	pub holder: Digest,
	pub seq: u64,
	/// The time it holds until, in seconds since 1970.
	pub expires: u64,
	/// The id of the key that signed it: which the name is to stand for.
	pub by: Digest,
}

impl Cert {
	/// What the name under a name is reached by.
	pub fn point(&self) -> Digest {
		point(&self.label, &self.name)
	}
}

/// A certificate that `label@name` is the wallet `holder`, signed by
/// `signer`: of the number `seq`, holding until `expires`.
pub fn certify(
	signer: &slhdsa::SecretKey,
	(label, name): (&Name, &Name),
	holder: &Digest,
	(seq, expires): (u64, u64),
) -> Vec<u8> {
	let mut out = Vec::with_capacity(CERT_LEN);
	out.extend_from_slice(label.bytes());
	out.extend_from_slice(name.bytes());
	out.extend_from_slice(holder);
	out.extend_from_slice(&seq.to_le_bytes());
	out.extend_from_slice(&expires.to_le_bytes());
	out.extend_from_slice(signer.public_key());
	let signature = signer.sign(&out, CTX_CERT);
	out.extend_from_slice(&signature[..]);
	out
}

/// The certificate that `bytes` are, at the time `now` (in seconds): if
/// they are one, whole, signed by the key in it, and holding, but for no
/// longer than [`MOST_HOLDS`] ahead. Whether the key is the one the name
/// stands for is for whoever has the chain to see.
pub fn read(bytes: &[u8], now: u64) -> Option<Cert> {
	if bytes.len() != CERT_LEN {
		return None;
	}
	let at = |from: usize| -> [u8; 32] { bytes[from..from + 32].try_into().expect("32") };
	let number = |from: usize| u64::from_le_bytes(bytes[from..from + 8].try_into().expect("8"));
	let (seq, expires) = (number(96), number(104));
	let key = &bytes[112..SIGNED];
	if expires <= now || expires > now.saturating_add(MOST_HOLDS) {
		return None;
	}
	if !slhdsa::verify(key, &bytes[..SIGNED], CTX_CERT, &bytes[SIGNED..]) {
		return None;
	}
	Some(Cert {
		label: Name::from_bytes(&at(0))?,
		name: Name::from_bytes(&at(UNDER.start))?,
		holder: at(64),
		seq,
		expires,
		by: sealed::id_of(key),
	})
}

/// The signature of a certificate, `bytes`, to be checked: if they are
/// as long as one.
pub fn cert_check(bytes: &[u8]) -> Option<slhdsa::Check> {
	let whole = bytes.len() == CERT_LEN;
	whole.then(|| {
		slhdsa::Check::of(
			&bytes[112..SIGNED],
			&bytes[..SIGNED],
			CTX_CERT,
			&bytes[SIGNED..],
		)
	})
}

/// The signatures of an announcement, `bytes`, with a certificate after
/// it or not, that are to be checked for it to be held to anything
/// ([`reached`], [`forged`]): those that have not been of late. So that
/// they are checked by whoever has let go of the chain, and found
/// checked by whoever holds it.
pub fn unchecked(bytes: &[u8]) -> Vec<slhdsa::Check> {
	let Some((announce, cert)) = bytes.split_at_checked(ANNOUNCE_LEN) else {
		return Vec::new();
	};
	let checks = [sealed::announce_check(announce), cert_check(cert)];
	let unknown = |check: &slhdsa::Check| check.known().is_none();
	checks.into_iter().flatten().filter(unknown).collect()
}

/// What an announcement, `bytes`, reaches, at the time `now` (in
/// seconds): its wallet, by its id; or, with a certificate after it, a
/// name under a name, by its point, if the certificate is of that
/// wallet, holds, and is signed by the key whose id the name stands for
/// (`value`, of the chain). The id or point, the announcement, and the
/// certificate, if there is one.
pub fn reached<'a>(
	bytes: &'a [u8],
	now: u64,
	value: &dyn Fn(&Name) -> Option<Digest>,
) -> Option<(Digest, Announced<'a>, Option<Cert>)> {
	let (announce, cert) = bytes.split_at_checked(ANNOUNCE_LEN)?;
	let read = Announced::read(announce, now)?;
	if cert.is_empty() {
		return Some((read.id(), read, None));
	}
	let cert = self::read(cert, now)?;
	let sound = cert.holder == read.id() && value(&cert.name) == Some(cert.by);
	sound.then(|| (cert.point(), read, Some(cert)))
}

/// Whether an announcement, `bytes`, with a certificate after it or not,
/// is forged: not whole, or not signed by the keys in it, or with a
/// certificate of another wallet. Not whether it holds now, nor whether
/// the name stands for the key that signed its certificate: which are of
/// the time and of the chain, and may be otherwise for an honest one.
pub fn forged(bytes: &[u8]) -> bool {
	let Some((announce, cert)) = bytes.split_at_checked(ANNOUNCE_LEN) else {
		return true;
	};
	// (Of no time that it has run out by.)
	let Some(read) = Announced::read(announce, 0) else {
		return true;
	};
	if cert.is_empty() {
		return false;
	}
	let signed = cert.len() == CERT_LEN
		&& slhdsa::verify(
			&cert[112..SIGNED],
			&cert[..SIGNED],
			CTX_CERT,
			&cert[SIGNED..],
		);
	!signed || cert[64..96] != read.id()
}

#[cfg(test)]
mod test {
	use crate::name::Name;
	use crate::sealed;
	use crate::slhdsa;
	use crate::subname::{CERT_LEN, HOLDS, MOST_HOLDS, certify, point, reached, read, split};
	use crate::subname::{cert_check, forged, unchecked};

	#[test]
	fn subname_fuzz() {
		// The certificate of a name under a name, and a great many
		// things that are nearly one: nothing that is read brings the
		// node to a stop, and nothing is taken for a certificate but
		// what was signed.
		let signer = slhdsa::keygen(&[1; 32]);
		let (label, name) = split("pay@shop").unwrap();
		let now = 1_000_000;
		let cert = certify(&signer, (&label, &name), &[7; 32], (3, now + HOLDS));
		crate::testing::fuzz_decoder("subname::read", std::slice::from_ref(&cert), 300, |tried| {
			let read = read(tried, now)?;
			let _ = read.point();
			assert_eq!(tried, &cert[..], "a certificate that was not signed");
			Some(None)
		});
		// And what a relay is given for a wallet that is reached by such
		// a name: its announcement, and the certificate after it.
		let holder = slhdsa::keygen(&[2; 32]);
		let id = sealed::id_of(holder.public_key());
		let kyber = crate::mlkem::keygen(&[3; 64]);
		let kyber = kyber.public_key().try_into().unwrap();
		let announce = sealed::announce(&holder, kyber, (5, now + 60), 0);
		let cert = certify(&signer, (&label, &name), &id, (1, now + 60));
		let owner = sealed::id_of(signer.public_key());
		let value = |of: &Name| (*of == name).then_some(owner);
		let named = [&announce[..], &cert].concat();
		assert!(reached(&named, now, &value).is_some());
		let samples = [named.clone(), announce.clone()];
		crate::testing::fuzz_decoder("subname::reached", &samples, 200, |tried| {
			let _ = (
				forged(tried),
				unchecked(tried).len(),
				cert_check(tried).is_some(),
			);
			reached(tried, now, &value)?;
			assert!(
				tried == &named[..] || tried == &announce[..],
				"not what was signed"
			);
			Some(None)
		});
		crate::testing::fuzz_decoder("subname::split", &[b"pay@shop".to_vec()], 2_000, |tried| {
			let (label, name) = split(&String::from_utf8_lossy(tried))?;
			let _ = point(&label, &name);
			Some(None)
		});
	}

	#[test]
	fn subname_cert() {
		// A certificate is read back as it was signed, while it holds;
		// and is none when it is changed, of another length, run out, or
		// holds too far ahead.
		let signer = slhdsa::keygen(&[1; 32]);
		let (label, name) = split("pay@shop").unwrap();
		let holder = [7; 32];
		let now = 1_000_000;
		let cert = certify(&signer, (&label, &name), &holder, (3, now + HOLDS));
		assert_eq!(cert.len(), CERT_LEN);
		let read_ = read(&cert, now).unwrap();
		assert_eq!(
			(read_.label, read_.name, read_.holder),
			(label, name, holder)
		);
		assert_eq!((read_.seq, read_.expires), (3, now + HOLDS));
		assert_eq!(read_.by, sealed::id_of(signer.public_key()));
		assert_eq!(read_.point(), point(&label, &name));
		assert_ne!(point(&label, &name), point(&name, &label));
		for at in [0, 70, 100, CERT_LEN - 1] {
			let mut wrong = cert.clone();
			wrong[at] ^= 1;
			assert_eq!(read(&wrong, now), None, "{}", at);
		}
		assert_eq!(read(&cert[1..], now), None);
		assert_eq!(read(&cert, now + HOLDS), None);
		let far = certify(&signer, (&label, &name), &holder, (3, now + MOST_HOLDS + 1));
		assert_eq!(read(&far, now), None);
		// What is not `label@name`.
		for text in ["pay", "@shop", "pay@", "Pay@shop", "a@b@c"] {
			assert_eq!(split(text), None, "{}", text);
		}
	}

	#[test]
	fn subname_reached() {
		// An announcement alone reaches its wallet; with a certificate of
		// that wallet after it, signed by the key that the name stands
		// for, it reaches the name under the name: and with one of another
		// wallet, or signed by another key, nothing.
		let holder = slhdsa::keygen(&[2; 32]);
		let id = sealed::id_of(holder.public_key());
		let kyber = crate::mlkem::keygen(&[3; 64]);
		let kyber = kyber.public_key().try_into().unwrap();
		let announce = sealed::announce(&holder, kyber, (5, 2_000), 0);
		let owner = slhdsa::keygen(&[1; 32]);
		let owner_id = sealed::id_of(owner.public_key());
		let shop = Name::new("shop").unwrap();
		let value = |name: &Name| (*name == shop).then_some(owner_id);
		let now = 1_000;
		let alone = reached(&announce, now, &value).map(|(at, _, cert)| (at, cert));
		assert_eq!(alone, Some((id, None)));
		let label = Name::new("pay").unwrap();
		let with = |signer: &slhdsa::SecretKey, holder: &[u8; 32]| {
			let cert = certify(signer, (&label, &shop), holder, (1, now + 60));
			[&announce[..], &cert].concat()
		};
		let named = with(&owner, &id);
		let (at, _, cert) = reached(&named, now, &value).unwrap();
		assert_eq!(
			(at, cert.map(|cert| cert.holder)),
			(point(&label, &shop), Some(id))
		);
		assert!(reached(&with(&owner, &[9; 32]), now, &value).is_none());
		assert!(reached(&with(&holder, &id), now, &value).is_none());
		assert!(reached(&named, now, &|_: &Name| None).is_none());
	}
}
