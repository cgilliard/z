//! Proofs that a payment was made, or coins burned: for whoever has the
//! chain's headers, and nothing else of it.
//!
//! Every output is a leaf of the tree of outputs, and every header
//! states how far the chain has come with its block, which is of that
//! tree's root, the names' and the next output's position
//! ([`crate::reach::Reach`]). So an output with the hashes beside its
//! way up the tree, the names' root and that position shows that the
//! chain had it after that block: an output of that key, amount and
//! memo, made at the height its leaf says. It does not show whose the
//! key is. A key is one that the wallet paid made for that payment
//! alone, tied on the chain to nothing: whoever saw the slate knows
//! the key and the amount, and could say it paid any address. The
//! wallet that is paid has to say so.
//!
//! It says so in a **receipt** ([`Receipt`]): its signature, by the key
//! that its address is the hash of, over the output, the slate, the
//! slate's note, the name it was paid as (if it was paid by one that
//! it says is its own), and a **tag** of whoever pays. The tag is the
//! hash of the paying wallet's address with a secret that it keeps
//! ([`sender_tag`]): the wallet that is paid cannot tell whose it is.
//! The paying wallet checks the receipt before it signs anything, and
//! signs the same by its own address's key: so a proof of payment
//! ([`Proof`]) is the output, its way up, the receipt, the secret, and
//! that signature. It says that one address paid another so much, for
//! what the note says, in that block. The note is whatever the wallet
//! that is paid was asked to be paid for: the number of an invoice, or
//! of a deposit.
//!
//! As the receipt is of the output to the last byte, a payer that pays
//! another output than the answer said (another memo, another amount)
//! has no proof of having paid.
//!
//! A **burn** is the payment that nobody is paid: an output to the key
//! hash that no key hashes to ([`BURN_KEY`]), so that nobody ever
//! spends it, with a memo that is the hash of what it is for
//! ([`Burn`]): to whose credit, an address or a name as it is written;
//! what for; and a number that makes it this burn and no other. The
//! memo is in the leaf, so a burn is to the credit of whom it says and
//! nobody else's. Its proof is the output, its way up, and what the
//! memo is the hash of.
//!
//! A proof is against the header of a block at or after the one that
//! made the output, at which the output was there: it says nothing of
//! what became of the output later. It is text, to keep in a file or
//! to copy, as a slate is ([`Proof::to_text`]).

use crate::display;
use crate::hash::{Digest, Domain, hash_in};
use crate::name::Name;
use crate::outputs;
use crate::payment::{MEMO, Output};
use crate::reach::Reach;
use crate::sealed;
use crate::slate;
use crate::slhdsa;
use crate::subname;
use crate::tree;

/// The key hash that no key hashes to: what is paid to it is nobody's.
pub const BURN_KEY: Digest = [0; 32];
/// The longest a note, or what a burn is for, may be, in bytes.
pub const MAX_NOTE: usize = 255;
/// The longest a name that a payment is made to is, as it is written
/// (`@name`, or `label@name`).
pub const MAX_PAID_AS: usize = 2 * crate::name::MOST + 1;

/// What the signatures are of: so that nothing else that the keys sign
/// is taken for one.
const CTX_RECEIPT: &[u8] = b"tab receipt";
const CTX_PAYER: &[u8] = b"tab payer";

/// The lines that a proof begins and ends with, as text.
const PAYMENT_BEGIN: &str = "-----BEGIN TAB PAYMENT PROOF-----";
const PAYMENT_END: &str = "-----END TAB PAYMENT PROOF-----";
const BURN_BEGIN: &str = "-----BEGIN TAB BURN PROOF-----";
const BURN_END: &str = "-----END TAB BURN PROOF-----";

/// What a proof's bytes begin with, and of which kind it is.
const MAGIC: &[u8; 4] = b"TPF\x01";
const KIND_PAYMENT: u8 = 1;
const KIND_BURN: u8 = 2;

/// What a paying wallet is known by in a slate and a receipt: the hash
/// of its address and of a secret it keeps. Nobody has the address
/// from it; shown with the secret, to whomever the payment is proven
/// to, it is that address and no other.
pub fn sender_tag(address: &Digest, secret: &[u8; 32]) -> Digest {
	hash_in(Domain::Sender, &[address, secret])
}

/// What both wallets sign of a payment: the output (its item, which is
/// of its commitment, memo and amount), the slate, the tag of whoever
/// pays, the note, and the name that the paid wallet was paid as
/// (nothing, of a payment to an address). Each of the last two with its
/// length before it.
fn signed(output: &Output, slate: &[u8; 16], tag: &Digest, note: &[u8], name: &[u8]) -> Digest {
	let item = output.item();
	let (note_len, name_len) = ([note.len() as u8], [name.len() as u8]);
	hash_in(
		Domain::Receipt,
		&[&item, slate, tag, &note_len, note, &name_len, name],
	)
}

/// A wallet's word of a payment: the key that its address is the hash
/// of, and its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
	pub key: Vec<u8>,
	pub signature: Vec<u8>,
}

/// What a payment is, as both wallets sign it.
#[derive(Clone, Copy, Debug)]
pub struct Paid<'a> {
	pub output: &'a Output,
	pub slate: &'a [u8; 16],
	pub tag: &'a Digest,
	pub note: &'a [u8],
	pub name: &'a [u8],
}

impl Paid<'_> {
	/// What both wallets sign of it.
	pub fn digest(&self) -> Digest {
		signed(self.output, self.slate, self.tag, self.note, self.name)
	}
}

impl Receipt {
	pub const LEN: usize = slhdsa::PK_LEN + slhdsa::SIG_LEN;

	fn by(key: &slhdsa::SecretKey, paid: &Paid, ctx: &[u8]) -> Self {
		Self::of(key, &paid.digest(), ctx)
	}

	fn of(key: &slhdsa::SecretKey, digest: &Digest, ctx: &[u8]) -> Self {
		Self {
			key: key.public_key().to_vec(),
			signature: key.sign(digest, ctx).to_vec(),
		}
	}

	/// The receipt of the wallet that is paid, whose address's key is
	/// `key`, for the payment that both wallets sign as `digest`
	/// ([`Paid::digest`]). A signature is a third of a second and more
	/// to make: this is for whoever has let go of the wallet first.
	pub fn signed(key: &slhdsa::SecretKey, digest: &Digest) -> Self {
		Self::of(key, digest, CTX_RECEIPT)
	}

	/// The word of the wallet that pays, whose address's key is `key`,
	/// over the payment that is signed as `digest`: if this, the paid
	/// wallet's receipt, is of that payment. (Checked and signed with
	/// the wallet let go of.)
	pub fn answered(&self, key: &slhdsa::SecretKey, digest: &Digest) -> Option<Self> {
		let holds = slhdsa::verify(&self.key, digest, CTX_RECEIPT, &self.signature);
		holds.then(|| Self::of(key, digest, CTX_PAYER))
	}

	/// The receipt of the wallet that is paid, whose address's key is
	/// `key`.
	pub fn sign(key: &slhdsa::SecretKey, paid: &Paid) -> Self {
		Self::by(key, paid, CTX_RECEIPT)
	}

	/// The word of the wallet that pays, over the same.
	pub fn sign_as_payer(key: &slhdsa::SecretKey, paid: &Paid) -> Self {
		Self::by(key, paid, CTX_PAYER)
	}

	/// Whether it is the paid wallet's receipt for `paid`.
	pub fn verify(&self, paid: &Paid) -> bool {
		slhdsa::verify(&self.key, &paid.digest(), CTX_RECEIPT, &self.signature)
	}

	/// Whether it is the paying wallet's word for `paid`.
	pub fn verify_as_payer(&self, paid: &Paid) -> bool {
		slhdsa::verify(&self.key, &paid.digest(), CTX_PAYER, &self.signature)
	}

	/// The address of the wallet that signed it.
	pub fn signer(&self) -> Digest {
		sealed::id_of(&self.key)
	}

	pub fn to_bytes(&self) -> Vec<u8> {
		[&self.key[..], &self.signature[..]].concat()
	}

	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		if bytes.len() != Self::LEN {
			return None;
		}
		let (key, signature) = bytes.split_at(slhdsa::PK_LEN);
		Some(Self {
			key: key.to_vec(),
			signature: signature.to_vec(),
		})
	}
}

/// To whose credit a burn is: a wallet, by its address; or a name, as
/// it is written (`@name`, or `label@name`), whoever holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Beneficiary {
	Address(Digest),
	Name(String),
}

impl Beneficiary {
	/// Read as it is written: an address (`tab1…`), a name (`@name`) or a
	/// name under a name (`label@name`).
	pub fn read(text: &str) -> Option<Self> {
		if let Some(id) = crate::address::decode(text) {
			return Some(Self::Address(id));
		}
		let sound = match text.strip_prefix('@') {
			Some(name) => Name::new(name).is_some(),
			None => subname::split(text).is_some(),
		};
		sound.then(|| Self::Name(text.to_string()))
	}

	/// As it is written.
	pub fn said(&self) -> String {
		match self {
			Self::Address(id) => crate::address::encode(id),
			Self::Name(name) => name.clone(),
		}
	}

	fn to_bytes(&self) -> Vec<u8> {
		match self {
			Self::Address(id) => [&[0u8][..], id].concat(),
			Self::Name(name) => [&[1u8, name.len() as u8][..], name.as_bytes()].concat(),
		}
	}

	fn take(reader: &mut Reader) -> Option<Self> {
		match reader.byte()? {
			0 => Some(Self::Address(reader.digest()?)),
			1 => {
				let name = reader.short()?;
				Self::read(std::str::from_utf8(&name).ok()?)
					.filter(|read| matches!(read, Self::Name(_)))
			}
			_ => None,
		}
	}
}

/// What a burn's memo is the hash of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Burn {
	pub beneficiary: Beneficiary,
	/// What makes it this burn: two for one beneficiary and purpose are
	/// two.
	pub nonce: [u8; 32],
	/// What it is for: [`MAX_NOTE`] bytes at the most.
	pub purpose: String,
}

impl Burn {
	fn to_bytes(&self) -> Vec<u8> {
		let mut out = self.beneficiary.to_bytes();
		out.extend_from_slice(&self.nonce);
		out.push(self.purpose.len() as u8);
		out.extend_from_slice(self.purpose.as_bytes());
		out
	}

	fn take(reader: &mut Reader) -> Option<Self> {
		let beneficiary = Beneficiary::take(reader)?;
		let nonce = reader.digest()?;
		let purpose = String::from_utf8(reader.short()?).ok()?;
		if !display::is_plain(purpose.as_bytes()) {
			return None;
		}
		Some(Self {
			beneficiary,
			nonce,
			purpose,
		})
	}

	/// The memo of the output that burns for it.
	pub fn memo(&self) -> [u8; MEMO] {
		let hash = hash_in(Domain::Burn, &[&self.to_bytes()]);
		hash[..MEMO].try_into().expect("a memo")
	}

	/// The output that burns `amount` for it: nobody's to spend.
	pub fn output(&self, amount: u64) -> Output {
		Output {
			key: BURN_KEY,
			amount,
			memo: self.memo(),
		}
	}
}

/// Whose an output is, by what is shown of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
	/// A payment: the wallet that was paid says so (`receipt`), of the
	/// slate of this id and note, to the wallet whose address with
	/// `secret` is the tag it signed; and that wallet says it is its own
	/// (`payer`).
	///
	/// `name` is the name that the payment was made to, as it is written,
	/// if it was made to one and the paid wallet signed that it is its
	/// own: and `bundle` the certificate of a name under a name, that the
	/// paid wallet held. The paid wallet's word is not the chain's:
	/// whoever reads the proof holds the name against the chain as it
	/// then is. The address is what the proof shows, always.
	Payment {
		secret: [u8; 32],
		slate: [u8; 16],
		note: Vec<u8>,
		name: Vec<u8>,
		bundle: Vec<u8>,
		receipt: Receipt,
		payer: Receipt,
	},
	/// A burn: what its memo is the hash of.
	Burn(Burn),
}

/// Why a proof does not hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
	/// The output and its way up do not come to the state of the
	/// header, or the output was made after it.
	NotInBlock,
	/// The receipt, or the payer's word, is not of this payment.
	Receipt,
	/// The output is not one that nobody can spend.
	NotBurned,
	/// The output's memo is not the hash of what is said of the burn.
	Memo,
}

impl std::fmt::Display for ProofError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str(match self {
			Self::NotInBlock => "the chain did not have that output after that block",
			Self::Receipt => "the receipt is not of that payment",
			Self::NotBurned => "the output is not burned: it is paid to a key",
			Self::Memo => "the burn is not for what the proof says",
		})
	}
}

/// A proof that the chain had an output after the block at the height
/// `at`, made at the height `made`; and whose it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
	pub made: u32,
	pub at: u32,
	pub position: u64,
	pub output: Output,
	/// The hashes beside the output's way up the tree of outputs, the
	/// lowest first; and the root of the names, and the position that
	/// the next output was to take, after that block.
	pub path: Vec<Digest>,
	pub names: Digest,
	pub next: u64,
	pub claim: Claim,
}

impl Proof {
	/// Checks it against the header at its height `at`, which goes on
	/// from the header of the id `before` and states `statement`: that
	/// the chain had the output then, made at the height it says, and
	/// that the output is whose the proof says.
	///
	/// It is held to how far the header states that the chain has come
	/// ([`Reach`]), and not to the state that the header says besides:
	/// the statement is what the proofs of the blocks after it are of,
	/// and so is as the chain's rules have it wherever the chain is
	/// held to its proofs, of a block that the node began after too.
	pub fn check(&self, before: &Digest, statement: &Digest) -> Result<(), ProofError> {
		let leaf = self.output.leaf(self.made);
		// (A way of another length than the tree's is none, and is not
		// gone up: it may be as long as whoever made it liked.)
		let shaped = self.path.len() == outputs::HEIGHT && self.made <= self.at;
		if !shaped {
			return Err(ProofError::NotInBlock);
		}
		let place = u128::from(self.position);
		let root = tree::climb(Domain::Outputs, &leaf, place, &self.path);
		let reach = Reach {
			height: self.at,
			next: self.next,
			outputs: root,
			names: self.names,
			tip: *before,
		};
		if reach.hash() != *statement {
			return Err(ProofError::NotInBlock);
		}
		match &self.claim {
			Claim::Payment {
				secret,
				slate,
				note,
				name,
				receipt,
				payer,
				..
			} => {
				let tag = sender_tag(&payer.signer(), secret);
				let paid = Paid {
					output: &self.output,
					slate,
					tag: &tag,
					note,
					name,
				};
				let sound = self.output.key != BURN_KEY
					&& receipt.verify(&paid)
					&& payer.verify_as_payer(&paid);
				sound.then_some(()).ok_or(ProofError::Receipt)
			}
			Claim::Burn(_) if self.output.key != BURN_KEY => Err(ProofError::NotBurned),
			Claim::Burn(burn) => (burn.memo() == self.output.memo)
				.then_some(())
				.ok_or(ProofError::Memo),
		}
	}

	/// The address of whoever paid, and of whoever was paid: none, of a
	/// burn.
	pub fn parties(&self) -> Option<(Digest, Digest)> {
		match &self.claim {
			Claim::Payment { receipt, payer, .. } => Some((payer.signer(), receipt.signer())),
			Claim::Burn(_) => None,
		}
	}

	/// The proof as bytes: what they begin with, its kind, the heights,
	/// the position, the output, the way up, the names' root and the
	/// next position; then what is claimed. Numbers the lowest byte
	/// first.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut out = MAGIC.to_vec();
		out.push(match self.claim {
			Claim::Payment { .. } => KIND_PAYMENT,
			Claim::Burn(_) => KIND_BURN,
		});
		out.extend(self.made.to_le_bytes());
		out.extend(self.at.to_le_bytes());
		out.extend(self.position.to_le_bytes());
		out.extend(self.output.key);
		out.extend(self.output.amount.to_le_bytes());
		out.extend(self.output.memo);
		self.path.iter().for_each(|beside| out.extend(beside));
		out.extend(self.names);
		out.extend(self.next.to_le_bytes());
		match &self.claim {
			Claim::Payment {
				secret,
				slate,
				note,
				name,
				bundle,
				receipt,
				payer,
			} => {
				out.extend(secret);
				out.extend(slate);
				for short in [note, name] {
					out.push(short.len() as u8);
					out.extend(short);
				}
				out.extend((bundle.len() as u16).to_le_bytes());
				out.extend(bundle);
				out.extend(receipt.to_bytes());
				out.extend(payer.to_bytes());
			}
			Claim::Burn(burn) => out.extend(burn.to_bytes()),
		}
		out
	}

	/// The proof that `bytes` are: none, if they are not one, whole.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let mut reader = Reader(bytes.strip_prefix(&MAGIC[..])?);
		let kind = reader.byte()?;
		let made = u32::from_le_bytes(reader.array()?);
		let at = u32::from_le_bytes(reader.array()?);
		let position = u64::from_le_bytes(reader.array()?);
		let output = Output {
			key: reader.digest()?,
			amount: u64::from_le_bytes(reader.array()?),
			memo: reader.array()?,
		};
		let path = (0..outputs::HEIGHT)
			.map(|_| reader.digest())
			.collect::<Option<_>>()?;
		let names = reader.digest()?;
		let next = u64::from_le_bytes(reader.array()?);
		let claim = match kind {
			KIND_PAYMENT => {
				let (secret, slate) = (reader.digest()?, reader.array()?);
				let (note, name) = (reader.short()?, reader.short()?);
				if !display::is_plain(&note) || !display::is_plain(&name) {
					return None;
				}
				let bundle = u16::from_le_bytes(reader.array()?);
				let bundle = reader.take(usize::from(bundle))?.to_vec();
				let receipt = Receipt::from_bytes(reader.take(Receipt::LEN)?)?;
				let payer = Receipt::from_bytes(reader.take(Receipt::LEN)?)?;
				Claim::Payment {
					secret,
					slate,
					note,
					name,
					bundle,
					receipt,
					payer,
				}
			}
			KIND_BURN => Claim::Burn(Burn::take(&mut reader)?),
			_ => return None,
		};
		reader.0.is_empty().then_some(Self {
			made,
			at,
			position,
			output,
			path,
			names,
			next,
			claim,
		})
	}

	/// The proof as text ([`slate::written`]), between the lines of its
	/// kind.
	pub fn to_text(&self) -> String {
		let (begin, end) = match self.claim {
			Claim::Payment { .. } => (PAYMENT_BEGIN, PAYMENT_END),
			Claim::Burn(_) => (BURN_BEGIN, BURN_END),
		};
		slate::written(begin, end, &self.to_bytes())
	}

	/// The proof that `text` has, of either kind: none, if there is none
	/// there, whole.
	pub fn from_text(text: &str) -> Option<Self> {
		let bytes = slate::read(PAYMENT_BEGIN, PAYMENT_END, text)
			.or_else(|| slate::read(BURN_BEGIN, BURN_END, text))?;
		Self::from_bytes(&bytes)
	}
}

/// Reads bytes one thing after another.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
	fn take(&mut self, n: usize) -> Option<&[u8]> {
		let (taken, rest) = self.0.split_at_checked(n)?;
		self.0 = rest;
		Some(taken)
	}

	fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
		self.take(N)?.try_into().ok()
	}

	fn byte(&mut self) -> Option<u8> {
		Some(self.array::<1>()?[0])
	}

	fn digest(&mut self) -> Option<Digest> {
		self.array()
	}

	/// What has its length, of a byte, before it.
	fn short(&mut self) -> Option<Vec<u8>> {
		let n = self.byte()?;
		Some(self.take(usize::from(n))?.to_vec())
	}
}

#[cfg(test)]
mod test {
	use crate::hash::{Digest, Domain};
	use crate::outputs;
	use crate::payment::Output;
	use crate::proofs::{
		BURN_KEY, Beneficiary, Burn, Claim, Paid, Proof, ProofError, Receipt, sender_tag,
	};
	use crate::reach::Reach;
	use crate::sealed;
	use crate::slhdsa;
	use crate::tree::Tree;

	/// The id of the header before the header that the tests' proofs
	/// are checked against.
	const BEFORE: Digest = [6; 32];

	/// A tree of outputs with `output` at the position 5, made at the
	/// height 10, and another beside it: the way up, and what the header
	/// at the height 12 states, which goes on from the header [`BEFORE`],
	/// with names of the root `names` and the next output to be the
	/// tenth.
	fn placed(output: &Output, names: &Digest) -> (Vec<Digest>, Digest) {
		let mut tree = Tree::new(outputs::HEIGHT, Domain::Outputs);
		tree.put(5, output.leaf(10));
		tree.put(9, [3; 32]);
		let reach = Reach {
			height: 12,
			next: 10,
			outputs: tree.root(),
			names: *names,
			tip: BEFORE,
		};
		(tree.beside(5), reach.hash())
	}

	fn proof(output: Output, claim: Claim) -> (Proof, Digest) {
		let names = [4; 32];
		let (path, state) = placed(&output, &names);
		let proof = Proof {
			made: 10,
			at: 12,
			position: 5,
			output,
			path,
			names,
			next: 10,
			claim,
		};
		(proof, state)
	}

	/// A payment of 50 by the wallet of the key `payer` to that of the key
	/// `payee`, for `note`, as `name`: the output, and what is claimed.
	fn payment(payer: &slhdsa::SecretKey, payee: &slhdsa::SecretKey) -> (Output, Claim) {
		let output = Output {
			key: [7; 32],
			amount: 50,
			memo: [8; 20],
		};
		let (secret, slate) = ([1; 32], [2; 16]);
		let tag = sender_tag(&sealed::id_of(payer.public_key()), &secret);
		let (note, name) = (b"deposit 4821".to_vec(), b"@shop".to_vec());
		let paid = Paid {
			output: &output,
			slate: &slate,
			tag: &tag,
			note: &note,
			name: &name,
		};
		let claim = Claim::Payment {
			secret,
			slate,
			receipt: Receipt::sign(payee, &paid),
			payer: Receipt::sign_as_payer(payer, &paid),
			note,
			name,
			bundle: vec![9; 3],
		};
		(output, claim)
	}

	#[test]
	fn proofs_payment() {
		// A payment's proof holds against the state that the chain had,
		// and is read back as it was written; and holds no longer when
		// anything of it is other than it was.
		let (payer, payee) = (slhdsa::keygen(&[1; 32]), slhdsa::keygen(&[2; 32]));
		let (output, claim) = payment(&payer, &payee);
		let (proof, state) = proof(output, claim);
		assert_eq!(proof.check(&BEFORE, &state), Ok(()));
		let parties = (
			sealed::id_of(payer.public_key()),
			sealed::id_of(payee.public_key()),
		);
		assert_eq!(proof.parties(), Some(parties));
		assert_eq!(Proof::from_bytes(&proof.to_bytes()), Some(proof.clone()));
		let text = proof.to_text();
		assert!(text.starts_with("-----BEGIN TAB PAYMENT PROOF-----\n"));
		assert_eq!(
			Proof::from_text(&format!("said:\n{}", text)),
			Some(proof.clone())
		);
		let bytes = proof.to_bytes();
		assert_eq!(Proof::from_bytes(&bytes[..bytes.len() - 1]), None);
		assert_eq!(Proof::from_bytes(&[&bytes[..], &[0]].concat()), None);
		// Against another state; of another height, place, amount or
		// memo; made after the header it is against.
		assert_eq!(proof.check(&BEFORE, &[0; 32]), Err(ProofError::NotInBlock));
		let other = |change: &dyn Fn(&mut Proof)| {
			let mut other = proof.clone();
			change(&mut other);
			other.check(&BEFORE, &state)
		};
		assert_eq!(other(&|p| p.made = 11), Err(ProofError::NotInBlock));
		assert_eq!(other(&|p| p.made = 13), Err(ProofError::NotInBlock));
		assert_eq!(other(&|p| p.position = 4), Err(ProofError::NotInBlock));
		assert_eq!(
			other(&|p| p.path.pop().map_or((), drop)),
			Err(ProofError::NotInBlock)
		);
		// Of an output that is other than the receipt's: the receipt does
		// not hold, though the chain has that output.
		let mut tampered = proof.output;
		tampered.memo[0] ^= 1;
		let (claim, _) = (proof.claim.clone(), ());
		let (other_proof, other_state) = self::proof(tampered, claim);
		assert_eq!(
			other_proof.check(&BEFORE, &other_state),
			Err(ProofError::Receipt)
		);
		// Another note, secret or name; and the payer's word in the place
		// of the receipt.
		let claimed = |change: &dyn Fn(&mut Claim)| {
			let mut other = proof.clone();
			change(&mut other.claim);
			other.check(&BEFORE, &state)
		};
		let set = |claim: &mut Claim, f: &dyn Fn(&mut Vec<u8>, &mut [u8; 32])| {
			if let Claim::Payment { note, secret, .. } = claim {
				f(note, secret);
			}
		};
		assert_eq!(
			claimed(&|c| set(c, &|note, _| note.push(b'0'))),
			Err(ProofError::Receipt)
		);
		assert_eq!(
			claimed(&|c| set(c, &|_, secret| secret[0] ^= 1)),
			Err(ProofError::Receipt)
		);
		assert_eq!(
			claimed(&|c| {
				if let Claim::Payment { name, .. } = c {
					name.clear();
				}
			}),
			Err(ProofError::Receipt)
		);
		assert_eq!(
			claimed(&|c| {
				if let Claim::Payment { receipt, payer, .. } = c {
					*receipt = payer.clone();
				}
			}),
			Err(ProofError::Receipt)
		);
		// The bundle is not signed: it is for whoever reads the proof to
		// hold against the chain.
		assert_eq!(
			claimed(&|c| {
				if let Claim::Payment { bundle, .. } = c {
					bundle.clear();
				}
			}),
			Ok(())
		);
	}

	#[test]
	fn proofs_fuzz() {
		// The proof of a burn and of a payment, as bytes and as text,
		// and a great many things that are nearly one: nothing that is
		// read brings whoever reads it to a stop, and what is read is
		// written as the bytes that it was read from.
		let burn = Burn {
			beneficiary: Beneficiary::read("label@shop").unwrap(),
			nonce: [5; 32],
			purpose: String::from("a bond"),
		};
		let (burned, _) = proof(burn.output(70), Claim::Burn(burn));
		let (payer, payee) = (slhdsa::keygen(&[1; 32]), slhdsa::keygen(&[2; 32]));
		let (output, claim) = payment(&payer, &payee);
		let (paid, _) = proof(output, claim);
		let samples = [burned.to_bytes(), paid.to_bytes()];
		crate::testing::fuzz_decoder("Proof::from_bytes", &samples, 4_000, |bytes| {
			let proof = Proof::from_bytes(bytes)?;
			let _ = proof.parties();
			Some(Some(proof.to_bytes()))
		});
		let address = crate::address::encode(&[3; 32]);
		let typed = ["label@shop", "@shop", &address];
		let samples: Vec<Vec<u8>> = typed
			.iter()
			.map(|typed| typed.as_bytes().to_vec())
			.collect();
		crate::testing::fuzz_decoder("Beneficiary::read", &samples, 20_000, |bytes| {
			let typed = String::from_utf8_lossy(bytes);
			let _ = crate::address::decode(&typed);
			Beneficiary::read(&typed).map(|_| None)
		});
		let samples = [burned.to_text().into_bytes(), paid.to_text().into_bytes()];
		crate::testing::fuzz_decoder("Proof::from_text", &samples, 1_000, |bytes| {
			let proof = Proof::from_text(&String::from_utf8_lossy(bytes))?;
			assert_eq!(Proof::from_text(&proof.to_text()), Some(proof));
			Some(None)
		});
	}

	#[test]
	fn proofs_burn() {
		// A burn's proof holds of the output to the key that no key is,
		// with the memo of what it is for: and of no other.
		let burn = Burn {
			beneficiary: Beneficiary::read("label@shop").unwrap(),
			nonce: [5; 32],
			purpose: String::from("a bond"),
		};
		let output = burn.output(70);
		assert_eq!(output.key, BURN_KEY);
		let (proof, state) = proof(output, Claim::Burn(burn.clone()));
		assert_eq!(proof.check(&BEFORE, &state), Ok(()));
		assert_eq!(proof.parties(), None);
		let text = proof.to_text();
		assert!(text.starts_with("-----BEGIN TAB BURN PROOF-----\n"));
		assert_eq!(Proof::from_text(&text), Some(proof.clone()));
		let other = |burn: Burn| Claim::Burn(burn);
		let mut wrong = proof.clone();
		wrong.claim = other(Burn {
			purpose: String::from("a bone"),
			..burn.clone()
		});
		assert_eq!(wrong.check(&BEFORE, &state), Err(ProofError::Memo));
		// One whose purpose would do something to a terminal is not
		// read as a proof at all.
		let mut wrong = proof.clone();
		wrong.claim = other(Burn {
			purpose: String::from("a \x1b[2Jbond"),
			..burn.clone()
		});
		assert_eq!(Proof::from_text(&wrong.to_text()), None);
		// Paid to a key: not burned.
		let keyed = Output {
			key: [1; 32],
			..output
		};
		let (keyed, state) = self::proof(keyed, Claim::Burn(burn));
		assert_eq!(keyed.check(&BEFORE, &state), Err(ProofError::NotBurned));
		// What a burn may be to the credit of.
		let address = crate::address::encode(&[3; 32]);
		assert_eq!(
			Beneficiary::read(&address),
			Some(Beneficiary::Address([3; 32]))
		);
		assert_eq!(Beneficiary::read(&address).unwrap().said(), address);
		assert!(Beneficiary::read("@shop").is_some());
		for none in ["shop", "@", "a@b@c", "@Shop", "tab1x"] {
			assert_eq!(Beneficiary::read(none), None, "{}", none);
		}
		// A payment's proof is no burn, though to the key that no key is.
		let (payer, payee) = (slhdsa::keygen(&[1; 32]), slhdsa::keygen(&[2; 32]));
		let (paid, claim) = payment(&payer, &payee);
		let burned = Output {
			key: BURN_KEY,
			..paid
		};
		let (burned, state) = self::proof(burned, claim);
		assert_eq!(burned.check(&BEFORE, &state), Err(ProofError::Receipt));
	}
}
