//! A payment that two wallets agree by passing a file between them: a
//! **slate**.
//!
//! Whoever pays begins it: the slate says how much is to be paid, and
//! how much is to be left for whoever mines the payment. Whoever is
//! paid answers it: the slate then says, besides, what is to be paid,
//! which is the hash of a key of the answering wallet's that nothing
//! else is paid to. Whoever pays then finishes it: makes the
//! transaction, signs it, and gives it to the node.
//!
//! So nobody is given an address to keep: each payment is to a key of
//! its own, which the wallet that is paid chose for it. And whoever is
//! paid knows of the payment before it is in a block.
//!
//! A slate says nothing of what the paying wallet will spend, and
//! holds nothing secret: but whoever reads one knows of the payment,
//! and whoever can change one on its way can have another key paid.
//! How it is carried is for the two who agree it.
//!
//! # As text
//!
//! A slate is written as lines of text, to be kept in a file or
//! copied: a line that says where it begins, its bytes as digits of
//! base sixteen, and a line that says where it ends. The bytes end
//! with four of their own hash, so that a slate that was cut short, or
//! copied wrongly, is known for none. ([`written`] and [`read`] are
//! that, for whatever is passed as text: a transaction that is not
//! signed by all yet is, [`crate::terms`].)

use crate::blake3;
use crate::display;
use crate::hash::Digest;
use crate::payment::MEMO;
use crate::proofs::{MAX_NOTE, MAX_PAID_AS, Receipt};
use crate::subname;

/// The lines that a slate begins and ends with, as text.
pub const BEGIN: &str = "-----BEGIN TABMINER SLATE-----";
pub const END: &str = "-----END TABMINER SLATE-----";

/// What a slate's bytes begin with: that it is one, and of which form.
const MAGIC: &[u8; 4] = b"TSL\x01";

/// How many digits a line of a slate's text has, at the most.
const LINE: usize = 64;

/// Bytes as text between two lines: the line `begin`, the bytes as
/// digits of base sixteen, sixty-four to a line at the most, and the
/// line `end`. With four bytes of the bytes' hash after them, so that
/// what was cut short or copied wrongly is known.
pub fn written(begin: &str, end: &str, bytes: &[u8]) -> String {
	let check = blake3::hash(bytes);
	let all = bytes.iter().chain(&check[..4]);
	let digits: Vec<String> = all.map(|byte| format!("{:02x}", byte)).collect();
	let digits = digits.concat();
	let mut text = format!("{}\n", begin);
	for line in digits.as_bytes().chunks(LINE) {
		text += std::str::from_utf8(line).expect("digits");
		text.push('\n');
	}
	text + end + "\n"
}

/// The bytes that `text` has between the line `begin` and the line
/// `end`, whatever is before and after, and however their digits are
/// spread over lines: none, if there is no such thing there, whole,
/// as it was written ([`written`]).
pub fn read(begin: &str, end: &str, text: &str) -> Option<Vec<u8>> {
	let mut lines = text.lines().map(str::trim);
	lines.find(|line| *line == begin)?;
	let mut digits = String::new();
	let mut ended = false;
	for line in lines {
		if line == end {
			ended = true;
			break;
		}
		digits += line;
	}
	if !ended || !digits.len().is_multiple_of(2) || !digits.is_ascii() {
		return None;
	}
	let byte = |at: usize| u8::from_str_radix(&digits[at..at + 2], 16).ok();
	let bytes: Option<Vec<u8>> = (0..digits.len()).step_by(2).map(byte).collect();
	let mut bytes = bytes?;
	let check = bytes.split_off(bytes.len().checked_sub(4)?);
	(blake3::hash(&bytes)[..4] == check[..]).then_some(bytes)
}

/// A slate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slate {
	/// What the payment is known by, to the wallet that began it.
	pub id: [u8; 16],
	pub amount: u64,
	/// What is to be left for whoever mines the payment.
	pub fee: u64,
	/// The tag of the wallet that pays ([`crate::proofs::sender_tag`]),
	/// which the receipt is to be of: whose it is, the wallet that is
	/// paid cannot tell.
	pub tag: Digest,
	/// What the payment is for, as the wallet that pays says (the number
	/// of an invoice, of a deposit): [`MAX_NOTE`] bytes at the most, and
	/// nothing if nothing is said.
	pub note: Vec<u8>,
	/// The name that the payment is made to, as it is written (`@name`,
	/// or `label@name`): nothing, of one to an address. In an answer, as
	/// the wallet that is paid says is its own: nothing, if it does not.
	pub name: Vec<u8>,
	/// What is to be paid: none, until the slate is answered.
	pub to: Option<Digest>,
	/// The memo of what is paid, which the wallet that answered says,
	/// so that it can find the output by it ([`crate::wallet`]): nothing,
	/// until the slate is answered.
	pub memo: [u8; MEMO],
	/// The answering wallet's receipt ([`crate::proofs::Receipt`]), of
	/// what it is to be paid; and the certificate of the name under a
	/// name that it was paid as, if it was (else nothing). Neither,
	/// until the slate is answered.
	pub receipt: Option<Receipt>,
	pub bundle: Vec<u8>,
}

impl Slate {
	/// A slate begun: of `id`, `amount` and `fee`, by the wallet of the
	/// tag `tag`, for `note`, to the name `name`.
	pub fn begun(
		id: [u8; 16],
		(amount, fee): (u64, u64),
		tag: Digest,
		note: &[u8],
		name: &[u8],
	) -> Self {
		Self {
			id,
			amount,
			fee,
			tag,
			note: note.to_vec(),
			name: name.to_vec(),
			to: None,
			memo: [0; MEMO],
			receipt: None,
			bundle: Vec::new(),
		}
	}

	/// The slate as bytes: what they begin with; whether it is answered;
	/// the id, the amount and the fee, numbers the lowest byte first;
	/// the tag; the note and the name, each with its length, of a byte,
	/// before it; and, if it is answered, what is to be paid, its memo,
	/// the receipt, and the certificate with its length, of two bytes,
	/// before it.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = MAGIC.to_vec();
		bytes.push(u8::from(self.to.is_some() && self.receipt.is_some()));
		bytes.extend(self.id);
		bytes.extend(self.amount.to_le_bytes());
		bytes.extend(self.fee.to_le_bytes());
		bytes.extend(self.tag);
		for short in [&self.note, &self.name] {
			bytes.push(short.len() as u8);
			bytes.extend(short);
		}
		if let (Some(to), Some(receipt)) = (self.to, &self.receipt) {
			bytes.extend(to);
			bytes.extend(self.memo);
			bytes.extend(receipt.to_bytes());
			bytes.extend((self.bundle.len() as u16).to_le_bytes());
			bytes.extend(&self.bundle);
		}
		bytes
	}

	/// The slate that `bytes` are: none, if they are not one, whole.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let rest = bytes.strip_prefix(&MAGIC[..])?;
		let (answered, rest) = rest.split_first()?;
		let (id, rest) = rest.split_at_checked(16)?;
		let (amount, rest) = rest.split_at_checked(8)?;
		let (fee, rest) = rest.split_at_checked(8)?;
		let (tag, rest) = rest.split_at_checked(32)?;
		// Neither the note nor the name is taken with anything in it
		// that would do something to a terminal: they are shown to
		// whoever is paid.
		let shown = |bytes: &[u8], most: usize| bytes.len() <= most && display::is_plain(bytes);
		let (note, rest) = short(rest).filter(|(note, _)| shown(note, MAX_NOTE))?;
		let (name, rest) = short(rest).filter(|(name, _)| shown(name, MAX_PAID_AS))?;
		let mut slate = Self::begun(
			id.try_into().ok()?,
			(
				u64::from_le_bytes(amount.try_into().ok()?),
				u64::from_le_bytes(fee.try_into().ok()?),
			),
			tag.try_into().ok()?,
			note,
			name,
		);
		match answered {
			0 if rest.is_empty() => {}
			1 => {
				let (to, rest) = rest.split_at_checked(32)?;
				let (memo, rest) = rest.split_at_checked(MEMO)?;
				let (receipt, rest) = rest.split_at_checked(Receipt::LEN)?;
				let (length, rest) = rest.split_at_checked(2)?;
				let length = u16::from_le_bytes(length.try_into().ok()?);
				let sound = usize::from(length) == rest.len() && rest.len() <= subname::CERT_LEN;
				if !sound {
					return None;
				}
				slate.to = Some(to.try_into().ok()?);
				slate.memo = memo.try_into().ok()?;
				slate.receipt = Some(Receipt::from_bytes(receipt)?);
				slate.bundle = rest.to_vec();
			}
			_ => return None,
		}
		Some(slate)
	}

	/// The slate as text ([`written`]).
	pub fn to_text(&self) -> String {
		written(BEGIN, END, &self.to_bytes())
	}

	/// The slate that `text` has ([`read`]): none, if there is none
	/// there, whole.
	pub fn from_text(text: &str) -> Option<Self> {
		Self::from_bytes(&read(BEGIN, END, text)?)
	}
}

/// What `bytes` begin with that has its length, of a byte, before it:
/// and what is after it.
fn short(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
	let (length, rest) = bytes.split_first()?;
	rest.split_at_checked(usize::from(*length))
}

#[cfg(test)]
mod test {
	use crate::payment::MEMO;
	use crate::proofs::{MAX_NOTE, Receipt};
	use crate::slate::{BEGIN, END, Slate, read, written};
	use crate::slhdsa;

	/// A slate answered, of `begun`: with a receipt that signs nothing in
	/// particular, which is not looked at here.
	fn answered(begun: &Slate) -> Slate {
		let key = slhdsa::keygen(&[1; 32]);
		let receipt = Receipt {
			key: key.public_key().to_vec(),
			signature: key.sign(b"anything", b"").to_vec(),
		};
		Slate {
			to: Some([3; 32]),
			memo: [6; MEMO],
			receipt: Some(receipt),
			bundle: vec![5; 40],
			..begun.clone()
		}
	}

	#[test]
	fn slate_fuzz() {
		// A slate, begun and answered, as bytes and as text, and a great
		// many things that are nearly one: nothing that is read brings
		// the node to a stop, and what is read is written as it was
		// read.
		let begun = Slate::begun([7; 16], (500, 1), [2; 32], b"invoice 7", b"@shop");
		let slate = answered(&begun);
		let samples = [begun.to_bytes(), slate.to_bytes()];
		crate::testing::fuzz_decoder("Slate::from_bytes", &samples, 4_000, |bytes| {
			let slate = Slate::from_bytes(bytes)?;
			Some(Some(slate.to_bytes()))
		});
		let samples = [begun.to_text().into_bytes(), slate.to_text().into_bytes()];
		crate::testing::fuzz_decoder("Slate::from_text", &samples, 2_000, |bytes| {
			let slate = Slate::from_text(&String::from_utf8_lossy(bytes))?;
			assert_eq!(Slate::from_text(&slate.to_text()), Some(slate));
			Some(None)
		});
	}

	#[test]
	fn slate_text() {
		// A slate is read back as it was written: begun, and
		// answered.
		let begun = Slate::begun(
			[7; 16],
			(1 << 40 | 5, 9),
			[2; 32],
			b"deposit 4821",
			b"@shop",
		);
		let answered = answered(&begun);
		let plain = Slate::begun([7; 16], (5, 1), [2; 32], b"", b"");
		for slate in [&begun, &answered, &plain] {
			let bytes = slate.to_bytes();
			assert_eq!(Slate::from_bytes(&bytes).as_ref(), Some(slate));
			let text = slate.to_text();
			assert_eq!(Slate::from_text(&text).as_ref(), Some(slate));
			// As lines: the first and the last say what it is, and
			// those between are digits, no line longer than
			// sixty-four.
			let lines: Vec<&str> = text.lines().collect();
			assert_eq!((lines[0], lines[lines.len() - 1]), (BEGIN, END));
			let digits = &lines[1..lines.len() - 1];
			assert!(digits.iter().all(|line| line.len() <= 64));
			assert_eq!(digits.concat().len(), 2 * (bytes.len() + 4));
			assert!(text.ends_with('\n'));
		}
		assert_eq!(plain.to_bytes().len(), 4 + 1 + 16 + 8 + 8 + 32 + 2);
		assert_eq!(
			answered.to_bytes().len(),
			begun.to_bytes().len() + 32 + MEMO + Receipt::LEN + 2 + 40
		);
		// With what a letter has about it: words before and after,
		// lines that end as another system ends them, spaces.
		let text = answered.to_text();
		let about = format!(
			"Here it is:\r\n\r\n{}\r\nRegards\r\n",
			text.replace('\n', "\r\n")
		);
		assert_eq!(Slate::from_text(&about).as_ref(), Some(&answered));
		let spaced = text.replace('\n', "  \n  ");
		assert_eq!(Slate::from_text(&spaced).as_ref(), Some(&answered));
		let one_line: String = text.lines().map(|line| format!("{}\n", line)).collect();
		assert_eq!(Slate::from_text(&one_line).as_ref(), Some(&answered));
	}

	#[test]
	fn slate_strict() {
		// What is not a slate, whole, is none: cut short, a digit
		// other than it was, no end, or nothing of one at all.
		let begun = Slate::begun([7; 16], (500, 1), [2; 32], b"invoice 7", b"");
		let slate = answered(&begun);
		let bytes = slate.to_bytes();
		for len in 0..bytes.len() {
			assert_eq!(Slate::from_bytes(&bytes[..len]), None, "{} bytes", len);
		}
		let more = [&bytes[..], &[0]].concat();
		assert_eq!(Slate::from_bytes(&more), None);
		// As text: any bit of it other than it was.
		let whole = written(BEGIN, END, &bytes);
		assert_eq!(read(BEGIN, END, &whole), Some(bytes.clone()));
		for at in (0..bytes.len() + 4).step_by(97) {
			let mut wrong = [&bytes[..], &crate::blake3::hash(&bytes)[..4]].concat();
			wrong[at] ^= 1;
			let digits: Vec<String> = wrong.iter().map(|byte| format!("{:02x}", byte)).collect();
			let text = format!("{}\n{}\n{}\n", BEGIN, digits.concat(), END);
			assert_eq!(read(BEGIN, END, &text), None, "byte {}", at);
		}
		assert_eq!(read(BEGIN, END, &format!("{}\n00\n{}\n", BEGIN, END)), None);
		let text = slate.to_text();
		assert_eq!(Slate::from_text(""), None);
		assert_eq!(Slate::from_text("no slate here"), None);
		assert_eq!(Slate::from_text(&text.replace(END, "")), None);
		assert_eq!(Slate::from_text(&text.replace(BEGIN, "")), None);
		let cut: String = text
			.lines()
			.take(2)
			.map(|line| format!("{}\n", line))
			.collect();
		assert_eq!(Slate::from_text(&(cut + END)), None);
		// One that says it is answered and has nothing to pay, or
		// that it is not and has.
		let mut wrong = begun.to_bytes();
		wrong[4] = 1;
		assert_eq!(Slate::from_bytes(&wrong), None);
		let mut wrong = slate.to_bytes();
		wrong[4] = 0;
		assert_eq!(Slate::from_bytes(&wrong), None);
		// A note longer than a note may be.
		let long = vec![b'a'; MAX_NOTE + 1];
		let long = Slate::begun([7; 16], (500, 1), [2; 32], &long[..MAX_NOTE], b"");
		let mut wrong = long.to_bytes();
		let at = 4 + 1 + 16 + 16 + 32;
		assert_eq!(wrong[at], MAX_NOTE as u8);
		assert!(Slate::from_bytes(&wrong).is_some());
		wrong[at] = 0;
		assert_eq!(Slate::from_bytes(&wrong), None);
		// And a note, or a name, with what would do something to a
		// terminal in it.
		for (note, name) in [(&b"\x1b[2J"[..], &b""[..]), (b"", b"a\rb")] {
			let wrong = Slate::begun([7; 16], (500, 1), [2; 32], note, name);
			assert_eq!(Slate::from_bytes(&wrong.to_bytes()), None);
		}
	}
}
