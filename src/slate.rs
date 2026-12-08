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
use crate::hash::Digest;
use crate::payment::MEMO;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slate {
	/// What the payment is known by, to the wallet that began it.
	pub id: [u8; 16],
	pub amount: u64,
	/// What is to be left for whoever mines the payment.
	pub fee: u64,
	/// What is to be paid: none, until the slate is answered.
	pub to: Option<Digest>,
	/// The memo of what is paid, which the wallet that answered says,
	/// so that it can find the output by it ([`crate::wallet`]): nothing,
	/// until the slate is answered.
	pub memo: [u8; MEMO],
}

impl Slate {
	/// The slate as bytes: what they begin with; whether it is
	/// answered; the id, the amount and the fee, numbers the lowest
	/// byte first; and what is to be paid, and its memo, if it is
	/// answered.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = MAGIC.to_vec();
		bytes.push(u8::from(self.to.is_some()));
		bytes.extend(self.id);
		bytes.extend(self.amount.to_le_bytes());
		bytes.extend(self.fee.to_le_bytes());
		if let Some(to) = self.to {
			bytes.extend(to);
			bytes.extend(self.memo);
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
		let (to, memo) = match (answered, rest.len()) {
			(0, 0) => (None, [0; MEMO]),
			(1, 52) => {
				let (to, memo) = rest.split_at(32);
				(Some(to.try_into().ok()?), memo.try_into().ok()?)
			}
			_ => return None,
		};
		Some(Self {
			id: id.try_into().ok()?,
			amount: u64::from_le_bytes(amount.try_into().ok()?),
			fee: u64::from_le_bytes(fee.try_into().ok()?),
			to,
			memo,
		})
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

#[cfg(test)]
mod test {
	use crate::payment::MEMO;
	use crate::slate::{BEGIN, END, Slate, read, written};

	#[test]
	fn slate_text() {
		// A slate is read back as it was written: begun, and
		// answered.
		let begun = Slate {
			id: [7; 16],
			amount: 1 << 40 | 5,
			fee: 9,
			to: None,
			memo: [0; MEMO],
		};
		let answered = Slate {
			to: Some([3; 32]),
			memo: [6; MEMO],
			..begun
		};
		for slate in [begun, answered] {
			let bytes = slate.to_bytes();
			assert_eq!(Slate::from_bytes(&bytes), Some(slate));
			let text = slate.to_text();
			assert_eq!(Slate::from_text(&text), Some(slate));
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
		assert_eq!(begun.to_bytes().len(), 4 + 1 + 16 + 8 + 8);
		assert_eq!(
			answered.to_bytes().len(),
			begun.to_bytes().len() + 32 + MEMO
		);
		// With what a letter has about it: words before and after,
		// lines that end as another system ends them, spaces.
		let text = answered.to_text();
		let about = format!(
			"Here it is:\r\n\r\n{}\r\nRegards\r\n",
			text.replace('\n', "\r\n")
		);
		assert_eq!(Slate::from_text(&about), Some(answered));
		let spaced = text.replace('\n', "  \n  ");
		assert_eq!(Slate::from_text(&spaced), Some(answered));
		let one_line: String = text.lines().map(|line| format!("{}\n", line)).collect();
		assert_eq!(Slate::from_text(&one_line), Some(answered));
	}

	#[test]
	fn slate_strict() {
		// What is not a slate, whole, is none: cut short, a digit
		// other than it was, no end, or nothing of one at all.
		let slate = Slate {
			id: [7; 16],
			amount: 500,
			fee: 1,
			to: Some([3; 32]),
			memo: [0; MEMO],
		};
		let bytes = slate.to_bytes();
		for len in 0..bytes.len() {
			assert_eq!(Slate::from_bytes(&bytes[..len]), None, "{} bytes", len);
		}
		let more = [&bytes[..], &[0]].concat();
		assert_eq!(Slate::from_bytes(&more), None);
		// As text: any bit of it other than it was.
		let whole = written(BEGIN, END, &bytes);
		assert_eq!(read(BEGIN, END, &whole), Some(bytes.clone()));
		for at in 0..bytes.len() + 4 {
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
		assert_eq!(Slate::from_text(&text.replacen("5", "6", 1)), None);
		let cut: String = text
			.lines()
			.take(2)
			.map(|line| format!("{}\n", line))
			.collect();
		assert_eq!(Slate::from_text(&(cut + END)), None);
		// One that says it is answered and has nothing to pay, or
		// that it is not and has.
		let begun = Slate { to: None, ..slate };
		let mut wrong = begun.to_bytes();
		wrong[4] = 1;
		assert_eq!(Slate::from_bytes(&wrong), None);
	}
}
