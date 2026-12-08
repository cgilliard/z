//! A wallet's address as it is written: its id ([`crate::sealed::id_of`])
//! in bech32m (BIP 350), after the letters `tab` and the stroke `1`.
//!
//! The 32 bytes of the id are written five bits to a character, of an
//! alphabet of 32 that leaves out what is easily taken for something
//! else (`1`, `b`, `i`, `o`); then six characters of a check that finds
//! any four characters written wrongly, and any one run of them out of
//! place. There is no version, and no other prefix: 62 characters in
//! all, as `tab1qqq…`. It is written in small letters; one written all
//! in capitals is read the same, and one of both is none.

use crate::hash::Digest;

/// What an address begins with, before the stroke.
pub const PREFIX: &str = "tab";
/// How many characters of an address are of the id, and how many of
/// the check: and the whole.
const DATA: usize = 52;
const CHECK: usize = 6;
pub const LEN: usize = PREFIX.len() + 1 + DATA + CHECK;

/// The alphabet: a character for each five bits.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// What the check of bech32m comes to, where bech32's comes to one.
const BECH32M: u32 = 0x2bc8_30a3;

/// The check over `values`, five bits each (BIP 173).
fn polymod(values: impl Iterator<Item = u8>) -> u32 {
	const GENERATOR: [u32; 5] = [
		0x3b6a_57b2,
		0x2650_8e6d,
		0x1ea1_19fa,
		0x3d42_33dd,
		0x2a14_62b3,
	];
	let mut check = 1u32;
	for value in values {
		let top = check >> 25;
		check = (check & 0x1ff_ffff) << 5 ^ u32::from(value);
		for (bit, generator) in GENERATOR.iter().enumerate() {
			if top >> bit & 1 == 1 {
				check ^= generator;
			}
		}
	}
	check
}

/// The prefix as the check takes it in: the high bits of each letter,
/// a nought, and their low bits.
fn prefix_values() -> impl Iterator<Item = u8> {
	let high = PREFIX.bytes().map(|byte| byte >> 5);
	let low = PREFIX.bytes().map(|byte| byte & 31);
	high.chain([0]).chain(low)
}

/// The 32 bytes of `id`, five bits at a time, the first first: the last
/// filled out with noughts.
fn fives(id: &Digest) -> [u8; DATA] {
	let mut out = [0u8; DATA];
	let (mut acc, mut bits, mut at) = (0u32, 0u32, 0);
	for byte in id {
		acc = acc << 8 | u32::from(*byte);
		bits += 8;
		while bits >= 5 {
			bits -= 5;
			out[at] = (acc >> bits & 31) as u8;
			at += 1;
		}
	}
	if bits > 0 {
		out[at] = (acc << (5 - bits) & 31) as u8;
	}
	out
}

/// The address of the wallet whose id is `id`.
pub fn encode(id: &Digest) -> String {
	let data = fives(id);
	let values = prefix_values().chain(data).chain([0; CHECK]);
	let check = polymod(values) ^ BECH32M;
	let mut out = String::with_capacity(LEN);
	out.push_str(PREFIX);
	out.push('1');
	for value in data {
		out.push(char::from(CHARSET[usize::from(value)]));
	}
	for at in 0..CHECK {
		let value = check >> (5 * (CHECK - 1 - at)) & 31;
		out.push(char::from(CHARSET[value as usize]));
	}
	out
}

/// The id that `text` is the address of: none, if it is no address, whole
/// and as it was written.
pub fn decode(text: &str) -> Option<Digest> {
	if text.len() != LEN || !text.is_ascii() {
		return None;
	}
	let lower = text.bytes().any(|byte| byte.is_ascii_lowercase());
	let upper = text.bytes().any(|byte| byte.is_ascii_uppercase());
	if lower && upper {
		return None;
	}
	let text = text.to_ascii_lowercase();
	let rest = text.strip_prefix(PREFIX)?.strip_prefix('1')?;
	let value = |byte: u8| CHARSET.iter().position(|c| *c == byte).map(|at| at as u8);
	let values: Vec<u8> = rest.bytes().map(value).collect::<Option<_>>()?;
	if polymod(prefix_values().chain(values.iter().copied())) != BECH32M {
		return None;
	}
	// The five bits at a time back to bytes: what is left over is no
	// more than four bits, and noughts.
	let mut id = [0u8; 32];
	let (mut acc, mut bits, mut at) = (0u32, 0u32, 0);
	for five in &values[..DATA] {
		acc = acc << 5 | u32::from(*five);
		bits += 5;
		if bits >= 8 {
			bits -= 8;
			id[at] = (acc >> bits & 0xff) as u8;
			at += 1;
		}
	}
	(bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(id)
}

/// The id that `text` says: an address, or the id as 64 digits of base
/// sixteen.
pub fn id_of(text: &str) -> Option<Digest> {
	decode(text).or_else(|| crate::console::hash_of(text))
}

/// An address cut short, to be told of in a line: its first twelve
/// characters and its last four.
pub fn short(id: &Digest) -> String {
	let whole = encode(id);
	format!("{}…{}", &whole[..12], &whole[LEN - 4..])
}

#[cfg(test)]
mod test {
	use crate::address::{LEN, decode, encode, id_of, short};
	use crate::display;

	#[test]
	fn address_round() {
		// An id is written as an address, and read back: of the length
		// it is to be, in small letters, of the alphabet.
		for seed in 0..=255u8 {
			let id = crate::blake3::hash(&[seed]);
			let address = encode(&id);
			assert_eq!(address.len(), LEN);
			assert!(address.starts_with("tab1"));
			assert_eq!(decode(&address), Some(id));
			assert_eq!(decode(&address.to_ascii_uppercase()), Some(id));
		}
		// What is known: an id of noughts, and one of ones.
		// (As BIP 350's own code writes them.)
		let none = "tab1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqa2wnyq";
		let all = "tab1lllllllllllllllllllllllllllllllllllllllllllllllllllsl5dzdh";
		assert_eq!(
			(encode(&[0; 32]), encode(&[0xff; 32])),
			(none.into(), all.into())
		);
		assert_eq!(
			(decode(none), decode(all)),
			(Some([0; 32]), Some([0xff; 32]))
		);
	}

	#[test]
	fn address_strict() {
		// What is not an address, whole, is none: a character other than
		// it was, two out of place, cut short, too long, of both cases, of
		// another prefix, or of a character of no alphabet.
		let id = crate::blake3::hash(b"a wallet");
		let address = encode(&id);
		let bytes = address.as_bytes();
		for at in 4..LEN {
			let mut wrong = bytes.to_vec();
			wrong[at] = if wrong[at] == b'q' { b'p' } else { b'q' };
			assert_eq!(decode(std::str::from_utf8(&wrong).unwrap()), None, "{}", at);
		}
		let mut swapped = bytes.to_vec();
		swapped.swap(10, 11);
		if swapped != bytes {
			assert_eq!(decode(std::str::from_utf8(&swapped).unwrap()), None);
		}
		assert_eq!(decode(&address[..LEN - 1]), None);
		assert_eq!(decode(&format!("{}q", address)), None);
		let mixed = format!("TAB{}", &address[3..]);
		assert_eq!(decode(&mixed), None);
		assert_eq!(decode(&format!("bob{}", &address[3..])), None);
		assert_eq!(
			decode(&format!("{}b{}", &address[..10], &address[11..])),
			None
		);
		// Read as an address, or as 64 digits; and cut short to be told.
		assert_eq!(id_of(&address), Some(id));
		assert_eq!(id_of(&display::hex(&id)), Some(id));
		assert_eq!(id_of("tab1"), None);
		let told = short(&id);
		assert!(told.starts_with(&address[..12]) && told.ends_with(&address[LEN - 4..]));
	}
}
