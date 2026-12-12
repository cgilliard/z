//! Keccak-f[1600] and the SHA-3 functions FIPS 203 and 204 use: SHA3-256,
//! SHA3-512, SHAKE128 and SHAKE256 (FIPS 202).
//!
//! Nothing here is on the heap: a sponge is two hundred bytes, and what
//! is squeezed goes where the caller has room for it.

const ROUNDS: usize = 24;
const RC: [u64; ROUNDS] = [
	0x0000_0000_0000_0001,
	0x0000_0000_0000_8082,
	0x8000_0000_0000_808a,
	0x8000_0000_8000_8000,
	0x0000_0000_0000_808b,
	0x0000_0000_8000_0001,
	0x8000_0000_8000_8081,
	0x8000_0000_0000_8009,
	0x0000_0000_0000_008a,
	0x0000_0000_0000_0088,
	0x0000_0000_8000_8009,
	0x0000_0000_8000_000a,
	0x0000_0000_8000_808b,
	0x8000_0000_0000_008b,
	0x8000_0000_0000_8089,
	0x8000_0000_0000_8003,
	0x8000_0000_0000_8002,
	0x8000_0000_0000_0080,
	0x0000_0000_0000_800a,
	0x8000_0000_8000_000a,
	0x8000_0000_8000_8081,
	0x8000_0000_0000_8080,
	0x0000_0000_8000_0001,
	0x8000_0000_8000_8008,
];
/// One round of the permutation, with `rc` for its constant: written out
/// lane by lane, with no loop in it. (A build that counts what the tests
/// run counts each turn of a loop, and a signature of the message layer
/// is fifty million rounds: [`crate::slhdsa`].)
#[inline(always)]
fn round(a: &mut [u64; 25], rc: u64) {
	// Theta: each lane with the parities of the columns beside its own.
	let c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
	let c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
	let c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
	let c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
	let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
	let d0 = c4 ^ c1.rotate_left(1);
	let d1 = c0 ^ c2.rotate_left(1);
	let d2 = c1 ^ c3.rotate_left(1);
	let d3 = c2 ^ c4.rotate_left(1);
	let d4 = c3 ^ c0.rotate_left(1);
	a[0] ^= d0;
	a[1] ^= d1;
	a[2] ^= d2;
	a[3] ^= d3;
	a[4] ^= d4;
	a[5] ^= d0;
	a[6] ^= d1;
	a[7] ^= d2;
	a[8] ^= d3;
	a[9] ^= d4;
	a[10] ^= d0;
	a[11] ^= d1;
	a[12] ^= d2;
	a[13] ^= d3;
	a[14] ^= d4;
	a[15] ^= d0;
	a[16] ^= d1;
	a[17] ^= d2;
	a[18] ^= d3;
	a[19] ^= d4;
	a[20] ^= d0;
	a[21] ^= d1;
	a[22] ^= d2;
	a[23] ^= d3;
	a[24] ^= d4;
	// Rho and pi: each lane turned, and moved to another's place.
	let mut t = a[1];
	(a[10], t) = (t.rotate_left(1), a[10]);
	(a[7], t) = (t.rotate_left(3), a[7]);
	(a[11], t) = (t.rotate_left(6), a[11]);
	(a[17], t) = (t.rotate_left(10), a[17]);
	(a[18], t) = (t.rotate_left(15), a[18]);
	(a[3], t) = (t.rotate_left(21), a[3]);
	(a[5], t) = (t.rotate_left(28), a[5]);
	(a[16], t) = (t.rotate_left(36), a[16]);
	(a[8], t) = (t.rotate_left(45), a[8]);
	(a[21], t) = (t.rotate_left(55), a[21]);
	(a[24], t) = (t.rotate_left(2), a[24]);
	(a[4], t) = (t.rotate_left(14), a[4]);
	(a[15], t) = (t.rotate_left(27), a[15]);
	(a[23], t) = (t.rotate_left(41), a[23]);
	(a[19], t) = (t.rotate_left(56), a[19]);
	(a[13], t) = (t.rotate_left(8), a[13]);
	(a[12], t) = (t.rotate_left(25), a[12]);
	(a[2], t) = (t.rotate_left(43), a[2]);
	(a[20], t) = (t.rotate_left(62), a[20]);
	(a[14], t) = (t.rotate_left(18), a[14]);
	(a[22], t) = (t.rotate_left(39), a[22]);
	(a[9], t) = (t.rotate_left(61), a[9]);
	(a[6], t) = (t.rotate_left(20), a[6]);
	(a[1], t) = (t.rotate_left(44), a[1]);
	let _ = t;
	// Chi: each lane with the two after it in its row.
	let (b0, b1, b2, b3, b4) = (a[0], a[1], a[2], a[3], a[4]);
	a[0] = b0 ^ (!b1 & b2);
	a[1] = b1 ^ (!b2 & b3);
	a[2] = b2 ^ (!b3 & b4);
	a[3] = b3 ^ (!b4 & b0);
	a[4] = b4 ^ (!b0 & b1);
	let (b0, b1, b2, b3, b4) = (a[5], a[6], a[7], a[8], a[9]);
	a[5] = b0 ^ (!b1 & b2);
	a[6] = b1 ^ (!b2 & b3);
	a[7] = b2 ^ (!b3 & b4);
	a[8] = b3 ^ (!b4 & b0);
	a[9] = b4 ^ (!b0 & b1);
	let (b0, b1, b2, b3, b4) = (a[10], a[11], a[12], a[13], a[14]);
	a[10] = b0 ^ (!b1 & b2);
	a[11] = b1 ^ (!b2 & b3);
	a[12] = b2 ^ (!b3 & b4);
	a[13] = b3 ^ (!b4 & b0);
	a[14] = b4 ^ (!b0 & b1);
	let (b0, b1, b2, b3, b4) = (a[15], a[16], a[17], a[18], a[19]);
	a[15] = b0 ^ (!b1 & b2);
	a[16] = b1 ^ (!b2 & b3);
	a[17] = b2 ^ (!b3 & b4);
	a[18] = b3 ^ (!b4 & b0);
	a[19] = b4 ^ (!b0 & b1);
	let (b0, b1, b2, b3, b4) = (a[20], a[21], a[22], a[23], a[24]);
	a[20] = b0 ^ (!b1 & b2);
	a[21] = b1 ^ (!b2 & b3);
	a[22] = b2 ^ (!b3 & b4);
	a[23] = b3 ^ (!b4 & b0);
	a[24] = b4 ^ (!b0 & b1);
	// Iota.
	a[0] ^= rc;
}

/// The permutation on 25 lanes.
pub fn keccak_f(st: &mut [u64; 25]) {
	for rc in RC {
		round(st, rc);
	}
}

/// A sponge over Keccak-f[1600] with a byte rate: absorb, then squeeze
/// any number of bytes (SHAKE), or a fixed digest (SHA-3).
pub struct Sponge {
	st: [u64; 25],
	rate: usize,
	pos: usize,
	squeezing: bool,
	suffix: u8,
}

impl Sponge {
	fn new(rate: usize, suffix: u8) -> Sponge {
		Sponge {
			st: [0; 25],
			rate,
			pos: 0,
			squeezing: false,
			suffix,
		}
	}

	pub fn shake128() -> Sponge {
		Sponge::new(168, 0x1f)
	}

	pub fn shake256() -> Sponge {
		Sponge::new(136, 0x1f)
	}

	fn sha3_256() -> Sponge {
		Sponge::new(136, 0x06)
	}

	fn sha3_512() -> Sponge {
		Sponge::new(72, 0x06)
	}

	fn xor_byte(&mut self, i: usize, b: u8) {
		self.st[i / 8] ^= u64::from(b) << (8 * (i % 8));
	}

	fn byte(&self, i: usize) -> u8 {
		(self.st[i / 8] >> (8 * (i % 8))) as u8
	}

	/// Absorbs `data`; not after squeezing has begun.
	pub fn absorb(&mut self, data: &[u8]) -> &mut Sponge {
		assert!(!self.squeezing, "absorb after squeeze");
		for &b in data {
			self.xor_byte(self.pos, b);
			self.pos += 1;
			if self.pos == self.rate {
				keccak_f(&mut self.st);
				self.pos = 0;
			}
		}
		self
	}

	fn pad(&mut self) {
		self.xor_byte(self.pos, self.suffix);
		self.xor_byte(self.rate - 1, 0x80);
		keccak_f(&mut self.st);
		self.pos = 0;
		self.squeezing = true;
	}

	/// Squeezes `out.len()` bytes; may be called repeatedly.
	pub fn squeeze(&mut self, out: &mut [u8]) {
		if !self.squeezing {
			self.pad();
		}
		for o in out.iter_mut() {
			if self.pos == self.rate {
				keccak_f(&mut self.st);
				self.pos = 0;
			}
			*o = self.byte(self.pos);
			self.pos += 1;
		}
	}

	/// Squeezes `N` bytes.
	pub fn squeezed<const N: usize>(&mut self) -> [u8; N] {
		let mut out = [0u8; N];
		self.squeeze(&mut out);
		out
	}
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
	let mut out = [0u8; 32];
	Sponge::sha3_256().absorb(data).squeeze(&mut out);
	out
}

pub fn sha3_512(data: &[u8]) -> [u8; 64] {
	let mut out = [0u8; 64];
	Sponge::sha3_512().absorb(data).squeeze(&mut out);
	out
}

pub fn shake128<const N: usize>(data: &[u8]) -> [u8; N] {
	Sponge::shake128().absorb(data).squeezed()
}

pub fn shake256<const N: usize>(data: &[u8]) -> [u8; N] {
	Sponge::shake256().absorb(data).squeezed()
}

#[cfg(test)]
mod test {
	use crate::keccak::{Sponge, sha3_256, sha3_512, shake128, shake256};

	fn hex(b: &[u8]) -> String {
		b.iter().map(|x| format!("{x:02x}")).collect()
	}

	#[test]
	fn keccak_fips_202_vectors() {
		assert_eq!(
			hex(&sha3_256(b"")),
			"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
		);
		assert_eq!(
			hex(&sha3_256(b"abc")),
			"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
		);
		assert_eq!(
			hex(&sha3_512(b"abc")),
			"b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
		);
		assert_eq!(
			hex(&shake128::<32>(b"")),
			"7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
		);
		assert_eq!(
			hex(&shake256::<64>(b"")),
			"46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
		);
		// Squeezing in pieces equals squeezing at once, across the rate.
		let mut s = Sponge::shake128();
		s.absorb(b"abc");
		let mut pieces = [0u8; 300];
		let mut at = 0;
		for n in [1, 7, 160, 100, 32] {
			s.squeeze(&mut pieces[at..at + n]);
			at += n;
		}
		assert_eq!(pieces, shake128::<300>(b"abc"));
		// Absorbing in pieces equals absorbing at once, across the rate.
		let data: Vec<u8> = (0..500u32).map(|i| i as u8).collect();
		let mut s = Sponge::shake256();
		s.absorb(&data[..100])
			.absorb(&data[100..300])
			.absorb(&data[300..]);
		assert_eq!(s.squeezed::<40>(), shake256::<40>(&data));
	}
}
