//! The field that the proofs are over: the polynomials with coefficients
//! that are bits, of degree below 128, where the product of two is
//! what is left of it when `x^128 + x^7 + x^2 + x + 1` is taken out as
//! often as it goes. There are `2^128` of them, and every one but zero
//! has an inverse.
//!
//! An element is its 128 coefficients, that of `x^i` in bit `i`. To add
//! two is to add each coefficient to the one of its degree, which for
//! bits is XOR: so an element added to itself is zero, and to take away
//! is to add. Every challenge of a proof, every value that is committed
//! to and every entry of a codeword is one element; there is no smaller
//! field under this one that anything is kept in, and none over it.
//! `docs/proof.md` says why it is this field.
//!
//! # The product
//!
//! A product is made in two steps: the product of the two polynomials
//! as it would be with nothing taken out, which has up to 255
//! coefficients, and then what is left of that.
//!
//! The first step is three products of polynomials of degree below 64
//! (Karatsuba's way, where four would do it plainly). Processors have
//! an instruction for such a product, in which nothing is carried from
//! one bit to the next: `PCLMULQDQ` on x86-64 and `PMULL` on arm64. It
//! is used where the processor that the node runs on is found to have
//! it. Where it has not, and on every other kind of processor, the
//! product is made four bits at a time ([`mul_portable`]). That one is
//! what a product is, and the others are tested against it bit for bit.
//!
//! A proof is made with some thousands of millions of these, and
//! checked with a few thousand: so it is for whoever makes proofs that
//! the instruction is used at all. To call it is the one thing here
//! that the compiler cannot see to be safe, and it says so where it
//! is.
//!
//! No product takes the same time for every pair of elements. None has
//! to: what is multiplied is what a proof says openly and what its
//! maker already knows, and nothing that is to be kept from anyone.

use std::ops::{Add, AddAssign, Mul, MulAssign};

/// An element of the field: the coefficient of `x^i` is bit `i`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct F(pub u128);

/// What `x^128` is in the field: `x^7 + x^2 + x + 1`. The tests go by
/// it; [`reduce`] has it as the four places that it moves a thing to.
#[cfg(test)]
const X128: u128 = 0x87;

impl F {
	/// What added to an element leaves it as it was.
	pub const ZERO: F = F(0);
	/// What an element multiplied by is left as it was.
	pub const ONE: F = F(1);
	/// How many bytes an element is written in.
	pub const BYTES: usize = 16;

	/// The element multiplied by itself.
	pub fn square(self) -> F {
		self * self
	}

	/// What the element is multiplied by to give one. Zero has none, and
	/// what is given for it is zero.
	pub fn inv(self) -> F {
		// An element other than zero, multiplied by itself `2^128 - 1`
		// times over, is one: so one time fewer, it is the inverse. And
		// `2^128 - 2` is `2 + 4 + .. + 2^127`.
		let mut inverse = F::ONE;
		let mut power = self.square();
		for _ in 1..128 {
			inverse *= power;
			power = power.square();
		}
		inverse
	}

	/// The element that `bytes` are of: the lowest coefficients first.
	pub fn from_bytes(bytes: &[u8; F::BYTES]) -> F {
		F(u128::from_le_bytes(*bytes))
	}

	/// The bytes that the element is written and hashed as, the same on
	/// every system: the lowest coefficients first.
	pub fn to_bytes(self) -> [u8; F::BYTES] {
		self.0.to_le_bytes()
	}
}

impl Add for F {
	type Output = F;

	// The sum of two bits is their XOR.
	#[allow(clippy::suspicious_arithmetic_impl)]
	fn add(self, other: F) -> F {
		F(self.0 ^ other.0)
	}
}

impl AddAssign for F {
	#[allow(clippy::suspicious_op_assign_impl)]
	fn add_assign(&mut self, other: F) {
		self.0 ^= other.0;
	}
}

impl Mul for F {
	type Output = F;

	fn mul(self, other: F) -> F {
		F(mul(self.0, other.0))
	}
}

impl MulAssign for F {
	fn mul_assign(&mut self, other: F) {
		*self = *self * other;
	}
}

/// The product of two polynomials of degree below 64, with nothing
/// taken out: it is of degree below 127. This is the way of it that
/// every processor has.
fn clmul_portable(a: u64, b: u64) -> u128 {
	// `a` multiplied by each polynomial of degree below four: by one of
	// half the number and then by `x`, with `a` added where the number
	// is odd.
	let a = u128::from(a);
	let mut multiples = [0u128; 16];
	for i in 1..16 {
		multiples[i] = multiples[i >> 1] << 1;
		if i & 1 == 1 {
			multiples[i] ^= a;
		}
	}
	// Then `b` four coefficients at a time, the highest first.
	let mut product = 0;
	for four in (0..16).rev() {
		product = (product << 4) ^ multiples[(b >> (4 * four)) as usize & 15];
	}
	product
}

/// The product in the field of the elements `a` and `b`, when `clmul`
/// gives the product of two polynomials of degree below 64.
#[inline(always)]
fn mul_by(a: u128, b: u128, clmul: impl Fn(u64, u64) -> u128) -> u128 {
	let (a_low, a_high) = (a as u64, (a >> 64) as u64);
	let (b_low, b_high) = (b as u64, (b >> 64) as u64);
	// With `a = a_high x^64 + a_low` and `b` the same, the product is
	// `high x^128 + middle x^64 + low`, and the middle is what the
	// product of the two sums has more than the other two.
	let low = clmul(a_low, b_low);
	let high = clmul(a_high, b_high);
	let middle = clmul(a_low ^ a_high, b_low ^ b_high) ^ low ^ high;
	reduce(low ^ (middle << 64), high ^ (middle >> 64))
}

/// The element that `high x^128 + low` is, once `x^128 + x^7 + x^2 + x
/// + 1` is taken out as often as it goes.
#[inline(always)]
fn reduce(low: u128, high: u128) -> u128 {
	// `x^128` is `x^7 + x^2 + x + 1`: so `high x^128` is `high`
	// multiplied by that, which is `high` four times over, each moved
	// up. What that pushes past the top is seven coefficients at most,
	// and comes down the same way with nothing pushed past.
	let past = (high >> 127) ^ (high >> 126) ^ (high >> 121);
	let down = high ^ (high << 1) ^ (high << 2) ^ (high << 7);
	low ^ down ^ past ^ (past << 1) ^ (past << 2) ^ (past << 7)
}

/// The product of two elements, as every processor makes it: it is what
/// a product is, and what the other ways are held to.
pub fn mul_portable(a: u128, b: u128) -> u128 {
	mul_by(a, b, clmul_portable)
}

/// The product of two elements, by the processor's instruction if it
/// has one.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
fn mul(a: u128, b: u128) -> u128 {
	if carryless::has() {
		// SAFETY: the function is safe but for the instruction it is
		// compiled to use, which a processor may not have: and this one
		// has just been found to have it.
		return unsafe { carryless::mul(a, b) };
	}
	mul_portable(a, b)
}

/// The product of two elements, on a processor whose instruction for
/// it, if it has one, is not used here.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn mul(a: u128, b: u128) -> u128 {
	mul_portable(a, b)
}

/// The product by the instruction of x86-64, `PCLMULQDQ`.
#[cfg(target_arch = "x86_64")]
mod carryless {
	use std::arch::is_x86_feature_detected;
	use std::arch::x86_64::{
		_mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_set_epi64x, _mm_slli_si128, _mm_srli_si128,
		_mm_unpackhi_epi64, _mm_xor_si128,
	};

	/// Whether the processor that this runs on has the instruction. It
	/// is asked of the processor once, and kept.
	pub fn has() -> bool {
		is_x86_feature_detected!("pclmulqdq")
	}

	/// `x^128` in the field, in the low half of a register.
	const X128: i64 = 0x87;

	/// The product of two elements. It is to be called only where
	/// [`has`] is true.
	///
	/// All of it is done in the registers that the instruction works
	/// on, the taking out as well: to move the halves of each product
	/// out of them and back costs more than the products do.
	#[target_feature(enable = "pclmulqdq")]
	pub fn mul(a: u128, b: u128) -> u128 {
		let a = _mm_set_epi64x((a >> 64) as i64, a as i64);
		let b = _mm_set_epi64x((b >> 64) as i64, b as i64);
		// The four products of a half of one by a half of the other.
		// The two of unlike halves lie across the middle: half of them
		// in what is below `x^128`, and half in what is above.
		let low = _mm_clmulepi64_si128(a, b, 0x00);
		let high = _mm_clmulepi64_si128(a, b, 0x11);
		let middle = _mm_xor_si128(
			_mm_clmulepi64_si128(a, b, 0x10),
			_mm_clmulepi64_si128(a, b, 0x01),
		);
		let low = _mm_xor_si128(low, _mm_slli_si128(middle, 8));
		let high = _mm_xor_si128(high, _mm_srli_si128(middle, 8));
		// What is above `x^128` comes down multiplied by what `x^128`
		// is. The upper half of it comes down first, to the middle:
		// the few coefficients that this puts above `x^128` again join
		// the lower half, which comes down last and puts none there.
		let x128 = _mm_set_epi64x(0, X128);
		let down = _mm_clmulepi64_si128(high, x128, 0x01);
		let low = _mm_xor_si128(low, _mm_slli_si128(down, 8));
		let high = _mm_xor_si128(high, _mm_srli_si128(down, 8));
		let low = _mm_xor_si128(low, _mm_clmulepi64_si128(high, x128, 0x00));
		let upper = _mm_cvtsi128_si64(_mm_unpackhi_epi64(low, low)) as u64;
		u128::from(upper) << 64 | u128::from(_mm_cvtsi128_si64(low) as u64)
	}
}

/// The product by the instruction of arm64, `PMULL`.
#[cfg(target_arch = "aarch64")]
mod carryless {
	use crate::field::mul_by;
	use std::arch::aarch64::vmull_p64;
	use std::arch::is_aarch64_feature_detected;

	/// Whether the processor that this runs on has the instruction. It
	/// is asked of the processor once, and kept. Those that have it are
	/// those that have the instructions for AES, which it came with.
	pub fn has() -> bool {
		is_aarch64_feature_detected!("aes")
	}

	/// The product of two elements. It is to be called only where
	/// [`has`] is true.
	#[target_feature(enable = "neon,aes")]
	pub fn mul(a: u128, b: u128) -> u128 {
		mul_by(a, b, |a, b| vmull_p64(a, b))
	}
}

#[cfg(test)]
mod test {
	use crate::field::{F, X128, clmul_portable, mul_portable, reduce};
	use crate::random::Rng;

	/// The product of two polynomials of degree below 64 by what it
	/// means: `a` moved up to each coefficient that `b` has.
	fn clmul_by_bits(a: u64, b: u64) -> u128 {
		let places = (0..64).filter(|i| b >> i & 1 == 1);
		places.fold(0, |product, i| product ^ u128::from(a) << i)
	}

	/// The product of two elements by what it means: `a` multiplied by
	/// `x` again and again, with what that pushes past the top brought
	/// down each time, and added wherever `b` has a coefficient.
	fn mul_by_bits(a: u128, b: u128) -> u128 {
		let (mut product, mut a) = (0, a);
		for i in 0..128 {
			if b >> i & 1 == 1 {
				product ^= a;
			}
			let past = a >> 127;
			a = (a << 1) ^ (past * X128);
		}
		product
	}

	/// Elements to try: those at the edges, and `count` that a generator
	/// begun from `seed` gives.
	fn elements(seed: u8, count: usize) -> Vec<u128> {
		let mut rng = Rng::from_seed(&[seed; 32]);
		let mut all = vec![0, 1, 2, 3, X128, 1 << 63, 1 << 64, 1 << 127, !0, !0 >> 1];
		all.extend((0..count).map(|_| u128::from_le_bytes(rng.bytes())));
		all
	}

	#[test]
	fn field_clmul() {
		// Four bits at a time gives what one bit at a time does.
		let halves: Vec<u64> = elements(1, 20).iter().map(|e| *e as u64).collect();
		for a in &halves {
			for b in &halves {
				assert_eq!(clmul_portable(*a, *b), clmul_by_bits(*a, *b));
			}
		}
		// The highest that there is: nothing is lost off the top.
		assert_eq!(clmul_portable(1 << 63, 1 << 63), 1 << 126);
		assert_eq!(clmul_portable(!0, 1), u128::from(u64::MAX));
	}

	#[test]
	fn field_reduce() {
		// What is above `x^128` comes down as `x^128` does, a
		// coefficient at a time: and so does what that pushes up again.
		assert_eq!(reduce(5, 0), 5);
		assert_eq!(reduce(0, 1), X128);
		for i in 0..128 {
			let mut power = X128;
			for _ in 0..i {
				power = mul_by_bits(power, 2);
			}
			assert_eq!(reduce(0, 1 << i), power, "x^{}", 128 + i);
		}
		// All of them at once, with something below.
		let all = (0..128).fold(0, |sum, i| sum ^ reduce(0, 1 << i));
		assert_eq!(reduce(7, !0), all ^ 7);
	}

	#[test]
	fn field_product() {
		// Every way of making a product makes the one that it means.
		let all = elements(2, 30);
		for a in &all {
			for b in &all {
				let product = mul_by_bits(*a, *b);
				assert_eq!(mul_portable(*a, *b), product, "{:x} {:x}", a, b);
				assert_eq!((F(*a) * F(*b)).0, product, "{:x} {:x}", a, b);
			}
		}
	}

	#[test]
	fn field_known() {
		// `x` by `x + 1` is `x^2 + x`.
		assert_eq!(F(2) * F(3), F(6));
		// `x^127` by `x`, and `x^64` by itself, are `x^128`.
		assert_eq!(F(1 << 127) * F(2), F(X128));
		assert_eq!(F(1 << 64).square(), F(X128));
		// And two elements of no pattern give what they did when this
		// was written.
		let a = F(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
		let b = F(0xf0e1_d2c3_b4a5_9687_7869_5a4b_3c2d_1e0f);
		assert_eq!(a * b, F(mul_by_bits(a.0, b.0)));
		assert_eq!((a * b).0, 0x0df1_6084_db63_b62f_5c05_aad4_bda0_4b48);
	}

	#[test]
	fn field_laws() {
		let all = elements(3, 6);
		for a in all.iter().map(|a| F(*a)) {
			assert_eq!(a + F::ZERO, a);
			assert_eq!(a + a, F::ZERO);
			assert_eq!(a * F::ONE, a);
			assert_eq!(a * F::ZERO, F::ZERO);
			assert_eq!(a.square(), a * a);
			for b in all.iter().map(|b| F(*b)) {
				assert_eq!(a + b, b + a);
				assert_eq!(a * b, b * a);
				for c in all.iter().map(|c| F(*c)) {
					assert_eq!((a + b) + c, a + (b + c));
					assert_eq!((a * b) * c, a * (b * c));
					assert_eq!(a * (b + c), a * b + a * c);
				}
			}
		}
		// And the ways of writing them that change what is on the left.
		let (mut sum, mut product) = (F(5), F(5));
		sum += F(3);
		product *= F(3);
		assert_eq!((sum, product), (F(6), F(15)));
		assert_eq!(F::default(), F::ZERO);
	}

	#[test]
	fn field_inverse() {
		for a in elements(4, 20).into_iter().map(F) {
			if a == F::ZERO {
				assert_eq!(a.inv(), F::ZERO);
				continue;
			}
			assert_eq!(a * a.inv(), F::ONE, "{:x}", a.0);
			assert_eq!(a.inv().inv(), a);
			// Squared 128 times, an element is itself again.
			let squared = (0..128).fold(a, |power, _| power.square());
			assert_eq!(squared, a);
		}
		assert_eq!(F::ONE.inv(), F::ONE);
	}

	#[test]
	fn field_bytes() {
		// The lowest coefficients are in the first byte.
		let mut bytes = [0u8; F::BYTES];
		bytes[0] = 0x87;
		assert_eq!(F::from_bytes(&bytes), F(X128));
		assert_eq!(F(1 << 120).to_bytes()[15], 1);
		for a in elements(5, 10).into_iter().map(F) {
			assert_eq!(F::from_bytes(&a.to_bytes()), a);
		}
	}
}
