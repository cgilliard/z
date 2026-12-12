//! The code that a proof's commitments are of: Reed and Solomon's, in
//! which a message is the coefficients of a polynomial and its
//! codeword is the polynomial's values at more points than it has
//! coefficients. Two polynomials of `n` coefficients agree at fewer
//! than `n` points, so two codewords differ nearly everywhere: and to
//! look at a codeword in a few places is to know, very nearly, which
//! message it is of.
//!
//! In this field the points cannot be the powers of one element, as
//! they are where the usual fast transform is used: so the transform
//! here is another, which adds where that one multiplies (Lin, Chung
//! and Han's, in their basis of polynomials). And a codeword is folded
//! to one of half the length as Diamond and Posen fold it
//! (FRI-Binius), which is what lets a commitment be opened.
//!
//! # The points
//!
//! A codeword of `2^k` entries has the values at the `2^k` elements
//! that are sums of `1, x, .., x^(k-1)`: those that, as numbers, are
//! below `2^k`. So an entry's place in the codeword, as a number, is
//! the point that it is the value at.
//!
//! # The polynomials
//!
//! `W_i` is the polynomial that is zero at each of the first `2^i`
//! points, the sums of `1, .., x^(i-1)`, and nowhere else: the product
//! of `X + u` over them. It is linear over the bits: `W_i(a + b)` is
//! `W_i(a) + W_i(b)`. `Ŵ_i` is `W_i` divided by its value at `x^i`, so
//! it is one there, and still linear and zero at those points.
//!
//! A message of `2^m` coefficients `c` is the polynomial
//!
//! ```text
//! P = sum over j of c[j] X_j     X_j = the product of Ŵ_i over the bits i that j has
//! ```
//!
//! `X_j` is of degree `j`, so these are all the polynomials of degree
//! below `2^m`, each once. The codeword is `P` at every point: `2^k`
//! of them for `2^m` coefficients, and `k - m` says how many times
//! longer than its message a codeword is, as a power of two.
//!
//! # The transform
//!
//! The half of the coefficients whose place has bit `m - 1` all have
//! `Ŵ_(m-1)` in them, and the other half do not. So `P` is `u + Ŵ_(m-1)
//! v`, with `u` and `v` polynomials of half as many coefficients. At a
//! point, `Ŵ_i` goes by the bits of the point from bit `i` up, the
//! lower ones being among its zeros: it is some `t` wherever those
//! bits are the same and bit `i` is clear, and `t + 1` where bit `i` is
//! set. So for the points that share their bits above `i`, which lie
//! together in a block of `2^(i+1)`:
//!
//! ```text
//! u' = u + t v        v' = v + u'
//! ```
//!
//! leaves in the lower half of the block the polynomial that is to be
//! had at the lower half of its points, and in the upper half the one
//! for the upper half, each of half as many coefficients. That is a
//! layer, `i`. The layers are gone through from the highest, `m - 1`,
//! in blocks that halve each time, down to layer 0, which leaves a
//! value at each point. `t` is [`Code::twiddle`].
//!
//! # Folding
//!
//! Layer 0 is the last, and can be undone: from the two entries of a
//! block, `u` and `v` are had again. Mixed by a challenge `r`, as `(1 +
//! r) u + r v`, they are one entry where there were two: and the word
//! of those, half as long, is what the transform would have made of
//! the message `c'[b] = (1 + r) c[2b] + r c[2b+1]`, had it stopped
//! before layer 0. So it is a codeword too, of a message of half the
//! length, and is folded in its turn by undoing layer 1, and so on.
//!
//! That message is the first with its lowest variable set to `r`, when
//! a message is read as the values of a multilinear polynomial on the
//! cube ([`crate::multilinear::fold`]). So a codeword that has been
//! folded once for each variable has, in every entry, that polynomial
//! at the challenges.

use crate::alg::Alg;
use crate::field::F;
use crate::par::{self, LEAST};
use std::ops::Range;

/// The code whose words are of `2^log_len` entries, with what the
/// transform and the folding need of it worked out.
pub struct Code {
	log_len: usize,
	/// For each layer `i`, `Ŵ_i` at `x^(i+1)`, at `x^(i+2)` and so on up
	/// to the last that a point is a sum of.
	hats: Vec<Vec<F>>,
	/// For each layer, the sums of the first of those, of the first two
	/// and so on: what the twiddle of a block differs by from that of
	/// the block before it.
	steps: Vec<Vec<F>>,
	/// For each layer `i`, `W_i` at `x^i`: what `W_i` is divided by to
	/// be `Ŵ_i`.
	roots: Vec<F>,
}

/// How many entries of a word are few enough to be kept near while
/// every layer that is left is done on them.
const NEAR: usize = 1 << 13;
/// How many layers are done at once where a word is too long for that.
const AT_ONCE: usize = 3;

/// Some layers of the transform, done at once on a block. The block is
/// given as its `lanes`: as many equal runs of it as two to the number
/// of layers, in order. The entries at one place of every lane are
/// all that those layers have to do with one another, so each place
/// is done whole, and the block is gone over once. `twiddles` are
/// each layer's, the highest first ([`Code::twiddles_of`]).
fn across(lanes: &mut [&mut [F]], twiddles: &[F]) {
	match lanes.len() {
		2 => across_so_many::<2>(lanes, twiddles),
		4 => across_so_many::<4>(lanes, twiddles),
		8 => across_so_many::<8>(lanes, twiddles),
		_ => panic!("no such number of layers at once"),
	}
}

/// [`across`], for `N` lanes: the number is fixed where this is made,
/// so that what is done at a place is laid out whole, with no loop.
///
/// The lanes lie far apart, and as many steps apart as a power of two:
/// read side by side they would all want the same few places of what
/// the processor keeps near, and push one another out. So some places
/// of every lane are first brought together, a lane at a time; the
/// layers are done on them there; and they are put back.
fn across_so_many<const N: usize>(lanes: &mut [&mut [F]], twiddles: &[F]) {
	/// How many places are brought together at a time.
	const TOGETHER: usize = 256;
	let lanes: &mut [&mut [F]; N] = lanes.try_into().expect("so many lanes");
	let twiddles = &twiddles[..N - 1];
	let len = lanes[0].len();
	assert!(
		lanes.iter().all(|lane| lane.len() == len),
		"lanes of unlike lengths"
	);
	let mut near = [[F::ZERO; N]; TOGETHER];
	for from in (0..len).step_by(TOGETHER) {
		let near = &mut near[..TOGETHER.min(len - from)];
		for (which, lane) in lanes.iter().enumerate() {
			for (held, entry) in near.iter_mut().zip(&lane[from..]) {
				held[which] = *entry;
			}
		}
		for held in near.iter_mut() {
			// A layer takes each of its blocks, and adds across the two
			// halves: here a block is some of the entries held.
			let (mut half, mut first) = (N / 2, 0);
			while half >= 1 {
				for (block, both) in held.chunks_exact_mut(2 * half).enumerate() {
					let t = twiddles[first + block];
					for u in 0..half {
						both[u] += t * both[half + u];
						both[half + u] += both[u];
					}
				}
				first += N / (2 * half);
				half /= 2;
			}
		}
		for (which, lane) in lanes.iter_mut().enumerate() {
			for (held, entry) in near.iter().zip(&mut lane[from..]) {
				*entry = held[which];
			}
		}
	}
}

impl Code {
	/// The code of words of `2^log_len` entries.
	pub fn new(log_len: usize) -> Self {
		assert!(log_len < 64, "a word of more entries than can be counted");
		// `W_0` is `X`, so at `x^j` it is `x^j`. And `W_(i+1)` is `W_i`
		// multiplied by `W_i` moved along by `x^i`, which by its being
		// linear is `W_i` and its value at `x^i`.
		let mut at: Vec<F> = (0..log_len).map(|j| F(1 << j)).collect();
		let mut hats = Vec::with_capacity(log_len);
		let mut roots = Vec::with_capacity(log_len);
		for i in 0..log_len {
			roots.push(at[i]);
			let by = at[i].inv();
			hats.push(at[i + 1..].iter().map(|w| *w * by).collect());
			let here = at[i];
			for w in &mut at[i..] {
				*w *= *w + here;
			}
		}
		let sums = |hats: &Vec<F>| {
			let sum = |sum: &mut F, hat: &F| {
				*sum += *hat;
				Some(*sum)
			};
			hats.iter().scan(F::ZERO, sum).collect()
		};
		let steps = hats.iter().map(sums).collect();
		Self {
			log_len,
			hats,
			steps,
			roots,
		}
	}

	/// How many entries a word has, as a power of two.
	pub fn log_len(&self) -> usize {
		self.log_len
	}

	/// `Ŵ_layer` at the points of the block `block` of that layer whose
	/// bit `layer` is clear: at the others it is one more. The blocks
	/// of a layer are of `2^(layer+1)` points, counted from nothing.
	pub fn twiddle(&self, layer: usize, block: usize) -> F {
		let hats = &self.hats[layer];
		assert!(block >> hats.len() == 0, "a block that the layer has not");
		// The point is the sum of a power of `x` for each bit of the
		// block's number, and `Ŵ` of a sum is the sum of them.
		let bits = (0..hats.len()).filter(|bit| block >> bit & 1 == 1);
		bits.fold(F::ZERO, |sum, bit| sum + hats[bit])
	}

	/// The twiddles of the blocks of `layer`, one after another from the
	/// block `first`, for as many as are asked for. Each is had from
	/// the one before: the number of a block differs from the last in
	/// its lowest bits, as far up as the first of them that is set.
	fn twiddles_from(&self, layer: usize, first: usize) -> impl Iterator<Item = F> + '_ {
		let steps = &self.steps[layer];
		let step = move |t: &mut F, block: usize| {
			if block > first {
				*t += steps[block.trailing_zeros() as usize];
			}
			Some(*t)
		};
		(first..).scan(self.twiddle(layer, first), step)
	}

	/// The twiddles of some layers that are done at once on the block
	/// `block` of the highest of them: that layer's one, then the two
	/// of the layer below for the block's halves, and so on down.
	fn twiddles_of(&self, layers: Range<usize>, block: usize) -> Vec<F> {
		let mut twiddles = Vec::with_capacity((1 << layers.len()) - 1);
		for (down, layer) in layers.rev().enumerate() {
			twiddles.extend((0..1 << down).map(|part| self.twiddle(layer, (block << down) + part)));
		}
		twiddles
	}

	/// The codeword of `message`, which is the `2^m` coefficients of a
	/// polynomial, `m` no more than the code is long.
	pub fn encode(&self, message: &[F]) -> Vec<F> {
		self.encode_from(message, 0)
	}

	/// What the transform makes of `message` when it stops before the
	/// layer `layer`: the word that the codeword of a message `2^layer`
	/// times as long is folded to, when the message is folded to this
	/// one. It is a codeword of the code that begins at that layer, and
	/// is what can be added to a word that has been folded so often.
	pub fn encode_from(&self, message: &[F], layer: usize) -> Vec<F> {
		assert!(message.len().is_power_of_two(), "no message of that length");
		let log_message = message.len().trailing_zeros() as usize;
		assert!(
			layer + log_message <= self.log_len,
			"a message longer than a word"
		);
		// The message over and over: each copy is the polynomial, for
		// the points that share the bits above its highest layer.
		let len = 1 << (self.log_len - layer);
		let mut word = vec![F::ZERO; len];
		par::chunks(&mut word, message.len(), LEAST, |_, part| {
			for copy in part.chunks_exact_mut(message.len()) {
				copy.copy_from_slice(message);
			}
		});
		// The layers whose blocks are long are done some at once, so
		// that the word is gone over once for them all: it is too long
		// to be kept near, and going over it is what costs.
		let top = layer + log_message;
		let long = top.min(layer + NEAR.trailing_zeros() as usize);
		let mut high = top;
		while high > long {
			let low = high.saturating_sub(AT_ONCE).max(long);
			let block = 1usize << (high - layer);
			if len / block >= par::threads() {
				// Each thread has whole blocks.
				par::chunks(&mut word, block, LEAST, |from, part| {
					for (at, block) in part.chunks_exact_mut(block).enumerate() {
						let twiddles = self.twiddles_of(low..high, from / block.len() + at);
						let mut lanes: Vec<&mut [F]> =
							block.chunks_exact_mut(1 << (low - layer)).collect();
						across(&mut lanes, &twiddles);
					}
				});
			} else {
				// The blocks are few: each is divided among the threads.
				for (at, block) in word.chunks_exact_mut(block).enumerate() {
					let twiddles = self.twiddles_of(low..high, at);
					let lanes: Vec<&mut [F]> = block.chunks_exact_mut(1 << (low - layer)).collect();
					par::lanes(lanes, LEAST, |_, mut lanes| across(&mut lanes, &twiddles));
				}
			}
			high = low;
		}
		// The rest: a run that is short enough to be kept near has every
		// layer that is left done on it, and then the next run.
		let near = 1usize << (long - layer);
		par::chunks(&mut word, near, LEAST, |from, part| {
			for (at, run) in part.chunks_exact_mut(near).enumerate() {
				for i in (layer..long).rev() {
					let half = 1usize << (i - layer);
					let twiddles = self.twiddles_from(i, (from + near * at) / (2 * half));
					for (both, t) in run.chunks_exact_mut(2 * half).zip(twiddles) {
						let (lower, upper) = both.split_at_mut(half);
						for (u, v) in lower.iter_mut().zip(upper) {
							*u += t * *v;
							*v += *u;
						}
					}
				}
			}
		});
		word
	}

	/// What the two entries `lower` and `upper` of the block `block` of
	/// the layer `layer` are folded to by the challenge `r`: the layer
	/// undone, and the two that it was made from mixed.
	pub fn fold_pair(&self, layer: usize, block: usize, lower: F, upper: F, r: F) -> F {
		fold_by(self.twiddle(layer, block), lower, upper, r)
	}

	/// `word` folded by the challenge `r`, with `word` left as it is.
	/// `layer` is how many times it has been folded already, which its
	/// length must bear out.
	pub fn folded(&self, word: &[F], layer: usize, r: F) -> Vec<F> {
		assert!(layer < self.log_len, "nothing left to fold");
		assert!(
			word.len() == 1 << (self.log_len - layer),
			"a word of another length"
		);
		let mut folded = vec![F::ZERO; word.len() / 2];
		par::chunks(&mut folded, 1, LEAST, |from, part| {
			let twiddles = self.twiddles_from(layer, from);
			for ((at, entry), t) in part.iter_mut().enumerate().zip(twiddles) {
				let block = from + at;
				*entry = fold_by(t, word[2 * block], word[2 * block + 1], r);
			}
		});
		folded
	}

	/// Folds `word` by the challenge `r`, where it lies: it is left half
	/// as long, and the rest of its memory is kept. `layer` is how many
	/// times it has been folded already, which its length must bear
	/// out.
	pub fn fold(&self, word: &mut Vec<F>, layer: usize, r: F) {
		assert!(layer < self.log_len, "nothing left to fold");
		assert!(
			word.len() == 1 << (self.log_len - layer),
			"a word of another length"
		);
		// What each two come to is put where the first was, and then all
		// are moved down together.
		par::chunks(word, 2, 2 * LEAST, |from, part| {
			let twiddles = self.twiddles_from(layer, from / 2);
			for (two, t) in part.chunks_exact_mut(2).zip(twiddles) {
				two[0] = fold_by(t, two[0], two[1], r);
			}
		});
		let half = word.len() / 2;
		for block in 1..half {
			word[block] = word[2 * block];
		}
		word.truncate(half);
	}
}

// What follows is for whoever checks, and is written over any
// arithmetic ([`crate::alg`]): it has a place in a word not as a
// number, whose bits it could go by, but as an element.
impl Code {
	/// `Ŵ_i` at `y`, for each layer `i` of `layers`.
	///
	/// `W_0` is `X`, and each `W` after it is the one before
	/// multiplied by itself and what it is at its own power of `x`: so
	/// they are had one from another, a product each, from the first.
	pub fn hats_at<A: Alg>(&self, alg: &mut A, y: &A::V, layers: Range<usize>) -> Vec<A::V> {
		let mut hats = Vec::with_capacity(layers.len());
		let mut w = y.clone();
		for (layer, root) in self.roots.iter().enumerate().take(layers.end) {
			if layers.contains(&layer) {
				hats.push(alg.scale(&w, root.inv()));
			}
			if layer + 1 < layers.end {
				let nothing = alg.zero();
				w = alg.fused(&w, &nothing, *root, &w, &nothing);
			}
		}
		hats
	}

	/// What a run of `2^n` entries of a word is folded to by the `n`
	/// challenges `challenges`: `entries` are the entries, `layer` is
	/// how often the word had been folded before, and `y` is the place
	/// of the first of them in the word as it first was, as an
	/// element: that place's bits, each at its power of `x`.
	pub fn fold_run<A: Alg>(
		&self,
		alg: &mut A,
		layer: usize,
		y: &A::V,
		entries: &[A::V],
		challenges: &[A::V],
	) -> A::V {
		assert!(
			entries.len() == 1 << challenges.len(),
			"entries of another number"
		);
		self.fold_runs(alg, layer, y, entries, challenges)
			.swap_remove(0)
	}

	/// The same, of entries that are more than one run: `2^k` runs,
	/// side by side, the first of which begins at `y`. Each is folded
	/// to its one entry, and they are given in order: which are again
	/// entries that lie side by side, of the word that the challenges
	/// fold to.
	pub fn fold_runs<A: Alg>(
		&self,
		alg: &mut A,
		layer: usize,
		y: &A::V,
		entries: &[A::V],
		challenges: &[A::V],
	) -> Vec<A::V> {
		assert!(
			entries.len().is_power_of_two() && entries.len() >> challenges.len() > 0,
			"entries of another number"
		);
		let hats = self.hats_at(alg, y, layer..layer + challenges.len());
		let nothing = alg.zero();
		let mut left = entries.to_vec();
		for (done, (r, hat)) in challenges.iter().zip(&hats).enumerate() {
			for at in 0..left.len() / 2 {
				// The twiddle of a pair is that of the first run's first
				// and what the pair's place among the entries adds: `Ŵ`
				// of a sum being the sum.
				let within = self.twiddle(layer + done, at);
				let (lower, upper) = (&left[2 * at], &left[2 * at + 1]);
				let v = alg.add(lower, upper);
				let u = alg.fused(hat, &nothing, within, &v, lower);
				left[at] = alg.fused(&u, &v, F::ZERO, r, &u);
			}
			left.truncate(left.len() / 2);
		}
		left
	}

	/// The entry, at the place that `y` is of, of what the transform
	/// makes of `message` when it stops before the layer `layer`
	/// ([`Code::encode_from`]): the polynomial that `message` is the
	/// coefficients of, at that point.
	pub fn entry_at<A: Alg>(&self, alg: &mut A, layer: usize, y: &A::V, message: &[A::V]) -> A::V {
		assert!(message.len().is_power_of_two(), "no message of that length");
		let variables = message.len().trailing_zeros() as usize;
		let hats = self.hats_at(alg, y, layer..layer + variables);
		// A coefficient whose place has a bit has the `Ŵ` of that bit's
		// layer in it: so the coefficients are taken two and two, the
		// lowest layer first.
		let mut left = message.to_vec();
		for hat in &hats {
			for at in 0..left.len() / 2 {
				left[at] = alg.add_mul(&left[2 * at], hat, &left[2 * at + 1]);
			}
			left.truncate(left.len() / 2);
		}
		left.swap_remove(0)
	}
}

/// What the two entries `lower` and `upper` of a block whose twiddle is
/// `t` are folded to by the challenge `r`.
fn fold_by(t: F, lower: F, upper: F, r: F) -> F {
	// The layer undone: what was added is added again, and so is gone.
	let v = lower + upper;
	let u = lower + t * v;
	// And `(1 + r) u + r v`.
	u + r * (u + v)
}

#[cfg(test)]
mod test {
	use crate::alg::Field;
	use crate::code::{Code, across};
	use crate::field::F;
	use crate::multilinear;
	use crate::par::set_threads;
	use crate::par::test::alone;
	use crate::testing::elements;

	/// `W_i` at `point`, by what it is: the product of `point + u` over
	/// the first `2^i` points.
	fn w(i: usize, point: F) -> F {
		(0..1u128 << i).fold(F::ONE, |product, u| product * (point + F(u)))
	}

	/// `Ŵ_i` at `point`.
	fn hat(i: usize, point: F) -> F {
		w(i, point) * w(i, F(1 << i)).inv()
	}

	/// The polynomial of the coefficients `message` at `point`, by what
	/// it is: a sum of the coefficients, each multiplied by its `X_j`.
	fn polynomial(message: &[F], point: F) -> F {
		let x = |j: usize| {
			let bits = (0..usize::BITS as usize).filter(|i| j >> i & 1 == 1);
			bits.fold(F::ONE, |product, i| product * hat(i, point))
		};
		let terms = message.iter().enumerate().map(|(j, c)| *c * x(j));
		terms.fold(F::ZERO, |sum, term| sum + term)
	}

	#[test]
	fn code_hats() {
		// `Ŵ_i` is one at `x^i`, nothing at the points below it, and
		// linear.
		for i in 0..5 {
			assert_eq!(hat(i, F(1 << i)), F::ONE);
			for below in 0..1u128 << i {
				assert_eq!(hat(i, F(below)), F::ZERO);
			}
			let points = elements(i as u8, 2);
			let sum = hat(i, points[0]) + hat(i, points[1]);
			assert_eq!(hat(i, points[0] + points[1]), sum);
		}
	}

	#[test]
	fn code_twiddles() {
		// A twiddle is `Ŵ` of its layer at the first point of its
		// block, and at every point of the block's lower half; and one
		// more in the upper half.
		let code = Code::new(6);
		assert_eq!(code.log_len(), 6);
		for layer in 0..6 {
			for block in 0..1usize << (5 - layer) {
				let t = code.twiddle(layer, block);
				let first = block << (layer + 1);
				for within in 0..1usize << (layer + 1) {
					let upper = within >> layer & 1 == 1;
					let expected = t + F(upper as u128);
					assert_eq!(hat(layer, F((first + within) as u128)), expected);
				}
			}
		}
		// One after another, they are the same as each by itself.
		for layer in 0..6 {
			let blocks = 1usize << (5 - layer);
			let each: Vec<F> = (0..blocks).map(|b| code.twiddle(layer, b)).collect();
			// From any block on.
			for first in [0, blocks / 3, blocks - 1] {
				let run: Vec<F> = code
					.twiddles_from(layer, first)
					.take(blocks - first)
					.collect();
				assert_eq!(run, each[first..], "layer {} from {}", layer, first);
			}
			// And those of some layers that are done at once.
			if layer >= 2 {
				let block = blocks / 2;
				let all = code.twiddles_of(layer - 2..layer + 1, block);
				let mut expected = vec![code.twiddle(layer, block)];
				expected.extend([0, 1].map(|part| code.twiddle(layer - 1, 2 * block + part)));
				expected.extend([0, 1, 2, 3].map(|part| code.twiddle(layer - 2, 4 * block + part)));
				assert_eq!(all, expected, "layer {}", layer);
			}
		}
		// The first block of every layer begins at nothing.
		assert_eq!(code.twiddle(3, 0), F::ZERO);
		// And of no entries but one, there is nothing to transform.
		assert_eq!(Code::new(0).log_len(), 0);
	}

	#[test]
	#[should_panic(expected = "a block that the layer has not")]
	fn code_twiddle_block() {
		Code::new(6).twiddle(2, 8);
	}

	#[test]
	#[should_panic(expected = "a word of more entries than can be counted")]
	fn code_too_long() {
		Code::new(64);
	}

	#[test]
	fn code_encode() {
		// Each entry is the polynomial at the point that its place is.
		for (log_len, log_message) in [(0, 0), (3, 0), (1, 1), (4, 2), (6, 4), (5, 5)] {
			let code = Code::new(log_len);
			let message = elements((log_len * 8 + log_message) as u8, 1 << log_message);
			let word = code.encode(&message);
			assert_eq!(word.len(), 1 << log_len);
			for (place, entry) in word.iter().enumerate() {
				let value = polynomial(&message, F(place as u128));
				assert_eq!(*entry, value, "{} of 2^{}", place, log_len);
			}
		}
	}

	/// The codeword of `message` from the layer `layer`, made a layer
	/// at a time on one thread: what [`Code::encode_from`] is to make
	/// however it goes about it.
	fn plain(code: &Code, message: &[F], layer: usize) -> Vec<F> {
		let log_message = message.len().trailing_zeros() as usize;
		let len = 1usize << (code.log_len() - layer);
		let mut word: Vec<F> = message.iter().copied().cycle().take(len).collect();
		for i in (layer..layer + log_message).rev() {
			let half = 1 << (i - layer);
			for (both, t) in word
				.chunks_exact_mut(2 * half)
				.zip(code.twiddles_from(i, 0))
			{
				let (lower, upper) = both.split_at_mut(half);
				for (u, v) in lower.iter_mut().zip(upper) {
					*u += t * *v;
					*v += *u;
				}
			}
		}
		word
	}

	#[test]
	fn code_encode_long() {
		// A word that is too long to be kept near has its layers done
		// several at once, and its blocks divided among threads one way
		// or another: it is the same word.
		let _one = alone();
		let message = elements(77, 1 << 16);
		// Three layers at once, and two, and one: of one block, which is
		// divided among the threads, and of several.
		for (log_len, log_message, layer) in [(16, 16, 0), (17, 15, 0), (17, 14, 2)] {
			let code = Code::new(log_len);
			let message = &message[..1 << log_message];
			let expected = plain(&code, message, layer);
			for threads in [1, 16] {
				set_threads(threads);
				assert!(
					code.encode_from(message, layer) == expected,
					"2^{log_len}, {threads} threads"
				);
			}
		}
		// And a short one, which the one way is known to be right for.
		let code = Code::new(6);
		assert_eq!(plain(&code, &message[..16], 0), code.encode(&message[..16]));
	}

	#[test]
	#[should_panic(expected = "no such number of layers at once")]
	fn code_across_three() {
		let mut entries = [F::ONE; 6];
		let mut lanes: Vec<&mut [F]> = entries.chunks_exact_mut(2).collect();
		across(&mut lanes, &[F::ONE; 2]);
	}

	#[test]
	fn code_linear() {
		// The codeword of a sum is the sum of the codewords, and that of
		// a message multiplied through is the codeword multiplied
		// through.
		let code = Code::new(6);
		let (a, b) = (elements(1, 16), elements(2, 16));
		let by = elements(3, 1)[0];
		let mixed: Vec<F> = a.iter().zip(&b).map(|(a, b)| *a + by * *b).collect();
		let (word_a, word_b) = (code.encode(&a), code.encode(&b));
		let expected: Vec<F> = word_a
			.iter()
			.zip(&word_b)
			.map(|(a, b)| *a + by * *b)
			.collect();
		assert_eq!(code.encode(&mixed), expected);
		assert!(code.encode(&[F::ZERO; 16]).iter().all(|e| *e == F::ZERO));
	}

	#[test]
	fn code_distance() {
		// A polynomial of `n` coefficients that is not nothing is
		// nothing at fewer than `n` points: so two codewords differ in
		// more than `2^k - 2^m` places.
		let code = Code::new(6);
		for seed in 0..20 {
			let mut message = elements(seed, 8);
			// Some with few coefficients, some with many.
			for c in &mut message[(seed as usize % 8) + 1..] {
				*c = F::ZERO;
			}
			let word = code.encode(&message);
			let zeros = word.iter().filter(|e| **e == F::ZERO);
			assert!(zeros.count() < 8);
		}
		// One that is nothing at just the points it is made to be:
		// `X_4`, which is `Ŵ_2`, at the first four and nowhere else.
		let mut one = [F::ZERO; 8];
		one[4] = F::ONE;
		let word = code.encode(&one);
		let zeros: Vec<usize> = (0..64).filter(|place| word[*place] == F::ZERO).collect();
		assert_eq!(zeros, [0, 1, 2, 3]);
		assert_eq!(word[4], F::ONE);
	}

	#[test]
	fn code_fold() {
		let code = Code::new(6);
		let message = elements(9, 16);
		let challenges = elements(10, 4);
		let (mut word, mut left) = (code.encode(&message), message.clone());
		for (layer, r) in challenges.iter().enumerate() {
			// Each pair, by itself, is folded to what the word is: and
			// so it is when the word is left where it was.
			let before = word.clone();
			code.fold(&mut word, layer, *r);
			assert_eq!(code.folded(&before, layer, *r), word);
			assert_eq!(word.len(), before.len() / 2);
			assert!(word.capacity() >= 64);
			for (block, entry) in word.iter().enumerate() {
				let (lower, upper) = (before[2 * block], before[2 * block + 1]);
				assert_eq!(code.fold_pair(layer, block, lower, upper, *r), *entry);
			}
			// And the word is what the transform makes of the message
			// with its lowest variable set to the challenge.
			multilinear::fold(&mut left, *r);
			assert_eq!(word, code.encode_from(&left, layer + 1), "layer {}", layer);
		}
		// Folded once for each variable, every entry is the message, as
		// a polynomial of them, at the challenges.
		let value = multilinear::evaluate(&message, &challenges);
		assert_eq!(word, [value; 4]);
	}

	#[test]
	fn code_by_elements() {
		// What whoever checks works out from a place as an element is
		// what the code has by the place as a number.
		let alg = &mut Field;
		let code = Code::new(7);
		// `Ŵ` at a point.
		for place in [0u128, 1, 5, 64, 127] {
			let hats = code.hats_at(alg, &F(place), 0..7);
			let direct: Vec<F> = (0..7).map(|i| hat(i, F(place))).collect();
			assert_eq!(hats, direct, "place {}", place);
			assert_eq!(code.hats_at(alg, &F(place), 2..5), direct[2..5]);
		}
		assert!(code.hats_at(alg, &F(9), 3..3).is_empty());

		// A run of a word, folded: for each run of four of a word that
		// has been folded once already.
		let message = elements(31, 16);
		let mut word = code.encode(&message);
		code.fold(&mut word, 0, F(99));
		let challenges = elements(32, 2);
		let mut folded = word.clone();
		code.fold(&mut folded, 1, challenges[0]);
		code.fold(&mut folded, 2, challenges[1]);
		for (run, entries) in word.chunks(4).enumerate() {
			// The run's first entry is at this place of the word as it
			// first was: its place now, and a bit for the fold before.
			let y = F((run as u128 * 4) << 1);
			let by_element = code.fold_run(alg, 1, &y, entries, &challenges);
			assert_eq!(by_element, folded[run], "run {}", run);
		}
		// Of one entry, with nothing to fold it by, it is the entry.
		assert_eq!(code.fold_run(alg, 3, &F(8), &[F(5)], &[]), F(5));

		// An entry of what the transform makes of a message, from a
		// layer: by the place alone.
		for layer in [0, 2, 3] {
			let message = elements(33 + layer as u8, 8);
			let word = code.encode_from(&message, layer);
			for (place, entry) in word.iter().enumerate() {
				let y = F((place as u128) << layer);
				assert_eq!(
					code.entry_at(alg, layer, &y, &message),
					*entry,
					"place {}",
					place
				);
			}
		}
	}

	#[test]
	fn code_fold_runs() {
		// Entries that are several runs are folded run by run: as each
		// run is by itself, which begins further along.
		let code = Code::new(6);
		let entries = elements(91, 16);
		let challenges = elements(92, 2);
		let alg = &mut Field;
		// The sixteen are the third leaf of sixteen, of a word that has
		// been folded once: four runs of four.
		let y = F(2 << 5);
		let all = code.fold_runs(alg, 1, &y, &entries, &challenges);
		assert_eq!(all.len(), 4);
		for (run, folded) in all.iter().enumerate() {
			let own = &entries[4 * run..4 * (run + 1)];
			let begins = y + F((run as u128) << 3);
			assert_eq!(
				*folded,
				code.fold_run(alg, 1, &begins, own, &challenges),
				"run {}",
				run
			);
		}
		// And folded on, they come to what the whole comes to at once.
		let more = elements(93, 2);
		let both: Vec<F> = challenges.iter().chain(&more).copied().collect();
		let whole = code.fold_run(alg, 1, &y, &entries, &both);
		assert_eq!(code.fold_run(alg, 3, &y, &all, &more), whole);
		// With no challenge, the entries are as they were.
		assert_eq!(code.fold_runs(alg, 1, &y, &entries, &[]), entries);
	}

	#[test]
	#[should_panic(expected = "entries of another number")]
	fn code_fold_runs_length() {
		Code::new(4).fold_runs(&mut Field, 0, &F::ONE, &[F::ONE; 2], &[F::ONE; 2]);
	}

	#[test]
	#[should_panic(expected = "entries of another number")]
	fn code_fold_run_length() {
		Code::new(4).fold_run(&mut Field, 0, &F::ONE, &[F::ONE; 3], &[F::ONE]);
	}

	#[test]
	#[should_panic(expected = "no message of that length")]
	fn code_entry_length() {
		Code::new(4).entry_at(&mut Field, 0, &F::ONE, &[F::ONE; 3]);
	}

	#[test]
	fn code_fold_bits() {
		// A challenge that is a bit keeps the coefficients at the
		// places with that bit: the word folded is their codeword, a
		// layer up.
		let code = Code::new(5);
		let message = elements(11, 8);
		for bit in 0..2 {
			let mut word = code.encode(&message);
			code.fold(&mut word, 0, F(bit as u128));
			let kept: Vec<F> = (0..4).map(|place| message[2 * place + bit]).collect();
			assert_eq!(word, code.encode_from(&kept, 1));
		}
	}

	#[test]
	#[should_panic(expected = "no message of that length")]
	fn code_message_length() {
		Code::new(4).encode(&[F::ONE; 3]);
	}

	#[test]
	#[should_panic(expected = "a message longer than a word")]
	fn code_message_long() {
		Code::new(2).encode(&[F::ONE; 8]);
	}

	#[test]
	#[should_panic(expected = "nothing left to fold")]
	fn code_fold_nothing() {
		Code::new(2).fold(&mut vec![F::ONE], 2, F::ONE);
	}

	#[test]
	#[should_panic(expected = "nothing left to fold")]
	fn code_folded_nothing() {
		Code::new(2).folded(&[F::ONE], 2, F::ONE);
	}

	#[test]
	#[should_panic(expected = "a word of another length")]
	fn code_folded_length() {
		Code::new(3).folded(&[F::ONE; 8], 1, F::ONE);
	}

	#[test]
	#[should_panic(expected = "a word of another length")]
	fn code_fold_length() {
		Code::new(3).fold(&mut vec![F::ONE; 8], 1, F::ONE);
	}
}
