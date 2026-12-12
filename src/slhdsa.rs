//! SLH-DSA-SHAKE-128s (FIPS 205): the long-lived signature key of the
//! message layer ([`crate::sealed`]), whose hash is an identity.
//!
//! It rests on a hash alone (SHAKE256), and on nothing else. Keys:
//! public 32 bytes, secret 64 bytes, signatures 7,856 bytes. Key
//! generation is deterministic from a 32-byte seed, so a wallet restored
//! from its phrase has the same key. Signing is deterministic (the
//! standard's, with the public seed for its randomness) unless the key
//! is [`SecretKey::hedged`], over a message with a context string.
//!
//! A signature is of three parts: a randomizer; a few-time signature
//! (FORS) of the message's digest; and a signature of that one's key by
//! a tree of trees of one-time signatures (WOTS+ under XMSS, seven
//! layers of nine levels). Making one is some two million hashes, most
//! of them in the seven trees, which do not depend on each other: they
//! are made side by side ([`SecretKey::sign`]). Checking one is a few
//! thousand.

use crate::keccak::{Sponge, keccak_f};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

/// Bytes of a hash, and of each part of a key.
const N: usize = 16;
/// The height of the whole tree of trees, how many layers it is of,
/// and the height of each.
const H: usize = 63;
const D: usize = 7;
const HP: usize = H / D;
/// FORS: how many trees, and the height of each.
const K: usize = 14;
const A: usize = 12;
/// WOTS+: digits of a hash (base 16), digits of their checksum, both.
const LEN1: usize = 2 * N;
const LEN2: usize = 3;
const LEN: usize = LEN1 + LEN2;
/// The most a WOTS+ digit is.
const W1: u32 = 15;
/// Bytes of a message's digest: what FORS signs, and which leaf of
/// which tree signs for it.
const M: usize = 30;
const MD: usize = (K * A).div_ceil(8);
const TREE: usize = (H - HP).div_ceil(8);

/// Bytes of a FORS signature, of one XMSS signature, and of all seven.
const FORS_LEN: usize = K * (1 + A) * N;
const XMSS_LEN: usize = (LEN + HP) * N;
const HT_LEN: usize = D * XMSS_LEN;

/// Public key size.
pub const PK_LEN: usize = 2 * N;
/// Secret key size.
pub const SK_LEN: usize = 4 * N;
/// Signature size.
pub const SIG_LEN: usize = N + FORS_LEN + HT_LEN;
/// Size of the seed a key is generated from.
pub const SEED_LEN: usize = 32;

const _: () = assert!(SIG_LEN == 7856);

/// How many threads a key's one tree is made by: a signature's eight
/// parts are a thread each.
///
/// But one, in a build that counts what the tests run (`cfg(coverage)`,
/// as `cargo llvm-cov` sets it): the threads would each count every
/// hash in the same few places in memory, and wait on each other for
/// them, and a signature would be two minutes' work and not a third of
/// a second.
const THREADS: usize = if cfg!(coverage) { 1 } else { 8 };
/// How many keys are kept, by their seeds ([`keygen`]).
const KEPT: usize = 64;

/// The kinds of address: what a hash is of.
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE_NODE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

type Hash = [u8; N];

/// An address: where in the whole structure a hash is made, so that no
/// two hashes of it are of the same input. The layer, the tree in it,
/// the kind, and three words that go by the kind.
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
	fn new(layer: u32, tree: u64) -> Self {
		let mut adrs = Self([0; 32]);
		adrs.0[..4].copy_from_slice(&layer.to_be_bytes());
		adrs.0[8..16].copy_from_slice(&tree.to_be_bytes());
		adrs
	}

	fn word(&mut self, at: usize, value: u32) {
		self.0[at..at + 4].copy_from_slice(&value.to_be_bytes());
	}

	/// Of another kind: and the three words after it nothing.
	fn kind(&mut self, kind: u32) {
		self.word(16, kind);
		self.0[20..].fill(0);
	}

	/// Of another kind, for the same key pair.
	fn kind_of_pair(&self, kind: u32) -> Self {
		let mut adrs = *self;
		adrs.kind(kind);
		adrs.0[20..24].copy_from_slice(&self.0[20..24]);
		adrs
	}

	fn pair(&mut self, pair: u32) {
		self.word(20, pair);
	}

	/// The chain of a WOTS+ key, or the height in a tree.
	fn chain(&mut self, chain: u32) {
		self.word(24, chain);
	}

	/// The step of a chain, or the index in a tree's level.
	fn index(&mut self, index: u32) {
		self.word(28, index);
	}
}

/// SHAKE256 of `parts`, which are less than a block in all: its first
/// bytes. Most of the hashes of a signature are these, and one
/// permutation each.
fn short(parts: &[&[u8]]) -> Hash {
	const RATE: usize = 136;
	let mut block = [0u8; RATE];
	let mut at = 0;
	for part in parts {
		block[at..at + part.len()].copy_from_slice(part);
		at += part.len();
	}
	block[at] = 0x1f;
	block[RATE - 1] |= 0x80;
	let mut state = [0u64; 25];
	for (lane, bytes) in state.iter_mut().zip(block.chunks_exact(8)) {
		*lane = u64::from_le_bytes(bytes.try_into().expect("eight bytes"));
	}
	keccak_f(&mut state);
	let mut out = [0; N];
	out[..8].copy_from_slice(&state[0].to_le_bytes());
	out[8..].copy_from_slice(&state[1].to_le_bytes());
	out
}

/// The standard's F and H: of one hash, or of two.
fn f(seed: &Hash, adrs: &Adrs, value: &[u8]) -> Hash {
	short(&[seed, &adrs.0, value])
}

/// The standard's PRF: a secret value, of the secret seed and where it
/// is for.
fn prf(seed: &Hash, sk_seed: &Hash, adrs: &Adrs) -> Hash {
	short(&[seed, &adrs.0, sk_seed])
}

/// The standard's T: of many hashes.
fn t(seed: &Hash, adrs: &Adrs, values: &[Hash]) -> Hash {
	let mut sponge = Sponge::shake256();
	sponge.absorb(seed).absorb(&adrs.0);
	for value in values {
		sponge.absorb(value);
	}
	sponge.squeezed()
}

/// A WOTS+ chain: `value` hashed on `steps` times, from the step `from`.
fn chain(mut value: Hash, from: u32, steps: u32, seed: &Hash, adrs: &mut Adrs) -> Hash {
	for step in from..from + steps {
		adrs.index(step);
		value = f(seed, adrs, &value);
	}
	value
}

/// The digits of a hash that WOTS+ signs, and of their checksum.
fn digits(message: &Hash) -> [u32; LEN] {
	let mut digits = [0; LEN];
	for (at, byte) in message.iter().enumerate() {
		digits[2 * at] = u32::from(byte >> 4);
		digits[2 * at + 1] = u32::from(byte & 15);
	}
	let sum: u32 = digits[..LEN1].iter().map(|digit| W1 - digit).sum();
	for at in 0..LEN2 {
		digits[LEN1 + at] = sum >> (4 * (LEN2 - 1 - at)) & 15;
	}
	digits
}

/// The secret value that a WOTS+ chain begins from.
fn wots_secret(sk_seed: &Hash, seed: &Hash, adrs: &Adrs, at: u32) -> Hash {
	let mut secret = adrs.kind_of_pair(WOTS_PRF);
	secret.chain(at);
	prf(seed, sk_seed, &secret)
}

/// The WOTS+ public key of the pair that `adrs` says.
fn wots_key(sk_seed: &Hash, seed: &Hash, adrs: &mut Adrs) -> Hash {
	let mut ends = [[0; N]; LEN];
	for (at, end) in ends.iter_mut().enumerate() {
		let secret = wots_secret(sk_seed, seed, adrs, at as u32);
		adrs.chain(at as u32);
		*end = chain(secret, 0, W1, seed, adrs);
	}
	t(seed, &adrs.kind_of_pair(WOTS_PK), &ends)
}

/// The WOTS+ signature of `message` by the pair that `adrs` says, into
/// `out`.
fn wots_sign(message: &Hash, sk_seed: &Hash, seed: &Hash, adrs: &mut Adrs, out: &mut [u8]) {
	for (at, digit) in digits(message).into_iter().enumerate() {
		let secret = wots_secret(sk_seed, seed, adrs, at as u32);
		adrs.chain(at as u32);
		let value = chain(secret, 0, digit, seed, adrs);
		out[N * at..N * (at + 1)].copy_from_slice(&value);
	}
}

/// The WOTS+ public key that `signature` is of `message` under.
fn wots_key_of(signature: &[u8], message: &Hash, seed: &Hash, adrs: &mut Adrs) -> Hash {
	let mut ends = [[0; N]; LEN];
	for (at, digit) in digits(message).into_iter().enumerate() {
		let value: Hash = signature[N * at..N * (at + 1)].try_into().expect("a hash");
		adrs.chain(at as u32);
		ends[at] = chain(value, digit, W1 - digit, seed, adrs);
	}
	t(seed, &adrs.kind_of_pair(WOTS_PK), &ends)
}

/// A tree of `leaves` (a power of two of them), each made by `leaf`,
/// with nodes hashed as `adrs` says: its root, and into `path` the
/// nodes beside the way up from the leaf `at`. `base` is the index of
/// the tree's first leaf in its level.
fn tree(
	leaves: usize,
	(at, base): (usize, usize),
	seed: &Hash,
	adrs: &mut Adrs,
	mut leaf: impl FnMut(u32, &mut Adrs) -> Hash,
	path: &mut [u8],
) -> Hash {
	let mut level: Vec<Hash> = (0..leaves)
		.map(|index| leaf((base + index) as u32, adrs))
		.collect();
	let (mut at, mut base, mut height) = (at, base, 0);
	while level.len() > 1 {
		path[N * height..N * (height + 1)].copy_from_slice(&level[at ^ 1]);
		(at, base, height) = (at / 2, base / 2, height + 1);
		adrs.chain(height as u32);
		for index in 0..level.len() / 2 {
			adrs.index((base + index) as u32);
			let mut both = [0; 2 * N];
			both[..N].copy_from_slice(&level[2 * index]);
			both[N..].copy_from_slice(&level[2 * index + 1]);
			level[index] = f(seed, adrs, &both);
		}
		level.truncate(level.len() / 2);
	}
	level[0]
}

/// The root that `node`, at `index` of its level, comes to by `path`:
/// the nodes beside its way up.
fn climbed(mut node: Hash, mut index: u32, path: &[u8], seed: &Hash, adrs: &mut Adrs) -> Hash {
	for (height, beside) in path.chunks_exact(N).enumerate() {
		let mut both = [0; 2 * N];
		let (own, other) = match index & 1 {
			0 => (0, N),
			_ => (N, 0),
		};
		both[own..own + N].copy_from_slice(&node);
		both[other..other + N].copy_from_slice(beside);
		index /= 2;
		adrs.chain(height as u32 + 1);
		adrs.index(index);
		node = f(seed, adrs, &both);
	}
	node
}

/// The XMSS tree of the layer and tree that `adrs` says: its root, and
/// into `path` the nodes beside the way up from the leaf `leaf`. Its
/// leaves, which are nearly all of the work, are made by `threads`
/// threads.
fn xmss(
	(sk_seed, seed): (&Hash, &Hash),
	mut adrs: Adrs,
	(leaf, threads): (usize, usize),
	path: &mut [u8],
) -> Hash {
	let key = |index: usize| {
		let mut adrs = adrs;
		adrs.kind(WOTS_HASH);
		adrs.pair(index as u32);
		wots_key(sk_seed, seed, &mut adrs)
	};
	let mut level = vec![[0; N]; 1 << HP];
	let each = level.len().div_ceil(threads.max(1));
	std::thread::scope(|scope| {
		for (part, keys) in level.chunks_mut(each).enumerate() {
			let mut made = move || {
				for (at, made) in keys.iter_mut().enumerate() {
					*made = key(part * each + at);
				}
			};
			match threads > 1 {
				true => drop(scope.spawn(made)),
				false => made(),
			}
		}
	});
	adrs.kind(TREE_NODE);
	tree(
		1 << HP,
		(leaf, 0),
		seed,
		&mut adrs,
		|index, _| level[index as usize],
		path,
	)
}

/// The indices of the leaves of the FORS trees that sign `digest`.
fn fors_indices(digest: &[u8; MD]) -> [u32; K] {
	let mut indices = [0; K];
	let (mut bits, mut held, mut at) = (0u32, 0, 0);
	for index in indices.iter_mut() {
		while held < A {
			bits = bits << 8 | u32::from(digest[at]);
			(held, at) = (held + 8, at + 1);
		}
		held -= A;
		*index = bits >> held & ((1 << A) - 1);
	}
	indices
}

/// The FORS signature of `digest` by the key that `adrs` says, into
/// `out`: and the key.
fn fors_sign(digest: &[u8; MD], sk_seed: &Hash, seed: &Hash, adrs: &Adrs, out: &mut [u8]) -> Hash {
	let mut roots = [[0; N]; K];
	let trees = out.chunks_exact_mut((1 + A) * N);
	for ((at, index), out) in fors_indices(digest).into_iter().enumerate().zip(trees) {
		let secret = |index: u32| {
			let mut secret = adrs.kind_of_pair(FORS_PRF);
			secret.index(index);
			prf(seed, sk_seed, &secret)
		};
		let base = at << A;
		let (value, path) = out.split_at_mut(N);
		value.copy_from_slice(&secret(base as u32 + index));
		let leaf = |index: u32, adrs: &mut Adrs| {
			adrs.chain(0);
			adrs.index(index);
			f(seed, adrs, &secret(index))
		};
		let mut adrs = *adrs;
		roots[at] = tree(1 << A, (index as usize, base), seed, &mut adrs, leaf, path);
	}
	t(seed, &adrs.kind_of_pair(FORS_ROOTS), &roots)
}

/// The FORS key that `signature` is of `digest` under.
fn fors_key_of(signature: &[u8], digest: &[u8; MD], seed: &Hash, adrs: &Adrs) -> Hash {
	let mut roots = [[0; N]; K];
	let trees = signature.chunks_exact((1 + A) * N);
	for ((at, index), signed) in fors_indices(digest).into_iter().enumerate().zip(trees) {
		let (value, path) = signed.split_at(N);
		let index = ((at as u32) << A) + index;
		let mut adrs = *adrs;
		adrs.chain(0);
		adrs.index(index);
		let leaf = f(seed, &adrs, value);
		roots[at] = climbed(leaf, index, path, seed, &mut adrs);
	}
	t(seed, &adrs.kind_of_pair(FORS_ROOTS), &roots)
}

/// What of a message's digest FORS signs, and the tree and the leaf of
/// it that sign for that.
fn split(digest: &[u8; M]) -> ([u8; MD], u64, u32) {
	let md = digest[..MD].try_into().expect("its bytes");
	let mut tree = [0; 8];
	tree[8 - TREE..].copy_from_slice(&digest[MD..MD + TREE]);
	let tree = u64::from_be_bytes(tree) & ((1 << (H - HP)) - 1);
	let leaf = u32::from(digest[M - 2]) << 8 | u32::from(digest[M - 1]);
	(md, tree, leaf & ((1 << HP) - 1))
}

/// The digest of a message under a key and a randomizer.
fn digest(randomizer: &[u8], pk: &[u8], prefix: &[u8], message: &[u8]) -> [u8; M] {
	let mut sponge = Sponge::shake256();
	sponge.absorb(randomizer).absorb(pk);
	sponge.absorb(prefix).absorb(message);
	sponge.squeezed()
}

/// What goes before a message that is signed under the context `ctx`.
fn prefix(ctx: &[u8]) -> ([u8; 257], usize) {
	assert!(ctx.len() <= 255, "context too long");
	let mut prefix = [0; 257];
	prefix[1] = ctx.len() as u8;
	prefix[2..2 + ctx.len()].copy_from_slice(ctx);
	(prefix, 2 + ctx.len())
}

/// A secret key, with its public key.
#[derive(Clone)]
pub struct SecretKey {
	sk: [u8; SK_LEN],
	/// Mix fresh randomness into each signature (FIPS 205's hedged mode).
	hedged: bool,
}

impl std::fmt::Debug for SecretKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("SecretKey(..)")
	}
}

/// Generates a key pair from a 32-byte seed, deterministically: the
/// three values that the standard makes a key from are of the seed.
///
/// A key is some three hundred thousand hashes to make, and a wallet
/// asks for its own again and again: so the last few made are kept, by
/// their seeds, for as long as the node runs. (A wallet that is open
/// has its seed in memory as long.)
pub fn keygen(seed: &[u8; SEED_LEN]) -> SecretKey {
	static MADE: Mutex<Vec<([u8; SEED_LEN], SecretKey)>> = Mutex::new(Vec::new());
	let kept = |made: &Vec<([u8; SEED_LEN], SecretKey)>| {
		let found = made.iter().find(|(of, _)| of == seed);
		found.map(|(_, key)| key.clone())
	};
	let made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
	if let Some(key) = kept(&made) {
		return key;
	}
	drop(made);
	let key = made_of(seed);
	let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
	if made.len() >= KEPT {
		made.remove(0);
	}
	made.push((*seed, key.clone()));
	key
}

/// The key of a seed, made.
fn made_of(seed: &[u8; SEED_LEN]) -> SecretKey {
	let mut sponge = Sponge::shake256();
	sponge.absorb(b"tab slh-dsa key").absorb(seed);
	let parts: [u8; 3 * N] = sponge.squeezed();
	let part = |at: usize| parts[N * at..N * (at + 1)].try_into().expect("a hash");
	keygen_of(&part(0), &part(1), &part(2))
}

/// The key of the standard's three values (its internal key generation).
fn keygen_of(sk_seed: &Hash, sk_prf: &Hash, pk_seed: &Hash) -> SecretKey {
	let mut path = [0; HP * N];
	let top = Adrs::new(D as u32 - 1, 0);
	let root = xmss((sk_seed, pk_seed), top, (0, THREADS), &mut path);
	let mut sk = [0; SK_LEN];
	for (at, part) in [sk_seed, sk_prf, pk_seed, &root].into_iter().enumerate() {
		sk[N * at..N * (at + 1)].copy_from_slice(part);
	}
	SecretKey { sk, hedged: false }
}

impl SecretKey {
	pub fn public_key(&self) -> &[u8] {
		&self.sk[2 * N..]
	}

	pub fn to_bytes(&self) -> &[u8] {
		&self.sk
	}

	/// The key of its bytes, as [`SecretKey::to_bytes`] gives them: none,
	/// if they are not as many. (That its public half is of its secret
	/// half is not checked: it is an eighth of a signature's work.)
	pub fn from_bytes(sk: &[u8]) -> Option<SecretKey> {
		Some(SecretKey {
			sk: sk.try_into().ok()?,
			hedged: false,
		})
	}

	/// The key, signing in FIPS 205's hedged mode: fresh random bytes go
	/// into each signature, so the same message is not signed the same
	/// way twice.
	pub fn hedged(mut self) -> SecretKey {
		self.hedged = true;
		self
	}

	fn part(&self, at: usize) -> Hash {
		self.sk[N * at..N * (at + 1)].try_into().expect("a hash")
	}

	/// Signs `msg` under `ctx` (at most 255 bytes): deterministically,
	/// unless the key is [`SecretKey::hedged`].
	pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Box<[u8; SIG_LEN]> {
		// Without randomness the signature is still valid, only
		// deterministic.
		let random = match self.hedged {
			true => crate::random::bytes::<N>().ok(),
			false => None,
		};
		self.sign_with(msg, ctx, random.as_ref())
	}

	fn sign_with(&self, msg: &[u8], ctx: &[u8], random: Option<&Hash>) -> Box<[u8; SIG_LEN]> {
		let (sk_seed, sk_prf, seed) = (self.part(0), self.part(1), self.part(2));
		let (prefix, prefixed) = prefix(ctx);
		let prefix = &prefix[..prefixed];
		let mut out = Box::new([0; SIG_LEN]);
		let (randomizer, rest) = out.split_at_mut(N);
		let (fors, trees) = rest.split_at_mut(FORS_LEN);
		let mut sponge = Sponge::shake256();
		sponge.absorb(&sk_prf).absorb(random.unwrap_or(&seed));
		sponge.absorb(prefix).absorb(msg);
		sponge.squeeze(randomizer);
		let (md, tree, leaf) = split(&digest(randomizer, self.public_key(), prefix, msg));
		// Which tree of each layer signs, and which leaf of it.
		let mut places = [(0u64, 0usize); D];
		let (mut tree_at, mut leaf_at) = (tree, leaf as usize);
		for place in places.iter_mut() {
			*place = (tree_at, leaf_at);
			leaf_at = (tree_at & ((1 << HP) - 1)) as usize;
			tree_at >>= HP;
		}
		// FORS and the seven trees, side by side: each tree's root and
		// the way up from its leaf are of the key alone.
		let mut roots = [[0; N]; D];
		let mut key = [0; N];
		std::thread::scope(|scope| {
			let mut few = || {
				let mut adrs = Adrs::new(0, tree);
				adrs.kind(FORS_TREE);
				adrs.pair(leaf);
				key = fors_sign(&md, &sk_seed, &seed, &adrs, fors);
			};
			match THREADS > 1 {
				true => drop(scope.spawn(few)),
				false => few(),
			}
			let layers = trees.chunks_exact_mut(XMSS_LEN).zip(roots.iter_mut());
			for (layer, (signed, root)) in layers.enumerate() {
				let (tree_at, leaf_at) = places[layer];
				let (sk_seed, seed) = (&sk_seed, &seed);
				let mut many = move || {
					let adrs = Adrs::new(layer as u32, tree_at);
					*root = xmss((sk_seed, seed), adrs, (leaf_at, 1), &mut signed[LEN * N..]);
				};
				match THREADS > 1 {
					true => drop(scope.spawn(many)),
					false => many(),
				}
			}
		});
		// Each layer signs the root of the one under it; the first, the
		// FORS key.
		let mut message = key;
		for (layer, signed) in trees.chunks_exact_mut(XMSS_LEN).enumerate() {
			let (tree_at, leaf_at) = places[layer];
			let mut adrs = Adrs::new(layer as u32, tree_at);
			adrs.kind(WOTS_HASH);
			adrs.pair(leaf_at as u32);
			wots_sign(&message, &sk_seed, &seed, &mut adrs, signed);
			message = roots[layer];
		}
		out
	}
}

/// How many signatures that were checked are remembered ([`known`]).
const CHECKED: usize = 8192;

/// The signatures that were checked of late, each by a hash of all that
/// was checked, and whether it held: the oldest first.
type Checked = (HashMap<[u8; 32], bool>, VecDeque<[u8; 32]>);

fn checked() -> MutexGuard<'static, Checked> {
	static CHECKED_OF_LATE: OnceLock<Mutex<Checked>> = OnceLock::new();
	let checked = CHECKED_OF_LATE.get_or_init(Mutex::default);
	checked.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a signature that is checked is remembered by.
fn mark(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> [u8; 32] {
	let mut sponge = Sponge::shake256();
	for part in [pk, ctx, msg, sig] {
		sponge
			.absorb(&(part.len() as u64).to_le_bytes())
			.absorb(part);
	}
	sponge.squeezed()
}

/// Whether `sig` is known to be a signature of `msg` under `ctx` by the
/// key `pk`, or known not to be: nothing, if it has not been checked of
/// late. A check is a thousand hashes and more, which nothing that
/// holds the chain is to wait for: whoever is to check a signature
/// there asks this first, and if it is not known, has it checked with
/// the chain let go of ([`Check`]) and comes back.
pub fn known(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Option<bool> {
	checked().0.get(&mark(pk, msg, ctx, sig)).copied()
}

/// Whether `sig` is a signature of `msg` under `ctx` by the key `pk`:
/// as it was found when it was last checked, if it was of late, and
/// else checked now, and remembered.
pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
	let mark = mark(pk, msg, ctx, sig);
	if let Some(held) = checked().0.get(&mark) {
		return *held;
	}
	let held = verified(pk, msg, ctx, sig);
	let mut checked = checked();
	if checked.0.insert(mark, held).is_none() {
		checked.1.push_back(mark);
	}
	if checked.1.len() > CHECKED {
		let oldest = checked.1.pop_front().expect("one that is there");
		checked.0.remove(&oldest);
	}
	held
}

/// A signature to be checked: by whoever has let go of the chain, for
/// whoever is to go on once it is ([`known`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
	key: Vec<u8>,
	message: Vec<u8>,
	context: Vec<u8>,
	signature: Vec<u8>,
}

impl Check {
	pub fn of(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Self {
		Self {
			key: pk.to_vec(),
			message: msg.to_vec(),
			context: ctx.to_vec(),
			signature: sig.to_vec(),
		}
	}

	/// Whether it holds, if it has been checked of late.
	pub fn known(&self) -> Option<bool> {
		known(&self.key, &self.message, &self.context, &self.signature)
	}

	/// Checks it, and remembers whether it holds.
	pub fn run(&self) -> bool {
		verify(&self.key, &self.message, &self.context, &self.signature)
	}
}

/// Whether `sig` is a signature of `msg` under `ctx` by the key `pk`:
/// checked.
fn verified(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
	if pk.len() != PK_LEN || sig.len() != SIG_LEN || ctx.len() > 255 {
		return false;
	}
	let seed: Hash = pk[..N].try_into().expect("a hash");
	let (prefix, prefixed) = prefix(ctx);
	let (randomizer, rest) = sig.split_at(N);
	let (fors, trees) = rest.split_at(FORS_LEN);
	let (md, tree, leaf) = split(&digest(randomizer, pk, &prefix[..prefixed], msg));
	let mut adrs = Adrs::new(0, tree);
	adrs.kind(FORS_TREE);
	adrs.pair(leaf);
	let mut node = fors_key_of(fors, &md, &seed, &adrs);
	let (mut tree_at, mut leaf_at) = (tree, leaf);
	for (layer, signed) in trees.chunks_exact(XMSS_LEN).enumerate() {
		let (signature, path) = signed.split_at(LEN * N);
		let mut adrs = Adrs::new(layer as u32, tree_at);
		adrs.kind(WOTS_HASH);
		adrs.pair(leaf_at);
		let key = wots_key_of(signature, &node, &seed, &mut adrs);
		adrs.kind(TREE_NODE);
		node = climbed(key, leaf_at, path, &seed, &mut adrs);
		leaf_at = (tree_at & ((1 << HP) - 1)) as u32;
		tree_at >>= HP;
	}
	node == pk[N..]
}

#[cfg(test)]
mod test {
	use super::*;
	use std::time::Instant;

	fn hex(text: &str) -> Vec<u8> {
		if text == "-" {
			return Vec::new();
		}
		(0..text.len() / 2)
			.map(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).unwrap())
			.collect()
	}

	/// The known answers in `testdata/vectors/SLH-DSA-SHAKE-128s.kat`
	/// (NIST ACVP).
	#[test]
	fn slhdsa_fips_205_known_answers() {
		let text = include_str!("../testdata/vectors/SLH-DSA-SHAKE-128s.kat");
		let mut cases = 0;
		for line in text
			.lines()
			.filter(|line| !line.starts_with('#') && !line.is_empty())
		{
			let mut parts = line.split(' ');
			let kind = parts.next().unwrap();
			let f: std::collections::HashMap<&str, &str> =
				parts.map(|part| part.split_once('=').unwrap()).collect();
			let hash = |name: &str| -> Hash { hex(f[name]).try_into().unwrap() };
			match kind {
				"keygen" => {
					let sk = keygen_of(&hash("sk_seed"), &hash("sk_prf"), &hash("pk_seed"));
					assert_eq!(sk.public_key(), hex(f["pk"]));
					assert_eq!(sk.to_bytes(), hex(f["sk"]));
				}
				"sign" => {
					let sk = SecretKey::from_bytes(&hex(f["sk"])).unwrap();
					let random = (f["rnd"] != "-").then(|| hash("rnd"));
					let (message, context) = (hex(f["message"]), hex(f["context"]));
					let signature = sk.sign_with(&message, &context, random.as_ref());
					assert_eq!(signature.to_vec(), hex(f["signature"]));
				}
				"verify" => {
					let ok = verify(
						&hex(f["pk"]),
						&hex(f["message"]),
						&hex(f["context"]),
						&hex(f["signature"]),
					);
					assert_eq!(ok, f["ok"] == "1", "{}", f["reason"]);
				}
				other => panic!("unknown case {other}"),
			}
			cases += 1;
		}
		assert!(cases >= 20, "{cases} cases");
	}

	#[test]
	fn slhdsa_signs() {
		// A key of a seed is the same key; what it signs holds under its
		// context and for its message, and for no other.
		let sk = keygen(&[7; 32]);
		assert_eq!(sk.to_bytes(), keygen(&[7; 32]).to_bytes());
		assert_ne!(sk.public_key(), keygen(&[8; 32]).public_key());
		let pk = sk.public_key();
		let signature = sk.sign(b"m", b"c");
		assert_eq!(signature, sk.sign(b"m", b"c"));
		assert!(verify(pk, b"m", b"c", &signature[..]));
		assert!(!verify(pk, b"n", b"c", &signature[..]));
		assert!(!verify(pk, b"m", b"d", &signature[..]));
		assert!(!verify(
			keygen(&[8; 32]).public_key(),
			b"m",
			b"c",
			&signature[..]
		));
		assert!(!verify(pk, b"m", b"c", &signature[1..]));
		for at in [0, N, N + FORS_LEN - 1, N + FORS_LEN, SIG_LEN - 1] {
			let mut changed = signature.clone();
			changed[at] ^= 1;
			assert!(!verify(pk, b"m", b"c", &changed[..]), "{at}");
		}
		// Hedged: another signature each time, and each holds.
		let hedged = sk.clone().hedged();
		let (a, b) = (hedged.sign(b"m", b"c"), hedged.sign(b"m", b"c"));
		assert_ne!(a, b);
		assert_ne!(a, signature);
		assert!(verify(pk, b"m", b"c", &a[..]) && verify(pk, b"m", b"c", &b[..]));
		// What was checked is known, with no more work: and what was not,
		// is not.
		let check = Check::of(pk, b"m", b"c", &signature[..]);
		assert_eq!(check.known(), Some(true));
		assert_eq!(known(pk, b"n", b"c", &signature[..]), Some(false));
		assert_eq!(known(pk, b"never checked", b"c", &signature[..]), None);
		let fresh = Check::of(pk, b"never checked", b"c", &signature[..]);
		assert!(!fresh.run());
		assert_eq!(fresh.known(), Some(false));
		// And the key is the same from its bytes.
		let again = SecretKey::from_bytes(sk.to_bytes()).unwrap();
		assert_eq!(again.sign(b"m", b"c"), signature);
		assert!(SecretKey::from_bytes(&sk.to_bytes()[1..]).is_none());
	}

	/// How long a key, a signature and a check take: told, not held to
	/// anything.
	#[test]
	#[ignore]
	fn slhdsa_times() {
		let began = Instant::now();
		let sk = keygen(&[7; 32]);
		println!("SLHDSA keygen_ms {}", began.elapsed().as_millis());
		let began = Instant::now();
		let signature = sk.sign(b"m", b"c");
		println!("SLHDSA sign_ms {}", began.elapsed().as_millis());
		let began = Instant::now();
		for _ in 0..100 {
			assert!(verify(sk.public_key(), b"m", b"c", &signature[..]));
		}
		println!("SLHDSA verify_us {}", began.elapsed().as_micros() / 100);
	}
}
