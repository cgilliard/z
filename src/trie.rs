//! The trie: keys and their values, kept in the cells of the store, with a
//! hash at its root that is the hash of all of them.
//!
//! A key is read four bits at a time, and one more symbol ends it, so that
//! a key may be the start of another. A leaf holds a whole key and its
//! value. A branch has a child for each symbol that keys take at one
//! place, its depth, and holds nothing of the keys but that depth: every
//! key under it is the same up to there, and the places where they are all
//! the same are passed over, never looked at on the way down. So a key is
//! only known to be found when the leaf is reached and has it.
//!
//! A value that is short is in its leaf. One that is long is in a run of
//! cells of its own, and the leaf has where it is, how long, and its hash:
//! the keys can then be read without the values, and a value in part.
//!
//! No branch has fewer than two children, and so a set of keys has one
//! shape of trie and one hash, however it came to be. The hash of a node
//! is of what it holds and not of where it is: a leaf's of its key and the
//! length and the hash of its value, wherever the value is kept, and a
//! branch's of its depth and the hashes of its children.
//!
//! Nothing is changed where it is. A change writes anew each node from the
//! leaf up to the root, and the nodes they take the place of are freed.
//!
//! Nothing is taken on trust that is read. Each node is hashed as it is
//! read, and is the node that was written only if its hash is the one that
//! the node above has for it, or for the root, the one that the trie is
//! known by: so what is read is what was written, or it is found out there
//! and then, and no answer is given from a store that is damaged, nor is
//! anything written on the strength of one. A long value is hashed when
//! the whole of it is read. A part of one is not: that would be to read
//! all of it, which is what reading a part is to save.

use crate::blake3::{self, Hasher};
use crate::error::{Code, Error};
use crate::store::{CELL_LEN, Cells, FIRST_CELL, Txn, cells_for, corrupt, run_cells};

/// The longest key, in bytes.
pub const MAX_KEY_LEN: usize = 1024;
/// The longest value, in bytes.
pub const MAX_VALUE_LEN: usize = u32::MAX as usize;
/// The longest value that is kept in its leaf, in bytes.
pub const MAX_NEAR_LEN: usize = 1024;

// The kinds of node: the first byte of each. A leaf is hashed as a leaf
// wherever its value is.
const BRANCH: u8 = 1;
const LEAF: u8 = 2;
const FAR_LEAF: u8 = 4;

/// The length of what a node begins with, before its children or its key.
const HEAD_LEN: usize = 8;
/// The same for a leaf whose value is not in it.
const FAR_HEAD_LEN: usize = 56;
/// The length of a child in a branch: its cell and its hash.
const CHILD_LEN: usize = 8 + blake3::OUT_LEN;
/// How many symbols there are: the end of the key, and the sixteen that
/// four bits make.
const SYMBOLS: u32 = 17;

/// Where a node is and what its hash is. Of the root of a trie, this is
/// all that is needed to have the trie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
	/// The first cell of the node, or 0 for a trie with nothing in it.
	pub cell: u64,
	pub hash: [u8; blake3::OUT_LEN],
}

impl Root {
	/// The root of a trie with nothing in it.
	pub const EMPTY: Root = Root {
		cell: 0,
		hash: [0; blake3::OUT_LEN],
	};

	pub fn is_empty(&self) -> bool {
		self.cell == 0
	}
}

/// The value of a key, as its leaf has it.
enum Value {
	/// The value, in the leaf.
	Near(Vec<u8>),
	/// A value in a run of cells of its own: the first of them, the
	/// length of the value in bytes, and its hash.
	Far {
		cell: u64,
		len: u64,
		hash: [u8; blake3::OUT_LEN],
	},
}

impl Value {
	fn len(&self) -> u64 {
		match self {
			Value::Near(value) => value.len() as u64,
			Value::Far { len, .. } => *len,
		}
	}

	fn hash(&self) -> [u8; blake3::OUT_LEN] {
		match self {
			Value::Near(value) => blake3::hash(value),
			Value::Far { hash, .. } => *hash,
		}
	}

	/// The run of cells the value has to itself, if it has one: the first
	/// cell, and how many.
	fn run(&self) -> Option<(u64, u64)> {
		match self {
			Value::Near(_) => None,
			Value::Far { cell, len, .. } => Some((*cell, cells_for(*len as usize))),
		}
	}

	/// The whole of the value. One that is kept apart is the value that
	/// was written only if it has the hash that its leaf has for it.
	fn load<C: Cells>(self, cells: &C) -> Result<Vec<u8>, Error> {
		match self {
			Value::Near(value) => Ok(value),
			Value::Far { cell, len, hash } => {
				let mut value = vec![0; len as usize];
				cells.read(cell, &mut value)?;
				if blake3::hash(&value) != hash {
					return Err(corrupt());
				}
				Ok(value)
			}
		}
	}

	/// Fills `buf` from the value, from the byte `offset` on, for as far
	/// as the value goes. Returns how many bytes that is. What is read
	/// of a value that is kept apart is not checked against its hash,
	/// which is of the whole of it.
	fn read_at<C: Cells>(&self, cells: &C, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
		let rest = self.len().saturating_sub(offset);
		let count = (buf.len() as u64).min(rest) as usize;
		let buf = &mut buf[..count];
		if count == 0 {
			return Ok(0);
		}
		match self {
			Value::Near(value) => buf.copy_from_slice(&value[offset as usize..][..count]),
			Value::Far { cell, .. } => {
				// Cells are read from their start: the first of these,
				// if the offset is within it, by way of a whole cell.
				let cell = cell + offset / CELL_LEN as u64;
				let skip = (offset % CELL_LEN as u64) as usize;
				let first = if skip == 0 {
					0
				} else {
					count.min(CELL_LEN - skip)
				};
				if first > 0 {
					let mut whole = [0; CELL_LEN];
					cells.read(cell, &mut whole[..skip + first])?;
					buf[..first].copy_from_slice(&whole[skip..skip + first]);
				}
				if count > first {
					let cell = if skip == 0 { cell } else { cell + 1 };
					cells.read(cell, &mut buf[first..])?;
				}
			}
		}
		Ok(count)
	}
}

/// A node, read from its cells.
///
/// ```text
///   branch                    leaf                      leaf, value apart
///   0  kind (1)        1      0  kind (2)        1      0  kind (4)      1
///   1  (zero)          1      1  (zero)          1      1  (zero)        1
///   2  depth           2      2  key length      2      2  key length    2
///   4  bitmap          4      4  value length    4      4  (zeros)       4
///   8  children    40 each    8  key, then value        8  value cell    8
///                                                      16  value length  8
///                                                      24  value hash   32
///                                                      56  key
/// ```
///
/// The bitmap has a bit for each symbol that has a child, and the children
/// are in the order of their symbols. All numbers have their greatest byte
/// first.
enum Node {
	Branch {
		depth: u16,
		bitmap: u32,
		children: Vec<Root>,
	},
	Leaf {
		key: Vec<u8>,
		value: Value,
	},
}

impl Node {
	fn len(&self) -> usize {
		match self {
			Node::Branch { children, .. } => HEAD_LEN + CHILD_LEN * children.len(),
			Node::Leaf { key, value } => match value {
				Value::Near(value) => HEAD_LEN + key.len() + value.len(),
				Value::Far { .. } => FAR_HEAD_LEN + key.len(),
			},
		}
	}

	/// How many cells this node takes.
	fn cells(&self) -> u64 {
		cells_for(self.len())
	}

	fn encode(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(self.cells() as usize * CELL_LEN);
		match self {
			Node::Branch {
				depth,
				bitmap,
				children,
			} => {
				bytes.extend_from_slice(&[BRANCH, 0]);
				bytes.extend_from_slice(&depth.to_be_bytes());
				bytes.extend_from_slice(&bitmap.to_be_bytes());
				for child in children {
					bytes.extend_from_slice(&child.cell.to_be_bytes());
					bytes.extend_from_slice(&child.hash);
				}
			}
			Node::Leaf { key, value } => match value {
				Value::Near(value) => {
					bytes.extend_from_slice(&[LEAF, 0]);
					bytes.extend_from_slice(&(key.len() as u16).to_be_bytes());
					bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
					bytes.extend_from_slice(key);
					bytes.extend_from_slice(value);
				}
				Value::Far { cell, len, hash } => {
					bytes.extend_from_slice(&[FAR_LEAF, 0]);
					bytes.extend_from_slice(&(key.len() as u16).to_be_bytes());
					bytes.extend_from_slice(&[0; 4]);
					bytes.extend_from_slice(&cell.to_be_bytes());
					bytes.extend_from_slice(&len.to_be_bytes());
					bytes.extend_from_slice(hash);
					bytes.extend_from_slice(key);
				}
			},
		}
		// Whole cells, so that nothing of what was there before is left.
		bytes.resize(self.cells() as usize * CELL_LEN, 0);
		bytes
	}

	fn hash(&self) -> [u8; blake3::OUT_LEN] {
		let mut hasher = Hasher::new();
		match self {
			Node::Branch {
				depth,
				bitmap,
				children,
			} => {
				hasher.update(&[BRANCH]);
				hasher.update(&depth.to_be_bytes());
				hasher.update(&bitmap.to_be_bytes());
				for child in children {
					hasher.update(&child.hash);
				}
			}
			// The hash of the value, and not the value: so that what
			// proves a key need not carry a long value with it, and the
			// hash is the same wherever the value is kept. Its length
			// too, so that how long a value is, which is known without
			// the value being read, is as sure as the rest.
			Node::Leaf { key, value } => {
				hasher.update(&[LEAF]);
				hasher.update(&(key.len() as u16).to_be_bytes());
				hasher.update(key);
				hasher.update(&value.len().to_be_bytes());
				hasher.update(&value.hash());
			}
		}
		hasher.finalize()
	}

	/// The node at `ptr`, which is the node that was written there only
	/// if it has the hash that `ptr` has for it. Its depth, if it is a
	/// branch, must be `floor` at the least: what is under a branch is
	/// deeper than it.
	fn read<C: Cells>(cells: &C, ptr: &Root, floor: usize) -> Result<Node, Error> {
		let node = Node::parse(cells, ptr.cell, floor)?;
		if node.hash() != ptr.hash {
			return Err(corrupt());
		}
		Ok(node)
	}

	/// The node in the cells that begin at `cell`, as they have it.
	fn parse<C: Cells>(cells: &C, cell: u64, floor: usize) -> Result<Node, Error> {
		let mut bytes = vec![0; CELL_LEN];
		cells.read(cell, &mut bytes)?;
		let u16_at = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
		let u32_at = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
		let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
		// The depth of a branch, and the length of the key of a leaf.
		let (short, word) = (u16_at(2), u32_at(4));
		if bytes[1] != 0 {
			return Err(corrupt());
		}
		let kind = bytes[0];
		let len = match kind {
			BRANCH => {
				let whole = word >> SYMBOLS == 0 && word.count_ones() >= 2;
				if !whole || short < floor || short > 2 * MAX_KEY_LEN {
					return Err(corrupt());
				}
				HEAD_LEN + CHILD_LEN * word.count_ones() as usize
			}
			// A value that is in its leaf is a short one.
			LEAF if short <= MAX_KEY_LEN && word as usize <= MAX_NEAR_LEN => {
				HEAD_LEN + short + word as usize
			}
			FAR_LEAF if short <= MAX_KEY_LEN && word == 0 => FAR_HEAD_LEN + short,
			_ => return Err(corrupt()),
		};
		// The length is looked at before it is trusted with the memory.
		if cell.saturating_add(cells_for(len)) > cells.end() {
			return Err(corrupt());
		}
		let far = (u64_at(8), u64_at(16));
		if len > CELL_LEN {
			bytes.resize(len, 0);
			cells.read(cell + 1, &mut bytes[CELL_LEN..])?;
		}
		bytes.truncate(len);
		match kind {
			LEAF => {
				let value = bytes.split_off(HEAD_LEN + short);
				bytes.drain(..HEAD_LEN);
				Ok(Node::Leaf {
					key: bytes,
					value: Value::Near(value),
				})
			}
			FAR_LEAF => {
				// The run of the value is within the cells, as the node
				// is.
				let (cell, len) = far;
				let cells_of = len.div_ceil(CELL_LEN as u64);
				let within = cell >= FIRST_CELL && cell.saturating_add(cells_of) <= cells.end();
				// A value that is not in its leaf is a long one: a short
				// one, or one of no bytes, has no cells of its own to be
				// given up with the leaf.
				let long = len > MAX_NEAR_LEN as u64 && len <= MAX_VALUE_LEN as u64;
				if !within || !long {
					return Err(corrupt());
				}
				let mut hash = [0; blake3::OUT_LEN];
				hash.copy_from_slice(&bytes[24..FAR_HEAD_LEN]);
				bytes.drain(..FAR_HEAD_LEN);
				Ok(Node::Leaf {
					key: bytes,
					value: Value::Far { cell, len, hash },
				})
			}
			_ => {
				let children = bytes[HEAD_LEN..]
					.chunks_exact(CHILD_LEN)
					.map(|child| {
						let mut hash = [0; blake3::OUT_LEN];
						hash.copy_from_slice(&child[8..]);
						Root {
							cell: u64::from_be_bytes(child[..8].try_into().unwrap()),
							hash,
						}
					})
					.collect();
				Ok(Node::Branch {
					depth: short as u16,
					bitmap: word,
					children,
				})
			}
		}
	}

	/// Writes this node to new cells.
	fn write(&self, txn: &mut Txn) -> Result<Root, Error> {
		let cell = txn.alloc(self.cells())?;
		txn.write(cell, &self.encode())?;
		Ok(Root {
			cell,
			hash: self.hash(),
		})
	}

	/// Gives up the cells of this node, which is at `cell`, and those of
	/// its value if the value has cells of its own.
	fn free(&self, txn: &mut Txn, cell: u64) {
		txn.free(cell, self.cells());
		if let Node::Leaf { value, .. } = self
			&& let Some((cell, cells)) = value.run()
		{
			txn.free(cell, cells);
		}
	}
}

/// Writes a leaf for `key` with `value`, and the value to cells of its own
/// if it is long. `hash` is the hash of the value, where it is known.
fn write_leaf(
	txn: &mut Txn,
	key: &[u8],
	value: &[u8],
	hash: Option<[u8; blake3::OUT_LEN]>,
) -> Result<Root, Error> {
	let value = if value.len() > MAX_NEAR_LEN {
		let cell = txn.alloc(cells_for(value.len()))?;
		txn.write(cell, value)?;
		Value::Far {
			cell,
			len: value.len() as u64,
			hash: hash.unwrap_or_else(|| blake3::hash(value)),
		}
	} else {
		Value::Near(value.to_vec())
	};
	let key = key.to_vec();
	Node::Leaf { key, value }.write(txn)
}

/// The symbol of `key` at the place `at`: 0 where the key ends, and one
/// more than the four bits where it does not, so that the order of the
/// symbols is the order of the keys.
fn symbol(key: &[u8], at: usize) -> u32 {
	match key.get(at / 2) {
		None => 0,
		Some(byte) if at.is_multiple_of(2) => 1 + (byte >> 4) as u32,
		Some(byte) => 1 + (byte & 0x0f) as u32,
	}
}

/// The first place at which the symbols of `a` and `b` are not the same,
/// if the keys are not.
fn diverge(a: &[u8], b: &[u8]) -> Option<usize> {
	if a == b {
		return None;
	}
	let same = a.iter().zip(b).take_while(|(x, y)| x == y).count();
	match (a.get(same), b.get(same)) {
		(Some(x), Some(y)) if x >> 4 == y >> 4 => Some(2 * same + 1),
		_ => Some(2 * same),
	}
}

/// Where the child for `symbol` is, or would be, among the children of a
/// branch with this bitmap, and whether it is there.
fn child_at(bitmap: u32, symbol: u32) -> (usize, bool) {
	let index = (bitmap & ((1 << symbol) - 1)).count_ones() as usize;
	(index, bitmap >> symbol & 1 == 1)
}

/// The key of a leaf that is as like `key` as any in the trie: one that
/// is the same as `key` for as far as any is. The trie is not empty.
fn near_key<C: Cells>(cells: &C, root: &Root, key: &[u8]) -> Result<Vec<u8>, Error> {
	let (mut ptr, mut floor) = (root.clone(), 0);
	loop {
		match Node::read(cells, &ptr, floor)? {
			Node::Leaf { key, .. } => return Ok(key),
			Node::Branch {
				depth,
				bitmap,
				mut children,
			} => {
				let depth = depth as usize;
				// The way of the key, for as long as there is one: after
				// that every leaf below is as like it as any other.
				let (index, found) = child_at(bitmap, symbol(key, depth));
				let follow = found && depth <= 2 * key.len();
				ptr = children.swap_remove(if follow { index } else { 0 });
				floor = depth + 1;
			}
		}
	}
}

/// The value of `key` in the trie at `root`, as its leaf has it.
fn find<C: Cells>(cells: &C, root: &Root, key: &[u8]) -> Result<Option<Value>, Error> {
	if root.is_empty() {
		return Ok(None);
	}
	let (mut ptr, mut floor) = (root.clone(), 0);
	loop {
		match Node::read(cells, &ptr, floor)? {
			Node::Leaf { key: found, value } => return Ok((found == key).then_some(value)),
			Node::Branch {
				depth,
				bitmap,
				mut children,
			} => {
				let depth = depth as usize;
				let (index, found) = child_at(bitmap, symbol(key, depth));
				if !found || depth > 2 * key.len() {
					return Ok(None);
				}
				ptr = children.swap_remove(index);
				floor = depth + 1;
			}
		}
	}
}

/// The value of `key` in the trie at `root`.
pub fn get<C: Cells>(cells: &C, root: &Root, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
	match find(cells, root, key)? {
		Some(value) => Ok(Some(value.load(cells)?)),
		None => Ok(None),
	}
}

/// The length of the value of `key` in the trie at `root`, in bytes.
pub fn value_len<C: Cells>(cells: &C, root: &Root, key: &[u8]) -> Result<Option<u64>, Error> {
	Ok(find(cells, root, key)?.map(|value| value.len()))
}

/// Fills `buf` from the value of `key` in the trie at `root`, from the
/// byte `offset` of the value on, for as far as the value goes. Returns
/// how many bytes that is, if the key is there. No more of a long value
/// is read than is asked for.
pub fn read<C: Cells>(
	cells: &C,
	root: &Root,
	key: &[u8],
	offset: u64,
	buf: &mut [u8],
) -> Result<Option<usize>, Error> {
	match find(cells, root, key)? {
		Some(value) => Ok(Some(value.read_at(cells, offset, buf)?)),
		None => Ok(None),
	}
}

/// Sets the value of `key` in the trie at `root`, and returns the root of
/// the trie that has it.
pub fn put(txn: &mut Txn, root: &Root, key: &[u8], value: &[u8]) -> Result<Root, Error> {
	if key.len() > MAX_KEY_LEN {
		return Err(Code::StoreKeyLen.into());
	}
	if value.len() > MAX_VALUE_LEN {
		return Err(Code::StoreValueLen.into());
	}
	if root.is_empty() {
		return write_leaf(txn, key, value, None);
	}
	// Where the key parts from those in the trie is only known from a key
	// that is in it.
	let near = near_key(txn, root, key)?;
	let at = diverge(key, &near);
	insert(txn, root, 0, key, value, &near, at)
}

/// Puts `key` with `value` in the trie under the node at `ptr`. `near` is
/// a key under that node as like `key` as any, and `at` where the two
/// part, if they do.
fn insert(
	txn: &mut Txn,
	ptr: &Root,
	floor: usize,
	key: &[u8],
	value: &[u8],
	near: &[u8],
	at: Option<usize>,
) -> Result<Root, Error> {
	let node = Node::read(txn, ptr, floor)?;
	match &node {
		// The key goes under this branch: it is the same as the others
		// here for as far as the branch is deep.
		Node::Branch {
			depth,
			bitmap,
			children,
		} if at.is_none_or(|at| *depth as usize <= at) => {
			let (depth, mut children) = (*depth, children.clone());
			let slot = symbol(key, depth as usize);
			let (index, found) = child_at(*bitmap, slot);
			if found {
				let floor = depth as usize + 1;
				let child = insert(txn, &children[index], floor, key, value, near, at)?;
				// Nothing below was changed: the value is as it was.
				if child == children[index] {
					return Ok(ptr.clone());
				}
				children[index] = child;
			} else if at == Some(depth as usize) {
				children.insert(index, write_leaf(txn, key, value, None)?);
			} else {
				// A key that is like one here beyond this depth has a
				// child here.
				return Err(corrupt());
			}
			node.free(txn, ptr.cell);
			let bitmap = bitmap | 1 << slot;
			Node::Branch {
				depth,
				bitmap,
				children,
			}
			.write(txn)
		}
		// The key is here already.
		Node::Leaf { value: old, .. } if at.is_none() => {
			let mut hash = None;
			let same = match old {
				Value::Near(old) => old == value,
				// A long value is known by its hash, and is not read.
				Value::Far { len, hash: old, .. } => {
					*len == value.len() as u64 && *old == *hash.insert(blake3::hash(value))
				}
			};
			if same {
				return Ok(ptr.clone());
			}
			node.free(txn, ptr.cell);
			write_leaf(txn, key, value, hash)
		}
		// The key parts from all that is under this node before the node
		// is reached: a new branch, at the place where it parts, has this
		// node, as it is, and the new leaf.
		_ => {
			let Some(at) = at else {
				return Err(corrupt());
			};
			let (old, new) = (symbol(near, at), symbol(key, at));
			let leaf = write_leaf(txn, key, value, None)?;
			let children = if old < new {
				vec![ptr.clone(), leaf]
			} else {
				vec![leaf, ptr.clone()]
			};
			Node::Branch {
				depth: at as u16,
				bitmap: 1 << old | 1 << new,
				children,
			}
			.write(txn)
		}
	}
}

/// Takes `key` out of the trie at `root`. Returns the root of the trie
/// without it, and whether it was there.
pub fn delete(txn: &mut Txn, root: &Root, key: &[u8]) -> Result<(Root, bool), Error> {
	if root.is_empty() {
		return Ok((Root::EMPTY, false));
	}
	Ok(match remove(txn, root, 0, key)? {
		Removed::Absent => (root.clone(), false),
		Removed::Gone => (Root::EMPTY, true),
		Removed::Now(root) => (root, true),
	})
}

/// What has become of a node that a key was to be taken from under.
enum Removed {
	/// The key was not there, and nothing is changed.
	Absent,
	/// The node was the leaf of the key, and is no more.
	Gone,
	/// The node that is there in its place.
	Now(Root),
}

fn remove(txn: &mut Txn, ptr: &Root, floor: usize, key: &[u8]) -> Result<Removed, Error> {
	let node = Node::read(txn, ptr, floor)?;
	match &node {
		Node::Leaf { key: found, .. } => {
			if found != key {
				return Ok(Removed::Absent);
			}
			node.free(txn, ptr.cell);
			Ok(Removed::Gone)
		}
		Node::Branch {
			depth,
			bitmap,
			children,
		} => {
			let (depth, mut bitmap, mut children) = (*depth, *bitmap, children.clone());
			let slot = symbol(key, depth as usize);
			let (index, found) = child_at(bitmap, slot);
			if !found || depth as usize > 2 * key.len() {
				return Ok(Removed::Absent);
			}
			match remove(txn, &children[index], depth as usize + 1, key)? {
				Removed::Absent => return Ok(Removed::Absent),
				Removed::Now(child) => children[index] = child,
				Removed::Gone => {
					children.remove(index);
					bitmap &= !(1 << slot);
				}
			}
			node.free(txn, ptr.cell);
			// A branch is not left with one child: the child, as it is,
			// takes its place.
			if children.len() == 1 {
				return Ok(Removed::Now(children.remove(0)));
			}
			let branch = Node::Branch {
				depth,
				bitmap,
				children,
			};
			Ok(Removed::Now(branch.write(txn)?))
		}
	}
}

/// Gives to `visit` each key of the trie at `root` that is not before
/// `start`, with its value, in the order of the keys, until there are no
/// more or `visit` returns false.
pub fn scan<C: Cells>(
	cells: &C,
	root: &Root,
	start: &[u8],
	visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
) -> Result<(), Error> {
	if root.is_empty() {
		return Ok(());
	}
	let near = near_key(cells, root, start)?;
	let bound = Bound {
		start,
		at: diverge(start, &near),
		after: near.as_slice() > start,
	};
	walk(cells, root, 0, Some(&bound), visit)?;
	Ok(())
}

/// Where a scan starts, for the nodes that have keys on both sides of it.
struct Bound<'a> {
	start: &'a [u8],
	/// Where `start` parts from the keys of the trie that are most like
	/// it, if it is not one of them.
	at: Option<usize>,
	/// Whether those keys are after `start`.
	after: bool,
}

/// Visits the keys under the node at `ptr`: all of them, or with a
/// `bound` those that are not before its start. Returns false once
/// `visit` has.
fn walk<C: Cells>(
	cells: &C,
	ptr: &Root,
	floor: usize,
	bound: Option<&Bound>,
	visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
) -> Result<bool, Error> {
	match Node::read(cells, ptr, floor)? {
		Node::Leaf { key, value } => {
			if bound.is_some_and(|bound| key.as_slice() < bound.start) {
				return Ok(true);
			}
			Ok(visit(&key, &value.load(cells)?))
		}
		Node::Branch {
			depth,
			bitmap,
			children,
		} => {
			let depth = depth as usize;
			// The symbol of the start here: children before it are passed
			// over, and the child of it has the start within it.
			let mut edge = None;
			if let Some(bound) = bound {
				match bound.at {
					// The start parted from every key here before this
					// depth: they are all on one side of it.
					Some(at) if depth > at => {
						if !bound.after {
							return Ok(true);
						}
					}
					_ => edge = Some(symbol(bound.start, depth)),
				}
			}
			let mut index = 0;
			for slot in 0..SYMBOLS {
				if bitmap >> slot & 1 == 0 {
					continue;
				}
				let child = &children[index];
				index += 1;
				if edge.is_some_and(|edge| slot < edge) {
					continue;
				}
				let bound = if edge == Some(slot) { bound } else { None };
				if !walk(cells, child, depth + 1, bound, visit)? {
					return Ok(false);
				}
			}
			Ok(true)
		}
	}
}

/// What `verify` finds of a trie.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
	/// How many keys it has.
	pub keys: u64,
	/// How many cells its nodes take, and the values that have cells of
	/// their own: the cells of the runs that they are in, which for
	/// what is long are a few more than it fills.
	pub cells: u64,
}

/// Reads all of the trie at `root` and checks it: that each node has the
/// hash that the node above has for it and each value kept apart the hash
/// its leaf has for it, as all that is read is checked, and that the keys
/// are where their symbols say. A trie that fails is reported as a store that is corrupt.
pub fn verify<C: Cells>(cells: &C, root: &Root) -> Result<Verified, Error> {
	let mut verified = Verified { keys: 0, cells: 0 };
	if !root.is_empty() {
		check(cells, root, 0, &mut verified)?;
	}
	Ok(verified)
}

/// Checks the node at `ptr` and all under it, and returns the first and
/// the last of its keys.
fn check<C: Cells>(
	cells: &C,
	ptr: &Root,
	floor: usize,
	verified: &mut Verified,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
	let node = Node::read(cells, ptr, floor)?;
	verified.cells += run_cells(node.cells());
	match node {
		Node::Leaf { key, value } => {
			// A value that is kept apart is read, which is to check it
			// against its hash.
			if let Some((_, run)) = value.run() {
				value.load(cells)?;
				verified.cells += run_cells(run);
			}
			verified.keys += 1;
			Ok((key.clone(), key))
		}
		Node::Branch {
			depth,
			bitmap,
			children,
		} => {
			let depth = depth as usize;
			let mut ends: Option<(Vec<u8>, Vec<u8>)> = None;
			let mut index = 0;
			for slot in 0..SYMBOLS {
				if bitmap >> slot & 1 == 0 {
					continue;
				}
				let (first, last) = check(cells, &children[index], depth + 1, verified)?;
				index += 1;
				// Each child has the keys of its symbol, which are the
				// same as the others here up to this depth.
				let fits = |key: &[u8], like: &[u8]| {
					depth <= 2 * key.len()
						&& symbol(key, depth) == slot
						&& diverge(key, like).is_none_or(|at| at >= depth)
				};
				ends = match ends {
					None if fits(&first, &last) && fits(&last, &first) => Some((first, last)),
					Some((lowest, _)) if fits(&first, &lowest) && fits(&last, &lowest) => {
						Some((lowest, last))
					}
					_ => return Err(corrupt()),
				};
			}
			ends.ok_or_else(corrupt)
		}
	}
}

#[cfg(test)]
mod test {
	use crate::blake3;
	use crate::error::{Code, Error};
	use crate::platform::FileExt;
	use crate::store::{CELL_LEN, FIRST_CELL, Store};
	use crate::trie::{MAX_KEY_LEN, MAX_NEAR_LEN, Node, Root, Verified, diverge, symbol};
	use std::collections::BTreeMap;
	use std::fs;
	use std::path::PathBuf;

	/// The table of the tests.
	const T: &str = "test";

	fn fresh(test: &str) -> (PathBuf, Store) {
		let dir = crate::testing::scratch(test);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let store = Store::open(&dir.join("store")).unwrap();
		(dir, store)
	}

	/// All the keys of `store` with their values, in the order of a scan.
	fn all(store: &Store) -> Vec<(Vec<u8>, Vec<u8>)> {
		from(store, b"")
	}

	/// The keys of `store` from `start` on, in the order of a scan.
	fn from(store: &Store, start: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
		let mut found = Vec::new();
		store
			.table(T)
			.unwrap()
			.scan(start, &mut |key, value| {
				found.push((key.to_vec(), value.to_vec()));
				true
			})
			.unwrap();
		found
	}

	/// The same keys and values, as the model of the tests has them.
	fn model_from(model: &BTreeMap<Vec<u8>, Vec<u8>>, start: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
		model
			.range(start.to_vec()..)
			.map(|(key, value)| (key.clone(), value.clone()))
			.collect()
	}

	/// A key that is as good as random, the same for the same `n`.
	fn random_key(n: u64) -> Vec<u8> {
		blake3::hash(&n.to_be_bytes()).to_vec()
	}

	#[test]
	fn trie_symbols() {
		let key = [0xab, 0x0f];
		assert_eq!(symbol(&key, 0), 0xa + 1);
		assert_eq!(symbol(&key, 1), 0xb + 1);
		assert_eq!(symbol(&key, 2), 1);
		assert_eq!(symbol(&key, 3), 0xf + 1);
		assert_eq!(symbol(&key, 4), 0);
		assert_eq!(symbol(b"", 0), 0);

		assert_eq!(diverge(b"abc", b"abc"), None);
		assert_eq!(diverge(b"", b""), None);
		assert_eq!(diverge(&[0x12], &[0x22]), Some(0));
		assert_eq!(diverge(&[0x12], &[0x13]), Some(1));
		assert_eq!(diverge(&[0x12, 0x34], &[0x12, 0x35]), Some(3));
		// A key that is the start of another parts from it where it ends.
		assert_eq!(diverge(b"ab", b"abc"), Some(4));
		assert_eq!(diverge(b"", b"a"), Some(0));
	}

	#[test]
	fn trie_empty() {
		let (dir, mut store) = fresh("trie_empty");
		assert_eq!(store.table(T).unwrap().root(), Root::EMPTY);
		assert_eq!(store.table(T).unwrap().get(b"key").unwrap(), None);
		assert_eq!(all(&store), []);
		assert_eq!(store.verify().unwrap(), Verified { keys: 0, cells: 0 });

		// To delete what is not there writes nothing.
		let mut txn = store.begin();
		assert!(!txn.delete(T, b"key").unwrap());
		assert_eq!(txn.meta().cells, FIRST_CELL);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_put_get() {
		let (dir, mut store) = fresh("trie_put_get");
		let mut txn = store.begin();
		txn.put(T, b"one", b"1").unwrap();
		// The transaction has what it put before it commits.
		assert_eq!(
			txn.table(T).unwrap().get(b"one").unwrap(),
			Some(b"1".to_vec())
		);
		txn.put(T, b"two", b"2").unwrap();
		txn.put(T, b"three", b"3").unwrap();
		assert_eq!(
			txn.table(T).unwrap().get(b"two").unwrap(),
			Some(b"2".to_vec())
		);
		assert_eq!(txn.table(T).unwrap().get(b"four").unwrap(), None);
		txn.commit().unwrap();

		assert_eq!(
			store.table(T).unwrap().get(b"one").unwrap(),
			Some(b"1".to_vec())
		);
		assert_eq!(
			store.table(T).unwrap().get(b"two").unwrap(),
			Some(b"2".to_vec())
		);
		assert_eq!(
			store.table(T).unwrap().get(b"three").unwrap(),
			Some(b"3".to_vec())
		);
		assert_eq!(store.table(T).unwrap().get(b"four").unwrap(), None);
		assert_eq!(store.table(T).unwrap().get(b"on").unwrap(), None);
		assert_eq!(store.table(T).unwrap().get(b"ones").unwrap(), None);
		assert_eq!(store.table(T).unwrap().get(b"").unwrap(), None);
		assert_eq!(store.verify().unwrap().keys, 3);

		// A new value for a key takes the place of the old.
		let before = store.table(T).unwrap().root();
		let mut txn = store.begin();
		txn.put(T, b"two", b"second").unwrap();
		txn.commit().unwrap();
		assert_eq!(
			store.table(T).unwrap().get(b"two").unwrap(),
			Some(b"second".to_vec())
		);
		assert_eq!(
			store.table(T).unwrap().get(b"one").unwrap(),
			Some(b"1".to_vec())
		);
		assert_ne!(store.table(T).unwrap().root().hash, before.hash);
		assert_eq!(store.verify().unwrap().keys, 3);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_persists() {
		let (dir, mut store) = fresh("trie_persists");
		let mut txn = store.begin();
		txn.put(T, b"kept", b"yes").unwrap();
		txn.commit().unwrap();
		let root = store.table(T).unwrap().root();

		// A transaction that is dropped leaves the trie as it was.
		let mut txn = store.begin();
		txn.put(T, b"lost", b"no").unwrap();
		txn.delete(T, b"kept").unwrap();
		assert_eq!(txn.table(T).unwrap().get(b"kept").unwrap(), None);
		drop(txn);
		assert_eq!(store.table(T).unwrap().root(), root);
		drop(store);

		let store = Store::open(&dir.join("store")).unwrap();
		assert_eq!(store.table(T).unwrap().root(), root);
		assert_eq!(
			store.table(T).unwrap().get(b"kept").unwrap(),
			Some(b"yes".to_vec())
		);
		assert_eq!(store.table(T).unwrap().get(b"lost").unwrap(), None);
		assert_eq!(store.verify().unwrap().keys, 1);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_prefix_keys() {
		// Keys that are the start of other keys, and the key of no length.
		let (dir, mut store) = fresh("trie_prefix_keys");
		let keys: [&[u8]; 6] = [b"abc", b"", b"ab", b"a", b"abd", b"b"];
		let mut txn = store.begin();
		for key in keys {
			txn.put(T, key, key).unwrap();
		}
		txn.commit().unwrap();
		for key in keys {
			assert_eq!(
				store.table(T).unwrap().get(key).unwrap(),
				Some(key.to_vec())
			);
		}
		assert_eq!(store.table(T).unwrap().get(b"abcd").unwrap(), None);
		assert_eq!(store.table(T).unwrap().get(b"ac").unwrap(), None);
		assert_eq!(store.verify().unwrap().keys, 6);
		// A key is before those that it is the start of.
		let found: Vec<Vec<u8>> = all(&store).into_iter().map(|(key, _)| key).collect();
		assert_eq!(found, [&b""[..], b"a", b"ab", b"abc", b"abd", b"b"]);

		let mut txn = store.begin();
		assert!(txn.delete(T, b"ab").unwrap());
		assert!(txn.delete(T, b"").unwrap());
		assert!(!txn.delete(T, b"ab").unwrap());
		txn.commit().unwrap();
		let found: Vec<Vec<u8>> = all(&store).into_iter().map(|(key, _)| key).collect();
		assert_eq!(found, [&b"a"[..], b"abc", b"abd", b"b"]);
		assert_eq!(store.verify().unwrap().keys, 4);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_heights() {
		// Keys that are alike for most of their length, as numbers that
		// count up are, do not make a deep trie: with two there is one
		// branch and no more.
		let (dir, mut store) = fresh("trie_heights");
		let mut txn = store.begin();
		txn.put(T, &1u64.to_be_bytes(), b"one").unwrap();
		txn.put(T, &2u64.to_be_bytes(), b"two").unwrap();
		txn.commit().unwrap();
		// Two leaves of a cell each, and a branch of two children; and a
		// cell for the root of the table, in the list of the tables.
		assert_eq!(store.verify().unwrap(), Verified { keys: 2, cells: 5 });

		let mut txn = store.begin();
		for height in 0..1000u64 {
			txn.put(T, &height.to_be_bytes(), &height.to_string().into_bytes())
				.unwrap();
		}
		txn.commit().unwrap();
		assert_eq!(store.verify().unwrap().keys, 1000);
		// They come back in the order of the numbers.
		let found = from(&store, &990u64.to_be_bytes());
		let heights: Vec<u64> = found
			.iter()
			.map(|(key, _)| u64::from_be_bytes(key.as_slice().try_into().unwrap()))
			.collect();
		assert_eq!(heights, (990..1000).collect::<Vec<u64>>());
		assert_eq!(found[0].1, b"990");
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_delete() {
		let (dir, mut store) = fresh("trie_delete");
		let mut txn = store.begin();
		txn.put(T, b"one", b"1").unwrap();
		txn.commit().unwrap();
		let one = store.table(T).unwrap().root();
		let mut txn = store.begin();
		txn.put(T, b"two", b"2").unwrap();
		txn.put(T, b"three", b"3").unwrap();
		txn.commit().unwrap();

		// To delete what is not there changes nothing and writes nothing.
		let before = store.table(T).unwrap().root();
		let mut txn = store.begin();
		let cells = txn.meta().cells;
		assert!(!txn.delete(T, b"four").unwrap());
		assert!(!txn.delete(T, b"on").unwrap());
		assert!(!txn.delete(T, b"ones").unwrap());
		assert_eq!(txn.meta().cells, cells);
		assert_eq!(txn.table(T).unwrap().root(), before);
		drop(txn);

		// With the others gone the trie is what it was with the one.
		let mut txn = store.begin();
		assert!(txn.delete(T, b"two").unwrap());
		assert!(txn.delete(T, b"three").unwrap());
		assert_eq!(txn.table(T).unwrap().get(b"two").unwrap(), None);
		txn.commit().unwrap();
		assert_eq!(store.table(T).unwrap().root().hash, one.hash);
		assert_eq!(
			store.table(T).unwrap().get(b"one").unwrap(),
			Some(b"1".to_vec())
		);
		assert_eq!(store.verify().unwrap().keys, 1);

		// And with that gone it is empty.
		let mut txn = store.begin();
		assert!(txn.delete(T, b"one").unwrap());
		txn.commit().unwrap();
		assert_eq!(store.table(T).unwrap().root(), Root::EMPTY);
		assert_eq!(all(&store), []);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_put_same() {
		// To put the value a key has already writes nothing.
		let (dir, mut store) = fresh("trie_put_same");
		let mut txn = store.begin();
		for n in 0..100 {
			txn.put(T, &random_key(n), b"value").unwrap();
		}
		txn.commit().unwrap();
		let root = store.table(T).unwrap().root();
		let mut txn = store.begin();
		let cells = txn.meta().cells;
		for n in 0..100 {
			txn.put(T, &random_key(n), b"value").unwrap();
		}
		assert_eq!(txn.meta().cells, cells);
		assert_eq!(txn.table(T).unwrap().root(), root);
		assert_eq!(txn.freed(), []);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_model() {
		// Many puts and deletes, with the trie held against a map that
		// has had the same done to it.
		let (dir, mut store) = fresh("trie_model");
		let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
		for round in 0..20u64 {
			let mut txn = store.begin();
			for step in 0..100u64 {
				let choice = blake3::hash(&[round.to_be_bytes(), step.to_be_bytes()].concat());
				// Keys from a few hundred, so that many are met again;
				// some of them short, and so the start of others.
				let n = u16::from_be_bytes([choice[0], choice[1]]) as u64 % 600;
				let mut key = random_key(n);
				key.truncate(match n % 7 {
					0 => 1,
					1 => 2,
					_ => 32,
				});
				if choice[2].is_multiple_of(3) {
					assert_eq!(txn.delete(T, &key).unwrap(), model.remove(&key).is_some());
				} else {
					let value = choice[3..3 + (choice[4] % 29) as usize].to_vec();
					txn.put(T, &key, &value).unwrap();
					model.insert(key, value);
				}
			}
			txn.commit().unwrap();

			assert_eq!(all(&store), model_from(&model, b""));
			// The whole store is checked every so often, and at the end.
			if round % 5 != 4 {
				continue;
			}
			let verified = store.verify().unwrap();
			assert_eq!(verified.keys, model.len() as u64);
			// Every cell is in the trie, or free, or of the list of the
			// free.
			let usage = store.usage();
			assert_eq!(verified.cells + usage.free + usage.free_list, usage.cells);
		}
		assert!(model.len() > 100);
		for n in 0..600 {
			let key = random_key(n);
			assert_eq!(
				store.table(T).unwrap().get(&key).unwrap(),
				model.get(&key).cloned()
			);
		}

		// The same keys and values, put in another order into another
		// store, make a trie with the same hash.
		let (other_dir, mut other) = fresh("trie_model_other");
		let mut txn = other.begin();
		for (key, value) in model.iter().rev() {
			txn.put(T, key, value).unwrap();
		}
		txn.commit().unwrap();
		assert_eq!(
			other.table(T).unwrap().root().hash,
			store.table(T).unwrap().root().hash
		);
		assert_eq!(other.verify().unwrap().keys, model.len() as u64);

		// And with all of them deleted it is empty.
		let mut txn = store.begin();
		for key in model.keys() {
			assert!(txn.delete(T, key).unwrap());
		}
		txn.commit().unwrap();
		assert_eq!(store.table(T).unwrap().root(), Root::EMPTY);
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(&other_dir);
	}

	#[test]
	fn trie_scan() {
		let (dir, mut store) = fresh("trie_scan");
		let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
		let mut txn = store.begin();
		for n in 0..300u64 {
			let mut key = random_key(n);
			key.truncate(1 + (n % 4) as usize);
			txn.put(T, &key, &n.to_be_bytes()).unwrap();
			model.insert(key, n.to_be_bytes().to_vec());
		}
		txn.commit().unwrap();
		assert_eq!(all(&store), model_from(&model, b""));

		// From a key that is there, from keys on each side of it, from
		// the starts of keys, and from before and after them all.
		let mut starts: Vec<Vec<u8>> = vec![vec![], vec![0], vec![0xff; 5]];
		for key in model.keys().step_by(7) {
			starts.push(key.clone());
			starts.push(key[..key.len() - 1].to_vec());
			starts.push([key.as_slice(), &[0]].concat());
			starts.push([key.as_slice(), &[0xff]].concat());
			let mut next = key.clone();
			*next.last_mut().unwrap() ^= 0x10;
			starts.push(next);
			let mut next = key.clone();
			*next.last_mut().unwrap() ^= 0x01;
			starts.push(next);
		}
		for start in &starts {
			assert_eq!(
				from(&store, start),
				model_from(&model, start),
				"from {:?}",
				start
			);
		}

		// A scan ends when it is told to.
		let mut seen = 0;
		store
			.table(T)
			.unwrap()
			.scan(b"", &mut |_, _| {
				seen += 1;
				seen < 10
			})
			.unwrap();
		assert_eq!(seen, 10);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_long_values() {
		// Values of more than a cell, and keys as long as they may be.
		let (dir, mut store) = fresh("trie_long_values");
		let long = vec![0xaa; 10 * CELL_LEN + 3];
		let key = vec![7; MAX_KEY_LEN];
		let mut txn = store.begin();
		txn.put(T, b"long", &long).unwrap();
		txn.put(T, b"none", b"").unwrap();
		txn.put(T, &key, b"long key").unwrap();
		assert!(matches!(
			txn.put(T, &vec![7; MAX_KEY_LEN + 1], b""),
			Err(ref err) if err.code() == Code::StoreKeyLen
		));
		txn.commit().unwrap();
		assert_eq!(store.table(T).unwrap().get(b"long").unwrap(), Some(long));
		assert_eq!(store.table(T).unwrap().get(b"none").unwrap(), Some(vec![]));
		assert_eq!(
			store.table(T).unwrap().get(&key).unwrap(),
			Some(b"long key".to_vec())
		);
		assert_eq!(store.verify().unwrap().keys, 3);
		let _ = fs::remove_dir_all(&dir);
	}

	/// Where each node of the trie under `ptr` is in the file, and how
	/// long: the first byte of it, and the number of bytes.
	fn nodes(store: &Store, ptr: &Root, found: &mut Vec<(u64, u64)>) {
		let node = Node::read(store, ptr, 0).unwrap();
		found.push((ptr.cell * CELL_LEN as u64, node.len() as u64));
		if let Node::Branch { children, .. } = node {
			for child in &children {
				nodes(store, child, found);
			}
		}
	}

	#[test]
	fn trie_corrupt() {
		let (dir, mut store) = fresh("trie_corrupt");
		let mut txn = store.begin();
		for n in 0..50 {
			txn.put(T, &random_key(n), b"value").unwrap();
		}
		txn.commit().unwrap();
		assert_eq!(store.verify().unwrap().keys, 50);
		let mut found = Vec::new();
		nodes(&store, &store.table(T).unwrap().root(), &mut found);
		assert!(found.len() > 50);

		// One bit wrong in any node of the trie is found, whether it is
		// in a key, a value, a hash, the number of a cell, or what the
		// node begins with: when the store is checked, and when the node
		// is read for any other reason. No key is ever read as having
		// another value than it has, or as not being there.
		let file = store.file();
		let mut tried = 0;
		for &(start, len) in &found {
			for at in (start..start + len).step_by(5) {
				let mut byte = [0];
				file.read_exact_at(&mut byte, at).unwrap();
				file.write_all_at(&[byte[0] ^ 0x04], at).unwrap();
				let verified = store.verify();
				// Every key is read for one in eight of them: to read
				// them all for each would take the test many times as
				// long.
				tried += 1;
				let read = tried % 8 == 0;
				let table = store.table(T).unwrap();
				let keys = if read { 50 } else { 0 };
				let gets: Vec<_> = (0..keys).map(|n| table.get(&random_key(n))).collect();
				let scanned = match read {
					true => table.scan(b"", &mut |_, _| true),
					false => Err(Code::StoreCorrupt.into()),
				};
				file.write_all_at(&byte, at).unwrap();
				let place = format!("byte {} of the node at {}", at - start, start);
				let corrupt = |err: &Error| err.code() == Code::StoreCorrupt;
				assert!(
					matches!(verified, Err(ref err) if corrupt(err)),
					"{}",
					place
				);
				assert!(matches!(scanned, Err(ref err) if corrupt(err)), "{}", place);
				let mut failed = 0;
				for got in &gets {
					match got {
						Ok(value) => assert_eq!(value.as_deref(), Some(&b"value"[..]), "{}", place),
						Err(err) => {
							assert!(corrupt(err), "{}", place);
							failed += 1;
						}
					}
				}
				assert!(failed > 0 || !read, "{}", place);
			}
		}
		assert!(tried > 500);

		// Nor is anything written on the strength of a node that is
		// damaged: a key that is under it is not put, nor taken out.
		let (start, _) = found[0];
		let mut byte = [0];
		file.read_exact_at(&mut byte, start + 3).unwrap();
		file.write_all_at(&[byte[0] ^ 0x04], start + 3).unwrap();
		let was = byte;
		let mut txn = store.begin();
		let put = txn.put(T, &random_key(0), b"other");
		assert!(matches!(put, Err(ref err) if err.code() == Code::StoreCorrupt));
		drop(txn);
		let mut txn = store.begin();
		let deleted = txn.delete(T, &random_key(0));
		assert!(matches!(deleted, Err(ref err) if err.code() == Code::StoreCorrupt));
		drop(txn);
		store.file().write_all_at(&was, start + 3).unwrap();
		assert_eq!(store.verify().unwrap().keys, 50);
		assert_eq!(store.verify().unwrap().keys, 50);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_far_values() {
		// A value longer than a leaf keeps has cells of its own.
		let (dir, mut store) = fresh("trie_far_values");
		let near = vec![1; MAX_NEAR_LEN];
		let far: Vec<u8> = (0..MAX_NEAR_LEN + 1).map(|i| (i % 251) as u8).collect();
		let large: Vec<u8> = (0..1_000_000u32).map(|i| (i % 241) as u8).collect();
		let mut txn = store.begin();
		txn.put(T, b"near", &near).unwrap();
		txn.put(T, b"far", &far).unwrap();
		txn.put(T, b"large", &large).unwrap();
		// The transaction reads them before it commits.
		assert_eq!(
			txn.table(T).unwrap().get(b"large").unwrap(),
			Some(large.clone())
		);
		txn.commit().unwrap();
		drop(store);

		let mut store = Store::open(&dir.join("store")).unwrap();
		let table = store.table(T).unwrap();
		assert_eq!(table.get(b"near").unwrap(), Some(near.clone()));
		assert_eq!(table.get(b"far").unwrap(), Some(far.clone()));
		assert_eq!(table.get(b"large").unwrap(), Some(large.clone()));
		assert_eq!(table.value_len(b"near").unwrap(), Some(near.len() as u64));
		assert_eq!(table.value_len(b"large").unwrap(), Some(1_000_000));
		assert_eq!(table.value_len(b"none").unwrap(), None);
		assert_eq!(
			from(&store, b"far"),
			[
				(b"far".to_vec(), far.clone()),
				(b"large".to_vec(), large.clone()),
				(b"near".to_vec(), near.clone())
			]
		);
		// The leaves of the long values are a cell each, whatever the
		// length of the value: the values are counted apart.
		let verified = store.verify().unwrap();
		assert_eq!(verified.keys, 3);
		// Each in a run of its own, which is as many cells as the value
		// needs or, for a long one, up to a quarter more.
		let run = |value: &Vec<u8>| crate::store::run_cells(value.len().div_ceil(CELL_LEN) as u64);
		let needed = (far.len().div_ceil(CELL_LEN) + large.len().div_ceil(CELL_LEN)) as u64;
		let values = run(&far) + run(&large);
		assert!(values >= needed && values <= needed + needed / 4);
		assert!(verified.cells > values && verified.cells < values + 30);
		let usage = store.usage();
		assert_eq!(verified.cells + usage.free + usage.free_list, usage.cells);

		// To put the same long value again writes nothing.
		let root = table.root();
		let mut txn = store.begin();
		let cells = txn.meta().cells;
		txn.put(T, b"large", &large).unwrap();
		txn.put(T, b"far", &far).unwrap();
		assert_eq!(txn.meta().cells, cells);
		assert_eq!(txn.table(T).unwrap().root(), root);
		assert_eq!(txn.freed(), []);
		drop(txn);

		// A long value gives way to a short one, and a short to a long,
		// and the cells of what is gone are free.
		let mut txn = store.begin();
		txn.put(T, b"large", b"small now").unwrap();
		txn.put(T, b"near", &large).unwrap();
		assert!(txn.delete(T, b"far").unwrap());
		txn.commit().unwrap();
		let table = store.table(T).unwrap();
		assert_eq!(table.get(b"large").unwrap(), Some(b"small now".to_vec()));
		assert_eq!(table.get(b"near").unwrap(), Some(large.clone()));
		assert_eq!(table.get(b"far").unwrap(), None);
		let verified = store.verify().unwrap();
		assert_eq!(verified.keys, 2);
		let usage = store.usage();
		assert_eq!(verified.cells + usage.free + usage.free_list, usage.cells);
		assert!(usage.free >= values);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_read_part() {
		let (dir, mut store) = fresh("trie_read_part");
		let near: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
		let far: Vec<u8> = (0..10_000u32).map(|i| (i % 239) as u8).collect();
		let mut txn = store.begin();
		txn.put(T, b"near", &near).unwrap();
		txn.put(T, b"far", &far).unwrap();
		txn.commit().unwrap();
		let table = store.table(T).unwrap();

		// Any part of a value, from any byte of it, whether the part
		// begins or ends within a cell or at the edge of one.
		for (key, value) in [(&b"near"[..], &near), (b"far", &far)] {
			let len = value.len();
			for offset in [0, 1, 63, 64, 65, 100, 128, len - 65, len - 64, len - 1] {
				for want in [0, 1, 63, 64, 65, 200] {
					let mut buf = vec![0xee; want];
					let count = table.read(key, offset as u64, &mut buf).unwrap().unwrap();
					assert_eq!(count, want.min(len - offset), "{} at {}", want, offset);
					assert_eq!(buf[..count], value[offset..offset + count]);
					// What the value does not reach is left as it was.
					assert!(buf[count..].iter().all(|&byte| byte == 0xee));
				}
			}
			// At the end of the value and after it there is nothing.
			let mut buf = [0; 10];
			assert_eq!(table.read(key, len as u64, &mut buf).unwrap(), Some(0));
			assert_eq!(
				table.read(key, len as u64 + 1000, &mut buf).unwrap(),
				Some(0)
			);
		}
		let mut buf = [0; 10];
		assert_eq!(table.read(b"none", 0, &mut buf).unwrap(), None);
		let mut whole = vec![0; far.len()];
		assert_eq!(table.read(b"far", 0, &mut whole).unwrap(), Some(far.len()));
		assert_eq!(whole, far);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_hash_of_value() {
		// The hash of a trie of one key is the hash of its leaf, which is
		// of the key and the length and the hash of the value: the same
		// whether the value is in the leaf or in cells of its own.
		let (dir, mut store) = fresh("trie_hash_of_value");
		for len in [0, 10, MAX_NEAR_LEN, MAX_NEAR_LEN + 1, 50_000] {
			let value = vec![7; len];
			let mut txn = store.begin();
			txn.put(T, b"key", &value).unwrap();
			txn.commit().unwrap();
			let mut hasher = blake3::Hasher::new();
			hasher.update(&[2, 0, 3]);
			hasher.update(b"key");
			hasher.update(&(len as u64).to_be_bytes());
			hasher.update(&blake3::hash(&value));
			assert_eq!(
				store.table(T).unwrap().root().hash,
				hasher.finalize(),
				"{}",
				len
			);
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn trie_far_corrupt() {
		let (dir, mut store) = fresh("trie_far_corrupt");
		let value = vec![3; 5000];
		let mut txn = store.begin();
		txn.put(T, b"key", &value).unwrap();
		txn.commit().unwrap();
		assert_eq!(store.verify().unwrap().keys, 1);

		// The value is the first cells of the store. One bit wrong in it
		// is found when the whole of it is read, however it is read, and
		// when the store is checked.
		let file = store.file();
		let at = FIRST_CELL * CELL_LEN as u64 + 4321;
		file.write_all_at(&[3 ^ 0x40], at).unwrap();
		let corrupt = |err: &Error| err.code() == Code::StoreCorrupt;
		let table = store.table(T).unwrap();
		assert!(matches!(table.get(b"key"), Err(ref err) if corrupt(err)));
		assert!(matches!(table.scan(b"", &mut |_, _| true), Err(ref err) if corrupt(err)));
		assert!(matches!(store.verify(), Err(ref err) if corrupt(err)));
		// How long it is is as sure as its leaf, which is whole.
		assert_eq!(table.value_len(b"key").unwrap(), Some(5000));
		// A part of it is read without the rest, and so is not checked:
		// what is read of it is what the store has there.
		let mut part = [0; 4];
		assert_eq!(table.read(b"key", 4320, &mut part).unwrap(), Some(4));
		assert_eq!(part, [3, 3 ^ 0x40, 3, 3]);
		file.write_all_at(&[3], at).unwrap();
		assert_eq!(table.get(b"key").unwrap(), Some(value));
		assert_eq!(store.verify().unwrap().keys, 1);
		let _ = fs::remove_dir_all(&dir);
	}

	/// A leaf that says its value is kept apart, and is too short to be,
	/// is refused when it is read: so it is never taken out, with a run
	/// of no cells to give up.
	#[test]
	fn trie_far_leaf_of_a_short_value() {
		let (dir, mut store) = fresh("trie_far_leaf_of_a_short_value");
		let mut txn = store.begin();
		txn.put(T, b"key", &vec![3; 5000]).unwrap();
		txn.commit().unwrap();
		// The one leaf is the root of the table. Its length is the eight
		// bytes from the sixteenth.
		let root = store.table(T).unwrap().root();
		let at = root.cell * CELL_LEN as u64 + 16;
		assert!(Node::parse(&store, root.cell, 0).is_ok());
		let corrupt = |err: &Error| err.code() == Code::StoreCorrupt;
		for len in [0, 1, MAX_NEAR_LEN as u64] {
			store.file().write_all_at(&len.to_be_bytes(), at).unwrap();
			let parsed = Node::parse(&store, root.cell, 0);
			assert!(matches!(parsed, Err(ref err) if corrupt(err)), "{len}");
			let mut txn = store.begin();
			let deleted = txn.delete(T, b"key");
			assert!(matches!(deleted, Err(ref err) if corrupt(err)), "{len}");
		}
		let long = MAX_NEAR_LEN as u64 + 1;
		store.file().write_all_at(&long.to_be_bytes(), at).unwrap();
		assert!(Node::parse(&store, root.cell, 0).is_ok());
		let _ = fs::remove_dir_all(&dir);
	}
}
