//! The messages that nodes send each other, each in one datagram.
//!
//! Every message begins with the same six bytes: four that say it is a
//! message of this network, the version of the protocol, and the kind of
//! message. What follows is set by the kind. All numbers have their
//! greatest byte first.
//!
//! ```text
//!   0  magic "TABM"   4
//!   4  version        1
//!   5  kind           1
//!
//!   HELLO (1)         HELLO_ACK (2)      GET_PEERS (3)     PEERS (4)
//!   6  id      32     6  id      32      6  id     32      6  echo      16
//!  38  cookie  16    38  echo    16     38  echo   16     22  count      1
//!  54  zeros   16    54  cookie  16     54  cookie 16     23  addresses 18 each
//!
//!   PING (5)          PONG (6)
//!   6  cookie  16     6  echo    16
//!  22  echo    16    22  cookie  16
//!
//!   TIP (7)           GET_HEADERS (8)    HEADERS (9)
//!   6  echo    16     6  echo    16      6  echo    16
//!  22  header 236    22  from     4     22  from     4
//!                    26  count    1     26  count    1
//!                                       27  headers 236 each
//!
//!   GET_PARTS (10)    PART (11)
//!   6  echo    16     6  echo    16
//!  22  id      32    22  tag      8
//!  54  tag      8    30  check    8
//!  62  count    1    38  length   4
//!  63  runs     4    42  index    2
//!      each          44  bytes, 1,152 or what is left
//!
//!   HAVE (12)         GET_STATE (13)
//!   6  echo    16     6  echo    16
//!  22  count    1    22  block   32
//!  23  ids     32    54  piece    4
//!      each          58  tag      8
//!                    66  count    1
//!                    67  runs     4 each
//!
//!   GET_LEAVES (14)   LEAVES (15)
//!   6  echo    16     6  echo    16
//!  22  id      32    22  id      32
//!                    54  leaves 512
//!
//!   SESSION (16)      SESSION_STATE (17) GET_ANNOUNCE (18)  ANNOUNCE (19)
//!   6  echo    16     6  echo    16      6  echo    16      6  echo    16
//!  22  id      32    22  id      32     22  id      32     22  id      32
//!  54  seq      8    54  seq      8                        54  hash    32
//!  62  hash    32                                          86  length   4
//!  94  length   4
//!
//!   OFFER (20)        NOTICE (21)
//!   6  echo    16     6  echo    16
//!  22  to      32    22  id      32
//!  54  id      32    54  what     1
//!  86  length   4
//!
//!   STEP (22)         CARRY (23)
//!   6  echo    16     6  echo    16
//!  22  circuit  8    22  circuit  8
//!  30  kind     1    30  kind     1
//!  31  count    8    31  count    8
//!  39  length   2    39  hash    32
//!  41  bytes, 1 to   71  length   4
//!      1,152
//! ```
//!
//! A run is a part's number and how many parts from it on, each in
//! two bytes.
//!
//! An address is the sixteen bytes of an IPv6 address, which an IPv4 one
//! is mapped into, and then the port.
//!
//! A node makes itself known to another in three messages. The first node
//! sends HELLO with a cookie. The second answers HELLO_ACK, with that
//! cookie as the echo and a cookie of its own. The first, which now knows
//! that the second receives what is sent to its address, sends GET_PEERS
//! with the second cookie as the echo, by which the second knows the same
//! of the first, and answers PEERS: addresses of nodes that it knows. The
//! first then sends PEERS of its own, so that each has told the other of
//! what it knows, and neither need begin again from its side. Each PEERS
//! has for its echo a cookie that the node it is sent to gave the one
//! that sends it: the cookie of the GET_PEERS that it answers, or the one
//! of the HELLO_ACK. So addresses are taken only from a node that is
//! where it says it is.
//!
//! HELLO is answered whatever address it comes from, which may not be
//! the one that sent it. So that the answer is no longer than what was
//! sent, and a node cannot be made to send more to an address than was
//! sent to the node, HELLO is made up with zeros to the length of
//! HELLO_ACK.
//!
//! A node that has not heard from a peer for a while sends it PING with a
//! cookie, and the peer, if it is still there, answers PONG with that
//! cookie as the echo and a cookie of its own. The echo of a PING is the
//! last cookie that the peer gave the node, in a PONG or a HELLO_ACK: by
//! it the peer knows that the PING is from the node, and has no need to
//! send one of its own to know that the node is still there.
//!
//! # The chain
//!
//! The messages of the chain ([`crate::sync`]) are between peers. Each
//! has for its echo the last cookie that the node it is sent to gave
//! the one that sends it, and is not heard without: so a node is not
//! made to send headers or blocks to an address that did not ask.
//!
//! TIP tells of the last header of the chain that a node keeps to.
//! GET_HEADERS asks for the headers of that chain from a height on, as
//! many as `count`, which is no more than 64: they come in HEADERS, no
//! more than four to a datagram, each saying the height of its first.
//! A HEADERS with none says that there are none from there.
//!
//! A block's transactions are more than a datagram holds, and come in
//! parts of 1,152 bytes, the last being what is left: so that a PART
//! is under 1,200 bytes. GET_PARTS asks for parts of those of the
//! block of the header `id`: some runs of them, no more than sixteen
//! runs and no more than 512 parts in all, so that whoever asks may
//! ask for much at once where the way between the two bears it, and
//! for just the parts that did not come where some did not
//! ([`crate::sync`] has how much is asked for). It gives what it asks
//! for a tag, a number of its own, and each PART that answers has
//! that tag: so a PART need not say again, each time, the thirty-two
//! bytes of what it is a part of. Each PART says which part it is,
//! how many bytes there are in all (a block is its body and its
//! proof, [`crate::body::pack`]: what it spends, makes and names, and
//! none of its transactions' signatures), and the first eight bytes of the
//! hash of them all: so that the parts are known for parts of one
//! thing, and the whole for whole. A header itself is as it is hashed,
//! its numbers the least byte first ([`crate::header`]).
//!
//! HAVE tells of transactions that a node has and that are in no block
//! yet, by their ids, no more than 32 to a message. One that is wanted
//! is asked for as a block's transactions are, with GET_PARTS, by its
//! id, and comes in parts, whole, with its signatures, which the pool
//! that takes it checks ([`crate::body::encode`]).
//!
//! GET_STATE asks for a piece of the outputs as they were after the
//! block of the header `block` ([`crate::sync`] has what the pieces
//! are): the piece of the number `piece`, or with `ROOTS` for that,
//! the roots that every piece is held to. A piece comes as anything
//! does that is more than a datagram: in PARTs, of the runs that are
//! asked for, with the tag that the asking gave.
//!
//! GET_LEAVES asks for the leaves that the miner's bytes of the header
//! `id` are the root of, which are in no block and of no rule of the
//! chain ([`crate::auxiliary`]): they come in LEAVES, all sixteen, one
//! after another. A node that has none for it does not answer.
//!
//! # Wallets
//!
//! The messages by which wallets are reached, and pay each other, through
//! the nodes that stand between them ([`crate::relay`],
//! [`crate::online`]) are between peers too, with an echo. What they
//! carry that is more than a datagram (an announcement, a sealed
//! message) is asked for with GET_OBJECT, by its hash or its id and of
//! which kind it is, and comes in PARTs. A node gives it only if what
//! it has by that hash is of that kind: a hash that a miner votes for as
//! a consensus file's may be any, as the id of a block, which a peer
//! that has the block is not to give for it, nor be held to.
//!
//! SESSION says that the wallet `id` is reached at the node that sends
//! it, and the number, hash and length of what the wallet last announced;
//! SESSION_STATE answers with the number of the announcement that is
//! held for it, none being nothing. GET_ANNOUNCE asks for what the wallet
//! `id` announced, and ANNOUNCE answers with its hash and length, or
//! nothing for both, where none is held. OFFER says that there is a
//! sealed message of the id `id` and of `length` bytes for `to`, which is
//! a wallet's id, or the id of the message that it answers. NOTICE says
//! what became of a message: passed on, not passed on for the wallet is
//! not there, refused, or taken ([`crate::relay::Notice`]).
//!
//! # Ways
//!
//! What goes along a way through relays ([`crate::way`]) goes from one
//! node of it to the next as a step: the number the two know the way
//! by, what kind of step it is, its count, and its bytes. STEP carries
//! a step whose bytes are no more than 1,152 in its own datagram, or one
//! part of a step of a few datagrams, which go at once
//! ([`crate::routed::PART`]); CARRY tells of a longer one, by its hash
//! and length, which is then asked for with GET_PARTS by its hash and
//! comes in PARTs. Both are between peers, with an echo.

use crate::auxiliary::{self, Leaves};
use crate::hash::Digest;
use crate::header::{self, Header};
use crate::way::STEPPED;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// What a message begins with.
pub const MAGIC: [u8; 4] = *b"TABM";
/// The version of the protocol.
pub const VERSION: u8 = 1;
/// The most addresses in one PEERS message: what keeps the datagram
/// under 1,200 bytes, which goes whole over any network.
pub const MAX_PEERS: usize = 64;

/// The most headers in one HEADERS message, and the most that one
/// GET_HEADERS asks for.
pub const MAX_HEADERS: usize = 4;
pub const MAX_ASKED_HEADERS: u8 = 64;
/// How many bytes a part of a block's transactions is, but the last:
/// what leaves a PART under 1,200 bytes. And the most parts that one
/// GET_PARTS asks for, in how many runs at the most.
pub const PART_LEN: usize = 1152;
pub const MAX_ASKED_PARTS: u16 = 512;
pub const MAX_RUNS: usize = 16;
/// How many bytes of the hash of a whole thing each of its parts
/// has: enough to know the parts of one thing from another's.
pub const CHECK_LEN: usize = 8;

/// The first bytes of a hash, as a part has them.
pub type Check = [u8; CHECK_LEN];

/// Some parts, one after another: the first's number, and how many.
pub type Run = (u16, u16);
/// The most bytes that a thing that comes in parts may be: as many
/// as there are numbers for its parts. What a thing of each kind may
/// be is for whoever asked for it to hold it to.
pub const MOST_LENGTH: u32 = 1 << 26;
/// What a GET_STATE asks for in the stead of a piece's number, when it
/// is the roots of the pieces that it asks for.
pub const ROOTS: u32 = u32::MAX;
/// The most ids in one HAVE message.
pub const MAX_HAVE: usize = 32;

/// Puts `runs` after `bytes`, as a message has them: how many there
/// are, and each as its first part's number and how many parts. No
/// more of them than a message may have.
fn put_runs(bytes: &mut Vec<u8>, runs: &[Run]) {
	let runs = &runs[..runs.len().min(MAX_RUNS)];
	bytes.push(runs.len() as u8);
	for (from, count) in runs {
		bytes.extend_from_slice(&from.to_be_bytes());
		bytes.extend_from_slice(&count.to_be_bytes());
	}
}

/// The eight bytes of `body` from `at` on, if they are there.
fn eight(body: &[u8], at: usize) -> Option<[u8; 8]> {
	body.get(at..at + 8)?.try_into().ok()
}

/// The runs that `body` has from `at` on, which is all that it has
/// from there: one at the least and no more than a message may have,
/// each of a part at the least, of no more parts in all than may be
/// asked for at once, and none that goes past the last number that a
/// part may have.
fn runs(body: &[u8], at: usize) -> Result<Vec<Run>, Invalid> {
	let count = usize::from(*body.get(at).ok_or(Invalid::Length)?);
	if count == 0 || count > MAX_RUNS || body.len() != at + 1 + 4 * count {
		return Err(Invalid::Length);
	}
	let two = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]);
	let run = |run: usize| (two(at + 1 + 4 * run), two(at + 3 + 4 * run));
	let runs: Vec<Run> = (0..count).map(run).collect();
	let asked: u32 = runs.iter().map(|(_, count)| u32::from(*count)).sum();
	let within = |(from, count): &Run| *count > 0 && from.checked_add(*count - 1).is_some();
	match runs.iter().all(within) && asked <= u32::from(MAX_ASKED_PARTS) {
		true => Ok(runs),
		false => Err(Invalid::Length),
	}
}

/// Puts a PART after the head that `bytes` have: its kind, and all
/// that it says.
fn put_part(
	bytes: &mut Vec<u8>,
	echo: &Cookie,
	(tag, check): (u64, &Check),
	(length, index): (u32, u16),
	part: &[u8],
) {
	bytes.reserve(1 + COOKIE_LEN + 8 + CHECK_LEN + 6 + part.len());
	bytes.push(PART);
	bytes.extend_from_slice(echo);
	bytes.extend_from_slice(&tag.to_be_bytes());
	bytes.extend_from_slice(check);
	bytes.extend_from_slice(&length.to_be_bytes());
	bytes.extend_from_slice(&index.to_be_bytes());
	bytes.extend_from_slice(part);
}

/// How many parts there are of `length` bytes.
pub fn parts(length: u32) -> u32 {
	length.div_ceil(PART_LEN as u32)
}

/// How many bytes the part `index` of `length` bytes is: nothing, if
/// there is no such part.
pub fn part_len(length: u32, index: u16) -> usize {
	let before = u32::from(index) * PART_LEN as u32;
	length.saturating_sub(before).min(PART_LEN as u32) as usize
}

/// What a node is known by: 32 bytes that it makes at random when it
/// first runs, and keeps.
pub type Id = [u8; 32];
/// What a node sends to an address to have it sent back, as proof that
/// what is sent to that address is received there.
pub type Cookie = [u8; 16];

const HEAD_LEN: usize = 6;
const ID_LEN: usize = 32;
const COOKIE_LEN: usize = 16;
/// How many zeros a HELLO ends with: what makes it as long as its answer.
const HELLO_PAD_LEN: usize = COOKIE_LEN;
/// The length of an address in a message, and as a key of the store.
pub const ADDR_LEN: usize = 18;

const HELLO: u8 = 1;
const HELLO_ACK: u8 = 2;
const GET_PEERS: u8 = 3;
const PEERS: u8 = 4;
const PING: u8 = 5;
const PONG: u8 = 6;
const TIP: u8 = 7;
const GET_HEADERS: u8 = 8;
const HEADERS: u8 = 9;
const GET_PARTS: u8 = 10;
const PART: u8 = 11;
const HAVE: u8 = 12;
const GET_STATE: u8 = 13;
const GET_LEAVES: u8 = 14;
const LEAVES: u8 = 15;
const SESSION: u8 = 16;
const SESSION_STATE: u8 = 17;
const GET_ANNOUNCE: u8 = 18;
const ANNOUNCE: u8 = 19;
const OFFER: u8 = 20;
const NOTICE: u8 = 21;
const STEP: u8 = 22;
const CARRY: u8 = 23;
const GET_OBJECT: u8 = 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
	Hello {
		id: Id,
		cookie: Cookie,
	},
	HelloAck {
		id: Id,
		echo: Cookie,
		cookie: Cookie,
	},
	GetPeers {
		id: Id,
		echo: Cookie,
		cookie: Cookie,
	},
	Peers {
		echo: Cookie,
		peers: Vec<SocketAddr>,
	},
	Ping {
		cookie: Cookie,
		echo: Cookie,
	},
	Pong {
		echo: Cookie,
		cookie: Cookie,
	},
	Tip {
		echo: Cookie,
		header: Header,
	},
	GetHeaders {
		echo: Cookie,
		from: u32,
		count: u8,
	},
	Headers {
		echo: Cookie,
		from: u32,
		headers: Vec<Header>,
	},
	GetParts {
		echo: Cookie,
		id: Digest,
		tag: u64,
		runs: Vec<Run>,
	},
	/// As GET_PARTS, of a thing that is known by its hash as one of the
	/// kind `kind` ([`crate::sync::Object`]): which is given only if
	/// what the node has by that hash is of that kind.
	GetObject {
		echo: Cookie,
		kind: u8,
		id: Digest,
		tag: u64,
		runs: Vec<Run>,
	},
	Part {
		echo: Cookie,
		tag: u64,
		check: Check,
		length: u32,
		index: u16,
		bytes: Vec<u8>,
	},
	Have {
		echo: Cookie,
		ids: Vec<Digest>,
	},
	GetState {
		echo: Cookie,
		block: Digest,
		piece: u32,
		tag: u64,
		runs: Vec<Run>,
	},
	GetLeaves {
		echo: Cookie,
		id: Digest,
	},
	Leaves {
		echo: Cookie,
		id: Digest,
		/// (Boxed: they are more than all else that a message has.)
		leaves: Box<Leaves>,
	},
	Session {
		echo: Cookie,
		id: Digest,
		seq: u64,
		hash: Digest,
		length: u32,
	},
	SessionState {
		echo: Cookie,
		id: Digest,
		seq: u64,
	},
	GetAnnounce {
		echo: Cookie,
		id: Digest,
	},
	Announce {
		echo: Cookie,
		id: Digest,
		hash: Digest,
		length: u32,
	},
	Offer {
		echo: Cookie,
		to: Digest,
		id: Digest,
		length: u32,
	},
	Notice {
		echo: Cookie,
		id: Digest,
		what: u8,
	},
	Step {
		echo: Cookie,
		circuit: u64,
		kind: u8,
		count: u64,
		bytes: Vec<u8>,
	},
	Carry {
		echo: Cookie,
		circuit: u64,
		kind: u8,
		count: u64,
		hash: Digest,
		length: u32,
	},
}

/// Why a datagram is not a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
	/// It is shorter than what every message begins with.
	Short,
	/// It does not begin as a message of this network does.
	Magic,
	/// It is of a version of the protocol that is not known.
	Version(u8),
	/// It is of a kind of message that is not known.
	Kind(u8),
	/// It is not of the length that a message of its kind is.
	Length,
}

impl fmt::Display for Invalid {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Invalid::Short => write!(f, "too short"),
			Invalid::Magic => write!(f, "not of this network"),
			Invalid::Version(version) => write!(f, "version {} is not known", version),
			Invalid::Kind(kind) => write!(f, "kind {} is not known", kind),
			Invalid::Length => write!(f, "wrong length"),
		}
	}
}

/// `addr` as it is in a message.
pub fn encode_addr(addr: &SocketAddr) -> [u8; ADDR_LEN] {
	let ip = match addr.ip() {
		IpAddr::V4(ip) => ip.to_ipv6_mapped(),
		IpAddr::V6(ip) => ip,
	};
	let mut bytes = [0; ADDR_LEN];
	bytes[..16].copy_from_slice(&ip.octets());
	bytes[16..].copy_from_slice(&addr.port().to_be_bytes());
	bytes
}

/// The address that `bytes` are, as in a message.
pub fn decode_addr(bytes: &[u8; ADDR_LEN]) -> SocketAddr {
	let mut ip = [0; 16];
	ip.copy_from_slice(&bytes[..16]);
	let port = u16::from_be_bytes([bytes[16], bytes[17]]);
	canonical(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
}

/// `addr` with an IPv4 address that is mapped into an IPv6 one as the
/// IPv4 address it is, so that an address is written in one way only.
pub fn canonical(addr: SocketAddr) -> SocketAddr {
	SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

impl Message {
	/// The name of the kind of message, as the logs have it.
	pub fn name(&self) -> &'static str {
		match self {
			Message::Hello { .. } => "HELLO",
			Message::HelloAck { .. } => "HELLO_ACK",
			Message::GetPeers { .. } => "GET_PEERS",
			Message::Peers { .. } => "PEERS",
			Message::Ping { .. } => "PING",
			Message::Pong { .. } => "PONG",
			Message::Tip { .. } => "TIP",
			Message::GetHeaders { .. } => "GET_HEADERS",
			Message::Headers { .. } => "HEADERS",
			Message::GetParts { .. } => "GET_PARTS",
			Message::GetObject { .. } => "GET_OBJECT",
			Message::Part { .. } => "PART",
			Message::Have { .. } => "HAVE",
			Message::GetState { .. } => "GET_STATE",
			Message::GetLeaves { .. } => "GET_LEAVES",
			Message::Leaves { .. } => "LEAVES",
			Message::Session { .. } => "SESSION",
			Message::SessionState { .. } => "SESSION_STATE",
			Message::GetAnnounce { .. } => "GET_ANNOUNCE",
			Message::Announce { .. } => "ANNOUNCE",
			Message::Offer { .. } => "OFFER",
			Message::Notice { .. } => "NOTICE",
			Message::Step { .. } => "STEP",
			Message::Carry { .. } => "CARRY",
		}
	}

	/// The echo of a message of the chain: nothing, for any other.
	pub fn chain_echo(&self) -> Option<&Cookie> {
		match self {
			Message::Tip { echo, .. }
			| Message::GetHeaders { echo, .. }
			| Message::Headers { echo, .. }
			| Message::GetParts { echo, .. }
			| Message::GetObject { echo, .. }
			| Message::Part { echo, .. }
			| Message::Have { echo, .. }
			| Message::GetState { echo, .. }
			| Message::GetLeaves { echo, .. }
			| Message::Leaves { echo, .. }
			| Message::Session { echo, .. }
			| Message::SessionState { echo, .. }
			| Message::GetAnnounce { echo, .. }
			| Message::Announce { echo, .. }
			| Message::Offer { echo, .. }
			| Message::Notice { echo, .. }
			| Message::Step { echo, .. }
			| Message::Carry { echo, .. } => Some(echo),
			_ => None,
		}
	}

	/// The PART of the index `index` of a thing of `length` bytes, whose
	/// bytes are `part`, as it is sent: written into `bytes`, which are
	/// cleared first. It is what [`Message::encode`] makes of such a
	/// PART, made with no message: for whoever sends many parts of one
	/// thing, which are then copied once each, and into the one
	/// buffer.
	pub fn part_into(
		bytes: &mut Vec<u8>,
		echo: &Cookie,
		(tag, check): (u64, &Check),
		(length, index): (u32, u16),
		part: &[u8],
	) {
		bytes.clear();
		bytes.extend_from_slice(&MAGIC);
		bytes.push(VERSION);
		put_part(bytes, echo, (tag, check), (length, index), part);
	}

	/// The message as it is sent. No more than the first `MAX_PEERS`
	/// addresses of a PEERS message are sent, nor than the first
	/// `MAX_HEADERS` headers of a HEADERS, or `MAX_HAVE` ids of a HAVE.
	pub fn encode(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(HEAD_LEN + ID_LEN + 2 * COOKIE_LEN);
		bytes.extend_from_slice(&MAGIC);
		bytes.push(VERSION);
		match self {
			Message::Hello { id, cookie } => {
				bytes.push(HELLO);
				bytes.extend_from_slice(id);
				bytes.extend_from_slice(cookie);
				bytes.extend_from_slice(&[0; HELLO_PAD_LEN]);
			}
			Message::HelloAck { id, echo, cookie } => {
				bytes.push(HELLO_ACK);
				bytes.extend_from_slice(id);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(cookie);
			}
			Message::GetPeers { id, echo, cookie } => {
				bytes.push(GET_PEERS);
				bytes.extend_from_slice(id);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(cookie);
			}
			Message::Peers { echo, peers } => {
				let peers = &peers[..peers.len().min(MAX_PEERS)];
				bytes.reserve(peers.len() * ADDR_LEN);
				bytes.push(PEERS);
				bytes.extend_from_slice(echo);
				bytes.push(peers.len() as u8);
				for peer in peers {
					bytes.extend_from_slice(&encode_addr(peer));
				}
			}
			Message::Ping { cookie, echo } => {
				bytes.push(PING);
				bytes.extend_from_slice(cookie);
				bytes.extend_from_slice(echo);
			}
			Message::Pong { echo, cookie } => {
				bytes.push(PONG);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(cookie);
			}
			Message::Tip { echo, header } => {
				bytes.push(TIP);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(&header.to_bytes());
			}
			Message::GetHeaders { echo, from, count } => {
				bytes.push(GET_HEADERS);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(&from.to_be_bytes());
				bytes.push(*count);
			}
			Message::Headers {
				echo,
				from,
				headers,
			} => {
				let headers = &headers[..headers.len().min(MAX_HEADERS)];
				bytes.reserve(headers.len() * header::BYTES);
				bytes.push(HEADERS);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(&from.to_be_bytes());
				bytes.push(headers.len() as u8);
				for header in headers {
					bytes.extend_from_slice(&header.to_bytes());
				}
			}
			Message::GetParts {
				echo,
				id,
				tag,
				runs,
			} => {
				bytes.push(GET_PARTS);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(id);
				bytes.extend_from_slice(&tag.to_be_bytes());
				put_runs(&mut bytes, runs);
			}
			Message::GetObject {
				echo,
				kind,
				id,
				tag,
				runs,
			} => {
				bytes.push(GET_OBJECT);
				bytes.extend_from_slice(echo);
				bytes.push(*kind);
				bytes.extend_from_slice(id);
				bytes.extend_from_slice(&tag.to_be_bytes());
				put_runs(&mut bytes, runs);
			}
			Message::Part {
				echo,
				tag,
				check,
				length,
				index,
				bytes: part,
			} => put_part(&mut bytes, echo, (*tag, check), (*length, *index), part),
			Message::Have { echo, ids } => {
				let ids = &ids[..ids.len().min(MAX_HAVE)];
				bytes.reserve(ids.len() * ID_LEN);
				bytes.push(HAVE);
				bytes.extend_from_slice(echo);
				bytes.push(ids.len() as u8);
				for id in ids {
					bytes.extend_from_slice(id);
				}
			}
			Message::GetState {
				echo,
				block,
				piece,
				tag,
				runs,
			} => {
				bytes.push(GET_STATE);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(block);
				bytes.extend_from_slice(&piece.to_be_bytes());
				bytes.extend_from_slice(&tag.to_be_bytes());
				put_runs(&mut bytes, runs);
			}
			Message::GetLeaves { echo, id } => {
				bytes.push(GET_LEAVES);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(id);
			}
			Message::Leaves { echo, id, leaves } => {
				bytes.reserve(auxiliary::BYTES);
				bytes.push(LEAVES);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(id);
				for leaf in leaves.iter() {
					bytes.extend_from_slice(leaf);
				}
			}
			Message::Session {
				echo,
				id,
				seq,
				hash,
				length,
			} => {
				bytes.push(SESSION);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(id);
				bytes.extend_from_slice(&seq.to_be_bytes());
				bytes.extend_from_slice(hash);
				bytes.extend_from_slice(&length.to_be_bytes());
			}
			Message::SessionState { echo, id, seq } => {
				bytes.push(SESSION_STATE);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(id);
				bytes.extend_from_slice(&seq.to_be_bytes());
			}
			Message::GetAnnounce { echo, id } => {
				bytes.push(GET_ANNOUNCE);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(id);
			}
			Message::Announce {
				echo,
				id,
				hash,
				length,
			} => {
				bytes.push(ANNOUNCE);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(id);
				bytes.extend_from_slice(hash);
				bytes.extend_from_slice(&length.to_be_bytes());
			}
			Message::Offer {
				echo,
				to,
				id,
				length,
			} => {
				bytes.push(OFFER);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(to);
				bytes.extend_from_slice(id);
				bytes.extend_from_slice(&length.to_be_bytes());
			}
			Message::Notice { echo, id, what } => {
				bytes.push(NOTICE);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(id);
				bytes.push(*what);
			}
			Message::Step {
				echo,
				circuit,
				kind,
				count,
				bytes: step,
			} => {
				bytes.push(STEP);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(&circuit.to_be_bytes());
				bytes.push(*kind);
				bytes.extend_from_slice(&count.to_be_bytes());
				bytes.extend_from_slice(&(step.len() as u16).to_be_bytes());
				bytes.extend_from_slice(step);
			}
			Message::Carry {
				echo,
				circuit,
				kind,
				count,
				hash,
				length,
			} => {
				bytes.push(CARRY);
				bytes.extend_from_slice(echo);
				bytes.extend_from_slice(&circuit.to_be_bytes());
				bytes.push(*kind);
				bytes.extend_from_slice(&count.to_be_bytes());
				bytes.extend_from_slice(hash);
				bytes.extend_from_slice(&length.to_be_bytes());
			}
		}
		bytes
	}

	/// The message that the datagram `bytes` is.
	pub fn decode(bytes: &[u8]) -> Result<Message, Invalid> {
		if bytes.len() < HEAD_LEN {
			return Err(Invalid::Short);
		}
		if bytes[..4] != MAGIC {
			return Err(Invalid::Magic);
		}
		if bytes[4] != VERSION {
			return Err(Invalid::Version(bytes[4]));
		}
		let body = &bytes[HEAD_LEN..];
		// The parts of the body, and whether it is as long as its kind is.
		let id = |at: usize| -> Id { body[at..at + ID_LEN].try_into().unwrap() };
		let cookie = |at: usize| -> Cookie { body[at..at + COOKIE_LEN].try_into().unwrap() };
		let number = |at: usize| u32::from_be_bytes(body[at..at + 4].try_into().unwrap());
		let sized = |len: usize| {
			if body.len() == len {
				Ok(())
			} else {
				Err(Invalid::Length)
			}
		};
		match bytes[5] {
			// What it is made up with is not looked at.
			HELLO => {
				sized(ID_LEN + COOKIE_LEN + HELLO_PAD_LEN)?;
				Ok(Message::Hello {
					id: id(0),
					cookie: cookie(ID_LEN),
				})
			}
			HELLO_ACK => {
				sized(ID_LEN + 2 * COOKIE_LEN)?;
				Ok(Message::HelloAck {
					id: id(0),
					echo: cookie(ID_LEN),
					cookie: cookie(ID_LEN + COOKIE_LEN),
				})
			}
			GET_PEERS => {
				sized(ID_LEN + 2 * COOKIE_LEN)?;
				Ok(Message::GetPeers {
					id: id(0),
					echo: cookie(ID_LEN),
					cookie: cookie(ID_LEN + COOKIE_LEN),
				})
			}
			PEERS => {
				let count = *body.get(COOKIE_LEN).ok_or(Invalid::Length)? as usize;
				if count > MAX_PEERS {
					return Err(Invalid::Length);
				}
				sized(COOKIE_LEN + 1 + count * ADDR_LEN)?;
				let peers = body[COOKIE_LEN + 1..]
					.chunks_exact(ADDR_LEN)
					.map(|addr| decode_addr(addr.try_into().unwrap()))
					.collect();
				Ok(Message::Peers {
					echo: cookie(0),
					peers,
				})
			}
			PING => {
				sized(2 * COOKIE_LEN)?;
				Ok(Message::Ping {
					cookie: cookie(0),
					echo: cookie(COOKIE_LEN),
				})
			}
			PONG => {
				sized(2 * COOKIE_LEN)?;
				Ok(Message::Pong {
					echo: cookie(0),
					cookie: cookie(COOKIE_LEN),
				})
			}
			TIP => {
				sized(COOKIE_LEN + header::BYTES)?;
				let header = body[COOKIE_LEN..].try_into().unwrap();
				Ok(Message::Tip {
					echo: cookie(0),
					header: Header::from_bytes(header),
				})
			}
			GET_HEADERS => {
				sized(COOKIE_LEN + 5)?;
				let count = body[COOKIE_LEN + 4];
				if count == 0 || count > MAX_ASKED_HEADERS {
					return Err(Invalid::Length);
				}
				Ok(Message::GetHeaders {
					echo: cookie(0),
					from: number(COOKIE_LEN),
					count,
				})
			}
			HEADERS => {
				let count = *body.get(COOKIE_LEN + 4).ok_or(Invalid::Length)? as usize;
				if count > MAX_HEADERS {
					return Err(Invalid::Length);
				}
				sized(COOKIE_LEN + 5 + count * header::BYTES)?;
				let headers = body[COOKIE_LEN + 5..]
					.chunks_exact(header::BYTES)
					.map(|header| Header::from_bytes(header.try_into().unwrap()))
					.collect();
				Ok(Message::Headers {
					echo: cookie(0),
					from: number(COOKIE_LEN),
					headers,
				})
			}
			GET_PARTS => {
				let at = COOKIE_LEN + ID_LEN;
				let tag = eight(body, at).ok_or(Invalid::Length)?;
				Ok(Message::GetParts {
					echo: cookie(0),
					id: id(COOKIE_LEN),
					tag: u64::from_be_bytes(tag),
					runs: runs(body, at + 8)?,
				})
			}
			GET_OBJECT => {
				let kind = *body.get(COOKIE_LEN).ok_or(Invalid::Length)?;
				let at = COOKIE_LEN + 1 + ID_LEN;
				let tag = eight(body, at).ok_or(Invalid::Length)?;
				Ok(Message::GetObject {
					echo: cookie(0),
					kind,
					id: id(COOKIE_LEN + 1),
					tag: u64::from_be_bytes(tag),
					runs: runs(body, at + 8)?,
				})
			}
			PART => {
				// What is before the bytes of the part: and the part is
				// as long as its place among so many bytes says.
				let before = COOKIE_LEN + 8 + CHECK_LEN + 6;
				if body.len() <= before {
					return Err(Invalid::Length);
				}
				let length = number(COOKIE_LEN + 8 + CHECK_LEN);
				let index = u16::from_be_bytes([body[before - 2], body[before - 1]]);
				if length > MOST_LENGTH {
					return Err(Invalid::Length);
				}
				sized(before + part_len(length, index))?;
				let tag = eight(body, COOKIE_LEN).ok_or(Invalid::Length)?;
				Ok(Message::Part {
					echo: cookie(0),
					tag: u64::from_be_bytes(tag),
					check: eight(body, COOKIE_LEN + 8).ok_or(Invalid::Length)?,
					length,
					index,
					bytes: body[before..].to_vec(),
				})
			}
			GET_STATE => {
				let at = COOKIE_LEN + ID_LEN;
				let tag = eight(body, at + 4).ok_or(Invalid::Length)?;
				Ok(Message::GetState {
					echo: cookie(0),
					block: id(COOKIE_LEN),
					piece: u32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]),
					tag: u64::from_be_bytes(tag),
					runs: runs(body, at + 12)?,
				})
			}
			HAVE => {
				let count = *body.get(COOKIE_LEN).ok_or(Invalid::Length)? as usize;
				if count == 0 || count > MAX_HAVE {
					return Err(Invalid::Length);
				}
				sized(COOKIE_LEN + 1 + count * ID_LEN)?;
				let ids = (0..count).map(|at| id(COOKIE_LEN + 1 + at * ID_LEN));
				Ok(Message::Have {
					echo: cookie(0),
					ids: ids.collect(),
				})
			}
			GET_LEAVES => {
				sized(COOKIE_LEN + ID_LEN)?;
				Ok(Message::GetLeaves {
					echo: cookie(0),
					id: id(COOKIE_LEN),
				})
			}
			LEAVES => {
				sized(COOKIE_LEN + ID_LEN + auxiliary::BYTES)?;
				let leaves = auxiliary::from_bytes(&body[COOKIE_LEN + ID_LEN..]);
				Ok(Message::Leaves {
					echo: cookie(0),
					id: id(COOKIE_LEN),
					leaves: Box::new(leaves.ok_or(Invalid::Length)?),
				})
			}
			SESSION => {
				let at = COOKIE_LEN + ID_LEN;
				sized(at + 8 + ID_LEN + 4)?;
				Ok(Message::Session {
					echo: cookie(0),
					id: id(COOKIE_LEN),
					seq: u64::from_be_bytes(eight(body, at).ok_or(Invalid::Length)?),
					hash: id(at + 8),
					length: number(at + 8 + ID_LEN),
				})
			}
			SESSION_STATE => {
				let at = COOKIE_LEN + ID_LEN;
				sized(at + 8)?;
				Ok(Message::SessionState {
					echo: cookie(0),
					id: id(COOKIE_LEN),
					seq: u64::from_be_bytes(eight(body, at).ok_or(Invalid::Length)?),
				})
			}
			GET_ANNOUNCE => {
				sized(COOKIE_LEN + ID_LEN)?;
				Ok(Message::GetAnnounce {
					echo: cookie(0),
					id: id(COOKIE_LEN),
				})
			}
			ANNOUNCE | OFFER => {
				let at = COOKIE_LEN + 2 * ID_LEN;
				sized(at + 4)?;
				let (echo, first, second) = (cookie(0), id(COOKIE_LEN), id(COOKIE_LEN + ID_LEN));
				let length = number(at);
				Ok(match bytes[5] {
					ANNOUNCE => Message::Announce {
						echo,
						id: first,
						hash: second,
						length,
					},
					_ => Message::Offer {
						echo,
						to: first,
						id: second,
						length,
					},
				})
			}
			NOTICE => {
				sized(COOKIE_LEN + ID_LEN + 1)?;
				Ok(Message::Notice {
					echo: cookie(0),
					id: id(COOKIE_LEN),
					what: body[COOKIE_LEN + ID_LEN],
				})
			}
			STEP | CARRY => {
				let at = COOKIE_LEN + 8 + 1 + 8;
				if body.len() < at {
					return Err(Invalid::Length);
				}
				let (echo, kind) = (cookie(0), body[COOKIE_LEN + 8]);
				let circuit = u64::from_be_bytes(eight(body, COOKIE_LEN).ok_or(Invalid::Length)?);
				let count = u64::from_be_bytes(eight(body, COOKIE_LEN + 9).ok_or(Invalid::Length)?);
				match bytes[5] {
					STEP => {
						let said = body.get(at..at + 2).ok_or(Invalid::Length)?;
						let len = usize::from(u16::from_be_bytes([said[0], said[1]]));
						if len == 0 || len > STEPPED {
							return Err(Invalid::Length);
						}
						sized(at + 2 + len)?;
						let step = &body[at + 2..];
						Ok(Message::Step {
							echo,
							circuit,
							kind,
							count,
							bytes: step.to_vec(),
						})
					}
					_ => {
						sized(at + ID_LEN + 4)?;
						Ok(Message::Carry {
							echo,
							circuit,
							kind,
							count,
							hash: id(at),
							length: number(at + ID_LEN),
						})
					}
				}
			}
			kind => Err(Invalid::Kind(kind)),
		}
	}
}

#[cfg(test)]
pub(crate) mod test {
	use crate::header::Header;
	use crate::message::{
		ADDR_LEN, Invalid, MAX_PEERS, Message, PART_LEN, canonical, decode_addr, encode_addr,
		part_len, parts as parts_of,
	};
	use std::net::SocketAddr;

	fn addr(s: &str) -> SocketAddr {
		s.parse().unwrap()
	}

	pub(crate) fn all() -> Vec<Message> {
		vec![
			Message::Hello {
				id: [1; 32],
				cookie: [2; 16],
			},
			Message::HelloAck {
				id: [3; 32],
				echo: [4; 16],
				cookie: [5; 16],
			},
			Message::GetPeers {
				id: [6; 32],
				echo: [7; 16],
				cookie: [12; 16],
			},
			Message::Peers {
				echo: [13; 16],
				peers: vec![],
			},
			Message::Peers {
				echo: [14; 16],
				peers: vec![addr("10.1.2.3:3737"), addr("[2001:db8::7]:80")],
			},
			Message::Ping {
				cookie: [8; 16],
				echo: [9; 16],
			},
			Message::Pong {
				echo: [10; 16],
				cookie: [11; 16],
			},
			Message::Tip {
				echo: [15; 16],
				header: header(1),
			},
			Message::GetHeaders {
				echo: [16; 16],
				from: 0x0102_0304,
				count: 64,
			},
			Message::Headers {
				echo: [17; 16],
				from: 7,
				headers: vec![],
			},
			Message::Headers {
				echo: [18; 16],
				from: 0x0102_0304,
				headers: (2..6).map(header).collect(),
			},
			Message::GetParts {
				echo: [19; 16],
				id: [20; 32],
				tag: 0x0102_0304_0506_0708,
				runs: vec![(0x0102, 16), (0x0304, 496)],
			},
			Message::Part {
				echo: [21; 16],
				tag: 22,
				check: [23; 8],
				length: 3000,
				index: 2,
				bytes: vec![24; 3000 - 2304],
			},
			Message::Part {
				echo: [25; 16],
				tag: u64::MAX,
				check: [27; 8],
				length: 3000,
				index: 0,
				bytes: vec![28; 1152],
			},
			Message::Have {
				echo: [29; 16],
				ids: vec![[30; 32], [31; 32]],
			},
			Message::GetState {
				echo: [32; 16],
				block: [33; 32],
				piece: 0x0102_0304,
				tag: 7,
				runs: vec![(0x0506, 512)],
			},
			Message::GetLeaves {
				echo: [34; 16],
				id: [35; 32],
			},
			Message::Leaves {
				echo: [36; 16],
				id: [37; 32],
				leaves: Box::new(std::array::from_fn(|at| [38 + at as u8; 32])),
			},
			Message::Session {
				echo: [60; 16],
				id: [61; 32],
				seq: 0x0102_0304_0506_0708,
				hash: [62; 32],
				length: 6532,
			},
			Message::SessionState {
				echo: [63; 16],
				id: [64; 32],
				seq: 9,
			},
			Message::GetAnnounce {
				echo: [65; 16],
				id: [66; 32],
			},
			Message::Announce {
				echo: [67; 16],
				id: [68; 32],
				hash: [69; 32],
				length: 6532,
			},
			Message::Offer {
				echo: [70; 16],
				to: [71; 32],
				id: [72; 32],
				length: 2422,
			},
			Message::Notice {
				echo: [73; 16],
				id: [74; 32],
				what: 4,
			},
			Message::Step {
				echo: [75; 16],
				circuit: 1 << 40 | 7,
				kind: 3,
				count: 1 << 33 | 9,
				bytes: vec![76; 1152],
			},
			Message::Carry {
				echo: [77; 16],
				circuit: 11,
				kind: 2,
				count: 0,
				hash: [78; 32],
				length: 6_333,
			},
			Message::GetObject {
				echo: [79; 16],
				kind: 2,
				id: [80; 32],
				tag: 0x0102_0304_0506_0708,
				runs: vec![(0x0102, 16), (0x0304, 496)],
			},
		]
	}

	/// A header for the tests, which `of` tells from another.
	fn header(of: u8) -> Header {
		let mut bytes = [of; 236];
		bytes[32..44].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
		Header::from_bytes(&bytes)
	}

	#[test]
	fn message_chain() {
		// The messages of the chain, each thing at its place.
		let messages = all();
		let tip = messages[7].encode();
		assert_eq!((tip.len(), tip[5]), (6 + 16 + 236, 7));
		assert_eq!(tip[22..], header(1).to_bytes());
		let asked = messages[8].encode();
		assert_eq!((asked.len(), asked[5]), (27, 8));
		assert_eq!(asked[22..], [1, 2, 3, 4, 64]);
		let headers = messages[10].encode();
		assert_eq!((headers.len(), headers[5]), (27 + 4 * 236, 9));
		assert!(headers.len() < 1200);
		assert_eq!(headers[22..27], [1, 2, 3, 4, 4]);
		assert_eq!(headers[27 + 236..][..236], header(3).to_bytes());
		let parts = messages[11].encode();
		assert_eq!((parts.len(), parts[5]), (63 + 8, 10));
		assert_eq!(parts[54..62], [1, 2, 3, 4, 5, 6, 7, 8]);
		assert_eq!(parts[62..], [2, 1, 2, 0, 16, 3, 4, 1, 240]);
		let part = messages[13].encode();
		assert_eq!((part.len(), part[5]), (44 + 1152, 11));
		assert!(part.len() < 1200);
		assert_eq!(part[22..30], [255; 8]);
		assert_eq!(part[30..38], [27; 8]);
		assert_eq!(part[38..44], [0, 0, 0x0b, 0xb8, 0, 0]);
		let names: Vec<&str> = messages[7..14].iter().map(Message::name).collect();
		assert_eq!(
			names,
			[
				"TIP",
				"GET_HEADERS",
				"HEADERS",
				"HEADERS",
				"GET_PARTS",
				"PART",
				"PART"
			]
		);
		// Each has an echo, and no message of the peers' has one that
		// is the chain's.
		assert_eq!(messages[7].chain_echo(), Some(&[15; 16]));
		assert_eq!(messages[12].chain_echo(), Some(&[21; 16]));
		assert!(
			messages[..7]
				.iter()
				.all(|message| message.chain_echo().is_none())
		);
		assert!(
			messages[7..]
				.iter()
				.all(|message| message.chain_echo().is_some())
		);
		// HAVE: the ids, one after another.
		let have = messages[14].encode();
		assert_eq!((have.len(), have[5], have[22]), (23 + 64, 12, 2));
		assert_eq!((&have[23..55], &have[55..]), (&[30; 32][..], &[31; 32][..]));
		assert_eq!(messages[14].name(), "HAVE");
		// GET_STATE: the block, which piece, and which of its parts.
		let state = messages[15].encode();
		assert_eq!(
			(state.len(), state[5], messages[15].name()),
			(71, 13, "GET_STATE")
		);
		assert_eq!(
			(&state[6..22], &state[22..54]),
			(&[32; 16][..], &[33; 32][..])
		);
		assert_eq!(state[54..58], [1, 2, 3, 4]);
		assert_eq!(state[58..66], [0, 0, 0, 0, 0, 0, 0, 7]);
		assert_eq!(state[66..], [1, 5, 6, 2, 0]);
		let mut none = state.clone();
		none[66] = 0;
		assert_eq!(Message::decode(&none), Err(Invalid::Length));
		none[66] = 17;
		assert_eq!(Message::decode(&none), Err(Invalid::Length));
		assert_eq!(Message::decode(&state[..70]), Err(Invalid::Length));
		// GET_LEAVES: the block; and LEAVES, its sixteen leaves after.
		let asked = messages[16].encode();
		assert_eq!(
			(asked.len(), asked[5], messages[16].name()),
			(54, 14, "GET_LEAVES")
		);
		assert_eq!(
			(&asked[6..22], &asked[22..]),
			(&[34; 16][..], &[35; 32][..])
		);
		let leaves = messages[17].encode();
		assert_eq!(
			(leaves.len(), leaves[5], messages[17].name()),
			(566, 15, "LEAVES")
		);
		assert_eq!(
			(&leaves[6..22], &leaves[22..54]),
			(&[36; 16][..], &[37; 32][..])
		);
		assert_eq!(
			(&leaves[54..86], &leaves[534..]),
			(&[38; 32][..], &[53; 32][..])
		);
		let full = Message::Have {
			echo: [0; 16],
			ids: vec![[1; 32]; 40],
		};
		assert_eq!(full.encode().len(), 23 + 32 * 32);
		assert!(full.encode().len() < 1200);
		// More headers than a message has are not sent.
		let many = Message::Headers {
			echo: [0; 16],
			from: 1,
			headers: (0..9).map(header).collect(),
		};
		assert_eq!(many.encode().len(), 27 + 4 * 236);
		// How many parts there are of so many bytes, and how long each
		// is.
		assert_eq!(
			(parts_of(0), parts_of(1), parts_of(1152), parts_of(1153)),
			(0, 1, 1, 2)
		);
		assert_eq!(
			(part_len(3000, 0), part_len(3000, 2), part_len(3000, 3)),
			(1152, 696, 0)
		);
		assert_eq!(part_len(u32::MAX, u16::MAX), 1152);
	}

	#[test]
	fn message_chain_strict() {
		// A count of nothing, or of more than may be asked for.
		let with = |message: &Message, at: usize, byte: u8| {
			let mut bytes = message.encode();
			bytes[at] = byte;
			Message::decode(&bytes)
		};
		let messages = all();
		for count in [0, 65, 255] {
			assert_eq!(with(&messages[8], 26, count), Err(Invalid::Length));
		}
		assert!(with(&messages[8], 26, 1).is_ok());
		// Runs: none, more than there are or than a message may have,
		// one of no parts, more parts in all than may be asked for,
		// and one that goes past the last number of a part.
		let asked = |runs: Vec<(u16, u16)>| {
			let message = Message::GetParts {
				echo: [0; 16],
				id: [1; 32],
				tag: 2,
				runs,
			};
			Message::decode(&message.encode()).map(|_| ())
		};
		assert_eq!(asked(vec![(0, 512)]), Ok(()));
		assert_eq!(asked(vec![(7, 1); 16]), Ok(()));
		assert_eq!(asked(vec![(65_535, 1), (65_024, 511)]), Ok(()));
		assert_eq!(asked(vec![]), Err(Invalid::Length));
		assert_eq!(asked(vec![(0, 0)]), Err(Invalid::Length));
		assert_eq!(asked(vec![(0, 513)]), Err(Invalid::Length));
		assert_eq!(asked(vec![(0, 512), (600, 1)]), Err(Invalid::Length));
		assert_eq!(asked(vec![(65_535, 2)]), Err(Invalid::Length));
		for count in [0, 1, 3, 17] {
			assert_eq!(with(&messages[11], 62, count), Err(Invalid::Length));
			assert_eq!(with(&messages[15], 66, 0), Err(Invalid::Length));
		}
		// (No more runs are written than a message may have.)
		let many = Message::GetParts {
			echo: [0; 16],
			id: [1; 32],
			tag: 2,
			runs: vec![(7, 1); 17],
		};
		assert_eq!(many.encode().len(), 63 + 4 * 16);
		// No ids, more than a message has, or other than it says.
		for count in [0, 1, 3, 33] {
			assert_eq!(with(&messages[14], 22, count), Err(Invalid::Length));
		}
		// More headers than a message has, or other than it says.
		assert_eq!(with(&messages[10], 26, 5), Err(Invalid::Length));
		assert_eq!(with(&messages[10], 26, 3), Err(Invalid::Length));
		// A part of no bytes, of more bytes than its place has, of a
		// place that there is not, or of more than a block may be.
		let part = |length: u32, index: u16, len: usize| {
			let part = Message::Part {
				echo: [0; 16],
				tag: 1,
				check: [2; 8],
				length,
				index,
				bytes: vec![3; len],
			};
			Message::decode(&part.encode()).map(|_| ())
		};
		assert_eq!(part(1, 0, 1), Ok(()));
		assert_eq!(part(2_000_000, 1736, 128), Ok(()));
		assert_eq!(part(0, 0, 0), Err(Invalid::Length));
		assert_eq!(part(5, 0, 0), Err(Invalid::Length));
		assert_eq!(part(5, 0, 6), Err(Invalid::Length));
		assert_eq!(part(5, 1, 1), Err(Invalid::Length));
		assert_eq!(part(3000, 2, 1152), Err(Invalid::Length));
		assert_eq!(part(3_048_580, 2646, 388), Ok(()));
		assert_eq!(part(1 << 26, 58_254, 256), Ok(()));
		assert_eq!(part(1 << 26, 58_255, 1), Err(Invalid::Length));
		assert_eq!(part((1 << 26) + 1, 0, 1152), Err(Invalid::Length));
		// A part is under 1,200 bytes as it is sent, whole.
		let whole = Message::Part {
			echo: [0; 16],
			tag: 1,
			check: [2; 8],
			length: 1 << 20,
			index: 0,
			bytes: vec![3; PART_LEN],
		};
		assert_eq!(whole.encode().len(), 1196);
	}

	#[test]
	fn message_wallets() {
		// The messages of wallets, each thing at its place, each with an
		// echo.
		let messages = &all()[18..];
		let names: Vec<&str> = messages.iter().map(Message::name).collect();
		let kinds = [
			"SESSION",
			"SESSION_STATE",
			"GET_ANNOUNCE",
			"ANNOUNCE",
			"OFFER",
			"NOTICE",
			"STEP",
			"CARRY",
			"GET_OBJECT",
		];
		assert_eq!(names, kinds);
		for (at, message) in messages.iter().enumerate() {
			let bytes = message.encode();
			assert_eq!(bytes[5], 16 + at as u8);
			assert_eq!(
				Some(&bytes[6..22]),
				message.chain_echo().map(|echo| &echo[..])
			);
		}
		let session = messages[0].encode();
		assert_eq!(session.len(), 98);
		assert_eq!(session[22..54], [61; 32]);
		assert_eq!(session[54..62], [1, 2, 3, 4, 5, 6, 7, 8]);
		assert_eq!(
			(&session[62..94], &session[94..]),
			(&[62; 32][..], &[0, 0, 0x19, 0x84][..])
		);
		let state = messages[1].encode();
		assert_eq!(
			(state.len(), &state[54..]),
			(62, &[0, 0, 0, 0, 0, 0, 0, 9][..])
		);
		assert_eq!(messages[2].encode().len(), 54);
		let announce = messages[3].encode();
		assert_eq!(announce.len(), 90);
		assert_eq!(
			(&announce[22..54], &announce[54..86]),
			(&[68; 32][..], &[69; 32][..])
		);
		let offer = messages[4].encode();
		assert_eq!(offer.len(), 90);
		assert_eq!(
			(&offer[22..54], &offer[54..86]),
			(&[71; 32][..], &[72; 32][..])
		);
		assert_eq!(offer[86..], [0, 0, 0x09, 0x76]);
		let notice = messages[5].encode();
		assert_eq!((notice.len(), notice[54]), (55, 4));
		// Of another length, none is a message.
		for message in messages {
			let bytes = message.encode();
			assert_eq!(
				Message::decode(&bytes[..bytes.len() - 1]),
				Err(Invalid::Length)
			);
			let longer = [&bytes[..], &[0]].concat();
			assert_eq!(Message::decode(&longer), Err(Invalid::Length));
		}
	}

	#[test]
	fn message_part_into() {
		// A PART written into a buffer is the PART message, as it is
		// sent: whatever the buffer had before. (The last part of a
		// thing of 365 whole parts and 412 bytes more.)
		let part = Message::Part {
			echo: [3; 16],
			tag: 0x0102_0304_0506_0708,
			check: [9; 8],
			length: 420_892,
			index: 365,
			bytes: vec![7; 412],
		};
		let mut bytes = vec![1; 2000];
		Message::part_into(
			&mut bytes,
			&[3; 16],
			(0x0102_0304_0506_0708, &[9; 8]),
			(420_892, 365),
			&[7; 412],
		);
		assert_eq!(bytes, part.encode());
		assert_eq!(Message::decode(&bytes), Ok(part));
	}

	#[test]
	fn message_fuzz() {
		// Every message, and a great many things that are nearly one:
		// each is a message or is not, nothing that is read brings the
		// node to a stop, and a message is the same bytes when it is
		// sent again. (But for what a HELLO is made up with, and an
		// address that came written in another way than it is written.)
		let samples: Vec<Vec<u8>> = all().iter().map(Message::encode).collect();
		let read = crate::testing::fuzz_decoder("Message::decode", &samples, 20_000, |bytes| {
			let message = Message::decode(bytes).ok()?;
			let again = message.encode();
			assert_eq!(Message::decode(&again).as_ref(), Ok(&message));
			let _ = (message.name(), message.chain_echo());
			let other = match &message {
				Message::Hello { .. } => true,
				Message::Peers { peers, .. } => {
					let as_written =
						|peer: &SocketAddr| encode_addr(peer) == encode_addr(&canonical(*peer));
					!peers.iter().all(as_written)
				}
				_ => false,
			};
			Some((!other).then_some(again))
		});
		assert!(read > 0);
	}

	#[test]
	fn message_round_trip() {
		for message in all() {
			let bytes = message.encode();
			assert_eq!(&bytes[..5], b"TABM\x01");
			assert_eq!(Message::decode(&bytes), Ok(message));
		}
	}

	#[test]
	fn message_layout() {
		let hello = Message::Hello {
			id: [0xaa; 32],
			cookie: [0xbb; 16],
		};
		let bytes = hello.encode();
		// As long as its answer, which it is made up to be with zeros.
		assert_eq!(bytes.len(), 70);
		assert_eq!(bytes[5], 1);
		assert_eq!(bytes[6..38], [0xaa; 32]);
		assert_eq!(bytes[38..54], [0xbb; 16]);
		assert_eq!(bytes[54..], [0; 16]);
		assert_eq!(all()[1].encode().len(), 70);
		assert_eq!(all()[2].encode().len(), 70);
		// What it is made up with is not looked at when it is read.
		let mut other = bytes.clone();
		other[54..].copy_from_slice(&[0x77; 16]);
		assert_eq!(Message::decode(&other), Ok(hello.clone()));

		let peers = Message::Peers {
			echo: [0xee; 16],
			peers: vec![addr("10.1.2.3:3737")],
		};
		let bytes = peers.encode();
		assert_eq!(bytes.len(), 6 + 16 + 1 + 18);
		assert_eq!(bytes[5], 4);
		assert_eq!(bytes[6..22], [0xee; 16]);
		assert_eq!(bytes[22], 1);
		// The IPv4 address, mapped into an IPv6 one, and the port.
		assert_eq!(bytes[23..33], [0; 10]);
		assert_eq!(bytes[33..39], [0xff, 0xff, 10, 1, 2, 3]);
		assert_eq!(bytes[39..], 3737u16.to_be_bytes());

		assert_eq!(hello.name(), "HELLO");
		assert_eq!(all()[1].name(), "HELLO_ACK");
		assert_eq!(all()[2].name(), "GET_PEERS");
		assert_eq!(peers.name(), "PEERS");

		let ping = Message::Ping {
			cookie: [0xcc; 16],
			echo: [0xdd; 16],
		};
		let bytes = ping.encode();
		assert_eq!(bytes.len(), 38);
		assert_eq!(bytes[5], 5);
		assert_eq!(bytes[6..22], [0xcc; 16]);
		assert_eq!(bytes[22..], [0xdd; 16]);
		let pong = Message::Pong {
			echo: [0xcc; 16],
			cookie: [0xee; 16],
		};
		let bytes = pong.encode();
		assert_eq!(bytes.len(), 38);
		assert_eq!(bytes[5], 6);
		assert_eq!(bytes[6..22], [0xcc; 16]);
		assert_eq!(bytes[22..], [0xee; 16]);
		assert_eq!((ping.name(), pong.name()), ("PING", "PONG"));
	}

	#[test]
	fn message_addresses() {
		for s in [
			"10.1.2.3:3737",
			"[2001:db8::7]:80",
			"0.0.0.0:0",
			"[::1]:65535",
		] {
			assert_eq!(decode_addr(&encode_addr(&addr(s))), addr(s));
		}
		// An IPv4 address is the same address however it comes.
		let mapped = addr("[::ffff:10.1.2.3]:3737");
		assert_eq!(canonical(mapped), addr("10.1.2.3:3737"));
		assert_eq!(encode_addr(&mapped), encode_addr(&addr("10.1.2.3:3737")));
		assert_eq!(decode_addr(&encode_addr(&mapped)), addr("10.1.2.3:3737"));
		assert_eq!(encode_addr(&mapped).len(), ADDR_LEN);
	}

	#[test]
	fn message_most_peers() {
		// A full PEERS message goes in one datagram of under 1,200 bytes.
		let peers: Vec<SocketAddr> = (0..MAX_PEERS as u16)
			.map(|n| addr(&format!("10.0.0.1:{}", 1000 + n)))
			.collect();
		let echo = [9; 16];
		let full = Message::Peers {
			echo,
			peers: peers.clone(),
		};
		let bytes = full.encode();
		assert_eq!(bytes.len(), 6 + 16 + 1 + 64 * 18);
		assert!(bytes.len() < 1200);
		assert_eq!(Message::decode(&bytes), Ok(full));

		// More than that are not sent.
		let many = vec![addr("10.0.0.1:1"); MAX_PEERS + 10];
		let bytes = Message::Peers { echo, peers: many }.encode();
		assert_eq!(bytes.len(), 6 + 16 + 1 + 64 * 18);
		assert!(Message::decode(&bytes).is_ok());
	}

	#[test]
	fn message_invalid() {
		assert_eq!(Message::decode(b""), Err(Invalid::Short));
		assert_eq!(Message::decode(b"TABM\x01"), Err(Invalid::Short));
		assert_eq!(Message::decode(b"hello there"), Err(Invalid::Magic));
		assert_eq!(Message::decode(b"TABM\x02\x01"), Err(Invalid::Version(2)));
		assert_eq!(Message::decode(b"TABM\x01\x00"), Err(Invalid::Kind(0)));
		assert_eq!(Message::decode(b"TABM\x01\x19"), Err(Invalid::Kind(25)));

		// Each kind, a byte short and a byte long.
		for message in all() {
			let bytes = message.encode();
			let short = &bytes[..bytes.len() - 1];
			if short.len() >= 6 {
				assert_eq!(
					Message::decode(short),
					Err(Invalid::Length),
					"{:?}",
					message
				);
			}
			let long = [bytes.as_slice(), &[0]].concat();
			assert_eq!(
				Message::decode(&long),
				Err(Invalid::Length),
				"{:?}",
				message
			);
		}

		// A count of more addresses than a message has, or may have.
		let none = Message::Peers {
			echo: [0; 16],
			peers: vec![],
		};
		let mut bytes = none.encode();
		bytes[22] = 1;
		assert_eq!(Message::decode(&bytes), Err(Invalid::Length));
		let mut bytes = vec![0; 6 + 16 + 1 + 65 * 18];
		bytes[..6].copy_from_slice(b"TABM\x01\x04");
		bytes[22] = 65;
		assert_eq!(Message::decode(&bytes), Err(Invalid::Length));

		assert_eq!(Invalid::Short.to_string(), "too short");
		assert_eq!(Invalid::Version(2).to_string(), "version 2 is not known");
		assert_eq!(Invalid::Magic.to_string(), "not of this network");
		assert_eq!(Invalid::Kind(9).to_string(), "kind 9 is not known");
		assert_eq!(Invalid::Length.to_string(), "wrong length");
	}

	#[test]
	fn message_cut_short() {
		// A message cut off at any byte is not a message, and is said
		// not to be: nothing that comes in can stop the node.
		let mut full = all();
		full.push(Message::Peers {
			echo: [1; 16],
			peers: vec![addr("10.0.0.1:1"); MAX_PEERS],
		});
		for message in full {
			let bytes = message.encode();
			for len in 0..bytes.len() {
				let expected = match len {
					0..=5 => Invalid::Short,
					_ => Invalid::Length,
				};
				assert_eq!(
					Message::decode(&bytes[..len]),
					Err(expected),
					"{} cut to {}",
					message.name(),
					len
				);
			}
		}
	}

	#[test]
	fn message_any_bytes() {
		// Nor can bytes of any kind: whatever they are, they are a
		// message or they are not, and what is a message is the same
		// bytes when it is sent again, but for what a HELLO is made up
		// with.
		let mut seed = [0u8; 32];
		for round in 0..2000u32 {
			seed = crate::blake3::hash(&seed);
			let len = (u16::from_be_bytes([seed[0], seed[1]]) % 1300) as usize;
			let mut bytes = vec![0; len];
			crate::blake3::Hasher::new()
				.update(&seed)
				.finalize_xof(&mut bytes);
			// Most begin as a message does, so that more than the
			// first bytes of them is looked at, and are of a length
			// that a message has.
			if round % 4 != 0 && len >= 6 {
				bytes[..5].copy_from_slice(b"TABM\x01");
				bytes[5] = seed[2] % 22;
				let lens = [
					70, 70, 38, 23, 41, 1175, 258, 27, 263, 971, 57, 600, 1116, 55, 1047, 54, 566,
					98, 62, 90, 55,
				];
				bytes.truncate(lens[seed[3] as usize % lens.len()].min(len));
				if bytes[5] == 4 && bytes.len() > 22 {
					bytes[22] = ((bytes.len() - 23) / ADDR_LEN) as u8;
				}
				// The counts of the chain's messages, and the length
				// that a part is of, are made what they may be, so that
				// some of them are messages.
				match (bytes[5], bytes.len()) {
					(8, 27) => bytes[26] = 1 + seed[4] % 64,
					(9, 27..) => bytes[26] = ((bytes.len() - 27) / 236) as u8,
					(10, 57) => bytes[56] = 1 + seed[4] % 16,
					(12, 23..) => bytes[22] = ((bytes.len() - 23) / 32) as u8,
					(11, 93..) => {
						let part = (bytes.len() - 92) as u32;
						bytes[86..90].copy_from_slice(&part.to_be_bytes());
						bytes[90..92].fill(0);
					}
					_ => {}
				}
			}
			if let Ok(message) = Message::decode(&bytes) {
				let again = message.encode();
				assert_eq!(Message::decode(&again), Ok(message.clone()));
				if !matches!(message, Message::Hello { .. }) {
					// An address is written in one way only, so one
					// that came in another way is not the same bytes.
					let same = matches!(&message, Message::Peers { peers, .. }
						if peers.iter().any(|peer| encode_addr(peer) != encode_addr(&canonical(*peer))));
					assert!(again == bytes || same, "{:?}", message);
				}
			}
		}
	}
}
