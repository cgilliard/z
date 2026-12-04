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
//! ```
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

use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// What a message begins with.
pub const MAGIC: [u8; 4] = *b"TABM";
/// The version of the protocol.
pub const VERSION: u8 = 1;
/// The most addresses in one PEERS message: what keeps the datagram
/// under 1,200 bytes, which goes whole over any network.
pub const MAX_PEERS: usize = 64;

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
		}
	}

	/// The message as it is sent. No more than the first `MAX_PEERS`
	/// addresses of a PEERS message are sent.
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
			kind => Err(Invalid::Kind(kind)),
		}
	}
}

#[cfg(test)]
mod test {
	use crate::message::{
		ADDR_LEN, Invalid, MAX_PEERS, Message, canonical, decode_addr, encode_addr,
	};
	use std::net::SocketAddr;

	fn addr(s: &str) -> SocketAddr {
		s.parse().unwrap()
	}

	fn all() -> Vec<Message> {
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
		]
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
		assert_eq!(Message::decode(b"TABM\x01\x09"), Err(Invalid::Kind(9)));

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
				bytes[5] = seed[2] % 8;
				let lens = [70, 70, 38, 23, 41, 1175];
				bytes.truncate(lens[seed[3] as usize % lens.len()].min(len));
				if bytes[5] == 4 && bytes.len() > 22 {
					bytes[22] = ((bytes.len() - 23) / ADDR_LEN) as u8;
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
