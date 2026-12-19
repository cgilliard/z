//! `tabreplay`: sends the requests of a request log to a node, one
//! after another as fast as they can be sent, to see how the node bears
//! the load. When they were sent to the node that wrote the log is not
//! kept to.
//!
//! The requests are sent from a few sockets, each of which is one peer
//! to the node. They are dealt out to the sockets in turn, whatever
//! address each came from in the log, so that every socket has as much
//! to send as the others. The sockets send at the same time, each from
//! a thread of its own: what goes out by one is in the order of the
//! log, and in no order with what goes out by another.
//!
//! What is sent is not what the log has byte for byte, and cannot be:
//! a node takes a message for proof of an address only if it echoes a
//! cookie that the node itself gave that address a short while before.
//! So each socket keeps the last cookie that the node gave it, and puts
//! it where the echo of a message goes. The rest of a message is as the
//! log has it, where the log has the bytes of the datagrams (the node
//! writes them when it is run with `--verbose-request-log`), and is made
//! up where it has only what kind of message it was. A datagram that
//! was not a message is sent as it was, or as that many zero bytes.
//!
//! The cookie that a message gives the node is the tool's own as well:
//! it is made of the time that the message is sent. The node sends it
//! back as the echo of its answer, where it answers with a message that
//! has one, and by it the tool knows how long the answer took.
//!
//! The tool sends what the log says and no more: it does not answer the
//! node, but for keeping its cookies.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tabminer::blake3;
use tabminer::display;
use tabminer::message::{self, ADDR_LEN, Cookie, Id, MAX_PEERS, Message};
use tabminer::random;

/// How long a socket waits, when it has said HELLO to the node before
/// the first request is sent, for the node to answer.
const GREETING_WAIT: Duration = Duration::from_secs(1);

/// How long a socket must be quiet, when all is sent, for the node to
/// be taken to have sent all its answers.
const QUIET: Duration = Duration::from_millis(100);

/// The kinds of message that the node answers with a message that has
/// an echo, and the kind that it answers with. Only for these is it
/// known which answer is to which request, and so how long it took.
const ANSWERED: [(&str, &str); 4] = [
	("HELLO", "HELLO_ACK"),
	("HELLO_ACK", "GET_PEERS"),
	("PING", "PONG"),
	("GET_PEERS", "PEERS"),
];

/// What the cookies of the tool end with, by which it knows them.
const MARK: &[u8; 7] = b"tabrply";

/// The cookie for a message of the kind `kind` that is sent at `at`,
/// which is how long it is since the tool began.
fn marked(kind: &str, at: Duration) -> Cookie {
	let known = ANSWERED.iter().position(|(request, _)| *request == kind);
	let mut cookie = [0; 16];
	cookie[..8].copy_from_slice(&(at.as_nanos() as u64).to_be_bytes());
	cookie[8] = known.map_or(u8::MAX, |known| known as u8);
	cookie[9..].copy_from_slice(MARK);
	cookie
}

/// Which of the kinds that are answered the message that `cookie` was
/// made for is, and when it was sent: none if it is not a cookie of the
/// tool's, or is of a message of another kind.
fn mark_of(cookie: &Cookie) -> Option<(usize, Duration)> {
	let known = cookie[8] as usize;
	if cookie[9..] != MARK[..] || known >= ANSWERED.len() {
		return None;
	}
	let nanos = u64::from_be_bytes([
		cookie[0], cookie[1], cookie[2], cookie[3], cookie[4], cookie[5], cookie[6], cookie[7],
	]);
	Some((known, Duration::from_nanos(nanos)))
}

const USAGE: &str = "\
Usage: tabreplay <request.log> <addr:port> [OPTIONS]

Sends the requests of a request log to the node at <addr:port>, as fast
as they can be sent.

Options:
  --connections <n>  Sockets to send from, each one a peer to the node [default: 2]
  --loop <n>         How many times to send the whole log [default: 1]
  --keep-ids         Send the node ids the log has, not one to a socket
  --keep-peers       Send the addresses that PEERS messages have in the log
  -h, --help         Print help
";

/// What the command line asks for.
#[derive(Clone, Debug, PartialEq)]
struct Options {
	log: PathBuf,
	target: SocketAddr,
	connections: usize,
	/// How many times the whole log is sent.
	passes: u64,
	keep_ids: bool,
	keep_peers: bool,
}

/// Why the command line gave no options.
#[derive(Debug, PartialEq)]
enum NoOptions {
	/// Help was asked for.
	Help,
	/// It cannot be used, and why.
	Wrong(String),
}

impl Options {
	/// The options that `args` give, which are the arguments after the
	/// name of the program.
	fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, NoOptions> {
		let wrong = |why: String| NoOptions::Wrong(why);
		let mut places = Vec::new();
		let mut connections = 2;
		let mut passes = 1;
		let (mut keep_ids, mut keep_peers) = (false, false);
		while let Some(arg) = args.next() {
			let mut value = |flag: &str| {
				args.next()
					.ok_or_else(|| wrong(format!("{} needs a value", flag)))
			};
			match arg.as_str() {
				"-h" | "--help" => return Err(NoOptions::Help),
				"--connections" => {
					let given = value("--connections")?;
					connections = match given.parse() {
						Ok(n) if n > 0 => n,
						_ => {
							return Err(wrong(format!(
								"invalid value '{}' for --connections",
								given
							)));
						}
					};
				}
				"--loop" => {
					let given = value("--loop")?;
					passes = match given.parse() {
						Ok(n) if n > 0 => n,
						_ => return Err(wrong(format!("invalid value '{}' for --loop", given))),
					};
				}
				"--keep-ids" => keep_ids = true,
				"--keep-peers" => keep_peers = true,
				flag if flag.starts_with('-') => {
					return Err(wrong(format!("unknown argument '{}'", flag)));
				}
				_ => places.push(arg),
			}
		}
		let [log, target] = places.as_slice() else {
			return Err(wrong(String::from(
				"a request log and the address of a node are needed",
			)));
		};
		let target = target
			.parse()
			.map_err(|_| wrong(format!("invalid address '{}'", target)))?;
		Ok(Options {
			log: PathBuf::from(log),
			target,
			connections,
			passes,
			keep_ids,
			keep_peers,
		})
	}
}

/// One request of the log.
#[derive(Clone, Debug, PartialEq)]
struct Event {
	/// Where it came from.
	from: SocketAddr,
	/// The kind of message it was, as the log names it: `invalid` for
	/// one that was not a message.
	kind: String,
	/// Its length, in bytes.
	len: usize,
	/// Its bytes, where the log has them.
	data: Option<Vec<u8>>,
}

/// The milliseconds since the start of 1970 of the time that a line of
/// a log begins with, `[2026-10-17 19:49:31:471] `, and what comes after
/// it on the line.
fn stamp(line: &str) -> Option<(u64, &str)> {
	let (head, rest) = line.strip_prefix('[')?.split_once("] ")?;
	let (date, time) = head.split_once(' ')?;
	let number = |part: &str| part.parse::<u64>().ok();
	let date: Vec<u64> = date.split('-').map(number).collect::<Option<_>>()?;
	let time: Vec<u64> = time.split(':').map(number).collect::<Option<_>>()?;
	let (&[year, month, day], &[hour, minute, second, milli]) = (date.as_slice(), time.as_slice())
	else {
		return None;
	};
	if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
		return None;
	}
	// Days from a date, by the calendar's cycle of four hundred years,
	// counted from the first of March: the other way from what the
	// logger does to write the date.
	let year = year - (month <= 2) as u64;
	let (era, year_of_era) = (year / 400, year % 400);
	let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
	let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
	let days = (era * 146_097 + day_of_era).checked_sub(719_468)?;
	let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
	Some((seconds * 1000 + milli, rest))
}

/// The bytes that `hex` is the hexadecimal of.
fn unhex(hex: &str) -> Option<Vec<u8>> {
	if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
		return None;
	}
	(0..hex.len())
		.step_by(2)
		.map(|at| u8::from_str_radix(&hex[at..at + 2], 16).ok())
		.collect()
}

/// The request that `line` of a request log tells of, if it tells of
/// one: there are lines that tell of other things.
///
/// ```text
/// [2026-10-17 19:49:31:471] 10.0.0.7:3737 HELLO 70 -> HELLO_ACK 70 12us thread=0 data=5441
/// ```
fn event(line: &str) -> Option<Event> {
	// When it was written is not kept: only that it is a line of a log.
	let (_, rest) = stamp(line)?;
	let (request, done) = rest.split_once(" -> ")?;
	let (from, request) = request.split_once(' ')?;
	let (kind, len) = request.rsplit_once(' ')?;
	let kind = match kind.starts_with("invalid(") {
		true => "invalid",
		false => kind,
	};
	let data = match done.rsplit_once(" data=") {
		Some((_, hex)) => Some(unhex(hex)?),
		None => None,
	};
	Some(Event {
		from: from.parse().ok()?,
		kind: String::from(kind),
		len: len.replace(',', "").parse().ok()?,
		data,
	})
}

/// The requests that the lines of `text` tell of, and how many lines
/// tell of none.
fn events(text: &str) -> (Vec<Event>, usize) {
	let lines = text.lines().filter(|line| !line.trim().is_empty());
	let found: Vec<Option<Event>> = lines.map(event).collect();
	let other = found.iter().filter(|event| event.is_none()).count();
	(found.into_iter().flatten().collect(), other)
}

/// A number that is made from `bytes`, and is the same each time.
fn number(bytes: &[u8]) -> u64 {
	let hash = blake3::hash(bytes);
	u64::from_be_bytes([
		hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
	])
}

/// An address on this machine to stand for the address `bytes` are of,
/// so that a node that is told of it does not go and send datagrams to
/// a machine that has nothing to do with the test.
fn stand_in(bytes: &[u8]) -> SocketAddr {
	let port = 1024 + (number(bytes) % 64_000) as u16;
	SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// The cookie that the message gives the one it is sent to, if it gives
/// one.
fn cookie_of(message: &Message) -> Option<Cookie> {
	match message {
		Message::Hello { cookie, .. }
		| Message::HelloAck { cookie, .. }
		| Message::GetPeers { cookie, .. }
		| Message::Ping { cookie, .. }
		| Message::Pong { cookie, .. } => Some(*cookie),
		// Nor do the messages of the chain.
		Message::Peers { .. }
		| Message::Tip { .. }
		| Message::GetHeaders { .. }
		| Message::Headers { .. }
		| Message::GetParts { .. }
		| Message::GetObject { .. }
		| Message::GetState { .. }
		| Message::Part { .. }
		| Message::Have { .. }
		| Message::GetLeaves { .. }
		| Message::Leaves { .. }
		| Message::Session { .. }
		| Message::SessionState { .. }
		| Message::GetAnnounce { .. }
		| Message::Announce { .. }
		| Message::Offer { .. }
		| Message::Notice { .. }
		| Message::Step { .. }
		| Message::Carry { .. } => None,
	}
}

/// The cookie that the message sends back, if it sends one back.
fn echo_of(message: &Message) -> Option<Cookie> {
	match message {
		Message::HelloAck { echo, .. }
		| Message::GetPeers { echo, .. }
		| Message::Peers { echo, .. }
		| Message::Ping { echo, .. }
		| Message::Pong { echo, .. }
		| Message::Tip { echo, .. }
		| Message::GetHeaders { echo, .. }
		| Message::Headers { echo, .. }
		| Message::GetParts { echo, .. }
		| Message::GetObject { echo, .. }
		| Message::GetState { echo, .. }
		| Message::Part { echo, .. }
		| Message::Have { echo, .. }
		| Message::GetLeaves { echo, .. }
		| Message::Leaves { echo, .. }
		| Message::Session { echo, .. }
		| Message::SessionState { echo, .. }
		| Message::GetAnnounce { echo, .. }
		| Message::Announce { echo, .. }
		| Message::Offer { echo, .. }
		| Message::Notice { echo, .. }
		| Message::Step { echo, .. }
		| Message::Carry { echo, .. } => Some(*echo),
		Message::Hello { .. } => None,
	}
}

/// What one socket is to the node: a peer, with an id.
#[derive(Clone, Debug)]
struct Sender {
	id: Id,
	keep_ids: bool,
	keep_peers: bool,
}

impl Sender {
	/// The id to send where the log has `logged`.
	fn id(&self, logged: Id) -> Id {
		match self.keep_ids {
			true => logged,
			false => self.id,
		}
	}

	/// The message `logged`, which is one that the log has the bytes of,
	/// as this socket sends it: with `echo`, the cookie that the node
	/// gave the socket, for the echo, and `cookie` for the cookie.
	fn adapted(&self, logged: Message, echo: Cookie, cookie: Cookie) -> Message {
		match logged {
			Message::Hello { id, .. } => Message::Hello {
				id: self.id(id),
				cookie,
			},
			Message::HelloAck { id, .. } => Message::HelloAck {
				id: self.id(id),
				echo,
				cookie,
			},
			Message::GetPeers { id, .. } => Message::GetPeers {
				id: self.id(id),
				echo,
				cookie,
			},
			Message::Peers { peers, .. } if self.keep_peers => Message::Peers { echo, peers },
			Message::Peers { peers, .. } => Message::Peers {
				echo,
				peers: peers
					.iter()
					.map(|peer| stand_in(&message::encode_addr(peer)))
					.collect(),
			},
			Message::Ping { .. } => Message::Ping { cookie, echo },
			Message::Pong { .. } => Message::Pong { echo, cookie },
			// The messages of the chain are as the log has them, but
			// for the echo.
			Message::Tip { header, .. } => Message::Tip { echo, header },
			Message::GetHeaders { from, count, .. } => Message::GetHeaders { echo, from, count },
			Message::Headers { from, headers, .. } => Message::Headers {
				echo,
				from,
				headers,
			},
			Message::GetParts { id, tag, runs, .. } => Message::GetParts {
				echo,
				id,
				tag,
				runs,
			},
			Message::GetObject {
				kind,
				id,
				tag,
				runs,
				..
			} => Message::GetObject {
				echo,
				kind,
				id,
				tag,
				runs,
			},
			Message::Part {
				tag,
				check,
				length,
				index,
				bytes,
				..
			} => Message::Part {
				echo,
				tag,
				check,
				length,
				index,
				bytes,
			},
			Message::Have { ids, .. } => Message::Have { echo, ids },
			Message::GetState {
				block,
				piece,
				tag,
				runs,
				..
			} => Message::GetState {
				echo,
				block,
				piece,
				tag,
				runs,
			},
			Message::GetLeaves { id, .. } => Message::GetLeaves { echo, id },
			Message::Leaves { id, leaves, .. } => Message::Leaves { echo, id, leaves },
			Message::Session {
				id,
				seq,
				hash,
				length,
				..
			} => Message::Session {
				echo,
				id,
				seq,
				hash,
				length,
			},
			Message::SessionState { id, seq, .. } => Message::SessionState { echo, id, seq },
			Message::GetAnnounce { id, .. } => Message::GetAnnounce { echo, id },
			Message::Announce {
				id, hash, length, ..
			} => Message::Announce {
				echo,
				id,
				hash,
				length,
			},
			Message::Offer { to, id, length, .. } => Message::Offer {
				echo,
				to,
				id,
				length,
			},
			Message::Notice { id, what, .. } => Message::Notice { echo, id, what },
			Message::Step {
				circuit,
				kind,
				count,
				bytes,
				..
			} => Message::Step {
				echo,
				circuit,
				kind,
				count,
				bytes,
			},
			Message::Carry {
				circuit,
				kind,
				count,
				hash,
				length,
				..
			} => Message::Carry {
				echo,
				circuit,
				kind,
				count,
				hash,
				length,
			},
		}
	}

	/// A message of the kind that `event` was, for one that the log has
	/// no bytes of: none if it was not a message.
	fn made(&self, event: &Event, echo: Cookie, cookie: Cookie) -> Option<Message> {
		let id = self.id;
		Some(match event.kind.as_str() {
			"HELLO" => Message::Hello { id, cookie },
			"HELLO_ACK" => Message::HelloAck { id, echo, cookie },
			"GET_PEERS" => Message::GetPeers { id, echo, cookie },
			"PEERS" => {
				// As many addresses as make it the length it was.
				let count = (event.len.saturating_sub(23) / ADDR_LEN).min(MAX_PEERS);
				let from = message::encode_addr(&event.from);
				let peer = |n: usize| stand_in(&[&from[..], &n.to_be_bytes()].concat());
				Message::Peers {
					echo,
					peers: (0..count).map(peer).collect(),
				}
			}
			"PING" => Message::Ping { cookie, echo },
			"PONG" => Message::Pong { echo, cookie },
			_ => return None,
		})
	}

	/// The datagram to send for `event`, with `echo` for the echo of the
	/// message, if it is one that has an echo, and `cookie` for its
	/// cookie.
	fn datagram(&self, event: &Event, echo: Cookie, cookie: Cookie) -> Vec<u8> {
		match &event.data {
			Some(data) => match Message::decode(data) {
				Ok(logged) => self.adapted(logged, echo, cookie).encode(),
				// What was not a message is sent as it was.
				Err(_) => data.clone(),
			},
			None => match self.made(event, echo, cookie) {
				Some(message) => message.encode(),
				None => vec![0; event.len],
			},
		}
	}
}

/// What a socket has had from the node.
#[derive(Clone, Debug, Default, PartialEq)]
struct Heard {
	/// The last cookie that the node gave the socket.
	echo: Cookie,
	/// For each of the kinds of `ANSWERED`, how many requests the node
	/// answered, and how long the answers took in all.
	answered: [u64; ANSWERED.len()],
	waited: [Duration; ANSWERED.len()],
}

impl Heard {
	/// Takes note of the datagram `bytes` that the node sent and that
	/// came at `at`, which is how long it was since the tool began: of
	/// the cookie it gives, if it is a message that gives one, and of
	/// how long it took, if it is the answer to a request.
	fn hear(&mut self, bytes: &[u8], at: Duration) {
		let Ok(message) = Message::decode(bytes) else {
			return;
		};
		if let Some(cookie) = cookie_of(&message) {
			self.echo = cookie;
		}
		// The node sends the cookies of the tool back in what it sends
		// of its own accord too: only a message of the kind that the
		// request is answered with is the answer to it.
		if let Some((known, sent)) = echo_of(&message).as_ref().and_then(mark_of)
			&& ANSWERED[known].1 == message.name()
		{
			self.answered[known] += 1;
			self.waited[known] += at.saturating_sub(sent);
		}
	}

	/// Adds what `other` has had to this.
	fn add(&mut self, other: &Heard) {
		for known in 0..ANSWERED.len() {
			self.answered[known] += other.answered[known];
			self.waited[known] += other.waited[known];
		}
	}
}

/// Where the echo and the cookie of the message are in the message as
/// it is sent, for one that has them.
fn places(message: &Message) -> (Option<usize>, Option<usize>) {
	match message {
		Message::Hello { .. } => (None, Some(38)),
		Message::HelloAck { .. } | Message::GetPeers { .. } => (Some(38), Some(54)),
		Message::Peers { .. } => (Some(6), None),
		Message::Ping { .. } => (Some(22), Some(6)),
		Message::Pong { .. } => (Some(6), Some(22)),
		// A message of the chain begins with its echo, and gives no
		// cookie.
		Message::Tip { .. }
		| Message::GetHeaders { .. }
		| Message::Headers { .. }
		| Message::GetParts { .. }
		| Message::GetObject { .. }
		| Message::GetState { .. }
		| Message::Part { .. }
		| Message::Have { .. }
		| Message::GetLeaves { .. }
		| Message::Leaves { .. }
		| Message::Session { .. }
		| Message::SessionState { .. }
		| Message::GetAnnounce { .. }
		| Message::Announce { .. }
		| Message::Offer { .. }
		| Message::Notice { .. }
		| Message::Step { .. }
		| Message::Carry { .. } => (Some(6), None),
	}
}

/// A request of the log made ready to send: all of the datagram that is
/// the same each time it is sent, and where what is not goes in it.
#[derive(Clone, Debug, PartialEq)]
struct Ready {
	/// Which of the kinds of the log it is.
	kind: usize,
	bytes: Vec<u8>,
	echo_at: Option<usize>,
	cookie_at: Option<usize>,
}

impl Ready {
	/// The request `event`, which is of the kind numbered `kind`, as
	/// `sender` sends it.
	fn new(event: &Event, kind: usize, sender: &Sender) -> Ready {
		// The cookie says what kind of message it is for. When it is
		// sent is put in each time.
		let cookie = marked(&event.kind, Duration::ZERO);
		let bytes = sender.datagram(event, [0; 16], cookie);
		let (echo_at, cookie_at) = match Message::decode(&bytes) {
			Ok(message) => places(&message),
			Err(_) => (None, None),
		};
		Ready {
			kind,
			bytes,
			echo_at,
			cookie_at,
		}
	}

	/// Puts in the datagram what is not the same each time: `echo`, the
	/// last cookie that the node gave the socket, and `at`, how long it
	/// is since the tool began, which the cookie of the message is made
	/// of.
	fn stamp(&mut self, echo: &Cookie, at: Duration) {
		if let Some(place) = self.echo_at {
			self.bytes[place..place + 16].copy_from_slice(echo);
		}
		if let Some(place) = self.cookie_at {
			let nanos = (at.as_nanos() as u64).to_be_bytes();
			self.bytes[place..place + 8].copy_from_slice(&nanos);
		}
	}
}

/// The last cookie that the node gave a socket: the thread that listens
/// on the socket keeps it, and the thread that sends from the socket
/// takes it when it has changed, which it seldom has.
#[derive(Default)]
struct Echo {
	cookie: Mutex<Cookie>,
	/// How many times the cookie has changed.
	changes: AtomicU64,
}

impl Echo {
	/// Keeps `cookie`, if it is not the one that is kept already.
	fn keep(&self, cookie: Cookie) {
		let mut kept = self.cookie.lock().unwrap_or_else(PoisonError::into_inner);
		if *kept != cookie {
			*kept = cookie;
			self.changes.fetch_add(1, Ordering::Release);
		}
	}

	/// The cookie that is kept.
	fn cookie(&self) -> Cookie {
		*self.cookie.lock().unwrap_or_else(PoisonError::into_inner)
	}
}

/// A socket, what it is to the node, and the last cookie that the node
/// gave it.
struct Connection {
	socket: Arc<UdpSocket>,
	sender: Sender,
	echo: Arc<Echo>,
}

impl Connection {
	/// A socket to send to `target` from, which has yet to send.
	fn open(target: &SocketAddr, options: &Options) -> Result<Connection, String> {
		let any: IpAddr = match target {
			SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
			SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
		};
		let socket = UdpSocket::bind(SocketAddr::new(any, 0))
			.map_err(|err| format!("cannot open a socket: {}", err))?;
		let random = |err| format!("cannot get random bytes: {}", err);
		Ok(Connection {
			socket: Arc::new(socket),
			sender: Sender {
				id: random::bytes().map_err(random)?,
				keep_ids: options.keep_ids,
				keep_peers: options.keep_peers,
			},
			echo: Arc::new(Echo::default()),
		})
	}

	/// Says HELLO to the node at `target` and waits a while for it to
	/// answer, so that the socket has a cookie of the node's before the
	/// first request is sent. Whether the node answered is returned.
	fn greet(&mut self, target: &SocketAddr) -> Result<bool, String> {
		let failed = |err| format!("cannot use a socket: {}", err);
		// It is not one of the requests of the log, and how long the
		// answer takes is not kept.
		let hello = Message::Hello {
			id: self.sender.id,
			cookie: marked("", Duration::ZERO),
		};
		self.socket
			.send_to(&hello.encode(), target)
			.map_err(|err| format!("cannot send to {}: {}", target, err))?;
		self.socket
			.set_read_timeout(Some(GREETING_WAIT))
			.map_err(failed)?;
		let mut datagram = [0u8; 2048];
		let answered = match self.socket.recv_from(&mut datagram) {
			Ok((len, from)) if message::canonical(from) == message::canonical(*target) => {
				let mut heard = Heard::default();
				heard.hear(&datagram[..len], Duration::ZERO);
				self.echo.keep(heard.echo);
				true
			}
			_ => false,
		};
		self.socket.set_read_timeout(Some(QUIET)).map_err(failed)?;
		Ok(answered)
	}

	/// Starts the thread that takes what the node at `target` sends to
	/// the socket, as it comes, so that when it came is known. `began`
	/// is when the tool began. The thread goes on until `done` is set
	/// and the socket has been quiet for a while, and then gives what
	/// it has had.
	fn listen(
		&self,
		target: SocketAddr,
		began: Instant,
		done: Arc<AtomicBool>,
	) -> JoinHandle<Heard> {
		let socket = Arc::clone(&self.socket);
		let echo = Arc::clone(&self.echo);
		let target = message::canonical(target);
		thread::spawn(move || {
			let mut heard = Heard {
				echo: echo.cookie(),
				..Heard::default()
			};
			let mut datagram = [0u8; 2048];
			loop {
				match socket.recv_from(&mut datagram) {
					Ok((len, from)) if message::canonical(from) == target => {
						let at = began.elapsed();
						let before = heard.echo;
						heard.hear(&datagram[..len], at);
						if heard.echo != before {
							echo.keep(heard.echo);
						}
					}
					// From another, or of a datagram that found nobody
					// to take it: there may be more to take.
					Ok(_) => {}
					Err(err) if err.kind() == ErrorKind::ConnectionReset => {}
					// Nothing came for a while.
					Err(err)
						if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
					{
						if done.load(Ordering::Relaxed) {
							return heard;
						}
					}
					Err(_) => return heard,
				}
			}
		})
	}

	/// Sends each of `ready` to `target`, one after another without
	/// waiting, and all of them `passes` times over. `began` is when
	/// the tool began. How many were sent, by the number of the kind,
	/// of which there are `kinds`, is returned, and how many could not
	/// be sent.
	fn send(
		&self,
		ready: &mut [Ready],
		kinds: usize,
		passes: u64,
		target: SocketAddr,
		began: Instant,
	) -> (Vec<u64>, u64) {
		let (mut sent, mut failed) = (vec![0; kinds], 0);
		// The cookie of the node's is taken again only when the thread
		// that listens has a new one, which is not often.
		let mut changes = self.echo.changes.load(Ordering::Acquire);
		let mut echo = self.echo.cookie();
		for _ in 0..passes {
			for ready in ready.iter_mut() {
				let now = self.echo.changes.load(Ordering::Acquire);
				if now != changes {
					changes = now;
					echo = self.echo.cookie();
				}
				ready.stamp(&echo, began.elapsed());
				match self.socket.send_to(&ready.bytes, target) {
					Ok(_) => sent[ready.kind] += 1,
					Err(_) => failed += 1,
				}
			}
		}
		(sent, failed)
	}
}

/// What was done in all the passes over the log.
#[derive(Debug, Default, PartialEq)]
struct Tally {
	/// How many datagrams were sent, by the kind of message.
	sent: BTreeMap<String, u64>,
	/// How many could not be sent.
	failed: u64,
	/// What the node sent back, to all the sockets.
	heard: Heard,
}

/// How long each of `answered` answers took, in microseconds, where
/// they took `waited` in all: `-` where there were none.
fn average(waited: Duration, answered: u64) -> String {
	match answered {
		0 => String::from("-"),
		_ => display::commas((waited.as_micros() / answered as u128) as u64),
	}
}

/// What is told when all is sent, which took `elapsed`.
fn summary(tally: &Tally, elapsed: Duration, connections: usize) -> String {
	let sent: u64 = tally.sent.values().sum();
	let seconds = elapsed.as_secs_f64();
	let rate = match seconds > 0.0 {
		true => (sent as f64 / seconds).round() as u64,
		false => 0,
	};
	let mut s = format!(
		"Sent {} requests in {:.3} sec ({} /sec) from {} sockets\n",
		display::commas(sent),
		seconds,
		display::commas(rate),
		display::commas(connections as u64),
	);
	let row = |kind: &str, sent: &str, answered: &str, latency: &str| {
		format!(
			"  {:<10} {:>12} {:>12} {:>15}\n",
			kind, sent, answered, latency
		)
	};
	s.push_str(&row("Request", "Sent", "Answered", "AvgLatency(us)"));
	for (kind, count) in &tally.sent {
		let known = ANSWERED.iter().position(|(request, _)| request == kind);
		// Where it is not known which answer is to which request, or
		// there was no answer, there is no time to tell of.
		let (answered, latency) = match known {
			None => (String::from("-"), String::from("-")),
			Some(known) => {
				let answered = tally.heard.answered[known];
				let latency = average(tally.heard.waited[known], answered);
				(display::commas(answered), latency)
			}
		};
		s.push_str(&row(kind, &display::commas(*count), &answered, &latency));
	}
	// And all of them together: the time is that of all the answers
	// that it is known for.
	let answered: u64 = tally.heard.answered.iter().sum();
	let waited: Duration = tally.heard.waited.iter().sum();
	s.push_str(&row(
		"Total",
		&display::commas(sent),
		&display::commas(answered),
		&average(waited, answered),
	));
	if tally.failed > 0 {
		let failed = display::commas(tally.failed);
		s.push_str(&format!("Could not be sent: {}\n", failed));
	}
	s
}

/// Does what `options` ask for, and tells of it on `out`.
fn run(options: &Options, out: &mut impl Write) -> Result<(), String> {
	let log = options.log.display();
	let text = std::fs::read_to_string(&options.log)
		.map_err(|err| format!("cannot read {}: {}", log, err))?;
	let (events, other) = events(&text);
	if events.is_empty() {
		return Err(format!("{} has no requests", log));
	}
	let target = options.target;
	let _ = writeln!(
		out,
		"{} requests in {} ({} other lines)",
		display::commas(events.len() as u64),
		log,
		display::commas(other as u64)
	);
	let mut connections = Vec::new();
	let mut answered = 0;
	for _ in 0..options.connections {
		let mut connection = Connection::open(&target, options)?;
		answered += connection.greet(&target)? as usize;
		connections.push(connection);
	}
	if answered < options.connections {
		let _ = writeln!(
			out,
			"{} did not answer {} of {} sockets: what they send it will not take as proven",
			target,
			options.connections - answered,
			options.connections
		);
	}
	// All that can be done once to a request is done before any is
	// sent: the datagram is made, but for what changes each time it is
	// sent. The requests are dealt out to the sockets in turn.
	let kinds: Vec<&str> = events
		.iter()
		.map(|event| event.kind.as_str())
		.collect::<BTreeSet<&str>>()
		.into_iter()
		.collect();
	let mut ready: Vec<Vec<Ready>> = vec![Vec::new(); options.connections];
	for (n, event) in events.iter().enumerate() {
		let to = n % options.connections;
		let kind = kinds.binary_search(&event.kind.as_str()).unwrap_or(0);
		ready[to].push(Ready::new(event, kind, &connections[to].sender));
	}
	// What the node sends back is taken as it comes, by a thread to a
	// socket, so that how long each answer took is known.
	let began = Instant::now();
	let done = Arc::new(AtomicBool::new(false));
	let listeners: Vec<JoinHandle<Heard>> = connections
		.iter()
		.map(|connection| connection.listen(target, began, Arc::clone(&done)))
		.collect();
	// And each socket sends from a thread of its own, all of which
	// begin together.
	let begin = Barrier::new(options.connections + 1);
	let (sent, elapsed) = thread::scope(|scope| {
		let senders: Vec<_> = connections
			.iter()
			.zip(ready.iter_mut())
			.map(|(connection, ready)| {
				let (begin, kinds, passes) = (&begin, kinds.len(), options.passes);
				scope.spawn(move || {
					begin.wait();
					connection.send(ready, kinds, passes, target, began)
				})
			})
			.collect();
		begin.wait();
		let started = Instant::now();
		let sent: Vec<_> = senders.into_iter().map(|sender| sender.join()).collect();
		(sent, started.elapsed())
	});
	let mut tally = Tally::default();
	for (sent, failed) in sent.into_iter().flatten() {
		tally.failed += failed;
		for (kind, count) in kinds.iter().zip(sent) {
			if count > 0 {
				*tally.sent.entry(String::from(*kind)).or_default() += count;
			}
		}
	}
	// The answers to the last of the requests are waited for: until
	// the sockets have been quiet for a while.
	done.store(true, Ordering::Relaxed);
	for listener in listeners {
		if let Ok(heard) = listener.join() {
			tally.heard.add(&heard);
		}
	}
	let told = summary(&tally, elapsed, options.connections);
	let _ = write!(out, "{}", told);
	Ok(())
}

fn main() -> ExitCode {
	let options = match Options::parse(std::env::args().skip(1)) {
		Ok(options) => options,
		Err(NoOptions::Help) => {
			print!("{}", USAGE);
			return ExitCode::SUCCESS;
		}
		Err(NoOptions::Wrong(why)) => {
			eprintln!("tabreplay: {}", why);
			eprintln!("Try 'tabreplay --help' for more information.");
			return ExitCode::from(2);
		}
	};
	match run(&options, &mut std::io::stdout()) {
		Ok(()) => ExitCode::SUCCESS,
		Err(why) => {
			eprintln!("tabreplay: {}", why);
			ExitCode::FAILURE
		}
	}
}

#[cfg(test)]
mod test {
	use super::*;
	use tabminer::time::Moment;

	fn options(args: &[&str]) -> Result<Options, NoOptions> {
		Options::parse(args.iter().map(|arg| String::from(*arg)))
	}

	fn wrong(args: &[&str]) -> String {
		match options(args) {
			Err(NoOptions::Wrong(why)) => why,
			other => panic!("{:?}", other),
		}
	}

	fn sender() -> Sender {
		Sender {
			id: [1; 32],
			keep_ids: false,
			keep_peers: false,
		}
	}

	fn logged(kind: &str, len: usize, data: Option<Vec<u8>>) -> Event {
		Event {
			from: "10.0.0.7:3737".parse().unwrap(),
			kind: String::from(kind),
			len,
			data,
		}
	}

	#[test]
	fn replay_options() {
		let o = options(&["request.log", "127.0.0.1:3737"]).unwrap();
		assert_eq!(o.log, PathBuf::from("request.log"));
		assert_eq!(o.target, "127.0.0.1:3737".parse().unwrap());
		assert_eq!(o.connections, 2);
		assert!(o.passes == 1 && !o.keep_ids && !o.keep_peers);

		let o = options(&[
			"a.log",
			"--loop",
			"3",
			"--connections",
			"7",
			"[::1]:9",
			"--keep-ids",
			"--keep-peers",
		])
		.unwrap();
		assert_eq!(o.log, PathBuf::from("a.log"));
		assert_eq!(o.target, "[::1]:9".parse().unwrap());
		assert_eq!(o.connections, 7);
		assert!(o.passes == 3 && o.keep_ids && o.keep_peers);

		assert_eq!(options(&["--help"]), Err(NoOptions::Help));
		assert_eq!(options(&["a", "-h", "--bogus"]), Err(NoOptions::Help));
	}

	#[test]
	fn replay_options_wrong() {
		let places = "a request log and the address of a node are needed";
		assert_eq!(wrong(&[]), places);
		assert_eq!(wrong(&["a.log"]), places);
		assert_eq!(wrong(&["a.log", "1.2.3.4:5", "more"]), places);
		assert_eq!(wrong(&["a.log", "nowhere"]), "invalid address 'nowhere'");
		assert_eq!(wrong(&["--bogus"]), "unknown argument '--bogus'");
		assert_eq!(wrong(&["--speed", "2"]), "unknown argument '--speed'");
		assert_eq!(wrong(&["--connections"]), "--connections needs a value");
		assert_eq!(wrong(&["--loop"]), "--loop needs a value");
		for passes in ["0", "-1", "ever", "1.5"] {
			let why = format!("invalid value '{}' for --loop", passes);
			assert_eq!(wrong(&["--loop", passes]), why);
		}
		for connections in ["0", "-1", "many", "1.5"] {
			let why = format!("invalid value '{}' for --connections", connections);
			assert_eq!(wrong(&["--connections", connections]), why);
		}
	}

	#[test]
	fn replay_stamp() {
		assert_eq!(stamp("[1970-01-01 00:00:00:000] x"), Some((0, "x")));
		assert_eq!(
			stamp("[1970-01-02 01:01:01:001] a b"),
			Some((86_400_000 + 3_661_001, "a b"))
		);
		// What the logger writes for a time is read as that time.
		for millis in [
			0,
			951_782_400_000,
			951_868_799_999,
			1_709_164_800_123,
			1_709_251_199_999,
			1_796_327_371_471,
			4_102_444_800_000,
			13_569_465_600_000,
		] {
			let line = format!("{} rest of it", Moment::of(millis).header());
			assert_eq!(stamp(&line), Some((millis, "rest of it")), "{}", line);
		}
		for line in [
			"",
			"no time",
			"[2026-10-17 19:49:31:471]",
			"2026-10-17 19:49:31:471] x",
			"[2026-10-17T19:49:31:471] x",
			"[2026-10-17 19:49:31] x",
			"[2026-10 19:49:31:471] x",
			"[2026-13-17 19:49:31:471] x",
			"[2026-10-00 19:49:31:471] x",
			"[1969-10-17 19:49:31:471] x",
			"[2026-1x-17 19:49:31:471] x",
		] {
			assert_eq!(stamp(line), None, "{}", line);
		}
	}

	#[test]
	fn replay_unhex() {
		assert_eq!(unhex(""), Some(vec![]));
		assert_eq!(unhex("000fA5ff"), Some(vec![0x00, 0x0f, 0xa5, 0xff]));
		assert_eq!(unhex("abc"), None);
		assert_eq!(unhex("zz"), None);
		assert_eq!(unhex("éé"), None);
		let bytes: Vec<u8> = (0..=255).collect();
		assert_eq!(unhex(&display::hex(&bytes)), Some(bytes));
	}

	#[test]
	fn replay_event() {
		let line = "[2026-10-17 19:49:31:471] 10.0.0.7:3737 HELLO 70 -> HELLO_ACK 70 12us thread=0";
		assert_eq!(event(line), Some(logged("HELLO", 70, None)));
		let line = "[2026-10-17 19:49:31:471] 10.0.0.7:3737 invalid(too short) 5 -> none 1us \
		            thread=3 data=68656c6c6f";
		assert_eq!(
			event(line),
			Some(logged("invalid", 5, Some(b"hello".to_vec())))
		);
		let line = "[2026-10-17 19:49:31:471] [::1]:9 PEERS 1,175 -> HELLO x3 210 31us thread=0 \
		            peer=seen data=";
		let found = event(line).unwrap();
		assert_eq!(found.from, "[::1]:9".parse().unwrap());
		assert_eq!((found.kind.as_str(), found.len), ("PEERS", 1175));
		assert_eq!(found.data, Some(vec![]));

		// Lines that tell of no request, or cannot be made out.
		for line in [
			"[2026-10-17 19:49:31:471] 3 requests not logged",
			"10.0.0.7:3737 HELLO 70 -> none 1us thread=0",
			"[2026-10-17 19:49:31:471] nowhere HELLO 70 -> none 1us thread=0",
			"[2026-10-17 19:49:31:471] 10.0.0.7:3737 HELLO many -> none 1us thread=0",
			"[2026-10-17 19:49:31:471] 10.0.0.7:3737 -> none 1us thread=0",
			"[2026-10-17 19:49:31:471] 10.0.0.7:3737 HELLO 70 -> none 1us thread=0 data=xyz",
			// Something that the node fetched, which came whole of
			// parts that the log has no line for: no datagram to send.
			"[2026-10-17 19:49:31:471] 10.0.0.7:3737 BLOCK 437,492 (366 parts) -> none 41us thread=2",
		] {
			assert_eq!(event(line), None, "{}", line);
		}

		let text = format!("{}\n\n[2026-10-17 19:49:31:471] other\n{}\n", line, line);
		let (found, other) = events(&text);
		assert_eq!((found.len(), other), (2, 1));
		assert_eq!(events(""), (vec![], 0));
	}

	#[test]
	fn replay_stand_in() {
		let a = stand_in(b"a");
		assert_eq!(a, stand_in(b"a"));
		assert_ne!(a, stand_in(b"b"));
		assert!(a.ip().is_loopback());
		assert!(a.port() >= 1024);
	}

	#[test]
	fn replay_marked() {
		// A cookie of the tool's says what kind of message it was made
		// for, if that is a kind that is answered, and when.
		let at = Duration::from_nanos(123_456_789_012);
		for (known, (request, _)) in ANSWERED.iter().enumerate() {
			assert_eq!(mark_of(&marked(request, at)), Some((known, at)));
		}
		assert_eq!(
			mark_of(&marked("HELLO", Duration::ZERO)),
			Some((0, Duration::ZERO))
		);
		assert_ne!(marked("HELLO", at), marked("PING", at));
		assert_ne!(marked("HELLO", at), marked("HELLO", Duration::ZERO));
		for kind in ["PEERS", "PONG", "invalid", ""] {
			assert_eq!(mark_of(&marked(kind, at)), None, "{}", kind);
		}
		// Other cookies are not taken for the tool's.
		assert_eq!(mark_of(&[0; 16]), None);
		assert_eq!(mark_of(&[b't'; 16]), None);
		let mut other = marked("HELLO", at);
		other[15] ^= 1;
		assert_eq!(mark_of(&other), None);
	}

	#[test]
	fn replay_made() {
		// With no bytes in the log, a message of the kind is made up.
		let s = sender();
		let (id, cookie, echo) = (s.id, [2; 16], [3; 16]);
		let made = |kind: &str, len: usize| {
			let datagram = s.datagram(&logged(kind, len, None), echo, cookie);
			Message::decode(&datagram).unwrap()
		};
		assert_eq!(made("HELLO", 70), Message::Hello { id, cookie });
		assert_eq!(
			made("HELLO_ACK", 70),
			Message::HelloAck { id, echo, cookie }
		);
		assert_eq!(
			made("GET_PEERS", 70),
			Message::GetPeers { id, echo, cookie }
		);
		assert_eq!(made("PING", 38), Message::Ping { cookie, echo });
		assert_eq!(made("PONG", 38), Message::Pong { echo, cookie });
		// PEERS has as many addresses as make it the length it was.
		for (len, count) in [(23, 0), (0, 0), (41, 1), (77, 3), (1175, 64), (9999, 64)] {
			let Message::Peers { echo: sent, peers } = made("PEERS", len) else {
				panic!("not PEERS");
			};
			assert_eq!(sent, echo);
			assert_eq!(peers.len(), count, "{}", len);
			assert!(peers.iter().all(|peer| peer.ip().is_loopback()));
			if count == 3 {
				let datagram = s.datagram(&logged("PEERS", len, None), echo, cookie);
				assert_eq!(datagram.len(), len);
				assert_ne!(peers[0], peers[1]);
			}
		}
		// What was not a message is that many bytes that are not one.
		for kind in ["invalid", "SOMETHING_NEW"] {
			let datagram = s.datagram(&logged(kind, 9, None), echo, cookie);
			assert_eq!(datagram, vec![0; 9]);
			assert!(Message::decode(&datagram).is_err());
		}
	}

	#[test]
	fn replay_adapted() {
		// With the bytes in the log, the message is as it was but for
		// the echo, which is the cookie that the node gave the socket,
		// the cookie, which is the tool's, the id, and the addresses of
		// PEERS.
		let mut s = sender();
		let (echo, cookie) = ([3; 16], [2; 16]);
		let (id, was, old) = ([7; 32], [8; 16], [9; 16]);
		let real: SocketAddr = "8.8.8.8:53".parse().unwrap();
		let sent = |s: &Sender, message: &Message| {
			let event = logged(message.name(), 0, Some(message.encode()));
			Message::decode(&s.datagram(&event, echo, cookie)).unwrap()
		};
		let hello = Message::Hello { id, cookie: was };
		let ack = Message::HelloAck {
			id,
			echo: old,
			cookie: was,
		};
		let get = Message::GetPeers {
			id,
			echo: old,
			cookie: was,
		};
		let ping = Message::Ping {
			cookie: was,
			echo: old,
		};
		let pong = Message::Pong {
			echo: old,
			cookie: was,
		};
		let peers = Message::Peers {
			echo: old,
			peers: vec![real, real, "[2001:db8::1]:1".parse().unwrap()],
		};

		let own = s.id;
		assert_eq!(sent(&s, &hello), Message::Hello { id: own, cookie });
		assert_eq!(
			sent(&s, &ack),
			Message::HelloAck {
				id: own,
				echo,
				cookie
			}
		);
		assert_eq!(
			sent(&s, &get),
			Message::GetPeers {
				id: own,
				echo,
				cookie
			}
		);
		assert_eq!(sent(&s, &ping), Message::Ping { cookie, echo });
		assert_eq!(sent(&s, &pong), Message::Pong { echo, cookie });
		let Message::Peers {
			echo: sent_echo,
			peers: stood,
		} = sent(&s, &peers)
		else {
			panic!("not PEERS");
		};
		assert_eq!(sent_echo, echo);
		assert_eq!(stood.len(), 3);
		assert!(stood.iter().all(|peer| peer.ip().is_loopback()));
		assert_eq!(stood[0], stood[1]);
		assert_ne!(stood[0], stood[2]);

		// The ids and the addresses of the log are sent where they are
		// asked for. The echo and the cookie are still the socket's.
		s.keep_ids = true;
		s.keep_peers = true;
		assert_eq!(sent(&s, &hello), Message::Hello { id, cookie });
		assert_eq!(sent(&s, &ack), Message::HelloAck { id, echo, cookie });
		assert_eq!(sent(&s, &get), Message::GetPeers { id, echo, cookie });
		let Message::Peers { peers: told, .. } = &peers else {
			panic!("not PEERS");
		};
		let kept = Message::Peers {
			echo,
			peers: told.clone(),
		};
		assert_eq!(sent(&s, &peers), kept);

		// What was not a message is sent as it was.
		let junk = logged("invalid", 5, Some(b"hello".to_vec()));
		assert_eq!(s.datagram(&junk, echo, cookie), b"hello");
	}

	#[test]
	fn replay_ready() {
		// Where the echo and the cookie go is where the message has
		// them when it is sent.
		let (id, echo, cookie) = ([1; 32], [0xee; 16], [0xcc; 16]);
		let messages = [
			Message::Hello { id, cookie },
			Message::HelloAck { id, echo, cookie },
			Message::GetPeers { id, echo, cookie },
			Message::Ping { cookie, echo },
			Message::Pong { echo, cookie },
		];
		for message in &messages {
			let bytes = message.encode();
			let (echo_at, cookie_at) = places(message);
			let at = cookie_at.unwrap();
			assert_eq!(bytes[at..at + 16], cookie, "{}", message.name());
			match echo_at {
				Some(at) => assert_eq!(bytes[at..at + 16], echo, "{}", message.name()),
				None => assert_eq!(message.name(), "HELLO"),
			}
		}
		let peers = Message::Peers {
			echo,
			peers: vec![],
		};
		assert_eq!(places(&peers), (Some(6), None));
		assert_eq!(peers.encode()[6..22], echo);

		// A request made ready is sent with the echo and the time that
		// it is given each time, and is otherwise the same.
		let s = sender();
		let at = Duration::from_micros(1234);
		let mut ping = Ready::new(&logged("PING", 38, None), 3, &s);
		assert_eq!(ping.kind, 3);
		ping.stamp(&echo, at);
		let Ok(Message::Ping { cookie, echo: sent }) = Message::decode(&ping.bytes) else {
			panic!("not PING");
		};
		assert_eq!(sent, echo);
		assert_eq!(mark_of(&cookie), Some((2, at)));
		ping.stamp(&[7; 16], Duration::from_secs(9));
		let Ok(Message::Ping { cookie, echo: sent }) = Message::decode(&ping.bytes) else {
			panic!("not PING");
		};
		assert_eq!(sent, [7; 16]);
		assert_eq!(mark_of(&cookie), Some((2, Duration::from_secs(9))));

		let mut hello = Ready::new(&logged("HELLO", 70, None), 0, &s);
		hello.stamp(&echo, at);
		let Ok(Message::Hello { id, cookie }) = Message::decode(&hello.bytes) else {
			panic!("not HELLO");
		};
		assert_eq!(id, s.id);
		assert_eq!(mark_of(&cookie), Some((0, at)));

		// PEERS has an echo, and no cookie.
		let mut peers = Ready::new(&logged("PEERS", 59, None), 0, &s);
		peers.stamp(&echo, at);
		let Ok(Message::Peers { echo: sent, peers }) = Message::decode(&peers.bytes) else {
			panic!("not PEERS");
		};
		assert_eq!((sent, peers.len()), (echo, 2));

		// What has no echo and no cookie is sent as it is.
		for event in [
			logged("invalid", 9, None),
			logged("invalid", 5, Some(b"hello".to_vec())),
		] {
			let mut ready = Ready::new(&event, 0, &s);
			let before = ready.clone();
			ready.stamp(&echo, at);
			assert_eq!(ready, before);
			assert_eq!(ready.bytes, s.datagram(&event, [0; 16], [0; 16]));
		}
	}

	#[test]
	fn replay_echo() {
		let echo = Echo::default();
		let changes = || echo.changes.load(Ordering::Relaxed);
		assert_eq!((echo.cookie(), changes()), ([0; 16], 0));
		echo.keep([0; 16]);
		assert_eq!(changes(), 0);
		echo.keep([5; 16]);
		echo.keep([5; 16]);
		assert_eq!((echo.cookie(), changes()), ([5; 16], 1));
		echo.keep([6; 16]);
		assert_eq!((echo.cookie(), changes()), ([6; 16], 2));
	}

	#[test]
	fn replay_heard() {
		// The last cookie that the node gave is kept.
		let mut heard = Heard::default();
		let at = Duration::from_millis(5);
		heard.hear(b"junk", at);
		let peers = Message::Peers {
			echo: [0; 16],
			peers: vec![],
		};
		heard.hear(&peers.encode(), at);
		assert_eq!(heard.echo, [0; 16]);
		let cookie = |n: u8| [n; 16];
		let messages = [
			Message::Hello {
				id: [0; 32],
				cookie: cookie(10),
			},
			Message::HelloAck {
				id: [0; 32],
				echo: [0; 16],
				cookie: cookie(11),
			},
			Message::GetPeers {
				id: [0; 32],
				echo: [0; 16],
				cookie: cookie(12),
			},
			Message::Ping {
				cookie: cookie(13),
				echo: [0; 16],
			},
			Message::Pong {
				echo: [0; 16],
				cookie: cookie(14),
			},
		];
		for (n, message) in messages.iter().enumerate() {
			heard.hear(&message.encode(), at);
			assert_eq!(heard.echo, cookie(10 + n as u8));
		}
		// None of them was the answer to a request of the tool's.
		assert_eq!(heard.answered, [0; 4]);
		assert_eq!(heard.waited, [Duration::ZERO; 4]);
	}

	#[test]
	fn replay_latency() {
		// An answer that echoes a cookie of the tool's took as long as
		// it is since the cookie was made.
		let ms = Duration::from_millis;
		let mut heard = Heard::default();
		let (id, cookie) = ([0; 32], [1; 16]);
		let ack = |echo| Message::HelloAck { id, echo, cookie }.encode();
		let get = |echo| Message::GetPeers { id, echo, cookie }.encode();
		let pong = |echo| Message::Pong { echo, cookie }.encode();
		let ping = |echo| Message::Ping { cookie, echo }.encode();
		let peers = |echo| {
			let peers = vec![];
			Message::Peers { echo, peers }.encode()
		};
		heard.hear(&ack(marked("HELLO", ms(10))), ms(12));
		heard.hear(&ack(marked("HELLO", ms(20))), ms(26));
		heard.hear(&get(marked("HELLO_ACK", ms(30))), ms(31));
		heard.hear(&pong(marked("PING", ms(40))), ms(47));
		heard.hear(&peers(marked("GET_PEERS", ms(50))), ms(53));
		assert_eq!(heard.answered, [2, 1, 1, 1]);
		assert_eq!(heard.waited, [ms(8), ms(1), ms(7), ms(3)]);

		// What the node sends of its own accord with a cookie of the
		// tool's is not the answer to the request the cookie was for:
		// a PING, which echoes the last cookie it was given, and a
		// GET_PEERS or a PONG with the cookie of a HELLO.
		heard.hear(&ping(marked("PING", ms(40))), ms(90));
		heard.hear(&ping(marked("HELLO", ms(40))), ms(90));
		heard.hear(&get(marked("HELLO", ms(40))), ms(90));
		heard.hear(&pong(marked("HELLO", ms(40))), ms(90));
		// And the PEERS that it sends in return for those it was sent,
		// which has the cookie of a HELLO_ACK or of a PONG.
		heard.hear(&peers(marked("HELLO_ACK", ms(40))), ms(90));
		heard.hear(&peers(marked("PING", ms(40))), ms(90));
		// Nor is an answer to what is not a request of the log.
		heard.hear(&ack(marked("", ms(40))), ms(90));
		heard.hear(&ack([5; 16]), ms(90));
		// An answer that seems to come before the request took no time.
		heard.hear(&pong(marked("PING", ms(100))), ms(90));
		assert_eq!(heard.answered, [2, 1, 2, 1]);
		assert_eq!(heard.waited, [ms(8), ms(1), ms(7), ms(3)]);

		let mut all = Heard::default();
		all.add(&heard);
		all.add(&heard);
		assert_eq!(all.answered, [4, 2, 4, 2]);
		assert_eq!(all.waited, [ms(16), ms(2), ms(14), ms(6)]);
	}

	#[test]
	fn replay_summary() {
		let mut tally = Tally::default();
		for (kind, count) in [("HELLO", 1500), ("PEERS", 20), ("PING", 7), ("invalid", 2)] {
			tally.sent.insert(String::from(kind), count);
		}
		tally.heard.answered = [1000, 0, 5, 0];
		tally.heard.waited[0] = Duration::from_micros(2_345_678);
		tally.heard.waited[2] = Duration::from_micros(500);
		assert_eq!(
			summary(&tally, Duration::from_millis(2500), 2),
			"Sent 1,529 requests in 2.500 sec (612 /sec) from 2 sockets\n\
			 \x20 Request            Sent     Answered  AvgLatency(us)\n\
			 \x20 HELLO             1,500        1,000           2,345\n\
			 \x20 PEERS                20            -               -\n\
			 \x20 PING                  7            5             100\n\
			 \x20 invalid               2            -               -\n\
			 \x20 Total             1,529        1,005           2,334\n"
		);
		tally.failed = 3;
		let told = summary(&tally, Duration::ZERO, 1);
		assert!(told.starts_with("Sent 1,529 requests in 0.000 sec (0 /sec) from 1 sockets\n"));
		assert!(told.ends_with("Could not be sent: 3\n"));
		// With no answers, there is no time to tell of.
		tally.heard = Heard::default();
		let told = summary(&tally, Duration::ZERO, 1);
		let total = "  Total             1,529            0               -\n";
		assert!(told.contains(total), "{}", told);
	}

	/// A scratch directory of the test `name`.
	fn fresh(name: &str) -> PathBuf {
		// With the number of this process, so that tests that are run
		// twice at the same time do not have each other's files.
		let name = format!("tabreplay-{}-{}", std::process::id(), name);
		let dir = std::env::temp_dir().join(name);
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		dir
	}

	#[test]
	fn replay_run() {
		// Something to be the node: it answers HELLO and PING as a node
		// does, with a cookie, and keeps what it is sent.
		let node = UdpSocket::bind("127.0.0.1:0").unwrap();
		node.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
		let target = node.local_addr().unwrap();
		let given: Cookie = [42; 16];
		let listener = thread::spawn(move || {
			let mut received = Vec::new();
			let mut datagram = [0u8; 2048];
			// One HELLO to greet, and the five requests of the log,
			// twice over.
			while received.len() < 11 {
				let (len, from) = node.recv_from(&mut datagram).unwrap();
				let bytes = datagram[..len].to_vec();
				if let Ok(Message::Hello { cookie, .. }) = Message::decode(&bytes) {
					let ack = Message::HelloAck {
						id: [5; 32],
						echo: cookie,
						cookie: given,
					};
					node.send_to(&ack.encode(), from).unwrap();
				}
				if let Ok(Message::Ping { cookie, .. }) = Message::decode(&bytes) {
					let pong = Message::Pong {
						echo: cookie,
						cookie: given,
					};
					node.send_to(&pong.encode(), from).unwrap();
				}
				received.push((from, bytes));
			}
			received
		});

		let dir = fresh("run");
		let log = dir.join("request.log");
		let ping = Message::Ping {
			cookie: [6; 16],
			echo: [7; 16],
		};
		let text = format!(
			"[2026-10-17 19:49:31:000] 10.0.0.7:3737 HELLO 70 -> HELLO_ACK 70 12us thread=0\n\
			 [2026-10-17 19:49:31:000] 2 requests not logged\n\
			 [2026-10-17 19:49:31:010] 10.0.0.7:3737 GET_PEERS 70 -> PEERS 23 9us thread=1 peer=new\n\
			 [2026-10-17 19:49:31:020] 10.0.0.7:3737 invalid(too short) 5 -> none 1us thread=0 \
			 data=68656c6c6f\n\
			 [2026-10-17 19:49:31:030] 10.0.0.7:3737 PING 38 -> PONG 38 4us thread=0 data={}\n\
			 [2026-10-17 19:49:31:040] 10.0.0.7:3737 PEERS 59 -> none 4us thread=0\n",
			display::hex(&ping.encode())
		);
		std::fs::write(&log, text).unwrap();

		let mut options = options(&[log.to_str().unwrap(), &target.to_string()]).unwrap();
		options.connections = 1;
		options.passes = 2;
		let mut out = Vec::new();
		run(&options, &mut out).unwrap();
		let out = String::from_utf8(out).unwrap();
		let received = listener.join().unwrap();

		// All from the one socket, and in the order of the log.
		assert!(received.iter().all(|(from, _)| *from == received[0].0));
		let message = |n: usize| Message::decode(&received[n].1).unwrap();
		let Message::Hello { id, .. } = message(0) else {
			panic!("not greeted");
		};
		// The cookie of each is one that the tool knows the time by,
		// where it is of a kind that is answered.
		let Message::Hello { id: again, cookie } = message(1) else {
			panic!("not HELLO");
		};
		assert_eq!(again, id);
		assert_eq!(mark_of(&cookie).unwrap().0, 0);
		// What needs an echo has the cookie that the node gave.
		let Message::GetPeers {
			id: again, echo, ..
		} = message(2)
		else {
			panic!("not GET_PEERS");
		};
		assert_eq!((again, echo), (id, given));
		assert_eq!(received[3].1, b"hello");
		let Message::Ping { cookie, echo } = message(4) else {
			panic!("not PING");
		};
		assert_eq!(echo, given);
		assert_eq!(mark_of(&cookie).unwrap().0, 2);
		let Message::Peers { echo, peers } = message(5) else {
			panic!("not PEERS");
		};
		assert_eq!((echo, peers.len()), (given, 2));
		// And all of it again, the log being sent twice.
		assert_eq!(message(6).name(), "HELLO");
		assert_eq!(received[8].1, b"hello");
		assert_eq!(message(10), message(5));

		let lines: Vec<&str> = out.lines().collect();
		assert_eq!(
			lines[0],
			format!("5 requests in {} (1 other lines)", log.display())
		);
		assert!(lines[1].starts_with("Sent 10 requests in 0."), "{}", out);
		assert!(lines[1].ends_with(" from 1 sockets"), "{}", out);
		assert_eq!(
			lines[2],
			"  Request            Sent     Answered  AvgLatency(us)"
		);
		// The two kinds that were answered have how long it took.
		let row =
			|line: &str| -> Vec<String> { line.split_whitespace().map(String::from).collect() };
		// It is one that is answered, but not by what is the node here.
		assert_eq!(row(lines[3]), ["GET_PEERS", "2", "0", "-"]);
		assert_eq!(row(lines[4])[..3], ["HELLO", "2", "2"]);
		assert_eq!(row(lines[5]), ["PEERS", "2", "-", "-"]);
		assert_eq!(row(lines[6])[..3], ["PING", "2", "2"]);
		assert_eq!(row(lines[7]), ["invalid", "2", "-", "-"]);
		for line in [lines[4], lines[6]] {
			let latency = row(line)[3].replace(',', "");
			assert!(latency.parse::<u64>().is_ok(), "{}", out);
		}
		assert_eq!(row(lines[8])[..3], ["Total", "10", "4"]);
		assert_eq!(lines.len(), 9);
		let _ = std::fs::remove_dir_all(&dir);
	}

	#[test]
	fn replay_run_many() {
		// From four sockets at once, three times over: all of it is
		// sent, and as much by one socket as by another.
		let node = UdpSocket::bind("127.0.0.1:0").unwrap();
		node.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
		let target = node.local_addr().unwrap();
		// Few enough that they all wait in the socket of what is to be
		// the node if its thread is not run while they are sent: more
		// than the socket has room for are dropped, and never come.
		const REQUESTS: usize = 8 * 2 * 3;
		let listener = thread::spawn(move || {
			let mut received = Vec::new();
			let mut datagram = [0u8; 2048];
			// A HELLO to greet from each socket, and the requests.
			while received.len() < 4 + REQUESTS {
				let (len, from) = node.recv_from(&mut datagram).unwrap();
				let bytes = datagram[..len].to_vec();
				if let Ok(Message::Hello { cookie, .. }) = Message::decode(&bytes) {
					let ack = Message::HelloAck {
						id: [5; 32],
						echo: cookie,
						cookie: [42; 16],
					};
					node.send_to(&ack.encode(), from).unwrap();
				}
				received.push((from, bytes));
			}
			received
		});

		// Eight addresses, each with a HELLO and then a datagram that is
		// not a message and has the number of the address in it.
		let dir = fresh("run_many");
		let log = dir.join("request.log");
		let mut text = String::new();
		for n in 0..8u8 {
			text.push_str(&format!(
				"[2026-10-17 19:49:31:000] 10.0.0.{n}:3737 HELLO 70 -> HELLO_ACK 70 12us thread=0\n\
				 [2026-10-17 19:49:31:000] 10.0.0.{n}:3737 invalid(too short) 1 -> none 1us \
				 thread=0 data={n:02x}\n"
			));
		}
		std::fs::write(&log, text).unwrap();
		let args = [
			log.to_str().unwrap(),
			&target.to_string(),
			"--connections",
			"4",
			"--loop",
			"3",
		];
		let mut out = Vec::new();
		run(&options(&args).unwrap(), &mut out).unwrap();
		let out = String::from_utf8(out).unwrap();
		let received = listener.join().unwrap();

		assert_eq!(received.len(), 4 + REQUESTS);
		let mut sockets: Vec<SocketAddr> = received.iter().map(|(from, _)| *from).collect();
		sockets.sort();
		sockets.dedup();
		assert_eq!(sockets.len(), 4);
		// A HELLO to greet and a quarter of the requests from each.
		for socket in &sockets {
			let of = received.iter().filter(|(from, _)| from == socket);
			assert_eq!(of.count(), 1 + REQUESTS / 4, "{}", socket);
		}
		// Each address was sent three times, and by one socket: the
		// log is dealt out the same way each time it is sent.
		for n in 0..8u8 {
			let of: Vec<SocketAddr> = received
				.iter()
				.filter(|(_, bytes)| *bytes == [n])
				.map(|(from, _)| *from)
				.collect();
			assert_eq!(of.len(), 3, "{}", n);
			assert!(of.iter().all(|from| *from == of[0]), "{}", n);
		}
		let lines: Vec<&str> = out.lines().collect();
		assert!(lines[1].starts_with("Sent 48 requests in 0."), "{}", out);
		assert!(lines[1].ends_with(" from 4 sockets"), "{}", out);
		let row =
			|line: &str| -> Vec<String> { line.split_whitespace().map(String::from).collect() };
		assert_eq!(row(lines[3])[..3], ["HELLO", "24", "24"]);
		assert_eq!(row(lines[4]), ["invalid", "24", "-", "-"]);
		assert_eq!(row(lines[5])[..3], ["Total", "48", "24"]);
		let _ = std::fs::remove_dir_all(&dir);
	}

	#[test]
	fn replay_run_wrong() {
		let dir = fresh("run_wrong");
		let mut out = Vec::new();
		let missing = dir.join("missing.log");
		let options = |log: &PathBuf| Options {
			log: log.clone(),
			target: "127.0.0.1:9".parse().unwrap(),
			connections: 1,
			passes: 1,
			keep_ids: false,
			keep_peers: false,
		};
		let why = run(&options(&missing), &mut out).unwrap_err();
		assert!(why.starts_with(&format!("cannot read {}: ", missing.display())));
		let empty = dir.join("empty.log");
		std::fs::write(&empty, "[2026-10-17 19:49:31:000] nothing\n").unwrap();
		let why = run(&options(&empty), &mut out).unwrap_err();
		assert_eq!(why, format!("{} has no requests", empty.display()));
		assert!(out.is_empty());
		let _ = std::fs::remove_dir_all(&dir);
	}
}
