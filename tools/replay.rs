//! `tabreplay`: sends the requests of a request log to a node, each at
//! the time it has in the log, to see how the node bears the load.
//!
//! The requests are sent from a few sockets, each of which is one peer
//! to the node: every address in the log is given to one of them, and
//! all that came from it goes out by that one, in the order of the log.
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
//! The tool sends what the log says and no more: it does not answer the
//! node, but for keeping its cookies.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};
use tabminer::blake3;
use tabminer::display;
use tabminer::message::{self, ADDR_LEN, Cookie, Id, MAX_PEERS, Message};
use tabminer::random;

/// How long a socket waits, when it has said HELLO to the node before
/// the first request is sent, for the node to answer.
const GREETING_WAIT: Duration = Duration::from_secs(1);

const USAGE: &str = "\
Usage: tabreplay <request.log> <addr:port> [OPTIONS]

Sends the requests of a request log to the node at <addr:port>, each at
the time it has in the log.

Options:
  --connections <n>  Sockets to send from, each one a peer to the node [default: 2]
  --speed <x>        How many times faster than the log to send [default: 1]
  --loop             Start again at the end of the log, until stopped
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
	speed: f64,
	looping: bool,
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
		let mut speed = 1.0;
		let (mut looping, mut keep_ids, mut keep_peers) = (false, false, false);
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
				"--speed" => {
					let given = value("--speed")?;
					speed = match given.parse::<f64>() {
						Ok(x) if x.is_finite() && x > 0.0 => x,
						_ => return Err(wrong(format!("invalid value '{}' for --speed", given))),
					};
				}
				"--loop" => looping = true,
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
			speed,
			looping,
			keep_ids,
			keep_peers,
		})
	}
}

/// One request of the log.
#[derive(Clone, Debug, PartialEq)]
struct Event {
	/// When its line was written, in milliseconds since the start of
	/// 1970.
	at: u64,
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
	if hex.len() % 2 != 0 || !hex.is_ascii() {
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
/// [2026-10-17 19:49:31:471] 10.0.0.7:3737 HELLO 54 -> HELLO_ACK 70 12us thread=0 data=5441
/// ```
fn event(line: &str) -> Option<Event> {
	let (at, rest) = stamp(line)?;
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
		at,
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

/// Which of `connections` sockets sends what came from `from`.
fn connection(from: &SocketAddr, connections: usize) -> usize {
	(number(&message::encode_addr(from)) % connections as u64) as usize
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
		Message::Peers { .. } => None,
	}
}

/// What one socket is to the node: a peer, with an id, a cookie that it
/// gives the node, and the last cookie that the node gave it.
#[derive(Clone, Debug)]
struct Sender {
	id: Id,
	cookie: Cookie,
	echo: Cookie,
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
	/// as this socket sends it: with the cookie that the node gave the
	/// socket for the echo.
	fn adapted(&self, logged: Message) -> Message {
		let echo = self.echo;
		match logged {
			Message::Hello { id, cookie } => Message::Hello {
				id: self.id(id),
				cookie,
			},
			Message::HelloAck { id, cookie, .. } => Message::HelloAck {
				id: self.id(id),
				echo,
				cookie,
			},
			Message::GetPeers { id, cookie, .. } => Message::GetPeers {
				id: self.id(id),
				echo,
				cookie,
			},
			Message::Peers { peers } if self.keep_peers => Message::Peers { peers },
			Message::Peers { peers } => Message::Peers {
				peers: peers
					.iter()
					.map(|peer| stand_in(&message::encode_addr(peer)))
					.collect(),
			},
			Message::Ping { cookie, .. } => Message::Ping { cookie, echo },
			Message::Pong { cookie, .. } => Message::Pong { echo, cookie },
		}
	}

	/// A message of the kind that `event` was, for one that the log has
	/// no bytes of: none if it was not a message.
	fn made(&self, event: &Event) -> Option<Message> {
		let (id, cookie, echo) = (self.id, self.cookie, self.echo);
		Some(match event.kind.as_str() {
			"HELLO" => Message::Hello { id, cookie },
			"HELLO_ACK" => Message::HelloAck { id, echo, cookie },
			"GET_PEERS" => Message::GetPeers { id, echo, cookie },
			"PEERS" => {
				// As many addresses as make it the length it was.
				let count = (event.len.saturating_sub(7) / ADDR_LEN).min(MAX_PEERS);
				let from = message::encode_addr(&event.from);
				let peer = |n: usize| stand_in(&[&from[..], &n.to_be_bytes()].concat());
				Message::Peers {
					peers: (0..count).map(peer).collect(),
				}
			}
			"PING" => Message::Ping { cookie, echo },
			"PONG" => Message::Pong { echo, cookie },
			_ => return None,
		})
	}

	/// The datagram to send for `event`.
	fn datagram(&self, event: &Event) -> Vec<u8> {
		match &event.data {
			Some(data) => match Message::decode(data) {
				Ok(logged) => self.adapted(logged).encode(),
				// What was not a message is sent as it was.
				Err(_) => data.clone(),
			},
			None => match self.made(event) {
				Some(message) => message.encode(),
				None => vec![0; event.len],
			},
		}
	}

	/// Takes note of the datagram `bytes` that the node sent: of the
	/// cookie it gives, if it is a message that gives one.
	fn heard(&mut self, bytes: &[u8]) {
		if let Some(cookie) = Message::decode(bytes).ok().as_ref().and_then(cookie_of) {
			self.echo = cookie;
		}
	}
}

/// A socket, and what it is to the node.
struct Connection {
	socket: UdpSocket,
	sender: Sender,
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
			socket,
			sender: Sender {
				id: random::bytes().map_err(random)?,
				cookie: random::bytes().map_err(random)?,
				echo: [0; 16],
				keep_ids: options.keep_ids,
				keep_peers: options.keep_peers,
			},
		})
	}

	/// Says HELLO to the node at `target` and waits a while for it to
	/// answer, so that the socket has a cookie of the node's before the
	/// first request is sent. Whether the node answered is returned.
	/// After this the socket is not waited on again.
	fn greet(&mut self, target: &SocketAddr) -> Result<bool, String> {
		let failed = |err| format!("cannot use a socket: {}", err);
		let hello = Message::Hello {
			id: self.sender.id,
			cookie: self.sender.cookie,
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
				self.sender.heard(&datagram[..len]);
				true
			}
			_ => false,
		};
		self.socket.set_nonblocking(true).map_err(failed)?;
		Ok(answered)
	}

	/// Takes what the node at `target` has sent to the socket since it
	/// was last looked at, without waiting for more, and returns how
	/// many datagrams there were.
	fn drain(&mut self, target: &SocketAddr) -> u64 {
		let mut datagram = [0u8; 2048];
		let mut count = 0;
		loop {
			match self.socket.recv_from(&mut datagram) {
				Ok((len, from)) if message::canonical(from) == message::canonical(*target) => {
					self.sender.heard(&datagram[..len]);
					count += 1;
				}
				// From another, or of a datagram that found nobody to
				// take it: there may be more to take.
				Ok(_) => {}
				Err(err) if err.kind() == ErrorKind::ConnectionReset => {}
				Err(_) => return count,
			}
		}
	}
}

/// What was done in one pass over the log.
#[derive(Debug, Default, PartialEq)]
struct Tally {
	/// How many datagrams were sent, by the kind of message.
	sent: BTreeMap<String, u64>,
	/// How many could not be sent.
	failed: u64,
	/// How many datagrams the node sent back.
	replies: u64,
}

/// How long after the first request of a log the one written at `at` is
/// sent, where the first was written at `first`, at `speed` times the
/// speed of the log.
fn due(first: u64, at: u64, speed: f64) -> Duration {
	Duration::from_secs_f64(at.saturating_sub(first) as f64 / 1000.0 / speed)
}

/// Sends each of `events` to the node from the one of `connections`
/// that it falls to, at the time it is due.
fn pass(events: &[Event], connections: &mut [Connection], options: &Options) -> Tally {
	let mut tally = Tally::default();
	let started = Instant::now();
	let first = events.first().map_or(0, |event| event.at);
	for event in events {
		let at = started + due(first, event.at, options.speed);
		thread::sleep(at.saturating_duration_since(Instant::now()));
		let connection = &mut connections[connection(&event.from, options.connections)];
		tally.replies += connection.drain(&options.target);
		let datagram = connection.sender.datagram(event);
		match connection.socket.send_to(&datagram, options.target) {
			Ok(_) => *tally.sent.entry(event.kind.clone()).or_default() += 1,
			Err(_) => tally.failed += 1,
		}
	}
	tally
}

/// What is told of a pass that took `elapsed`.
fn summary(tally: &Tally, elapsed: Duration, connections: usize) -> String {
	let sent: u64 = tally.sent.values().sum();
	let seconds = elapsed.as_secs_f64();
	let rate = match seconds > 0.0 {
		true => (sent as f64 / seconds).round() as u64,
		false => 0,
	};
	let mut s = format!(
		"Sent {} requests in {:.1} sec ({} /sec) from {} sockets\n",
		display::commas(sent),
		seconds,
		display::commas(rate),
		display::commas(connections as u64),
	);
	for (kind, count) in &tally.sent {
		s.push_str(&format!("  {:<10} {}\n", kind, display::commas(*count)));
	}
	if tally.failed > 0 {
		let failed = display::commas(tally.failed);
		s.push_str(&format!("Could not be sent: {}\n", failed));
	}
	let replies = display::commas(tally.replies);
	s.push_str(&format!("Datagrams from the node: {}\n", replies));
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
	loop {
		let started = Instant::now();
		let mut tally = pass(&events, &mut connections, options);
		// What the node sent back to the last of the requests is not
		// waited for: what is here by now is counted.
		for connection in &mut connections {
			tally.replies += connection.drain(&target);
		}
		let told = summary(&tally, started.elapsed(), options.connections);
		let _ = write!(out, "{}", told);
		if !options.looping {
			return Ok(());
		}
	}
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
	use tabminer::logger::Moment;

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
			cookie: [2; 16],
			echo: [3; 16],
			keep_ids: false,
			keep_peers: false,
		}
	}

	fn logged(kind: &str, len: usize, data: Option<Vec<u8>>) -> Event {
		Event {
			at: 0,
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
		assert_eq!((o.connections, o.speed), (2, 1.0));
		assert!(!o.looping && !o.keep_ids && !o.keep_peers);

		let o = options(&[
			"--speed",
			"2.5",
			"a.log",
			"--loop",
			"--connections",
			"7",
			"[::1]:9",
			"--keep-ids",
			"--keep-peers",
		])
		.unwrap();
		assert_eq!(o.log, PathBuf::from("a.log"));
		assert_eq!(o.target, "[::1]:9".parse().unwrap());
		assert_eq!((o.connections, o.speed), (7, 2.5));
		assert!(o.looping && o.keep_ids && o.keep_peers);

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
		assert_eq!(wrong(&["--speed"]), "--speed needs a value");
		assert_eq!(wrong(&["--connections"]), "--connections needs a value");
		for speed in ["0", "-1", "fast", "inf", "NaN"] {
			let why = format!("invalid value '{}' for --speed", speed);
			assert_eq!(wrong(&["--speed", speed]), why);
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
		let at = stamp("[2026-10-17 19:49:31:471] x").unwrap().0;
		let line = "[2026-10-17 19:49:31:471] 10.0.0.7:3737 HELLO 54 -> HELLO_ACK 70 12us thread=0";
		assert_eq!(
			event(line),
			Some(Event {
				at,
				..logged("HELLO", 54, None)
			})
		);
		let line = "[2026-10-17 19:49:31:471] 10.0.0.7:3737 invalid(too short) 5 -> none 1us \
		            thread=3 data=68656c6c6f";
		assert_eq!(
			event(line),
			Some(Event {
				at,
				..logged("invalid", 5, Some(b"hello".to_vec()))
			})
		);
		let line = "[2026-10-17 19:49:31:471] [::1]:9 PEERS 1,159 -> HELLO x3 162 31us thread=0 \
		            peer=seen data=";
		let found = event(line).unwrap();
		assert_eq!(found.from, "[::1]:9".parse().unwrap());
		assert_eq!((found.kind.as_str(), found.len), ("PEERS", 1159));
		assert_eq!(found.data, Some(vec![]));

		// Lines that tell of no request, or cannot be made out.
		for line in [
			"[2026-10-17 19:49:31:471] 3 requests not logged",
			"10.0.0.7:3737 HELLO 54 -> none 1us thread=0",
			"[2026-10-17 19:49:31:471] nowhere HELLO 54 -> none 1us thread=0",
			"[2026-10-17 19:49:31:471] 10.0.0.7:3737 HELLO many -> none 1us thread=0",
			"[2026-10-17 19:49:31:471] 10.0.0.7:3737 -> none 1us thread=0",
			"[2026-10-17 19:49:31:471] 10.0.0.7:3737 HELLO 54 -> none 1us thread=0 data=xyz",
		] {
			assert_eq!(event(line), None, "{}", line);
		}

		let text = format!("{}\n\n[2026-10-17 19:49:31:471] other\n{}\n", line, line);
		let (found, other) = events(&text);
		assert_eq!((found.len(), other), (2, 1));
		assert_eq!(events(""), (vec![], 0));
	}

	#[test]
	fn replay_connection() {
		// An address goes to the same socket each time, and the
		// addresses are spread over the sockets.
		let mut used = [0; 4];
		for port in 1..=200u16 {
			let from = SocketAddr::from(([10, 0, 0, 7], port));
			let index = connection(&from, 4);
			assert_eq!(index, connection(&from, 4));
			assert_eq!(connection(&from, 1), 0);
			used[index] += 1;
		}
		assert!(used.iter().all(|count| *count > 20), "{:?}", used);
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
	fn replay_made() {
		// With no bytes in the log, a message of the kind is made up.
		let s = sender();
		let (id, cookie, echo) = (s.id, s.cookie, s.echo);
		let made = |kind: &str, len: usize| {
			let datagram = s.datagram(&logged(kind, len, None));
			Message::decode(&datagram).unwrap()
		};
		assert_eq!(made("HELLO", 54), Message::Hello { id, cookie });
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
		for (len, count) in [(7, 0), (0, 0), (25, 1), (61, 3), (1159, 64), (9999, 64)] {
			let Message::Peers { peers } = made("PEERS", len) else {
				panic!("not PEERS");
			};
			assert_eq!(peers.len(), count, "{}", len);
			assert!(peers.iter().all(|peer| peer.ip().is_loopback()));
			if count == 3 {
				assert_eq!(s.datagram(&logged("PEERS", len, None)).len(), len);
				assert_ne!(peers[0], peers[1]);
			}
		}
		// What was not a message is that many bytes that are not one.
		for kind in ["invalid", "SOMETHING_NEW"] {
			let datagram = s.datagram(&logged(kind, 9, None));
			assert_eq!(datagram, vec![0; 9]);
			assert!(Message::decode(&datagram).is_err());
		}
	}

	#[test]
	fn replay_adapted() {
		// With the bytes in the log, the message is as it was but for
		// the echo, which is the cookie that the node gave the socket,
		// the id, and the addresses of PEERS.
		let mut s = sender();
		let echo = s.echo;
		let (id, cookie, old) = ([7; 32], [8; 16], [9; 16]);
		let real: SocketAddr = "8.8.8.8:53".parse().unwrap();
		let sent = |s: &Sender, message: &Message| {
			let event = logged(message.name(), 0, Some(message.encode()));
			Message::decode(&s.datagram(&event)).unwrap()
		};
		let hello = Message::Hello { id, cookie };
		let ack = Message::HelloAck {
			id,
			echo: old,
			cookie,
		};
		let get = Message::GetPeers {
			id,
			echo: old,
			cookie,
		};
		let ping = Message::Ping { cookie, echo: old };
		let pong = Message::Pong { echo: old, cookie };
		let peers = Message::Peers {
			peers: vec![real, real, "[2001:db8::1]:1".parse().unwrap()],
		};

		assert_eq!(sent(&s, &hello), Message::Hello { id: s.id, cookie });
		let id_now = s.id;
		assert_eq!(
			sent(&s, &ack),
			Message::HelloAck {
				id: id_now,
				echo,
				cookie
			}
		);
		assert_eq!(
			sent(&s, &get),
			Message::GetPeers {
				id: id_now,
				echo,
				cookie
			}
		);
		assert_eq!(sent(&s, &ping), Message::Ping { cookie, echo });
		assert_eq!(sent(&s, &pong), Message::Pong { echo, cookie });
		let Message::Peers { peers: stood } = sent(&s, &peers) else {
			panic!("not PEERS");
		};
		assert_eq!(stood.len(), 3);
		assert!(stood.iter().all(|peer| peer.ip().is_loopback()));
		assert_eq!(stood[0], stood[1]);
		assert_ne!(stood[0], stood[2]);

		// The ids and the addresses of the log are sent where they are
		// asked for. The echo is still the socket's.
		s.keep_ids = true;
		s.keep_peers = true;
		assert_eq!(sent(&s, &hello), hello);
		assert_eq!(sent(&s, &ack), Message::HelloAck { id, echo, cookie });
		assert_eq!(sent(&s, &get), Message::GetPeers { id, echo, cookie });
		assert_eq!(sent(&s, &peers), peers);

		// What was not a message is sent as it was.
		let junk = logged("invalid", 5, Some(b"hello".to_vec()));
		assert_eq!(s.datagram(&junk), b"hello");
	}

	#[test]
	fn replay_heard() {
		let mut s = sender();
		s.heard(b"junk");
		assert_eq!(s.echo, [3; 16]);
		s.heard(&Message::Peers { peers: vec![] }.encode());
		assert_eq!(s.echo, [3; 16]);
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
			s.heard(&message.encode());
			assert_eq!(s.echo, cookie(10 + n as u8));
		}
	}

	#[test]
	fn replay_due() {
		assert_eq!(due(1000, 1000, 1.0), Duration::ZERO);
		assert_eq!(due(1000, 3500, 1.0), Duration::from_millis(2500));
		assert_eq!(due(1000, 3500, 10.0), Duration::from_millis(250));
		assert_eq!(due(1000, 3000, 0.5), Duration::from_secs(4));
		// A line that was written before the first is sent at once.
		assert_eq!(due(1000, 900, 1.0), Duration::ZERO);
	}

	#[test]
	fn replay_summary() {
		let mut tally = Tally::default();
		tally.sent.insert(String::from("HELLO"), 1500);
		tally.sent.insert(String::from("invalid"), 2);
		tally.replies = 1499;
		assert_eq!(
			summary(&tally, Duration::from_millis(2500), 2),
			"Sent 1,502 requests in 2.5 sec (601 /sec) from 2 sockets\n\
			 \x20 HELLO      1,500\n\
			 \x20 invalid    2\n\
			 Datagrams from the node: 1,499\n"
		);
		tally.failed = 3;
		assert_eq!(
			summary(&tally, Duration::ZERO, 1),
			"Sent 1,502 requests in 0.0 sec (0 /sec) from 1 sockets\n\
			 \x20 HELLO      1,500\n\
			 \x20 invalid    2\n\
			 Could not be sent: 3\n\
			 Datagrams from the node: 1,499\n"
		);
	}

	/// A scratch directory of the test `name`.
	fn fresh(name: &str) -> PathBuf {
		let dir = std::env::temp_dir().join(format!("tabreplay_{}", name));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		dir
	}

	#[test]
	fn replay_run() {
		// Something to be the node: it answers HELLO as a node does,
		// with a cookie, and keeps what it is sent.
		let node = UdpSocket::bind("127.0.0.1:0").unwrap();
		node.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
		let target = node.local_addr().unwrap();
		let given: Cookie = [42; 16];
		let listener = thread::spawn(move || {
			let mut received = Vec::new();
			let mut datagram = [0u8; 2048];
			// One HELLO to greet, and the five requests of the log.
			while received.len() < 6 {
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
			"[2026-10-17 19:49:31:000] 10.0.0.7:3737 HELLO 54 -> HELLO_ACK 70 12us thread=0\n\
			 [2026-10-17 19:49:31:000] 2 requests not logged\n\
			 [2026-10-17 19:49:31:010] 10.0.0.7:3737 GET_PEERS 70 -> PEERS 7 9us thread=1 peer=new\n\
			 [2026-10-17 19:49:31:020] 10.0.0.7:3737 invalid(too short) 5 -> none 1us thread=0 \
			 data=68656c6c6f\n\
			 [2026-10-17 19:49:31:030] 10.0.0.7:3737 PING 38 -> PONG 38 4us thread=0 data={}\n\
			 [2026-10-17 19:49:31:040] 10.0.0.7:3737 PEERS 43 -> none 4us thread=0\n",
			display::hex(&ping.encode())
		);
		std::fs::write(&log, text).unwrap();

		let mut options = options(&[log.to_str().unwrap(), &target.to_string()]).unwrap();
		options.connections = 1;
		let mut out = Vec::new();
		run(&options, &mut out).unwrap();
		let out = String::from_utf8(out).unwrap();
		let received = listener.join().unwrap();

		// All from the one socket, and in the order of the log.
		assert!(received.iter().all(|(from, _)| *from == received[0].0));
		let message = |n: usize| Message::decode(&received[n].1).unwrap();
		let Message::Hello { id, cookie } = message(0) else {
			panic!("not greeted");
		};
		assert_eq!(message(1), Message::Hello { id, cookie });
		// What needs an echo has the cookie that the node gave.
		assert_eq!(
			message(2),
			Message::GetPeers {
				id,
				echo: given,
				cookie
			}
		);
		assert_eq!(received[3].1, b"hello");
		assert_eq!(
			message(4),
			Message::Ping {
				cookie: [6; 16],
				echo: given
			}
		);
		let Message::Peers { peers } = message(5) else {
			panic!("not PEERS");
		};
		assert_eq!(peers.len(), 2);

		let lines: Vec<&str> = out.lines().collect();
		assert_eq!(
			lines[0],
			format!("5 requests in {} (1 other lines)", log.display())
		);
		assert!(lines[1].starts_with("Sent 5 requests in 0."), "{}", out);
		assert!(lines[1].ends_with(" from 1 sockets"), "{}", out);
		assert_eq!(
			lines[2..6],
			[
				"  GET_PEERS  1",
				"  HELLO      1",
				"  PEERS      1",
				"  PING       1"
			]
		);
		assert_eq!(lines[6], "  invalid    1");
		assert!(lines[7].starts_with("Datagrams from the node: "), "{}", out);
		assert_eq!(lines.len(), 8);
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
			speed: 1.0,
			looping: false,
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
