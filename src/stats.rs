//! The statistics of the node, and the log of them.
//!
//! The threads that listen count what they do, each count an atomic that
//! any of them adds to without waiting. One thread reads the counts every
//! ten seconds and writes a line for what was done in that time, and after
//! six of those, the names of the columns and a line for all that was done
//! since the node began:
//!
//! ```text
//! 10s ending 15:08:11:      3          3          76.0           3     3         0          0       0        0      0
//! 10s ending 15:08:21:      0          0          -              3     3         0          0       0        0      0
//! Uptime: 4:02:00           Requests___Packets____AvgLatency(us)_Peers_PeersLive_SendErrors_Ways____Sessions_Held___Evicted
//! [2026-11-24 15:08:21:658] 14,709     14,755     257.1          3     3         0          0       0        0      0
//! -------------------------------------------------------------------------------------------------------------------------
//! ```
//!
//! The counts are apart from the request log, which may leave requests
//! out: every request is counted, whether it was logged or not.

use crate::display;
use crate::error::Error;
use crate::logger::{self, Logger};
use crate::time::{self, Moment};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// How long the time is that a line tells of.
pub const INTERVAL: Duration = Duration::from_secs(10);
/// How many such lines there are before the line for all the time.
pub const INTERVALS: u32 = 6;

/// The width of what a line begins with: the time, or what it is of.
const LABEL_WIDTH: usize = 26;
/// The columns: the name of each, and its width with the space after it.
const COLUMNS: [(&str, usize); 10] = [
	("Requests", 11),
	("Packets", 11),
	("AvgLatency(us)", 15),
	("Peers", 6),
	("PeersLive", 10),
	("SendErrors", 11),
	("Ways", 8),
	("Sessions", 9),
	("Held", 7),
	("Evicted", 8),
];

/// What the threads that listen count.
#[derive(Default)]
pub struct Stats {
	/// The datagrams that were received.
	packets: AtomicU64,
	/// The requests that were done with: datagrams, but for the parts of
	/// what the node is fetching, a thing that came whole of them being
	/// one ([`crate::request`]).
	requests: AtomicU64,
	/// How long those requests took in all, in microseconds.
	latency: AtomicU64,
	/// The datagrams that could not be sent.
	send_errors: AtomicU64,
}

impl Stats {
	/// Counts a datagram that was received.
	pub fn packet(&self) {
		self.packets.fetch_add(1, Ordering::Relaxed);
	}

	/// Counts a request that was done with, and took `elapsed`.
	pub fn request(&self, elapsed: Duration) {
		self.requests.fetch_add(1, Ordering::Relaxed);
		self.latency
			.fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
	}

	/// Counts a datagram that could not be sent.
	pub fn send_error(&self) {
		self.send_errors.fetch_add(1, Ordering::Relaxed);
	}

	/// The counts as they are now.
	pub fn counts(&self) -> Counts {
		Counts {
			send_errors: self.send_errors.load(Ordering::Relaxed),
			packets: self.packets.load(Ordering::Relaxed),
			requests: self.requests.load(Ordering::Relaxed),
			latency: self.latency.load(Ordering::Relaxed),
		}
	}
}

/// What has been counted, as of one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
	pub packets: u64,
	pub requests: u64,
	/// In microseconds.
	pub latency: u64,
	pub send_errors: u64,
}

impl Counts {
	/// What was counted between `earlier` and this.
	fn since(&self, earlier: &Counts) -> Counts {
		Counts {
			packets: self.packets - earlier.packets,
			requests: self.requests - earlier.requests,
			latency: self.latency - earlier.latency,
			send_errors: self.send_errors - earlier.send_errors,
		}
	}
}

/// What is not counted but looked at when a line is written: how things
/// stand at that moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gauges {
	/// The peers that the node knows of, and those of them that are
	/// peers now: the ones that answer.
	pub peers: u64,
	pub peers_live: u64,
	/// What the node holds for others, as a relay: the ways of others
	/// through it, the sessions of wallets, and the sealed messages kept
	/// to be passed on.
	pub ways: u64,
	pub sessions: u64,
	pub held: u64,
	/// How many of those were let go to make room for another, there
	/// being as many as may be held ([`crate::relay::Limits`],
	/// [`crate::way::Limits`]), since the node began: all told, and not
	/// in the time that a line is of. A relay that is never full lets
	/// go of none: one whose number goes up is full, and may be set to
	/// hold more.
	pub evicted: u64,
}

/// The values of a line, a column each: of what was counted in some
/// time, and of how things stood at the end of it.
fn values(counts: &Counts, gauges: &Gauges) -> [String; 10] {
	// To a tenth of a microsecond; and with no requests, no latency.
	let latency = match counts.requests {
		0 => String::from("-"),
		requests => {
			let tenths = (counts.latency as u128 * 10 + requests as u128 / 2) / requests as u128;
			format!("{}.{}", display::commas((tenths / 10) as u64), tenths % 10)
		}
	};
	[
		display::commas(counts.requests),
		display::commas(counts.packets),
		latency,
		display::commas(gauges.peers),
		display::commas(gauges.peers_live),
		display::commas(counts.send_errors),
		display::commas(gauges.ways),
		display::commas(gauges.sessions),
		display::commas(gauges.held),
		display::commas(gauges.evicted),
	]
}

/// A line of `cells`, a column each, after `label`. Each is as wide as
/// its column, made up with `fill`, but for the last, which ends the
/// line.
fn row(label: &str, cells: &[&str; 10], fill: char) -> String {
	let mut line = format!("{:<LABEL_WIDTH$}", label);
	for (i, (cell, (_, width))) in cells.iter().zip(COLUMNS).enumerate() {
		line.push_str(cell);
		if i + 1 < cells.len() {
			// A space at the least, where a value is wider than its
			// column.
			let pad = width.saturating_sub(cell.chars().count()).max(1);
			line.extend(std::iter::repeat_n(fill, pad));
		}
	}
	line
}

/// The values of a line, after `label`.
fn values_row(label: &str, counts: &Counts, gauges: &Gauges) -> String {
	let values = values(counts, gauges);
	row(label, &values.each_ref().map(String::as_str), ' ')
}

/// The line for the time of `secs` seconds that ended at `ended`, which
/// is in milliseconds since the start of 1970:
/// `10s ending 15:07:31:      5 ...`.
pub fn interval_line(secs: u64, ended: u64, counts: &Counts, gauges: &Gauges) -> String {
	let at = Moment::of(ended);
	let label = format!(
		"{}s ending {:02}:{:02}:{:02}:",
		secs, at.hour, at.minute, at.second
	);
	values_row(&label, counts, gauges)
}

/// The line of the names of the columns, after how long the node has
/// run: `Uptime: 4:02:00           Requests___Packets____...`.
pub fn names_line(uptime: Duration) -> String {
	let secs = uptime.as_secs();
	let label = format!(
		"Uptime: {}:{:02}:{:02}",
		display::commas(secs / 3600),
		secs % 3600 / 60,
		secs % 60
	);
	row(&label, &COLUMNS.map(|(name, _)| name), '_')
}

/// The line for all the time since the node began, as it is without the
/// time that the log puts before it.
pub fn total_line(counts: &Counts, gauges: &Gauges) -> String {
	String::from(values_row("", counts, gauges).trim_start())
}

/// The line of dashes under the line for all the time, as wide as the
/// lines are.
pub fn spacer() -> String {
	let width = LABEL_WIDTH + COLUMNS.iter().map(|(_, width)| width).sum::<usize>();
	"-".repeat(width - 1)
}

/// What the thread that writes the log of statistics does: writes to
/// `log` the names of the columns and a line for all the time, and then
/// every ten seconds a line for that time, with the names and the line
/// for all the time again after each six. If it is kept from running
/// for longer than that, the next line is for all the time it was. The counts are those of
/// `stats`, and `gauges` is asked how things stand as each line is
/// written.
///
/// A line that cannot be written does not stop it. `tell` is told when
/// that begins, and why, and is told again when the log can be written
/// once more.
pub fn write(
	log: Logger,
	stats: &Stats,
	gauges: impl Fn() -> Gauges,
	mut tell: impl FnMut(String),
) {
	let started = Instant::now();
	let mut writer = Writer::new(log);
	writer.total(Duration::ZERO, &stats.counts(), &gauges(), &mut tell);
	let mut last = Duration::ZERO;
	loop {
		// Each interval ends when it should by the time the node began,
		// however long the writing of the one before it took. One that
		// was missed, this thread having been kept from running for
		// longer than an interval, is passed over: the line that is
		// written then is for all the time since the last.
		let intervals = started.elapsed().as_nanos() / INTERVAL.as_nanos() + 1;
		let end = started + INTERVAL * intervals.min(u32::MAX as u128) as u32;
		thread::sleep(end.saturating_duration_since(Instant::now()));
		let uptime = started.elapsed();
		let at = When {
			ended: time::now(),
			uptime,
			span: uptime.saturating_sub(last),
		};
		last = uptime;
		writer.interval(&at, &stats.counts(), &gauges(), &mut tell);
	}
}

/// When a line is written: the time, in milliseconds since the start of
/// 1970, how long the node has run, and how long it is since the line
/// before it was written, which is the time that the line is for.
struct When {
	ended: u64,
	uptime: Duration,
	span: Duration,
}

/// The log of statistics, and how the writing of it stands. It has no
/// clock, and waits for nothing: it is told the time when it is told to
/// write.
struct Writer {
	log: Logger,
	/// Whether the last line could not be written.
	failing: bool,
	/// The counts as they were when the last line for an interval was
	/// written: nothing, before the first, which is from when the node
	/// began.
	last: Counts,
	/// How many lines for intervals have been written.
	intervals: u32,
}

impl Writer {
	fn new(log: Logger) -> Self {
		Self {
			log,
			failing: false,
			last: Counts::default(),
			intervals: 0,
		}
	}

	/// Writes the line for the interval that has just ended at `at`,
	/// `counts` being the counts as they are then, and after each so
	/// many of them, the names of the columns and the line for all the
	/// time.
	fn interval(
		&mut self,
		at: &When,
		counts: &Counts,
		gauges: &Gauges,
		tell: &mut impl FnMut(String),
	) {
		// To the nearest second, which it is to the second but when an
		// interval was missed.
		let secs = ((at.span.as_millis() + 500) / 1000).max(1) as u64;
		let line = interval_line(secs, at.ended, &counts.since(&self.last), gauges);
		self.last = *counts;
		self.intervals += 1;
		let written = self.log.log_no_header(&line);
		let written = self.wrote(written, tell);
		self.told(written, tell);
		if self.intervals.is_multiple_of(INTERVALS) {
			self.total(at.uptime, counts, gauges, tell);
		}
	}

	/// Writes the names of the columns, the line for all the time, and
	/// the line of dashes under it.
	fn total(
		&mut self,
		uptime: Duration,
		counts: &Counts,
		gauges: &Gauges,
		tell: &mut impl FnMut(String),
	) {
		let written = self.log.log_no_header(&names_line(uptime));
		let mut written = self.wrote(written, tell);
		if written.is_ok() {
			written = self.log.log(&total_line(counts, gauges));
			written = self.wrote(written, tell);
		}
		if written.is_ok() {
			written = self.log.log_no_header(&spacer());
			written = self.wrote(written, tell);
		}
		self.told(written, tell);
	}

	/// Tells of a log that could not be put aside when a line was
	/// written, `written` being what came of writing it: the line was
	/// written all the same, and is one that was.
	fn wrote(
		&mut self,
		written: Result<(), Error>,
		tell: &mut impl FnMut(String),
	) -> Result<(), Error> {
		if let Some(why) = logger::not_rotated(written)? {
			tell(format!("Stat log cannot be rotated: {}", why));
		}
		Ok(())
	}

	/// Tells of a line that could not be written, if the one before it
	/// could, and of one that could, if the one before it could not.
	fn told(&mut self, written: Result<(), Error>, tell: &mut impl FnMut(String)) {
		match written {
			Err(err) if !self.failing => {
				self.failing = true;
				tell(format!("Stat log cannot be written: {}", err));
			}
			Ok(()) if self.failing => {
				self.failing = false;
				tell(String::from("Stat log is written again"));
			}
			_ => {}
		}
	}
}

#[cfg(test)]
mod test {
	use crate::logger::{Config, Logger};
	use crate::stats::{
		Counts, Gauges, Stats, When, Writer, interval_line, names_line, spacer, total_line,
	};
	use std::sync::Arc;
	use std::time::Duration;
	use std::{fs, thread};

	/// What is told is put in `told`, a line to each.
	fn into(told: &mut Vec<String>) -> impl FnMut(String) + '_ {
		|line| told.push(line)
	}

	fn gauges() -> Gauges {
		Gauges {
			peers: 3,
			peers_live: 2,
			..Gauges::default()
		}
	}

	#[test]
	fn stats_lines() {
		// As they are in a log, one above the other.
		let all = Counts {
			requests: 14_693,
			packets: 14_739,
			latency: 3_781_978,
			send_errors: 0,
		};
		let some = Counts {
			requests: 5,
			packets: 6,
			latency: 27,
			send_errors: 0,
		};
		// 15:07:31 of some day.
		let ended = (20 * 86_400 + 15 * 3600 + 7 * 60 + 31) * 1000 + 658;
		let lines = [
			format!("[2026-11-24 15:07:21:658] {}", total_line(&all, &gauges())),
			spacer(),
			interval_line(10, ended, &some, &gauges()),
			interval_line(10, ended + 10_000, &Counts::default(), &gauges()),
			names_line(Duration::from_secs(4 * 3600 + 2 * 60)),
		];
		let expected = "\
[2026-11-24 15:07:21:658] 14,693     14,739     257.4          3     2         0          0       0        0      0
-------------------------------------------------------------------------------------------------------------------------
10s ending 15:07:31:      5          6          5.4            3     2         0          0       0        0      0
10s ending 15:07:41:      0          0          -              3     2         0          0       0        0      0
Uptime: 4:02:00           Requests___Packets____AvgLatency(us)_Peers_PeersLive_SendErrors_Ways____Sessions_Held___Evicted";
		assert_eq!(lines.join("\n"), expected);
		// The dashes are as wide as the widest of the lines.
		assert_eq!(spacer().len(), lines[4].len());
	}

	#[test]
	fn stats_values() {
		let line = |counts: &Counts, gauges: &Gauges| -> Vec<String> {
			total_line(counts, gauges)
				.split_whitespace()
				.map(String::from)
				.collect()
		};
		// The latency is that of a request, to the nearest tenth.
		let counts = |requests, latency| Counts {
			requests,
			packets: requests,
			latency,
			send_errors: 0,
		};
		assert_eq!(line(&counts(0, 0), &gauges())[2], "-");
		assert_eq!(line(&counts(1, 0), &gauges())[2], "0.0");
		assert_eq!(line(&counts(3, 10), &gauges())[2], "3.3");
		assert_eq!(line(&counts(3, 11), &gauges())[2], "3.7");
		assert_eq!(line(&counts(2, 2_469_135), &gauges())[2], "1,234,567.5");
		// The peers, with commas between the thousands.
		let peers = Gauges {
			peers: 1_000,
			peers_live: 0,
			..Gauges::default()
		};
		let found = line(&counts(1, 1), &peers);
		assert_eq!(found[3..6], ["1,000", "0", "0"]);
		// And the datagrams that could not be sent.
		let failed = Counts {
			send_errors: 1_234,
			..counts(1, 1)
		};
		assert_eq!(line(&failed, &peers)[5], "1,234");

		// A value wider than its column has a space after it still.
		let wide = Counts {
			requests: 1_000_000_000_000,
			packets: 1_000_000_000_001,
			latency: 0,
			send_errors: 0,
		};
		let found = total_line(&wide, &gauges());
		assert!(found.starts_with("1,000,000,000,000 1,000,000,000,001 0.0 "));

		// Uptime is in hours, minutes and seconds.
		assert!(names_line(Duration::ZERO).starts_with("Uptime: 0:00:00   "));
		assert!(names_line(Duration::from_secs(59)).starts_with("Uptime: 0:00:59   "));
		assert!(names_line(Duration::from_secs(3661)).starts_with("Uptime: 1:01:01   "));
		let long = Duration::from_secs(1234 * 3600 + 5);
		assert!(names_line(long).starts_with("Uptime: 1,234:00:05       Requests___"));
	}

	#[test]
	fn stats_counts() {
		let stats = Arc::new(Stats::default());
		assert_eq!(stats.counts(), Counts::default());
		// From many threads at once.
		let threads: Vec<_> = (0..4)
			.map(|_| {
				let stats = Arc::clone(&stats);
				thread::spawn(move || {
					for _ in 0..1000 {
						stats.packet();
						stats.request(Duration::from_micros(7));
					}
					stats.packet();
				})
			})
			.collect();
		for thread in threads {
			thread.join().unwrap();
		}
		let counts = stats.counts();
		assert_eq!(counts.packets, 4004);
		assert_eq!(counts.requests, 4000);
		assert_eq!(counts.latency, 28_000);
		assert_eq!(counts.send_errors, 0);
		stats.send_error();
		stats.send_error();
		assert_eq!(stats.counts().send_errors, 2);

		let earlier = Counts {
			packets: 4,
			requests: 1000,
			latency: 8_000,
			send_errors: 0,
		};
		let since = counts.since(&earlier);
		assert_eq!(
			(since.packets, since.requests, since.latency),
			(4000, 3000, 20_000)
		);
	}

	#[test]
	fn stats_written() {
		// The log as it is written over two minutes, at times of the
		// test's own choosing: nothing here waits.
		let dir = crate::testing::scratch("stats_written");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("stat.log");
		let mut writer = Writer::new(logger(&path));
		let mut tell = |told: String| panic!("{}", told);
		// The node begins at 15:07:21 of some day.
		let began = (20 * 86_400 + 15 * 3600 + 7 * 60 + 21) * 1000;
		let mut counts = Counts::default();
		writer.total(Duration::ZERO, &counts, &gauges(), &mut tell);
		for interval in 1..=12u64 {
			// Five requests in the first ten seconds, of 10 microseconds
			// each; none in the second; and so on, by turns.
			if interval % 2 == 1 {
				counts.requests += 5;
				counts.packets += 6;
				counts.latency += 50;
			}
			let at = When {
				ended: began + interval * 10_000,
				uptime: Duration::from_secs(interval * 10),
				span: Duration::from_millis(10_004),
			};
			writer.interval(&at, &counts, &gauges(), &mut tell);
		}

		let s = fs::read_to_string(&path).unwrap();
		// The lines that the log puts the time before, without it.
		let lines: Vec<String> = s
			.lines()
			.map(|line| match line.strip_prefix('[') {
				Some(rest) => format!("[time] {}", &rest[25..]),
				None => String::from(line),
			})
			.collect();
		let expected = "\
Uptime: 0:00:00           Requests___Packets____AvgLatency(us)_Peers_PeersLive_SendErrors_Ways____Sessions_Held___Evicted
[time] 0          0          -              3     2         0          0       0        0      0
-------------------------------------------------------------------------------------------------------------------------
10s ending 15:07:31:      5          6          10.0           3     2         0          0       0        0      0
10s ending 15:07:41:      0          0          -              3     2         0          0       0        0      0
10s ending 15:07:51:      5          6          10.0           3     2         0          0       0        0      0
10s ending 15:08:01:      0          0          -              3     2         0          0       0        0      0
10s ending 15:08:11:      5          6          10.0           3     2         0          0       0        0      0
10s ending 15:08:21:      0          0          -              3     2         0          0       0        0      0
Uptime: 0:01:00           Requests___Packets____AvgLatency(us)_Peers_PeersLive_SendErrors_Ways____Sessions_Held___Evicted
[time] 15         18         10.0           3     2         0          0       0        0      0
-------------------------------------------------------------------------------------------------------------------------
10s ending 15:08:31:      5          6          10.0           3     2         0          0       0        0      0
10s ending 15:08:41:      0          0          -              3     2         0          0       0        0      0
10s ending 15:08:51:      5          6          10.0           3     2         0          0       0        0      0
10s ending 15:09:01:      0          0          -              3     2         0          0       0        0      0
10s ending 15:09:11:      5          6          10.0           3     2         0          0       0        0      0
10s ending 15:09:21:      0          0          -              3     2         0          0       0        0      0
Uptime: 0:02:00           Requests___Packets____AvgLatency(us)_Peers_PeersLive_SendErrors_Ways____Sessions_Held___Evicted
[time] 30         36         10.0           3     2         0          0       0        0      0
-------------------------------------------------------------------------------------------------------------------------";
		assert_eq!(lines.join("\n"), expected);

		// A line that comes late, an interval having been missed, is
		// for all the time since the one before it.
		counts.requests += 7;
		let late = When {
			ended: began + 155_000,
			uptime: Duration::from_secs(155),
			span: Duration::from_millis(34_600),
		};
		writer.interval(&late, &counts, &gauges(), &mut tell);
		let s = fs::read_to_string(&path).unwrap();
		assert_eq!(
			s.lines().last().unwrap(),
			"35s ending 15:09:56:      7          0          0.0            3     2         0          0       0        0      0"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn stats_log_not_rotated() {
		// A log that cannot be put aside is told of as that: the line
		// is written all the same.
		let dir = crate::testing::scratch("stats_log_not_rotated");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("stat.log");
		let mut writer = Writer::new(Logger::new(Config {
			path: path.clone(),
			max_age: 0,
			max_size: 10,
			sync: false,
		}));
		let mut told = Vec::new();
		let counts = Counts::default();
		writer.total(Duration::ZERO, &counts, &gauges(), &mut into(&mut told));
		assert_eq!(told, Vec::<String>::new());
		// The file is taken away, so that there is none to put aside.
		fs::rename(&path, dir.join("away")).unwrap();
		writer.total(Duration::ZERO, &counts, &gauges(), &mut into(&mut told));
		assert_eq!(told.len(), 1, "{:?}", told);
		assert!(told[0].starts_with("Stat log cannot be rotated: "));
		assert!(!fs::read_to_string(&path).unwrap().is_empty());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn stats_log_fails() {
		// A log that cannot be written is told of, once, and again when
		// it can be.
		let dir = crate::testing::scratch("stats_log_fails");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		// The directory of the log is not there.
		let path = dir.join("missing").join("stat.log");
		let mut writer = Writer::new(logger(&path));
		let mut told = Vec::new();
		let counts = Counts::default();
		let at = |interval: u64| When {
			ended: interval * 10_000,
			uptime: Duration::from_secs(interval * 10),
			span: Duration::from_secs(10),
		};
		writer.total(Duration::ZERO, &counts, &gauges(), &mut into(&mut told));
		assert_eq!(told.len(), 1);
		assert!(
			told[0].starts_with("Stat log cannot be written: "),
			"{}",
			told[0]
		);
		for interval in 1..=7 {
			writer.interval(&at(interval), &counts, &gauges(), &mut into(&mut told));
		}
		assert_eq!(told.len(), 1);

		// Now it is.
		fs::create_dir_all(dir.join("missing")).unwrap();
		writer.interval(&at(8), &counts, &gauges(), &mut into(&mut told));
		assert_eq!(told[1..], ["Stat log is written again"]);
		for interval in 9..=12 {
			writer.interval(&at(interval), &counts, &gauges(), &mut into(&mut told));
		}
		assert_eq!(told.len(), 2);
		// What was written since: five intervals, and after the twelfth
		// the names, the line for all the time, and the dashes.
		let s = fs::read_to_string(&path).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines.len(), 8);
		assert!(lines[0].starts_with("10s ending 00:01:20: "));
		assert!(lines[5].starts_with("Uptime: 0:02:00   "));
		let _ = fs::remove_dir_all(&dir);
	}

	fn logger(path: &std::path::Path) -> Logger {
		Logger::new(Config {
			path: path.to_path_buf(),
			max_age: 0,
			max_size: 0,
			sync: false,
		})
	}
}
