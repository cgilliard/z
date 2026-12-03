//! The statistics of the node, and the log of them.
//!
//! The threads that listen count what they do, each count an atomic that
//! any of them adds to without waiting. One thread reads the counts every
//! ten seconds and writes a line for what was done in that time, and after
//! six of those, the names of the columns and a line for all that was done
//! since the node began:
//!
//! ```text
//! 10s ending 15:08:11:      3          3          76.0           1      2          3     3
//! 10s ending 15:08:21:      0          0          -              1      2          3     3
//! Uptime: 4:02:00           Requests___Packets____AvgLatency(us)_HeapMB_PeakHeapMB_Peers_PeersLive
//! [2026-11-24 15:08:21:658] 14,709     14,755     257.1          1      2          3     3
//! ------------------------------------------------------------------------------------------------
//! ```
//!
//! The counts are apart from the request log, which may leave requests
//! out: every request is counted, whether it was logged or not.

use crate::display;
use crate::error::Error;
use crate::logger::{Logger, Moment};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long the time is that a line tells of.
pub const INTERVAL: Duration = Duration::from_secs(10);
/// How many such lines there are before the line for all the time.
pub const INTERVALS: u32 = 6;

/// The width of what a line begins with: the time, or what it is of.
const LABEL_WIDTH: usize = 26;
/// The columns: the name of each, and its width with the space after it.
const COLUMNS: [(&str, usize); 7] = [
	("Requests", 11),
	("Packets", 11),
	("AvgLatency(us)", 15),
	("HeapMB", 7),
	("PeakHeapMB", 11),
	("Peers", 6),
	("PeersLive", 10),
];

/// What the threads that listen count.
#[derive(Default)]
pub struct Stats {
	/// The datagrams that were received.
	packets: AtomicU64,
	/// The requests that were done with.
	requests: AtomicU64,
	/// How long those requests took in all, in microseconds.
	latency: AtomicU64,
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

	/// The counts as they are now.
	pub fn counts(&self) -> Counts {
		Counts {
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
}

impl Counts {
	/// What was counted between `earlier` and this.
	fn since(&self, earlier: &Counts) -> Counts {
		Counts {
			packets: self.packets - earlier.packets,
			requests: self.requests - earlier.requests,
			latency: self.latency - earlier.latency,
		}
	}
}

/// What is not counted but looked at when a line is written: how things
/// stand at that moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gauges {
	/// The bytes allocated, and the most there have been at once.
	pub heap: u64,
	pub peak_heap: u64,
	/// The peers that the node knows of, and those of them that have
	/// answered since it started.
	pub peers: u64,
	pub peers_live: u64,
}

/// The values of a line, a column each: of what was counted in some
/// time, and of how things stood at the end of it.
fn values(counts: &Counts, gauges: &Gauges) -> [String; 7] {
	const MB: u64 = 1024 * 1024;
	let megabytes = |bytes: u64| display::commas((bytes + MB / 2) / MB);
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
		megabytes(gauges.heap),
		megabytes(gauges.peak_heap),
		display::commas(gauges.peers),
		display::commas(gauges.peers_live),
	]
}

/// A line of `cells`, a column each, after `label`. Each is as wide as
/// its column, made up with `fill`, but for the last, which ends the
/// line.
fn row(label: &str, cells: &[&str; 7], fill: char) -> String {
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

/// The time now, in milliseconds since the start of 1970.
fn now() -> u64 {
	let since = SystemTime::now().duration_since(UNIX_EPOCH);
	since.map_or(0, |since| since.as_millis() as u64)
}

/// How the log of statistics is written: how long the time is that a
/// line tells of, and how many such lines there are before the line for
/// all the time.
pub struct Schedule {
	pub interval: Duration,
	pub intervals: u32,
	/// How many lines for all the time are written before the writing
	/// stops: none, for a node, which does not stop.
	pub blocks: Option<u32>,
}

impl Default for Schedule {
	fn default() -> Self {
		Self {
			interval: INTERVAL,
			intervals: INTERVALS,
			blocks: None,
		}
	}
}

/// What the thread that writes the log of statistics does: writes to
/// `log` the names of the columns and a line for all the time, and then
/// by `schedule` a line for each interval, with the names and the line
/// for all the time again after each so many. The counts are those of
/// `stats`, and `gauges` is asked how things stand as each line is
/// written.
///
/// A line that cannot be written does not stop it. `tell` is told when
/// that begins, and why, and is told again when the log can be written
/// once more.
pub fn write(
	mut log: Logger,
	stats: &Stats,
	gauges: impl Fn() -> Gauges,
	schedule: Schedule,
	mut tell: impl FnMut(String),
) {
	let started = Instant::now();
	let mut failing = false;
	let mut told = |written: Result<(), Error>| match written {
		Err(err) if !failing => {
			failing = true;
			tell(format!("Stat log cannot be written: {}", err));
		}
		Ok(()) if failing => {
			failing = false;
			tell(String::from("Stat log is written again"));
		}
		_ => {}
	};
	let total = |log: &mut Logger| -> Result<(), Error> {
		log.log_no_header(&names_line(started.elapsed()))?;
		log.log(&total_line(&stats.counts(), &gauges()))?;
		log.log_no_header(&spacer())
	};
	told(total(&mut log));
	// The first interval is from when the node began.
	let mut last = Counts::default();
	let mut intervals = 0;
	let mut blocks = 0;
	while schedule.blocks.is_none_or(|limit| blocks < limit) {
		// Each interval ends when it should by the time the node began,
		// however long the writing of the one before it took.
		intervals += 1;
		let end = started + schedule.interval * intervals;
		thread::sleep(end.saturating_duration_since(Instant::now()));
		let counts = stats.counts();
		let secs = schedule.interval.as_secs();
		let line = interval_line(secs, now(), &counts.since(&last), &gauges());
		last = counts;
		let mut written = log.log_no_header(&line);
		if intervals % schedule.intervals == 0 {
			written = written.and(total(&mut log));
			blocks += 1;
		}
		told(written);
	}
}

#[cfg(test)]
mod test {
	use crate::logger::{Config, Logger};
	use crate::stats::{
		Counts, Gauges, Schedule, Stats, interval_line, names_line, spacer, total_line, write,
	};
	use std::sync::Arc;
	use std::sync::mpsc;
	use std::time::Duration;
	use std::{env, fs, thread};

	const MB: u64 = 1024 * 1024;

	fn gauges() -> Gauges {
		Gauges {
			heap: 4753 * MB,
			peak_heap: 9326 * MB,
			peers: 3,
			peers_live: 2,
		}
	}

	#[test]
	fn stats_lines() {
		// As they are in a log, one above the other.
		let all = Counts {
			requests: 14_693,
			packets: 14_739,
			latency: 3_781_978,
		};
		let some = Counts {
			requests: 5,
			packets: 6,
			latency: 27,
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
[2026-11-24 15:07:21:658] 14,693     14,739     257.4          4,753  9,326      3     2
------------------------------------------------------------------------------------------------
10s ending 15:07:31:      5          6          5.4            4,753  9,326      3     2
10s ending 15:07:41:      0          0          -              4,753  9,326      3     2
Uptime: 4:02:00           Requests___Packets____AvgLatency(us)_HeapMB_PeakHeapMB_Peers_PeersLive";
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
		};
		assert_eq!(line(&counts(0, 0), &gauges())[2], "-");
		assert_eq!(line(&counts(1, 0), &gauges())[2], "0.0");
		assert_eq!(line(&counts(3, 10), &gauges())[2], "3.3");
		assert_eq!(line(&counts(3, 11), &gauges())[2], "3.7");
		assert_eq!(line(&counts(2, 2_469_135), &gauges())[2], "1,234,567.5");
		// Memory is in whole megabytes, to the nearest.
		let heap = |heap, peak_heap| Gauges {
			heap,
			peak_heap,
			peers: 1_000,
			peers_live: 0,
		};
		let found = line(&counts(1, 1), &heap(MB / 2 - 1, MB / 2));
		assert_eq!(found[3..], ["0", "1", "1,000", "0"]);
		let found = line(&counts(1, 1), &heap(3 * MB, 1234 * MB + 1));
		assert_eq!(found[3..5], ["3", "1,234"]);

		// A value wider than its column has a space after it still.
		let wide = Counts {
			requests: 1_000_000_000_000,
			packets: 1_000_000_000_001,
			latency: 0,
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

		let earlier = Counts {
			packets: 4,
			requests: 1000,
			latency: 8_000,
		};
		let since = counts.since(&earlier);
		assert_eq!(
			(since.packets, since.requests, since.latency),
			(4000, 3000, 20_000)
		);
	}

	#[test]
	fn stats_written() {
		let dir = env::temp_dir().join("stats_written");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("stat.log");
		let log = Logger::logger(Config {
			path: path.clone(),
			max_age: 0,
			max_size: 0,
			sync: false,
		});
		// Three intervals to a line for all the time, and two of those.
		let schedule = Schedule {
			interval: Duration::from_millis(20),
			intervals: 3,
			blocks: Some(2),
		};
		let stats = Stats::default();
		for _ in 0..5 {
			stats.packet();
			stats.request(Duration::from_micros(10));
		}
		write(log, &stats, gauges, schedule, |told| panic!("{}", told));

		let s = fs::read_to_string(&path).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines.len(), 3 + 2 * (3 + 3));
		let names = "Requests___Packets____AvgLatency(us)_HeapMB_PeakHeapMB_Peers_PeersLive";
		let values = "4,753  9,326      3     2";
		// It begins with the names and what there is so far.
		assert!(lines[0].starts_with("Uptime: 0:00:00           Requests___"));
		assert!(lines[1].starts_with('['));
		let total = format!("] 5          5          10.0           {}", values);
		assert!(lines[1].ends_with(&total), "{}", lines[1]);
		assert_eq!(lines[2], "-".repeat(96));
		for block in 0..2 {
			let at = 3 + block * 6;
			// The first interval has what was counted before it, and the
			// others nothing.
			for (i, line) in lines[at..at + 3].iter().enumerate() {
				assert!(line.starts_with("0s ending "), "{}", line);
				let counted = match (block, i) {
					(0, 0) => "5          5          10.0           ",
					_ => "0          0          -              ",
				};
				assert_eq!(line[26..], format!("{}{}", counted, values));
			}
			assert!(lines[at + 3].starts_with("Uptime: 0:00:00   "));
			assert!(lines[at + 3].ends_with(names));
			assert!(lines[at + 4].ends_with(&total), "{}", lines[at + 4]);
			assert_eq!(lines[at + 5], "-".repeat(96));
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn stats_log_fails() {
		// A log that cannot be written is told of, once, and again when
		// it can be.
		let dir = env::temp_dir().join("stats_log_fails");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("missing").join("stat.log");
		let log = Logger::logger(Config {
			path: path.clone(),
			max_age: 0,
			max_size: 0,
			sync: false,
		});
		let schedule = Schedule {
			interval: Duration::from_millis(20),
			intervals: 2,
			blocks: Some(3),
		};
		let (tell, told) = mpsc::channel();
		let made = dir.join("missing");
		let writer = thread::spawn(move || {
			let stats = Stats::default();
			write(log, &stats, gauges, schedule, |line| {
				tell.send(line).unwrap()
			});
		});
		let wait = Duration::from_secs(5);
		let first = told.recv_timeout(wait).unwrap();
		assert!(
			first.starts_with("Stat log cannot be written: "),
			"{}",
			first
		);
		fs::create_dir_all(&made).unwrap();
		assert_eq!(
			told.recv_timeout(wait).unwrap(),
			"Stat log is written again"
		);
		writer.join().unwrap();
		assert!(told.try_recv().is_err());
		assert!(fs::read_to_string(&path).unwrap().lines().count() >= 4);
		let _ = fs::remove_dir_all(&dir);
	}
}
