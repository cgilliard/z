//! The node at the size of a chain that has run for years: what it needs,
//! measured. Built only with the `dev` feature, as it runs nodes of a dev
//! network (`tabminer::dev`), and run by hand:
//!
//! ```text
//! cargo test --release --features dev --test scale -- --ignored --nocapture --test-threads 1
//! ```
//!
//! A state of `TABMINER_SCALE_OUTPUTS` unspent outputs, one each
//! `TABMINER_SCALE_SPACING` positions (2,000,000 and 5, where nothing is
//! said), is made at once behind the chain's first block
//! (`--debug-fill-outputs`): and full blocks, each of two million bytes
//! with thirty thousand spends of that state and as many new outputs, are
//! made and applied on it; and a new node, which has only the root of the
//! state (`--debug-genesis-outputs`), takes the state from the one that
//! has it, by the chain's proof, and then the blocks after it. Every push
//! runs it at 2,000,000 outputs; every night, at 180,000,000, somewhat
//! more than Bitcoin's (`.github/workflows/scale.yml`).
//!
//! Another is of the pool, at the pace of a network of full blocks and
//! more: a node with that state is sent transactions, made and signed by
//! a second node as fast as `TABMINER_SCALE_LOAD` a second (50, where
//! nothing is said), each spending an output that the chain began with
//! (`--debug-load`). For a while no block is mined, and the pool fills
//! and has no room; then a block is mined each minute, of what it holds.
//! What is measured is whether the node takes them as fast as they come,
//! how long each takes to reach it, what the pool comes to and lets go
//! of, and what both nodes need.
//!
//! And one is of a node that many peers ask for each block that it mines,
//! as a seed of a network is: as many peers as it has room for, each of an
//! address of its own on this machine, made by the test itself (a
//! "swarm", [`Swarm`]): each greets the node as a node does, is told of
//! its blocks, and asks for each whole, but keeps nothing and tells
//! nothing, so that each comes from the node alone. What is measured is
//! how long every peer took to have each block, and what the node needed
//! to serve them. Only on Linux, where every address of 127.0.0.0/8 is
//! this machine's own.
//!
//! A third test is of the chain's length, not the state's size: a chain
//! of a year of blocks (`TABMINER_SCALE_BLOCKS`, or 144 x 365 = 52,560)
//! is made at once (`--debug-blocks`), of empty blocks, and a new node
//! takes its headers. It is of the network of the main network's work
//! (`--network dev-main-work`), at a target that every result meets: so
//! the work of every header is done again in full, from the seed's text,
//! as on the main network, and what that costs is what is measured.
//!
//! And one is not of the size but of what holds a new node that takes the
//! state from one peer, at a size of its own (6,000,000 outputs): it fails
//! where that peer refused to read for it for what it had read for it
//! already, where the state came slowly, or where the blocks after the
//! state came long after it.
//!
//! The nodes listen on ports of 37379 to 37399 of this machine, and keep
//! what they keep under the system's directory for what is passing
//! (`TMPDIR`, or `TMP` on Windows): which needs room for the state, twice
//! over for the second test, some 75 bytes an output each time. It is
//! taken away after, unless `TABMINER_SCALE_KEEP` is set.
//!
//! A node is said to need a gigabyte of memory: with
//! `TABMINER_SCALE_MEMORY_MOST` set, to so many megabytes, a test fails if
//! a node of it had more of its own than that, as the workflows set it.
//!
//! Each test prints what it measured as `SCALE` lines, a thing a line, to
//! be read and compared between runs: `SCALE <test> <what> <value>`. The
//! last of them say what the machine had left, of disk and of memory: so
//! that a run on a machine with little says so. What is not measured here
//! is proving, which a dev network has none of.

#![cfg(feature = "dev")]

use std::collections::HashSet;
use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const TABMINER: &str = env!("CARGO_BIN_EXE_tabminer");

/// How many blocks a node of these tests can take back, and keeps the
/// states after: how far under the last block a new node begins from,
/// and how far behind it is to be to begin so.
const KEPT: &str = "8";
const SYNC_POINT: &str = "4";
const SYNC_BEHIND: &str = "8";

/// The ports that the nodes of these tests listen on.
const PORTS: std::ops::RangeInclusive<u16> = 37379..=37399;

/// The most outputs and spends a block mined here is to have: more than
/// fit, so that every block is full.
const FULL: &str = "100000,100000";

fn number(name: &str, or: u64) -> u64 {
	let set = std::env::var(name).ok();
	set.and_then(|value| value.replace(',', "").parse().ok())
		.unwrap_or(or)
}

/// The size of the state: `TABMINER_SCALE_OUTPUTS`, or 2,000,000.
fn outputs() -> u64 {
	number("TABMINER_SCALE_OUTPUTS", 2_000_000)
}

/// One output each this many positions: `TABMINER_SCALE_SPACING`, or 5,
/// the positions between as if their outputs were spent long ago.
fn spacing() -> u64 {
	number("TABMINER_SCALE_SPACING", 5)
}

/// How long a step that grows with the state may take: an hour, and a
/// minute for every million outputs.
fn scaled(n: u64) -> Duration {
	Duration::from_secs(3600 + 60 * (n / 1_000_000))
}

/// The longest that a full block may take to be applied, on a state of
/// `n` outputs: half a minute, and half a second more for every million.
fn apply_bound(n: u64) -> f64 {
	30.0 + 0.5 * (n / 1_000_000) as f64
}

fn report(test: &str, what: &str, value: impl std::fmt::Display) {
	println!("SCALE {} {} {}", test, what, value);
}

/// The most memory of its own that a node of these tests is to have, in
/// megabytes, if it is said (`TABMINER_SCALE_MEMORY_MOST`).
fn said_most() -> Option<u64> {
	std::env::var("TABMINER_SCALE_MEMORY_MOST")
		.ok()?
		.parse()
		.ok()
}

/// The memory of the process `id`, in megabytes, as the system says it:
/// the most that it has had resident, and what of it is its own now (not
/// the files that it maps). None, once the process has ended, or where
/// the system does not say.
#[cfg(target_os = "linux")]
fn memory_of(id: u32) -> Option<(u64, u64)> {
	let status = fs::read_to_string(format!("/proc/{}/status", id)).ok()?;
	let kb = |what: &str| {
		let line = status.lines().find(|line| line.starts_with(what))?;
		line.split_whitespace().nth(1)?.parse::<u64>().ok()
	};
	Some((kb("VmHWM:")? / 1000, kb("RssAnon:")? / 1000))
}

/// The same, on macOS: what is resident, as `ps` says it, and what the
/// system holds the process to account for, as `top` says it (`MEM`:
/// a number and its unit, as `412M`, with a sign after it where it has
/// changed).
#[cfg(target_os = "macos")]
fn memory_of(id: u32) -> Option<(u64, u64)> {
	let said = |program: &str, args: &[&str]| {
		let out = Command::new(program).args(args).output().ok()?;
		Some(String::from_utf8_lossy(&out.stdout).into_owned())
	};
	let id = id.to_string();
	let resident = said("ps", &["-o", "rss=", "-p", &id])?;
	let resident = resident.trim().parse::<u64>().ok()? / 1000;
	let top = said("top", &["-l", "1", "-pid", &id, "-stats", "mem"])?;
	let last = top.lines().rev().find(|line| !line.trim().is_empty())?;
	let last = last.trim().trim_end_matches(['+', '-']);
	let (number, unit) = last.split_at(last.len().checked_sub(1)?);
	let number = number.parse::<f64>().ok()?;
	let own = match unit {
		"B" => number / 1e6,
		"K" => number / 1e3,
		"M" => number,
		"G" => number * 1e3,
		_ => return None,
	};
	Some((resident, own as u64))
}

/// The same, on Windows: the most that it has had in memory at once, and
/// what it has that is its own alone, as the system says them of a
/// process.
#[cfg(windows)]
fn memory_of(id: u32) -> Option<(u64, u64)> {
	let ask = format!(
		"$p = Get-Process -Id {}; \"$($p.PeakWorkingSet64) $($p.PrivateMemorySize64)\"",
		id
	);
	let out = Command::new("powershell")
		.args(["-NoProfile", "-Command", &ask])
		.output()
		.ok()?;
	let said = String::from_utf8_lossy(&out.stdout).into_owned();
	let mut bytes = said.split_whitespace().map(|bytes| bytes.parse::<u64>());
	let (resident, own) = (bytes.next()?.ok()?, bytes.next()?.ok()?);
	Some((resident / 1_000_000, own / 1_000_000))
}

/// And on any other system, nothing is said.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn memory_of(_: u32) -> Option<(u64, u64)> {
	None
}

/// On macOS, how the heap of the process `id` is, as `vmmap` says it:
/// the lines of its summary of what the system holds the process to
/// account for, and of each zone of the allocator (what is in them, and
/// how much of that is free and held). So it is seen whether the memory
/// that macOS counts a node's, past what other systems do, is in use or
/// is held by the allocator after it was freed. Elsewhere, nothing.
fn heap_of(id: u32) -> Option<String> {
	if !cfg!(target_os = "macos") {
		return None;
	}
	let out = Command::new("vmmap")
		.args(["-summary", &id.to_string()])
		.output()
		.ok()?;
	let said = String::from_utf8_lossy(&out.stdout);
	let wanted = |line: &&str| {
		["footprint", "MALLOC", "Malloc", "TOTAL", "FRAG", "ZONE"]
			.iter()
			.any(|word| line.contains(word))
	};
	let lines: Vec<&str> = said.lines().filter(wanted).collect();
	(!lines.is_empty()).then(|| lines.join("\n"))
}

/// The seconds of a processor that the process `id` has had, all its
/// threads together, as the system says it: on Linux, in its file, in
/// ticks of the clock (as `getconf CLK_TCK` says them); on macOS, as `ps`
/// says it, as `m:ss.cc` or `h:mm:ss.cc`; on Windows, as the system says
/// it of a process. None, where it does not.
fn cpu_of(id: u32) -> Option<f64> {
	#[cfg(target_os = "linux")]
	{
		static TICKS: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
		let ticks = *TICKS.get_or_init(|| {
			let out = Command::new("getconf").arg("CLK_TCK").output();
			let said = out
				.ok()
				.map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string());
			said.and_then(|said| said.parse().ok()).unwrap_or(100.0)
		});
		let stat = fs::read_to_string(format!("/proc/{}/stat", id)).ok()?;
		// (After the name, which is between brackets and may have spaces.)
		let rest = stat.rsplit_once(')')?.1;
		let fields: Vec<&str> = rest.split_whitespace().collect();
		let (user, system): (f64, f64) =
			(fields.get(11)?.parse().ok()?, fields.get(12)?.parse().ok()?);
		Some((user + system) / ticks)
	}
	#[cfg(target_os = "macos")]
	{
		let out = Command::new("ps")
			.args(["-o", "cputime=", "-p", &id.to_string()])
			.output()
			.ok()?;
		let said = String::from_utf8_lossy(&out.stdout).trim().to_string();
		let parts: Vec<f64> = said
			.split(':')
			.filter_map(|part| part.parse().ok())
			.collect();
		parts
			.iter()
			.copied()
			.reduce(|so_far, next| so_far * 60.0 + next)
	}
	#[cfg(windows)]
	{
		let ask = format!("(Get-Process -Id {}).TotalProcessorTime.TotalSeconds", id);
		let out = Command::new("powershell")
			.args(["-NoProfile", "-Command", &ask])
			.output()
			.ok()?;
		String::from_utf8_lossy(&out.stdout).trim().parse().ok()
	}
	#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
	{
		let _ = id;
		None
	}
}

/// A port of [`PORTS`] that nothing listens on, and that no other node of
/// these tests was given.
fn free_port() -> u16 {
	static GIVEN: Mutex<Option<HashSet<u16>>> = Mutex::new(None);
	let mut given = GIVEN
		.lock()
		.unwrap_or_else(|poisoned| poisoned.into_inner());
	let given = given.get_or_insert_with(HashSet::new);
	for port in PORTS {
		if !given.contains(&port) && UdpSocket::bind(("127.0.0.1", port)).is_ok() {
			given.insert(port);
			return port;
		}
	}
	panic!("no port of {:?} is free", PORTS);
}

/// The number that the log says, with commas, as a number.
fn said(text: &str) -> Option<u64> {
	text.replace(',', "").parse().ok()
}

/// A number as the log says it: in threes, with commas.
fn commas(n: u64) -> String {
	let digits = n.to_string();
	let mut out = String::new();
	for (at, digit) in digits.chars().enumerate() {
		if at > 0 && (digits.len() - at).is_multiple_of(3) {
			out.push(',');
		}
		out.push(digit);
	}
	out
}

/// The word of `line` before `label`, as a number: `1,980,010 bytes`.
fn before(line: &str, label: &str) -> Option<u64> {
	said(line[..line.find(label)?].split_whitespace().last()?)
}

/// The seconds that `line` says after `label`: `applied in 0.427 s`.
fn secs_after(line: &str, label: &str) -> Option<f64> {
	let rest = &line[line.find(label)? + label.len()..];
	let mut digits = rest.split(|c: char| !(c.is_ascii_digit() || c == '.'));
	digits.find(|digits| !digits.is_empty())?.parse().ok()
}

/// The median and the greatest of `secs`.
fn spread(mut secs: Vec<f64>) -> (f64, f64) {
	secs.sort_by(f64::total_cmp);
	match secs.last() {
		Some(most) => (secs[secs.len() / 2], *most),
		None => (0.0, 0.0),
	}
}

/// The bytes on disk of what is under `dir`: as the blocks of a file are,
/// where that is known, so that a file with holes in it counts as what it
/// holds.
fn dir_size(dir: &Path) -> u64 {
	let Ok(entries) = fs::read_dir(dir) else {
		return 0;
	};
	let size = |entry: fs::DirEntry| match entry.metadata() {
		Ok(meta) if meta.is_dir() => dir_size(&entry.path()),
		#[cfg(unix)]
		Ok(meta) => std::os::unix::fs::MetadataExt::blocks(&meta) * 512,
		#[cfg(not(unix))]
		Ok(meta) => meta.len(),
		Err(_) => 0,
	};
	entries.flatten().map(size).sum()
}

/// A node that a test runs: ended with the test, however that ends, and
/// its directory taken away.
struct Node {
	name: &'static str,
	child: Child,
	dir: PathBuf,
	listen: String,
	/// The most memory that it was seen to have, in megabytes: all of it,
	/// and what of it is its own (not the files that it maps), as each
	/// system says them ([`memory_of`]).
	resident: Arc<AtomicU64>,
	own: Arc<AtomicU64>,
	/// On macOS, how its heap was, near the most memory that it was seen
	/// to have ([`heap_of`]).
	heap: Arc<Mutex<String>>,
	/// How many lines of its main log have been shown.
	shown: usize,
}

impl Drop for Node {
	fn drop(&mut self) {
		let _ = self.child.kill();
		let _ = self.child.wait();
		if std::env::var_os("TABMINER_SCALE_KEEP").is_none() {
			let _ = fs::remove_dir_all(&self.dir);
		}
	}
}

impl Node {
	/// A node called `name` of the test `test`, on the network `network`,
	/// told `args` besides what every node of these tests is told.
	fn start(network: &str, name: &'static str, test: &str, args: &[&str]) -> Node {
		let dir = std::env::temp_dir().join(format!(
			"tabminer-scale-{}-{}-{}",
			test,
			name,
			std::process::id()
		));
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let listen = format!("127.0.0.1:{}", free_port());
		Node::run(network, name, dir, listen, args)
	}

	/// The node ended, and begun again over what it kept, told `args`
	/// in the place of what it was told: its log goes on from where it
	/// was.
	fn again(mut self, network: &str, args: &[&str]) -> Node {
		let _ = self.child.kill();
		let _ = self.child.wait();
		let (dir, listen) = (self.dir.clone(), self.listen.clone());
		let (name, shown) = (self.name, self.shown);
		// (Its directory is not taken away with it.)
		std::mem::forget(self);
		let mut node = Node::run(network, name, dir, listen, args);
		node.shown = shown;
		node
	}

	/// A node called `name` over the directory `dir`, listening at
	/// `listen`.
	fn run(network: &str, name: &'static str, dir: PathBuf, listen: String, args: &[&str]) -> Node {
		let child = Command::new(TABMINER)
			.args([
				"--network",
				network,
				"--no-prompt",
				"--no-wallet",
				"--no-seeds",
			])
			.args(["--max-undo-blocks", KEPT, "--sync-point", SYNC_POINT])
			.args(["--sync-behind", SYNC_BEHIND, "--main-log-max-size", "0"])
			.args([
				"--data-path",
				&dir.display().to_string(),
				"--listener",
				&listen,
			])
			.args(args)
			.stdin(Stdio::null())
			.stdout(Stdio::null())
			.stderr(Stdio::null())
			.spawn()
			.unwrap();
		// Its memory as the system sees it, while it runs: every second
		// on Linux, which says it in a file, and every other second where
		// a program is run to ask.
		let (resident, own) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
		let (all, anon) = (Arc::clone(&resident), Arc::clone(&own));
		let id = child.id();
		let heap = Arc::new(Mutex::new(String::new()));
		let at_most = Arc::clone(&heap);
		thread::spawn(move || {
			let mut looked = 0;
			while let Some((resident, own)) = memory_of(id) {
				all.fetch_max(resident, Ordering::Relaxed);
				anon.fetch_max(own, Ordering::Relaxed);
				// (And on macOS, how its heap is, each time that it has had
				// fifty megabytes more than when that was last looked at:
				// so that what is said is of about the most it had.)
				if own >= looked + 50
					&& let Some(said) = heap_of(id)
				{
					looked = own;
					*at_most.lock().unwrap() = said;
				}
				let pause = if cfg!(target_os = "linux") { 1 } else { 2 };
				thread::sleep(Duration::from_secs(pause));
			}
		});
		Node {
			name,
			child,
			dir,
			listen,
			resident,
			own,
			heap,
			shown: 0,
		}
	}

	fn log(&self) -> String {
		fs::read_to_string(self.dir.join("main.log")).unwrap_or_default()
	}

	/// The lines of its main log that have `text` in them.
	fn lines(&self, text: &str) -> Vec<String> {
		let log = self.log();
		log.lines()
			.filter(|line| line.contains(text))
			.map(str::to_string)
			.collect()
	}

	/// Shows what its main log has said since it was last shown, after
	/// the node's name: but its configuration, which is long.
	fn show(&mut self) {
		let log = self.log();
		// (Not a last line that is still being written.)
		let whole = log.matches('\n').count();
		for line in log.lines().take(whole).skip(self.shown) {
			let setting = line.starts_with('[')
				&& line.split("] ").nth(1).is_some_and(|rest| {
					let name = rest.split(':').next().unwrap_or("");
					!name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
				});
			// (Nor a line for each transaction, of which there are many a
			// second where the pool is tried.)
			let each = line.contains("] Transaction ");
			if !setting && !each && !line.starts_with("---") {
				println!("{:>6} | {}", self.name, line);
			}
		}
		self.shown = self.shown.max(whole);
	}

	/// The last lines of its main log, to be shown with a failure.
	fn tail(&self) -> String {
		let log = self.log();
		let lines: Vec<&str> = log.lines().collect();
		lines[lines.len().saturating_sub(40)..].join("\n")
	}

	/// Fails the test with `why`, and the last lines of the node's log.
	fn fail(&self, why: &str) -> ! {
		panic!(
			"{}: {}\n--- the last of its log:\n{}",
			self.name,
			why,
			self.tail()
		)
	}

	/// Waits until its main log has `count` lines with `text` in them, and
	/// gives them: the test fails if `within` passes first, or the node
	/// ends, or says that something cannot be done.
	fn wait(&mut self, text: &str, count: usize, within: Duration) -> Vec<String> {
		let began = Instant::now();
		loop {
			self.show();
			let lines = self.lines(text);
			if lines.len() >= count {
				return lines;
			}
			for wrong in ["Cannot ", "was not taken", "is not made", "does not hold"] {
				if let Some(line) = self.lines(wrong).first() {
					self.fail(line);
				}
			}
			if let Ok(Some(ended)) = self.child.try_wait() {
				let why = format!(
					"ended ({}) before it said '{}' {} times",
					ended, text, count
				);
				self.fail(&why);
			}
			if began.elapsed() > within {
				let why = format!(
					"said '{}' {} of {} times in {:?}",
					text,
					lines.len(),
					count,
					within
				);
				self.fail(&why);
			}
			thread::sleep(Duration::from_millis(200));
		}
	}

	/// The memory that is its own now, in megabytes.
	fn own_now(&self) -> Option<u64> {
		memory_of(self.child.id()).map(|(_, own)| own)
	}

	/// The seconds of a processor that it has had so far ([`cpu_of`]).
	fn cpu_now(&self) -> Option<f64> {
		cpu_of(self.child.id())
	}

	/// Says what the node used: memory, and disk.
	fn report(&self, test: &str, who: &str) {
		let seen = [
			("peak_resident_mb", &self.resident),
			("peak_own_memory_mb", &self.own),
		];
		for (what, seen) in seen {
			if seen.load(Ordering::Relaxed) > 0 {
				report(
					test,
					&format!("{}_{}", who, what),
					seen.load(Ordering::Relaxed),
				);
			}
		}
		// A node is to need no more memory of its own than is said, where
		// that is said (`TABMINER_SCALE_MEMORY_MOST`, in megabytes): what a
		// node is said to need is held to here, at the size of these tests.
		let own = self.own.load(Ordering::Relaxed);
		if let Some(most) = said_most().filter(|most| own > *most) {
			panic!(
				"{}: the {} node had {} MB of memory of its own, and is to have {} at the most",
				test, who, own, most
			);
		}
		for line in self.heap.lock().unwrap().lines() {
			println!("HEAP {} {} | {}", test, who, line);
		}
		let mb = |bytes: u64| bytes / 1_000_000;
		report(test, &format!("{}_disk_mb", who), mb(dir_size(&self.dir)));
		let file = |name: &str| fs::metadata(self.dir.join(name)).map_or(0, |meta| meta.len());
		report(test, &format!("{}_state_mb", who), mb(file("state")));
		report(test, &format!("{}_store_mb", who), mb(file("store")));
	}
}

/// Says what the machine has left, of disk where the nodes' directories
/// were and of memory: so that a run on a machine with little says so.
fn report_left(test: &str) {
	#[cfg(unix)]
	let free = Command::new("df")
		.arg("-Pk")
		.arg(std::env::temp_dir())
		.output()
		.ok()
		.and_then(|out| {
			let text = String::from_utf8_lossy(&out.stdout).into_owned();
			text.lines()
				.nth(1)?
				.split_whitespace()
				.nth(3)?
				.parse::<u64>()
				.ok()
		});
	#[cfg(not(unix))]
	let free = {
		let ask = format!(
			"(Get-Item '{}').PSDrive.Free",
			std::env::temp_dir().display()
		);
		let said = Command::new("powershell")
			.args(["-NoProfile", "-Command", &ask])
			.output();
		let said = said
			.ok()
			.map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string());
		said.and_then(|bytes| bytes.parse::<u64>().ok())
			.map(|bytes| bytes / 1000)
	};
	if let Some(kb) = free {
		report(test, "machine_disk_available_mb", kb / 1000);
	}
	let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
	let kb = |what: &str| {
		let line = meminfo.lines().find(|line| line.starts_with(what))?;
		line.split_whitespace().nth(1)?.parse::<u64>().ok()
	};
	if let (Some(total), Some(available)) = (kb("MemTotal:"), kb("MemAvailable:")) {
		report(test, "machine_memory_mb", total / 1000);
		report(test, "machine_memory_available_mb", available / 1000);
	}
}

/// A node that has the state of `n` outputs, making full blocks on it up
/// to the height `blocks`: and how long it took until it was ready, which
/// is how long the state took to make and write.
fn filled(test: &'static str, n: u64, blocks: u64) -> (Node, Duration) {
	filled_with(test, n, blocks, &[])
}

/// The same, the node told `more` besides.
fn filled_with(test: &'static str, n: u64, blocks: u64, more: &[&str]) -> (Node, Duration) {
	let began = Instant::now();
	let (state, blocks) = (format!("{},{}", n, spacing()), blocks.to_string());
	let args = [
		"--debug-fill-outputs",
		&state,
		"--debug-fill",
		FULL,
		"--blocks",
		&blocks,
	];
	// (Served as fast as it is asked: what is measured is the node, and
	// not the pace that it keeps for a network of many.)
	let args = [&args[..], &["--serve-chunks-per-second", "1048576"], more].concat();
	let mut node = Node::start("dev", "server", test, &args);
	node.wait("Server is ready!", 1, scaled(n));
	(node, began.elapsed())
}

/// Full blocks, each of two million bytes with thirty thousand spends,
/// are made and applied on a state of `TABMINER_SCALE_OUTPUTS`: how long
/// making and applying each takes, and what the node needed.
#[test]
#[ignore = "slow: run by .github/workflows/ci.yml, and nightly at full size by scale.yml"]
fn a_full_block_applies_on_a_large_state() {
	const T: &str = "full-block";
	let (n, blocks) = (outputs(), 10);
	let (mut node, ready) = filled(T, n, blocks);
	report(T, "outputs", n);
	report(T, "spacing", spacing());
	report(T, "fill_secs", format!("{:.1}", ready.as_secs_f64()));
	report(T, "filled_disk_mb", dir_size(&node.dir) / 1_000_000);
	let built = node.wait(", built in ", blocks as usize, scaled(n));
	node.wait(&format!("Chain is at height {}: ", blocks), 1, scaled(n));
	// Every one of them full: within a part in a hundred of the most that
	// a body may be, where there are outputs enough to spend.
	for line in &built {
		let (bytes, spends) = (before(line, " bytes"), before(line, " spends"));
		let full = n < blocks * 31_000 || bytes.is_some_and(|bytes| bytes > 1_980_000);
		if !full || spends.is_none_or(|spends| spends == 0) {
			node.fail(&format!("not a full block: {}", line));
		}
	}
	let first = &built[0];
	report(T, "block_bytes", before(first, " bytes").unwrap());
	report(T, "block_spends", before(first, " spends").unwrap());
	report(T, "block_outputs", before(first, " outputs").unwrap());
	let mut most = 0.0;
	for (what, label) in [("build", "built in "), ("apply", "applied in ")] {
		let secs: Vec<f64> = built
			.iter()
			.filter_map(|line| secs_after(line, label))
			.collect();
		let (median, max) = spread(secs);
		report(
			T,
			&format!("{}_median_secs", what),
			format!("{:.3}", median),
		);
		report(T, &format!("{}_max_secs", what), format!("{:.3}", max));
		most = max;
	}
	node.show();
	node.report(T, "node");
	report_left(T);
	assert!(
		most < apply_bound(n),
		"a block took {:.1} s to apply, more than {:.1} s",
		most,
		apply_bound(n)
	);
}

/// A new node takes a state of `TABMINER_SCALE_OUTPUTS` from the one node
/// that has it, by the chain's proof, and the full blocks after it: how
/// long it takes, and what both needed.
#[test]
#[ignore = "slow: run by .github/workflows/ci.yml, and nightly at full size by scale.yml"]
fn a_fresh_node_fast_syncs_a_large_state() {
	const T: &str = "fast-sync";
	// More blocks than a node takes back: the first of them can no longer
	// be had as blocks, and the new node is to take the state.
	let (n, blocks) = (outputs(), 12u64);
	let (mut server, ready) = filled(T, n, blocks);
	report(T, "outputs", n);
	report(T, "spacing", spacing());
	report(T, "fill_secs", format!("{:.1}", ready.as_secs_f64()));
	let last = server.wait(&format!("Mined block {}: ", blocks), 1, scaled(n));
	let tip = last[0].rsplit(": ").next().unwrap().to_string();
	server.wait(&format!("Chain is at height {}: ", blocks), 1, scaled(n));
	let point = blocks - SYNC_POINT.parse::<u64>().unwrap();
	let from = server.lines(&format!("Mined block {}: ", point));
	let from = from[0].rsplit(": ").next().unwrap().to_string();

	let began = Instant::now();
	let state = format!("{},{}", n, spacing());
	let args = [
		"--no-mine",
		"--debug-genesis-outputs",
		&state,
		"--peer",
		&server.listen,
	];
	let mut new = Node::start("dev", "new", T, &args);
	new.wait("Server is ready!", 1, scaled(n));
	let ready = began.elapsed();
	let begun = new.wait("Chain begun from the proof of block ", 1, scaled(n));
	let taken = began.elapsed();
	// Begun from the block that far under the last, once.
	if begun.len() != 1 || !begun[0].ends_with(&from) {
		new.fail(&format!(
			"begun from another than block {} ({}): {:?}",
			point, from, begun
		));
	}
	// And then the blocks after it, full ones, to the same last block.
	new.wait(
		&format!("Chain is at height {}: block {}", blocks, tip),
		1,
		scaled(n),
	);
	let synced = began.elapsed();
	// (Each line of those that it applied together, and how long it took
	// for each.)
	let applied = new.lines("debug apply: ");
	let each =
		// (By how many were applied together, as the line says after how
		// many are in mind: "… and 2 blocks in mind, 4 blocks applied in
		// 14.434 s".)
		|line: &String| Some(secs_after(line, "applied in ")? / before(line, " blocks applied")? as f64);
	let (median, max) = spread(applied.iter().filter_map(each).collect());

	// The first is what only a node of these tests does: making the root
	// of a state that it is to take. The rest are counted from when it was
	// ready, as for a node of a network.
	report(T, "root_secs", format!("{:.1}", ready.as_secs_f64()));
	report(
		T,
		"state_taken_secs",
		format!("{:.1}", (taken - ready).as_secs_f64()),
	);
	report(
		T,
		"synced_secs",
		format!("{:.1}", (synced - ready).as_secs_f64()),
	);
	// How long the new node took to apply each of the full blocks that it
	// was sent: a node that did not make them, and had read none of what
	// they spend.
	report(T, "apply_median_secs", format!("{:.3}", median));
	report(T, "apply_max_secs", format!("{:.3}", max));
	server.show();
	new.show();
	server.report(T, "server");
	new.report(T, "new");
	report_left(T);
}

/// How many outputs the state is of that a new node takes, in the test of
/// what holds it ([`a_fresh_node_takes_a_state_at_pace`]): enough pieces
/// (some thirty thousand) that what may be read for a host at once (the
/// node's `READ_BURST`, forty-eight megabytes) is a small part.
const AT_PACE_OUTPUTS: u64 = 6_000_000;

/// The fewest pieces a second that the state is to come at, in that test:
/// a floor for what is far amiss, beside the count of what was not read
/// for what had been, which is what tells of a node held by the reading.
/// A node that took it from one peer, held by nothing but the way and the
/// work, took it at some two and a half thousand pieces a second here, and
/// the CI's machines took a larger state at some four thousand. Held by
/// what was read for it, it came at some eleven hundred (every piece
/// counted, at sixteen megabytes a second), and counted as the most bytes
/// a piece has, at some two hundred and fifty. Four hundred leaves room
/// for a machine six times slower than this one, and is still above that.
const AT_PACE_PIECES_LEAST: f64 = 400.0;

/// The longest that the blocks after the state may take to come, in that
/// test, when the state is all there: beside what applying them takes.
/// They are asked for as soon as it is, and come in a moment: held by
/// what was read for the state, where it came fast, they came some fifty
/// seconds after.
const AT_PACE_BLOCKS_MOST: f64 = 10.0;

/// A new node takes the state from the one node that has it, by the
/// chain's proof, and the blocks after it, at the pace of what the way
/// and the two nodes bear: and not held by what the node that has it
/// reads for it, which it is all sent ([`a_fresh_node_fast_syncs_a_large_state`]
/// measures how long it takes; this fails where it is held). Of a state
/// of its own size ([`AT_PACE_OUTPUTS`]), so that it is run on every push
/// as it is: some two minutes.
///
/// It fails where the node that has the state refused to read for it
/// for what had been read for it ("not read: too much was read", which
/// that node logs, being told `--debug`), where the state came at fewer
/// pieces a second than [`AT_PACE_PIECES_LEAST`], or where the blocks
/// after it came later than [`AT_PACE_BLOCKS_MOST`] after it.
#[test]
#[ignore = "slow: run by .github/workflows/ci.yml"]
fn a_fresh_node_takes_a_state_at_pace() {
	const T: &str = "at-pace";
	let (n, blocks) = (AT_PACE_OUTPUTS, 12u64);
	let (mut server, _) = filled_with(T, n, blocks, &["--debug"]);
	server.wait(&format!("Chain is at height {}: ", blocks), 1, scaled(n));
	let last = server.lines(&format!("Mined block {}: ", blocks));
	let tip = last[0].rsplit(": ").next().unwrap().to_string();
	let state = format!("{},{}", n, spacing());
	let args = [
		"--no-mine",
		"--debug-genesis-outputs",
		&state,
		"--peer",
		&server.listen,
	];
	let mut new = Node::start("dev", "new", T, &args);
	new.wait("Server is ready!", 1, scaled(n));
	let begun = new.wait("Chain begun from the proof of block ", 1, scaled(n));
	new.wait(
		&format!("Chain is at height {}: block {}", blocks, tip),
		1,
		scaled(n),
	);
	// How long the state took, and of how many pieces, as the node says.
	let complete = new.lines("State sync complete: ");
	let secs = complete
		.first()
		.and_then(|line| secs_after(line, ", in "))
		.unwrap_or_else(|| new.fail("no state sync complete"));
	let pieces = new.lines("Syncing state: ");
	let pieces = pieces
		.iter()
		.filter_map(|line| before(line, " pieces"))
		.max()
		.unwrap_or_else(|| new.fail("no count of the pieces"));
	let rate = pieces as f64 / secs.max(0.001);
	// The blocks after it: from when the chain was begun to when it was at
	// the last, less what applying them took.
	let at = |line: &str| -> Option<f64> {
		let stamp = line.get(1..24)?;
		let (_, time) = stamp.split_once(' ')?;
		let mut parts = time.split(':').map(|part| part.parse::<f64>().ok());
		let (h, m, s, ms) = (
			parts.next()??,
			parts.next()??,
			parts.next()??,
			parts.next()??,
		);
		Some(h * 3600.0 + m * 60.0 + s + ms / 1000.0)
	};
	let at_last = new.lines(&format!("Chain is at height {}: ", blocks));
	let (from, to) = (at(&begun[0]), at_last.first().and_then(|line| at(line)));
	let (from, to) = from.zip(to).unwrap_or_else(|| new.fail("no times"));
	let applied: f64 = (new.lines("debug apply: ").iter())
		.filter_map(|line| secs_after(line, "applied in "))
		.sum();
	// (Over midnight, as a day later.)
	let after = (to - from).rem_euclid(86_400.0) - applied;
	// What the node that has it refused to read for it, for what had been
	// read for it: and not for want of room, which is its pace.
	let held: Vec<String> = (server.lines(" not read: too much wa"))
		.into_iter()
		.filter(|line| !line.contains("too much waits"))
		.collect();
	report(T, "outputs", n);
	report(T, "state_pieces", pieces);
	report(T, "state_secs", format!("{:.1}", secs));
	report(T, "state_pieces_a_second", format!("{:.0}", rate));
	report(T, "blocks_after_secs", format!("{:.1}", after));
	report(T, "held_by_reads", held.len());
	new.show();
	report_left(T);
	if !held.is_empty() {
		server.fail(&format!(
			"{} askings of the one peer not read for what had been read for it, as: {}",
			held.len(),
			held[0]
		));
	}
	assert!(
		rate >= AT_PACE_PIECES_LEAST,
		"the state came at {:.0} pieces a second, fewer than {}",
		rate,
		AT_PACE_PIECES_LEAST
	);
	assert!(
		after <= AT_PACE_BLOCKS_MOST,
		"the blocks after the state came {:.1} s after it, more than {}",
		after,
		AT_PACE_BLOCKS_MOST
	);
}

/// A new node takes the headers of a chain a year long (52,560 blocks, or
/// `TABMINER_SCALE_BLOCKS`) from the one node that has it, every header's
/// work done again in full, and then joins it: how long that takes, and
/// what the node needed.
#[test]
#[ignore = "slow: run by .github/workflows/ci.yml, and nightly by scale.yml"]
fn a_fresh_node_takes_a_years_headers() {
	const T: &str = "headers";
	const NETWORK: &str = "dev-main-work";
	let blocks = number("TABMINER_SCALE_BLOCKS", 144 * 365);
	let within = Duration::from_secs(3 * 3600);
	let began = Instant::now();
	let args = ["--no-mine", "--debug-blocks", &blocks.to_string()];
	let mut server = Node::start(NETWORK, "server", T, &args);
	server.wait("Server is ready!", 1, within);
	report(T, "network", NETWORK);
	report(T, "blocks", blocks);
	report(
		T,
		"chain_made_secs",
		format!("{:.1}", began.elapsed().as_secs_f64()),
	);

	let mut new = Node::start(NETWORK, "new", T, &["--no-mine", "--peer", &server.listen]);
	new.wait("Server is ready!", 1, within);
	let began = Instant::now();
	// The headers come first, all of them, and then the state as of the
	// block that far under the last, and the blocks after it.
	new.wait("Chain begun from the proof of block ", 1, within);
	let headers = began.elapsed();
	new.wait(
		&format!("Chain is at height {}: ", commas(blocks)),
		1,
		within,
	);
	let synced = began.elapsed();
	report(T, "headers_secs", format!("{:.1}", headers.as_secs_f64()));
	report(
		T,
		"headers_a_second",
		format!("{:.0}", blocks as f64 / headers.as_secs_f64()),
	);
	report(T, "synced_secs", format!("{:.1}", synced.as_secs_f64()));
	server.show();
	new.show();
	server.report(T, "server");
	new.report(T, "new");
	// What the new node has in mind once it has begun: not every header
	// that it took, which are settled, and read when they are wanted.
	thread::sleep(Duration::from_secs(5));
	if let Some(own) = new.own_now() {
		report(T, "new_own_memory_after_mb", own);
	}
	// And the node that has the whole chain, every block of it, begins
	// again over what it kept: which is not to take longer for every
	// block than reading its header does.
	drop(new);
	let began = Instant::now();
	let mut server = server.again(NETWORK, &["--no-mine"]);
	server.wait("Server is ready!", 2, within);
	let again = began.elapsed();
	report(T, "restart_secs", format!("{:.1}", again.as_secs_f64()));
	if let Some(own) = server.own_now() {
		report(T, "restart_own_memory_mb", own);
	}
	server.show();
	report_left(T);
	let most = 30.0 + blocks as f64 / 1000.0;
	assert!(
		again.as_secs_f64() < most,
		"the node took {:.1} s to begin again, more than {:.1} s",
		again.as_secs_f64(),
		most
	);
}

/// What a log line says its time is, in milliseconds of the day: as
/// `[2026-12-16 05:25:15:830] …`.
fn logged_at(line: &str) -> Option<u64> {
	let time = line.strip_prefix('[')?.split(']').next()?;
	let clock = time.split(' ').nth(1)?;
	let parts: Vec<u64> = clock
		.split(':')
		.filter_map(|part| part.parse().ok())
		.collect();
	match parts[..] {
		[h, m, s, ms] => Some(((h * 60 + m) * 60 + s) * 1000 + ms),
		_ => None,
	}
}

/// A node with a state of `TABMINER_SCALE_OUTPUTS` is sent transactions as
/// fast as a network of full blocks has them, and more: `TABMINER_SCALE_LOAD`
/// a second (50, where nothing is said), made and signed by a second node,
/// each spending an output that the chain began with. No block is mined
/// until its pool, of the room that a node has unless it is told otherwise,
/// has been full for a while (ten minutes, at 50 a second); then for
/// `TABMINER_SCALE_LOAD_SECONDS` (180) a block is mined every minute, of
/// what the pool holds. Whether the node takes them as fast as they come,
/// how long each that it had room for took to reach it, what its pool held
/// and had no room for, and what both nodes needed.
#[test]
#[ignore = "slow: run by .github/workflows/ci.yml, and nightly at full size by scale.yml"]
fn a_node_takes_a_full_load_of_transactions() {
	const T: &str = "load";
	const EVERY: u64 = 60;
	/// What a transaction of an input and two outputs holds of a pool's
	/// room, about; and the room of a node's pool unless it is told
	/// otherwise.
	const POOLED: u64 = 2_800;
	const ROOM: u64 = 64 << 20;
	let n = outputs();
	let rate = number("TABMINER_SCALE_LOAD", 50);
	let mined = number("TABMINER_SCALE_LOAD_SECONDS", 180);
	// Until the pool has been full for a quarter of the time it took to
	// fill, in whole minutes.
	let quiet = (ROOM * 5 / 4 / (rate * POOLED)).div_ceil(EVERY) * EVERY;
	let load = rate * (quiet + mined);
	let state = format!("{},{},{}", n, spacing(), load);
	let (quiet_said, every) = (format!("{}s", quiet), format!("{}s", EVERY));
	let rate_said = rate.to_string();
	let within = scaled(n);
	let began = Instant::now();
	// The node, which mines on a pace, as many transactions a block as fit
	// (its blocks have no proofs to make, of however many leaves).
	let args = [
		"--debug-fill-outputs",
		&state,
		"--max-block-leaves",
		"100000",
		"--debug-blocks-after",
		&quiet_said,
		"--debug-block-every",
		&every,
	];
	let mut node = Node::start("dev", "node", T, &args);
	// And the one that makes the transactions, which mines none, and has
	// room for all it makes.
	let args = [
		"--debug-fill-outputs",
		&state,
		"--no-mine",
		"--pool-size",
		"1g",
		"--peer",
		&node.listen,
		"--debug-load",
		&rate_said,
	];
	let mut loader = Node::start("dev", "load", T, &args);
	node.wait("Server is ready!", 1, within);
	loader.wait("Server is ready!", 1, within);
	report(T, "outputs", n);
	report(T, "rate", rate);
	report(T, "transactions", load);
	report(T, "quiet_secs", quiet);
	report(
		T,
		"ready_secs",
		format!("{:.1}", began.elapsed().as_secs_f64()),
	);
	// What of a processor each has from here, while the load comes: as
	// a share of one, on average.
	let (node_cpu, loader_cpu, cpu_from) = (node.cpu_now(), loader.cpu_now(), Instant::now());
	let pace = Duration::from_secs(quiet + mined + 600);
	let done = loader.wait("Load done: ", 1, pace);
	let spent = cpu_from.elapsed().as_secs_f64();
	for (who, before, now) in [
		("node", node_cpu, node.cpu_now()),
		("load", loader_cpu, loader.cpu_now()),
	] {
		if let (Some(before), Some(now)) = (before, now) {
			let share = (now - before) / spent * 100.0;
			report(
				T,
				&format!("{}_cpu_percent_of_a_core", who),
				format!("{:.1}", share),
			);
		}
	}
	// Then a block more, of what the pool has left.
	let blocks = node.lines("Mined block ").len();
	node.wait("Mined block ", blocks + 1, Duration::from_secs(3 * EVERY));
	node.show();
	loader.show();

	// What was made, and what of it its own node did not take.
	let made = before(&done[0], " made").unwrap_or(0);
	let refused = before(&done[0], " of them not taken").unwrap_or(u64::MAX);
	report(T, "made", made);
	report(T, "not_taken_by_maker", refused);
	// When each was made, and when the node took it.
	let sent: std::collections::HashMap<String, u64> = loader
		.lines("] Transaction ")
		.iter()
		.filter(|line| line.contains(" taken: spends "))
		.filter_map(|line| {
			let id = line.split("] Transaction ").nth(1)?.split(' ').next()?;
			Some((id.to_string(), logged_at(line)?))
		})
		.collect();
	// Those that the node had no room for when they came, as its pool
	// was full of what paid as much: which it does not take, as it is to
	// do. Whatever came of them after is not of how long one takes to
	// come.
	let id_of = |line: &str| {
		let rest = line.split("] Transaction ").nth(1)?;
		Some(rest.split(' ').next()?.to_string())
	};
	let crowded: std::collections::HashSet<String> = node
		.lines(" not taken: the pool has no room for it")
		.iter()
		.filter_map(|line| id_of(line))
		.collect();
	report(T, "no_room", crowded.len());
	let mut delays = Vec::new();
	let mut taken = 0u64;
	let mut took = std::collections::HashMap::new();
	for line in node.lines(" taken from ") {
		let id = id_of(&line);
		let at = logged_at(&line);
		taken += 1;
		if let (Some(id), Some(at)) = (&id, at) {
			took.entry(id.clone()).or_insert(at);
		}
		if let (Some(id), Some(at)) = (id, at)
			&& !crowded.contains(&id)
			&& let Some(made) = sent.get(&id)
		{
			// (Across midnight, a day later. The node that made one tells
			// of it once it is sent, and the other may have taken it in
			// the same millisecond or two: that is no delay.)
			let day = 86_400_000;
			let delay = (at + day - made) % day;
			delays.push(if delay > day / 2 { 0 } else { delay });
		}
	}
	delays.sort_unstable();
	let at = |share: f64| {
		delays.get(((delays.len() as f64 * share) as usize).min(delays.len().saturating_sub(1)))
	};
	report(T, "taken", taken);
	report(T, "delay_median_ms", at(0.5).copied().unwrap_or(0));
	report(T, "delay_p99_ms", at(0.99).copied().unwrap_or(0));
	report(T, "delay_max_ms", delays.last().copied().unwrap_or(0));
	// What the pool held, at the most, and let go of or had no room for.
	let pooled: Vec<(u64, u64, u64, u64)> = node
		.lines("] Pool: ")
		.iter()
		.filter_map(|line| {
			let rest = line.split("] Pool: ").nth(1)?;
			Some((
				before(rest, " transactions")?,
				before(rest, " bytes")?,
				before(rest, " let go for room")?,
				before(rest, " not taken for want of it")?,
			))
		})
		.collect();
	let most = |of: fn(&(u64, u64, u64, u64)) -> u64| pooled.iter().map(of).max().unwrap_or(0);
	report(T, "pool_most_transactions", most(|p| p.0));
	report(T, "pool_most_bytes", most(|p| p.1));
	report(T, "pool_let_go", most(|p| p.2));
	// How many it had no room for, by its own count: its log tells of
	// some of them a minute, and how many more it did not tell of, so
	// that a peer does not fill the log, and so names only those few.
	let full = most(|p| p.3).max(crowded.len() as u64);
	report(T, "pool_no_room", full);
	// The blocks, and what they had.
	let mined_lines = node.lines("Mined block ");
	let counts: Vec<u64> = mined_lines
		.iter()
		.map(|line| before(line, " transactions").unwrap_or(0))
		.collect();
	report(T, "blocks", counts.len());
	report(
		T,
		"block_most_transactions",
		counts.iter().max().copied().unwrap_or(0),
	);
	report(T, "in_blocks", counts.iter().sum::<u64>());
	node.report(T, "node");
	loader.report(T, "load");
	report_left(T);
	// Every one that was made was taken by its own node; and the node took
	// each that came, or had no room for it: none was lost on the way, or
	// refused for anything else. Each that it had room for came within
	// seconds. (What it had no room for is not told of to it again: its
	// maker may pay more for it, or take it back.)
	assert_eq!(
		(made, refused),
		(load, 0),
		"made, and not taken by its own node"
	);
	// Of those made that the node neither took nor had no room for, and
	// of those that it took long after they were made: how many, and what
	// each node's log says of a few, so that where they were lost is seen.
	// (By count: the log names only some of those it had no room for.
	// Those it names are shown only where some are missing by count.)
	let lost = made.saturating_sub(taken + full);
	let missing: Vec<&String> = (sent.keys())
		.filter(|id| lost > 0 && !took.contains_key(*id) && !crowded.contains(*id))
		.collect();
	report(T, "missing", lost);
	let late: Vec<&String> = (sent.iter())
		.filter(|(id, made)| {
			let at = took.get(*id).filter(|_| !crowded.contains(*id));
			at.is_some_and(|at| at.saturating_sub(**made) > 10_000)
		})
		.map(|(id, _)| id)
		.take(5)
		.collect();
	if !missing.is_empty() || !late.is_empty() {
		let (ours, theirs) = (node.log(), loader.log());
		for id in missing.iter().take(5).chain(&late) {
			let of = |log: &str| -> Vec<String> {
				let lines = log.lines().filter(|line| line.contains(id.as_str()));
				lines.take(6).map(str::to_string).collect()
			};
			for line in of(&ours) {
				println!("WHERE {} node | {}", id, line);
			}
			for line in of(&theirs) {
				println!("WHERE {} load | {}", id, line);
			}
		}
	}
	assert!(
		taken + full >= made,
		"{} taken and {} with no room, of {} made",
		taken,
		full,
		made
	);
	let p99 = at(0.99).copied().unwrap_or(u64::MAX);
	assert!(
		p99 < 5_000,
		"a hundredth of them took {} ms and more to come",
		p99
	);
	// And every one that it took went into a block.
	assert_eq!(counts.iter().sum::<u64>(), taken, "{:?}", counts);
}

/// What a peer of a [`Swarm`] calls itself, and the cookie that it gives:
/// its own, of its number.
fn swarm_id(index: usize) -> ([u8; 32], [u8; 16]) {
	let mut id = [0x5a; 32];
	id[..8].copy_from_slice(&(index as u64).to_le_bytes());
	let mut cookie = [0xc0; 16];
	cookie[..8].copy_from_slice(&(index as u64).to_le_bytes());
	(id, cookie)
}

/// The address of the peer of a [`Swarm`] of the number `index`: on
/// Linux, one of its own, of loopback, as a peer on another machine has;
/// elsewhere, where only 127.0.0.1 is the machine's without being told
/// otherwise, that one, each peer of a port of its own.
fn swarm_ip(index: usize) -> std::net::Ipv4Addr {
	match one_address() {
		false => std::net::Ipv4Addr::new(127, 1 + (index / 250) as u8, 1 + (index % 250) as u8, 1),
		true => std::net::Ipv4Addr::LOCALHOST,
	}
}

/// Whether the peers of a [`Swarm`] are all of 127.0.0.1: where it is not
/// Linux, or `TABMINER_SCALE_ONE_ADDRESS` is set (to try it on Linux).
fn one_address() -> bool {
	!cfg!(target_os = "linux") || std::env::var_os("TABMINER_SCALE_ONE_ADDRESS").is_some()
}

/// The runs of parts that `have` has not, from the first, of so many in
/// all as a GET_PARTS asks for at the most, in so many runs.
fn missing(have: &[bool]) -> Vec<(u16, u16)> {
	let mut runs: Vec<(u16, u16)> = Vec::new();
	let mut asked = 0;
	for (index, had) in have.iter().enumerate() {
		if *had || asked >= 512 {
			continue;
		}
		let goes_on = runs
			.last()
			.is_some_and(|(first, count)| usize::from(*first) + usize::from(*count) == index);
		if goes_on {
			runs.last_mut().expect("a run").1 += 1;
		} else if runs.len() < 16 {
			runs.push((index as u16, 1));
		} else {
			break;
		}
		asked += 1;
	}
	runs
}

/// A block that a peer of a [`Swarm`] is taking: of its id and height,
/// the parts that it has, and when it was told of it.
struct Taking {
	id: [u8; 32],
	height: u32,
	have: Vec<bool>,
	got: usize,
	told: Instant,
	/// When a part last came, or it was asked for again; and how long
	/// it waits, from then, to ask again.
	last: Instant,
	wait: Duration,
}

/// One peer of a swarm, on its own thread: it greets the node at `node`,
/// stays its peer, and takes every block that it is told of, until it is
/// told to stop. What it took, and how long after it was told of it, it
/// sends to `done`; the bytes that came, it counts in `bytes`.
fn swarm_peer(
	index: usize,
	node: std::net::SocketAddr,
	stop: Arc<std::sync::atomic::AtomicBool>,
	done: std::sync::mpsc::Sender<(usize, u32, Duration)>,
	bytes: Arc<AtomicU64>,
) {
	use tabminer::message::{self, Message};
	let Ok(socket) = UdpSocket::bind((swarm_ip(index), 0)) else {
		return;
	};
	let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));
	let (id, own) = swarm_id(index);
	let send = |message: &Message| {
		let _ = socket.send_to(&message.encode(), node);
	};
	let mut buf = vec![0u8; 2048];
	// The node's cookie, as it last gave it; and whether it has had this
	// peer as its own.
	let mut theirs: Option<[u8; 16]> = None;
	let mut live = false;
	let mut greeted = Instant::now() - Duration::from_secs(10);
	let mut pinged = Instant::now();
	let mut taking: Option<Taking> = None;
	let mut had = 0u32;
	let mut tag = (index as u64) << 32;
	while !stop.load(Ordering::Relaxed) {
		// Greeted again until it is the node's peer; pinged every while
		// after, as a node does, to stay so.
		if !live && greeted.elapsed() > Duration::from_secs(2) {
			send(&Message::Hello { id, cookie: own });
			greeted = Instant::now();
		}
		if let (true, Some(echo)) = (live, theirs)
			&& pinged.elapsed() > Duration::from_secs(20)
		{
			send(&Message::Ping { cookie: own, echo });
			pinged = Instant::now();
		}
		// What is missing of the block it takes is asked for again, where
		// nothing has come for a while: twice as long each time that
		// nothing came, up to half a minute, as a node waits for one that
		// serves others first.
		if let (Some(echo), Some(block)) = (theirs, taking.as_mut())
			&& block.last.elapsed() > block.wait
		{
			let runs = match block.have.is_empty() {
				true => vec![(0, 512)],
				false => missing(&block.have),
			};
			block.wait = (block.wait * 2).min(Duration::from_secs(30));
			tag += 1;
			send(&Message::GetParts {
				echo,
				id: block.id,
				tag,
				runs,
			});
			block.last = Instant::now();
		}
		let Ok((len, _)) = socket.recv_from(&mut buf) else {
			continue;
		};
		bytes.fetch_add(len as u64, Ordering::Relaxed);
		let Ok(message) = Message::decode(&buf[..len]) else {
			continue;
		};
		match message {
			Message::HelloAck { cookie, .. } => {
				theirs = Some(cookie);
				send(&Message::GetPeers {
					id,
					echo: cookie,
					cookie: own,
				});
			}
			Message::Peers { .. } => live = true,
			Message::Ping { cookie, .. } => {
				theirs = Some(cookie);
				send(&Message::Pong {
					echo: cookie,
					cookie: own,
				});
			}
			Message::Pong { cookie, .. } => theirs = Some(cookie),
			Message::Hello { cookie, .. } => {
				send(&Message::HelloAck {
					id,
					echo: cookie,
					cookie: own,
				});
			}
			Message::GetPeers { cookie, .. } => {
				send(&Message::Peers {
					echo: cookie,
					peers: Vec::new(),
				});
			}
			Message::Tip { header, .. } => {
				live = true;
				let newer = taking.as_ref().map_or(had, |block| block.height.max(had));
				if header.height > newer
					&& let Some(echo) = theirs
				{
					let block_id = header.id();
					tag += 1;
					send(&Message::GetParts {
						echo,
						id: block_id,
						tag,
						runs: vec![(0, 512)],
					});
					taking = Some(Taking {
						id: block_id,
						height: header.height,
						have: Vec::new(),
						got: 0,
						told: Instant::now(),
						last: Instant::now(),
						wait: Duration::from_millis(1500),
					});
				}
			}
			Message::Part {
				tag: of,
				length,
				index: at,
				..
			} => {
				let Some(block) = taking.as_mut().filter(|_| of >> 32 == index as u64) else {
					continue;
				};
				if block.have.is_empty() {
					block.have = vec![false; message::parts(length) as usize];
				}
				let fresh = block.have.get(usize::from(at)).is_some_and(|had| !*had);
				if fresh {
					block.have[usize::from(at)] = true;
					block.got += 1;
				}
				(block.last, block.wait) = (Instant::now(), Duration::from_millis(1500));
				// The rest asked for, once what was asked has come.
				if fresh
					&& block.got.is_multiple_of(512)
					&& block.got < block.have.len()
					&& let Some(echo) = theirs
				{
					tag += 1;
					send(&Message::GetParts {
						echo,
						id: block.id,
						tag,
						runs: missing(&block.have),
					});
				}
				if block.got == block.have.len() {
					let _ = done.send((index, block.height, block.told.elapsed()));
					had = block.height;
					taking = None;
				}
			}
			_ => {}
		}
	}
}

/// Peers made by the test, each on a thread of its own ([`swarm_peer`]):
/// what each took, and the bytes that came to them all.
struct Swarm {
	stop: Arc<std::sync::atomic::AtomicBool>,
	done: std::sync::mpsc::Receiver<(usize, u32, Duration)>,
	bytes: Arc<AtomicU64>,
	threads: Vec<thread::JoinHandle<()>>,
}

impl Swarm {
	/// `count` peers of the node at `node`.
	fn start(count: usize, node: std::net::SocketAddr) -> Swarm {
		let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
		let (tell, done) = std::sync::mpsc::channel();
		let bytes = Arc::new(AtomicU64::new(0));
		let threads = (0..count)
			.map(|index| {
				let (stop, tell, bytes) = (Arc::clone(&stop), tell.clone(), Arc::clone(&bytes));
				thread::spawn(move || swarm_peer(index, node, stop, tell, bytes))
			})
			.collect();
		Swarm {
			stop,
			done,
			bytes,
			threads,
		}
	}

	/// What its peers have taken so far: by height, how long each took.
	fn taken(&self, all: &mut std::collections::BTreeMap<u32, Vec<Duration>>) {
		while let Ok((_, height, took)) = self.done.try_recv() {
			all.entry(height).or_default().push(took);
		}
	}
}

impl Drop for Swarm {
	fn drop(&mut self) {
		self.stop.store(true, Ordering::Relaxed);
		for thread in self.threads.drain(..) {
			let _ = thread.join();
		}
	}
}

/// A node with a state of `TABMINER_SCALE_OUTPUTS` mines full blocks, each
/// of two million bytes, a minute and a half apart, and as many peers as
/// it has room for (`TABMINER_SCALE_PEERS`, or 240: the 256 that a node
/// has at the most, but the 16 it keeps for those it reaches itself) ask
/// it for each, none of them having it from another: how long it took
/// every peer to have each block, and what the node needed to serve them.
/// It serves a few at once, and the first few are to have each block
/// within seconds, to send it on, as peers that are nodes would.
/// (Its peers are each of an address of its own, as peers on other
/// machines are, on Linux, where every address of 127.0.0.0/8 is the
/// machine's. Elsewhere they are all of 127.0.0.1, each of a port of its
/// own, and the node is told to take so many of one address: the node
/// serves each port of the machine's own address as a host of its own,
/// so all that is not tried there is the limit of peers of an address.)
#[test]
#[ignore = "slow: run by .github/workflows/ci.yml, and nightly at full size by scale.yml"]
fn a_seed_serves_its_blocks_to_many_peers() {
	const T: &str = "serve";
	const EVERY: u64 = 90;
	let n = outputs();
	let peers = number("TABMINER_SCALE_PEERS", 240) as usize;
	let blocks = number("TABMINER_SCALE_SERVED_BLOCKS", 4) as u32;
	let within = scaled(n);
	// The first block is mined as soon as the node is ready, before its
	// peers have come: those after it are what is measured.
	let (state, most, every) = (
		format!("{},{}", n, spacing()),
		(blocks + 1).to_string(),
		format!("{}s", EVERY),
	);
	let mut args = vec![
		"--debug-fill-outputs",
		&state,
		"--debug-fill",
		FULL,
		"--blocks",
		&most,
		"--debug-block-every",
		&every,
	];
	if one_address() {
		args.extend(["--max-peers-per-host", "256"]);
	}
	let mut node = Node::start("dev", "seed", T, &args);
	node.wait("Server is ready!", 1, within);
	let at: std::net::SocketAddr = node.listen.parse().unwrap();
	let swarm = Swarm::start(peers, at);
	let (cpu, from) = (node.cpu_now(), Instant::now());
	report(T, "outputs", n);
	report(T, "peers", peers);
	let mut taken = std::collections::BTreeMap::new();
	let measured = 2..=blocks + 1;
	let every_peer = |taken: &std::collections::BTreeMap<u32, Vec<Duration>>| {
		measured.clone().all(|height| {
			taken
				.get(&height)
				.is_some_and(|took: &Vec<Duration>| took.len() >= peers)
		})
	};
	// Until every peer has every block, or for long enough after the last
	// is mined that each could have.
	let limit = Duration::from_secs(EVERY * u64::from(blocks + 1) + 300);
	while !every_peer(&taken) && from.elapsed() < limit {
		swarm.taken(&mut taken);
		node.show();
		thread::sleep(Duration::from_secs(1));
	}
	let spent = from.elapsed().as_secs_f64();
	if let (Some(before), Some(now)) = (cpu, node.cpu_now()) {
		report(
			T,
			"node_cpu_percent_of_a_core",
			format!("{:.1}", (now - before) / spent * 100.0),
		);
	}
	let mb = swarm.bytes.load(Ordering::Relaxed) / 1_000_000;
	report(T, "served_mb", mb);
	report(T, "served_mb_a_second", format!("{:.1}", mb as f64 / spent));
	let (mut slowest, mut soonest) = (Duration::ZERO, Duration::ZERO);
	for height in measured.clone() {
		let mut took = taken.get(&height).cloned().unwrap_or_default();
		took.sort();
		let at = |share: f64| {
			took.get(((took.len() as f64 * share) as usize).min(took.len().saturating_sub(1)))
		};
		let secs =
			|took: Option<&Duration>| format!("{:.1}", took.map_or(0.0, Duration::as_secs_f64));
		report(T, &format!("block_{}_peers", height), took.len());
		report(
			T,
			&format!("block_{}_first_secs", height),
			secs(took.first()),
		);
		report(T, &format!("block_{}_median_secs", height), secs(at(0.5)));
		report(T, &format!("block_{}_p90_secs", height), secs(at(0.9)));
		report(T, &format!("block_{}_last_secs", height), secs(took.last()));
		slowest = slowest.max(took.last().copied().unwrap_or(Duration::MAX));
		soonest = soonest.max(took.first().copied().unwrap_or(Duration::MAX));
		if took.len() < peers {
			slowest = Duration::MAX;
		}
	}
	drop(swarm);
	node.show();
	node.report(T, "node");
	report_left(T);
	// Every peer had every block: within a block's time of it being told.
	// (On Windows, within some blocks' time: the swarm's many threads, on
	// few processors, take what comes more slowly there, and a peer asks
	// again for what it did not take, so that the last peer's time goes
	// from some ninety seconds to more than two minutes from one run to
	// the next. A node that serves many peers is seldom run there. A peer
	// that never had a block fails the test, whatever this is. How long
	// each took is reported, all the same.)
	let within = match cfg!(windows) {
		true => 240,
		false => EVERY,
	};
	assert!(
		slowest < Duration::from_secs(within),
		"not every peer had every block within {} s: {:?}",
		within,
		taken
			.iter()
			.map(|(height, took)| (height, took.len()))
			.collect::<Vec<_>>()
	);
	// And the first had each within seconds: a node that served every
	// peer in turn would have them all have it together, at the end.
	assert!(
		soonest < Duration::from_secs(10),
		"the first peer had a block only after {:.1} s",
		soonest.as_secs_f64()
	);
}
