//! The line typed at the prompt: edited here, a key at a time.
//!
//! A terminal left to itself gives a program whole lines, and does the
//! editing of them: which is a backspace and no more. To bring back
//! what was typed before with the up arrow, and to finish a word with
//! tab, the program takes the keys as they are struck, with the
//! terminal's own echo and editing off, and draws the line itself.
//!
//! There are three parts:
//!
//! - [`Line`]: the line being typed, and what each key does to it.
//!   Nothing of a terminal is in it: it is tried by the tests.
//! - What a [`Line`] looks like on a terminal of so many columns
//!   ([`Line::draw`]): text and the few sequences that move the
//!   cursor and clear to the end of a line.
//! - The terminal itself ([`Prompt`]): its settings changed for as
//!   long as a line is being read and put back after, by the system's
//!   own calls ([`crate::platform::terminal`]). On Linux and macOS; on
//!   any other system, and where what is read from is no terminal (a
//!   file, a pipe, a test), lines are read whole. (A Windows console
//!   recalls and edits lines itself.)
//!
//! From the end of a line read until the next is asked for, nothing
//! typed is shown ([`Hush`]): what a line leads to may be a password
//! asked for, and what is typed before it is asked for is the
//! beginning of it. Where a line leads to nothing asked for, what is
//! typed is shown again once that is known.
//!
//! What other threads say while a line is being typed ([`say`]) is
//! written above it, and the line drawn again under it.

use crate::platform::terminal::{self as sys, Raw};
use std::io::{self, IsTerminal, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, mpsc};

/// A key, as the line takes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
	Char(char),
	Enter,
	/// Backspace, which is also what ctrl-h sends.
	Backspace,
	Delete,
	Left,
	Right,
	Home,
	End,
	Up,
	Down,
	Tab,
	/// Ctrl-d: the end of what there is to read, on an empty line; a
	/// delete, on any other.
	EndOfInput,
	/// Ctrl-k and ctrl-u: to the end of the line, and all of it.
	KillToEnd,
	KillLine,
	/// Ctrl-w: the word before the cursor.
	KillWord,
	/// Ctrl-l.
	Clear,
}

/// What came of a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Came {
	/// The line is other than it was, or the cursor is elsewhere.
	Changed,
	Nothing,
	/// The line is done: this is it.
	Line(String),
	/// There is no more to read.
	End,
	/// These are to be listed under the line: what tab could mean.
	List(Vec<String>),
	/// The screen is to be cleared.
	Clear,
}

/// What a word begun could be, for tab: given the line up to the
/// cursor, where the word begins in it (in characters) and what it
/// could be finished as, each whole.
pub type Completer = Box<dyn Fn(&str) -> (usize, Vec<String>) + Send>;

/// The line being typed.
pub struct Line {
	text: Vec<char>,
	/// The cursor: before the character of this index.
	at: usize,
	/// What was typed before, the oldest first.
	history: Vec<String>,
	/// Which of them is shown (as many as there are: none, the line
	/// being typed), and the line that was being typed when the first
	/// was brought back.
	shown: usize,
	typing: Vec<char>,
	/// Whether the key before this was a tab that changed nothing.
	tabbed: bool,
	complete: Completer,
}

/// Lines remembered, at the most.
const REMEMBERED: usize = 1000;

impl Line {
	pub fn new(complete: Completer) -> Line {
		Line {
			text: Vec::new(),
			at: 0,
			history: Vec::new(),
			shown: 0,
			typing: Vec::new(),
			tabbed: false,
			complete,
		}
	}

	pub fn text(&self) -> String {
		self.text.iter().collect()
	}

	/// The cursor's place, in characters.
	pub fn cursor(&self) -> usize {
		self.at
	}

	/// A line that was typed is remembered: but not an empty one, nor
	/// the same as the last twice.
	pub fn remember(&mut self, line: &str) {
		if !line.trim().is_empty() && self.history.last().map(String::as_str) != Some(line) {
			self.history.push(line.to_string());
			if self.history.len() > REMEMBERED {
				self.history.remove(0);
			}
		}
	}

	fn set(&mut self, text: Vec<char>) {
		self.at = text.len();
		self.text = text;
	}

	/// Takes a key.
	pub fn key(&mut self, key: Key) -> Came {
		let tabbed = std::mem::take(&mut self.tabbed);
		match key {
			Key::Char(c) => {
				self.text.insert(self.at, c);
				self.at += 1;
			}
			Key::Enter => {
				let line = self.text();
				self.remember(&line);
				(self.text, self.at, self.shown, self.typing) =
					(Vec::new(), 0, self.history.len(), Vec::new());
				return Came::Line(line);
			}
			Key::EndOfInput if self.text.is_empty() => return Came::End,
			Key::EndOfInput | Key::Delete if self.at < self.text.len() => {
				self.text.remove(self.at);
			}
			Key::Backspace if self.at > 0 => {
				self.at -= 1;
				self.text.remove(self.at);
			}
			Key::Left if self.at > 0 => self.at -= 1,
			Key::Right if self.at < self.text.len() => self.at += 1,
			Key::Home if self.at > 0 => self.at = 0,
			Key::End if self.at < self.text.len() => self.at = self.text.len(),
			// What was typed before: back through it, and forward
			// again to the line that was being typed.
			Key::Up if self.shown.min(self.history.len()) > 0 => {
				self.shown = self.shown.min(self.history.len());
				if self.shown == self.history.len() {
					self.typing = self.text.clone();
				}
				self.shown -= 1;
				let line = self.history[self.shown].chars().collect();
				self.set(line);
			}
			Key::Down if self.shown < self.history.len() => {
				self.shown += 1;
				let line = match self.history.get(self.shown) {
					Some(line) => line.chars().collect(),
					None => std::mem::take(&mut self.typing),
				};
				self.set(line);
			}
			Key::KillToEnd if self.at < self.text.len() => self.text.truncate(self.at),
			Key::KillLine if !self.text.is_empty() => self.set(Vec::new()),
			Key::KillWord if self.at > 0 => {
				let mut from = self.at;
				while from > 0 && self.text[from - 1] == ' ' {
					from -= 1;
				}
				while from > 0 && self.text[from - 1] != ' ' {
					from -= 1;
				}
				self.text.drain(from..self.at);
				self.at = from;
			}
			Key::Clear => return Came::Clear,
			Key::Tab => return self.tab(tabbed),
			_ => return Came::Nothing,
		}
		// (A line that has been changed is the one being typed: the
		// arrows go from the newest again.)
		if !matches!(
			key,
			Key::Up | Key::Down | Key::Left | Key::Right | Key::Home | Key::End
		) {
			self.shown = self.history.len();
		}
		Came::Changed
	}

	/// Tab, as a shell has it: where one thing fits, the word is
	/// finished, with a space after it; where several do, as much as
	/// they have in common is filled in; and where that is nothing
	/// more, a second tab lists them.
	fn tab(&mut self, again: bool) -> Came {
		let before: String = self.text[..self.at].iter().collect();
		let (from, mut could) = (self.complete)(&before);
		could.sort();
		could.dedup();
		let from = from.min(self.at);
		let begun = self.at - from;
		let fill = |line: &mut Line, with: &str| {
			let with: Vec<char> = with.chars().collect();
			line.text.splice(from..line.at, with.iter().copied());
			line.at = from + with.len();
		};
		match &could[..] {
			[] => Came::Nothing,
			[one] => {
				// (A directory is gone on into, not ended.)
				let done = if one.ends_with('/') {
					one.clone()
				} else {
					format!("{one} ")
				};
				fill(self, &done);
				self.shown = self.history.len();
				Came::Changed
			}
			several => {
				let first: Vec<char> = several[0].chars().collect();
				let common = several.iter().fold(first.len(), |n, other| {
					first
						.iter()
						.zip(other.chars())
						.take(n)
						.take_while(|(a, b)| **a == *b)
						.count()
				});
				if common > begun {
					let with: String = first[..common].iter().collect();
					fill(self, &with);
					self.shown = self.history.len();
					return Came::Changed;
				}
				self.tabbed = true;
				match again {
					true => Came::List(several.to_vec()),
					false => Came::Nothing,
				}
			}
		}
	}

	/// What is written to draw the line, after `prompt`, on a terminal
	/// `cols` wide, where the line as last drawn had its cursor on row
	/// `row` of `rows` (none, if nothing of it is drawn): and the row
	/// the cursor is on and the rows there are, from here on.
	pub fn draw(&self, prompt: &str, cols: usize, was: (usize, usize)) -> (String, (usize, usize)) {
		let cols = cols.max(8);
		let plen = prompt.chars().count();
		let len = plen + self.text.len();
		let mut out = String::new();
		// To the last row of what was drawn, and up through it,
		// clearing each row.
		let (was_row, was_rows) = was;
		if was_rows > was_row {
			out.push_str(&format!("\x1b[{}B", was_rows - was_row));
		}
		for _ in 1..was_rows.max(1) {
			out.push_str("\r\x1b[0K\x1b[1A");
		}
		out.push_str("\r\x1b[0K");
		out.push_str(prompt);
		out.extend(self.text.iter());
		// (A cursor after the last column of a row is on the next,
		// which is not there until something is written to it.)
		let mut rows = len.div_ceil(cols).max(1);
		if self.at == self.text.len() && len > 0 && len.is_multiple_of(cols) {
			out.push_str("\n\r");
			rows += 1;
		}
		// The cursor to where it is.
		let place = plen + self.at;
		let row = place / cols + 1;
		if rows > row {
			out.push_str(&format!("\x1b[{}A", rows - row));
		}
		match place % cols {
			0 => out.push('\r'),
			col => out.push_str(&format!("\r\x1b[{col}C")),
		}
		(out, (row, rows))
	}
}

/// The keys in what was read, with what is left over: the beginning
/// of a key whose end has not come yet.
pub fn keys(bytes: &[u8]) -> (Vec<Key>, usize) {
	let (mut out, mut i) = (Vec::new(), 0);
	while let Some((one, used)) = key(&bytes[i..]) {
		out.extend(one);
		i += used;
	}
	(out, i)
}

/// The first key in what was read, and how many bytes it is: or none,
/// if there is no key whole there yet. (A key that is none of these is
/// none, and its bytes are passed over.)
fn key(bytes: &[u8]) -> Option<(Option<Key>, usize)> {
	if bytes.is_empty() {
		return None;
	}
	let (key, used) = match bytes[0] {
		b'\r' | b'\n' => (Some(Key::Enter), 1),
		0x7f | 0x08 => (Some(Key::Backspace), 1),
		b'\t' => (Some(Key::Tab), 1),
		0x01 => (Some(Key::Home), 1),
		0x02 => (Some(Key::Left), 1),
		0x04 => (Some(Key::EndOfInput), 1),
		0x05 => (Some(Key::End), 1),
		0x06 => (Some(Key::Right), 1),
		0x0b => (Some(Key::KillToEnd), 1),
		0x0c => (Some(Key::Clear), 1),
		0x0e => (Some(Key::Down), 1),
		0x10 => (Some(Key::Up), 1),
		0x15 => (Some(Key::KillLine), 1),
		0x17 => (Some(Key::KillWord), 1),
		0x1b => match bytes.get(1) {
			None => return None,
			Some(b'[' | b'O') => {
				// Its numbers, and the letter (or `~`) that ends it.
				let rest = &bytes[2..];
				let end = rest.iter().position(|b| (0x40..=0x7e).contains(b))?;
				let key = match (&rest[..end], rest[end]) {
					(_, b'A') => Some(Key::Up),
					(_, b'B') => Some(Key::Down),
					(_, b'C') => Some(Key::Right),
					(_, b'D') => Some(Key::Left),
					(_, b'H') => Some(Key::Home),
					(_, b'F') => Some(Key::End),
					(b"1" | b"7", b'~') => Some(Key::Home),
					(b"4" | b"8", b'~') => Some(Key::End),
					(b"3", b'~') => Some(Key::Delete),
					_ => None,
				};
				(key, 3 + end)
			}
			// (Escape and another key: nothing here.)
			Some(_) => (None, 2),
		},
		// Any other control: nothing.
		0..0x20 => (None, 1),
		// A character: as many bytes as its first says.
		first => {
			let n = match first {
				0..0x80 => 1,
				0xc0..0xe0 => 2,
				0xe0..0xf0 => 3,
				0xf0..0xf8 => 4,
				_ => 1,
			};
			if n > bytes.len() {
				return None;
			}
			let c = std::str::from_utf8(&bytes[..n])
				.ok()
				.and_then(|s| s.chars().next());
			(c.map(Key::Char), n)
		}
	};
	Some((key, used))
}

impl Prompt {
	/// Reads a line that is not to be seen as it is typed, nor
	/// remembered: a password, after `prompt`. It is not seen wherever
	/// what is typed is a terminal's that this knows how to set, whether
	/// or not lines are edited here: as they are not when what the node
	/// writes goes elsewhere than to the terminal. Where it is no
	/// terminal's, it is read as any line is.
	pub fn read_secret(&mut self, prompt: &str) -> io::Result<Option<String>> {
		// What was read already, as keys, and not yet taken is the
		// beginning of it: all of it, if it has the end of a line in it.
		let end = self.pending.iter().position(|b| *b == b'\r' || *b == b'\n');
		// (Hidden before it is asked for, as it was since the line that
		// led to it: so that nothing typed once it is asked for, or
		// before, is seen. Where it cannot be, whoever types is told so
		// first.)
		let terminal = io::stdin().is_terminal();
		// (What was read whole already is not waited for: what is typed
		// is left as it was, hidden since the line before.)
		let (hide, shown) = match end {
			Some(_) => (false, false),
			None => self.hush.next(true, terminal),
		};
		if shown {
			eprintln!("{}", SHOWN_AS_TYPED);
		}
		print!("{}", prompt);
		io::stdout().flush()?;
		let mut line = String::new();
		let read = match end {
			Some(end) => {
				line = String::from_utf8_lossy(&self.pending[..end]).into_owned();
				self.pending.drain(..=end);
				line.len() + 1
			}
			None => {
				let begun = String::from_utf8_lossy(&self.pending).into_owned();
				self.pending.clear();
				let read = io::stdin().read_line(&mut line)?;
				line.insert_str(0, &begun);
				read + begun.len()
			}
		};
		// (Kept hidden until the next is asked for: another password may
		// be.)
		self.hush.hold(terminal);
		// (The end of the line was not shown either.)
		match (self.edited, hide) {
			(true, _) => println!(),
			(false, true) => eprintln!(),
			(false, false) => {}
		}
		Ok((read > 0).then(|| String::from(line.trim_end_matches(['\n', '\r']))))
	}
}

/// Asks at the terminal, before there is a prompt, for a line that is
/// not to be seen as it is typed: a password, as the node starts.
/// `asking` is written where errors are, so that it is not among what
/// the node writes as it starts. Where what is typed is no terminal's,
/// or the system's terminal is not one that this knows how to set, it
/// is read as any line is. None, when there is nothing more to read.
pub fn ask_secret(asking: &str) -> io::Result<Option<String>> {
	ask(asking, true)
}

/// The same, of a line that is seen as it is typed.
pub fn ask_line(asking: &str) -> io::Result<Option<String>> {
	ask(asking, false)
}

/// What whoever types a secret is told, where it cannot be hidden as
/// it is typed.
pub const SHOWN_AS_TYPED: &str = "(What is typed here is shown: on this system it cannot be \
	hidden. A password can be given in a file instead, with --password-file.)";

/// What is typed hidden, by `set` ([`Raw::hidden`]), where it is to be
/// (`hide`), is typed at a `terminal`, and the system `can` hide it:
/// what keeps it hidden, if it is; and whether whoever types is to be
/// told that it is shown ([`SHOWN_AS_TYPED`]), as at a terminal it is,
/// where it cannot be. Which is so too where the system can, and this
/// terminal will not have it: as a Windows console will not, where
/// what is typed is a pipe that another terminal (Git Bash, mintty)
/// passes on, though it is taken for a terminal. That is no cause not
/// to read what is typed: it is read as any line is.
pub fn hiding<R>(
	(hide, terminal, can): (bool, bool, bool),
	set: impl FnOnce() -> io::Result<R>,
) -> (Option<R>, bool) {
	if !hide || !terminal {
		return (None, false);
	}
	match can.then(set) {
		Some(Ok(hidden)) => (Some(hidden), false),
		Some(Err(_)) | None => (None, true),
	}
}

/// What is typed kept hidden from the end of a line read at the prompt
/// until the next line is asked for: the line may lead to a password
/// being asked for, and whoever knows that it will may type it before
/// it is. What keeps it hidden ([`Raw`]) is kept here, and is the same
/// one that the password is then read under: the terminal does not show
/// what is typed for a moment between.
pub struct Hush<R = Raw>(Option<R>);

impl<R> Default for Hush<R> {
	fn default() -> Self {
		Hush(None)
	}
}

impl Hush {
	/// Hidden from now, at a `terminal` where the system can hide it,
	/// until the next line is asked for ([`Hush::next`]), or it is known
	/// that nothing is to be ([`Hush::show`]).
	pub fn hold(&mut self, terminal: bool) {
		self.hold_by((terminal, sys::HIDES), Raw::hidden);
	}

	/// For the next line, which is to be hidden if `hide`: hidden from
	/// before, if it is held so, or hidden now. Whether it is hidden; and
	/// whether whoever types is to be told that it is shown, where it
	/// cannot be hidden ([`hiding`]).
	pub fn next(&mut self, hide: bool, terminal: bool) -> (bool, bool) {
		self.next_by(hide, (terminal, sys::HIDES), Raw::hidden)
	}
}

impl<R> Hush<R> {
	/// What is typed shown again: what the line read led to is known,
	/// and nothing is to be hidden.
	pub fn show(&mut self) {
		self.0 = None;
	}

	/// [`Hush::hold`], hidden by `set` where the system `can`.
	fn hold_by(&mut self, (terminal, can): (bool, bool), set: impl FnOnce() -> io::Result<R>) {
		if self.0.is_none() {
			self.0 = hiding((true, terminal, can), set).0;
		}
	}

	/// [`Hush::next`], hidden by `set` where the system `can`.
	fn next_by(
		&mut self,
		hide: bool,
		(terminal, can): (bool, bool),
		set: impl FnOnce() -> io::Result<R>,
	) -> (bool, bool) {
		if !hide {
			self.show();
			return (false, false);
		}
		if self.0.is_some() {
			return (true, false);
		}
		let (hidden, shown) = hiding((true, terminal, can), set);
		self.0 = hidden;
		(self.0.is_some(), shown)
	}
}

fn ask(asking: &str, hide: bool) -> io::Result<Option<String>> {
	// (Hidden before it is asked for: so that nothing typed once it is
	// asked for is seen. Where it cannot be, whoever types is told so
	// first.)
	let terminal = io::stdin().is_terminal();
	let (raw, shown) = hiding((hide, terminal, sys::HIDES), Raw::hidden);
	if shown {
		eprintln!("{}", SHOWN_AS_TYPED);
	}
	eprint!("{}", asking);
	io::stderr().flush()?;
	let mut line = String::new();
	let read = io::stdin().read_line(&mut line)?;
	// (The end of the line was not shown either.)
	if raw.is_some() {
		drop(raw);
		eprintln!();
	}
	Ok((read > 0).then(|| String::from(line.trim_end_matches(['\n', '\r']))))
}

/// What the terminal shows of a line being typed, for whoever writes
/// above it ([`say`]): the prompt, the line, and how it was last drawn.
struct Shown {
	prompt: String,
	line: Line,
	drawn: (usize, usize),
}

static SHOWN: Mutex<Option<Shown>> = Mutex::new(None);

fn shown() -> MutexGuard<'static, Option<Shown>> {
	SHOWN.lock().unwrap_or_else(|e| e.into_inner())
}

/// Writes `line` for whoever is at the terminal: above the line being
/// typed, if one is, which is then drawn again under it. False if no
/// line is being typed here: the caller writes it as it would.
pub fn say(line: &str) -> bool {
	let mut shown = shown();
	let Some(s) = shown.as_mut() else {
		return false;
	};
	let mut out = io::stdout().lock();
	// (The line as it is drawn is cleared by drawing an empty one.)
	let empty = Line::new(Box::new(|_| (0, Vec::new())));
	let (clear, _) = empty.draw("", sys::columns(), s.drawn);
	let (draw, drawn) = s.line.draw(&s.prompt, sys::columns(), (0, 0));
	let _ = write!(out, "{clear}{line}\n{draw}");
	let _ = out.flush();
	s.drawn = drawn;
	true
}

/// Whether the line being typed is edited here: and so what is said
/// while none is being read comes between what a command said and the
/// next prompt, and not over a prompt that the system shows.
static EDITED: AtomicBool = AtomicBool::new(false);

/// How many lines may wait to be written to the terminal and to the
/// standard error ([`tell`], [`to_error`]): past that, what comes is let
/// go, the terminal not taking what it is given.
const WAITING_MOST: usize = 1024;

/// What waits to be written by the thread that writes to the terminal.
enum Out {
	/// A line to tell, and the prompt ([`tell`]).
	Told(String, String),
	/// Bytes for the standard error.
	Error(String),
	/// Said back once all that came before is written ([`drain`]).
	Drained(mpsc::Sender<()>),
}

/// Where what is to be written to the terminal goes: to a thread of its
/// own, which alone waits for the terminal. A terminal that takes
/// nothing, as one that is stopped (Ctrl-S, a selection in a console
/// window) or a pipe that nobody reads, then holds that thread only, and
/// none that hears datagrams or holds the main log: so a line that comes
/// while it is full is let go, and not waited for.
fn out() -> &'static mpsc::SyncSender<Out> {
	static OUT: OnceLock<mpsc::SyncSender<Out>> = OnceLock::new();
	OUT.get_or_init(|| {
		let (send, take) = mpsc::sync_channel(WAITING_MOST);
		std::thread::Builder::new()
			.name(String::from("terminal"))
			.spawn(move || {
				for out in take {
					match out {
						Out::Told(line, prompt) => tell_now(&line, &prompt),
						Out::Error(text) => error_now(&text),
						Out::Drained(said) => drop(said.send(())),
					}
				}
			})
			.expect("a thread for the terminal");
		send
	})
}

/// Waits, for a second at the most, until what waits to be written to
/// the terminal is written: as a node that stops does, so that the last
/// that it said is not lost.
pub fn drain() {
	let (said, heard) = mpsc::channel();
	if out().try_send(Out::Drained(said)).is_ok() {
		let _ = heard.recv_timeout(std::time::Duration::from_secs(1));
	}
}

/// Writes `text` to the standard error, by the thread that writes to the
/// terminal ([`out`]): the caller does not wait for it.
pub fn to_error(text: &str) {
	let _ = out().try_send(Out::Error(String::from(text)));
}

/// Writes `text` to the standard error, as it is. A standard error that
/// cannot be written to is not told of: there is nowhere to tell it.
/// (In the tests, by the way that lets what a test writes be kept back
/// unless the test fails.)
fn error_now(text: &str) {
	#[cfg(not(test))]
	let _ = io::stderr().write_all(text.as_bytes());
	#[cfg(test)]
	eprint!("{}", text);
}

/// Tells `line` to whoever is at the terminal: above the line being
/// typed, if one is, which is then drawn again under it ([`say`]).
/// Where none is being read here, it is written as it is: and where the
/// system edits the line, after the prompt that it shows, which is then
/// shown again, `prompt`. By the thread that writes to the terminal
/// ([`out`]): the caller does not wait for it, nor for the line being
/// typed, which the prompt holds while it draws it.
pub fn tell(line: &str, prompt: &str) {
	let _ = out().try_send(Out::Told(String::from(line), String::from(prompt)));
}

/// [`tell`], by the thread that writes to the terminal.
fn tell_now(line: &str, prompt: &str) {
	if say(line) {
		return;
	}
	let mut out = io::stdout().lock();
	let _ = match EDITED.load(Ordering::Relaxed) {
		true => writeln!(out, "{}", line),
		false => write!(out, "\r{}\n{}", line, prompt),
	};
	let _ = out.flush();
}

/// The prompt: lines read from the terminal, edited as they are typed
/// where that can be done, and whole where it cannot.
pub struct Prompt {
	/// The line that goes on from one reading to the next (what was
	/// typed before is in it), while none is being read.
	line: Option<Line>,
	/// Whether keys are taken one at a time.
	edited: bool,
	/// What was read and is not yet a key.
	pending: Vec<u8>,
	/// What is typed hidden from the end of a line read until the next
	/// is asked for, or it is known that nothing is to be.
	hush: Hush,
}

impl Prompt {
	/// A prompt that finishes words with `complete`. Lines are edited
	/// here if both what is read from and what is written to are a
	/// terminal, on a system whose terminals this knows how to set.
	pub fn new(complete: Completer) -> Prompt {
		let edited = sys::CAN && io::stdin().is_terminal() && io::stdout().is_terminal();
		EDITED.store(edited, Ordering::Relaxed);
		Prompt {
			line: Some(Line::new(complete)),
			edited,
			pending: Vec::new(),
			hush: Hush::default(),
		}
	}

	/// Whether lines are edited here (and what other threads say is to
	/// go by [`say`]).
	pub fn edited(&self) -> bool {
		self.edited
	}

	/// What the line last read led to is known, and asks for nothing that
	/// is to be hidden: what is typed is shown again ([`Hush`]).
	pub fn settled(&mut self) {
		self.hush.show();
	}

	/// Reads a line, after `prompt`: `None` when there is no more to
	/// read.
	pub fn read(&mut self, prompt: &str) -> io::Result<Option<String>> {
		if !self.edited {
			self.hush.show();
			print!("{prompt}");
			io::stdout().flush()?;
			let mut line = String::new();
			let read = io::stdin().read_line(&mut line)?;
			self.hush.hold(io::stdin().is_terminal());
			return Ok(match read {
				0 => None,
				_ => Some(line.trim_end_matches(['\n', '\r']).to_string()),
			});
		}
		// (From what was hidden since the last line, if it was, with
		// nothing shown between.)
		let mut raw = match self.hush.0.take() {
			Some(mut raw) => raw.keys().map(|()| raw)?,
			None => Raw::enter()?,
		};
		let line = self.line.take().expect("no line is being read");
		let (draw, drawn) = line.draw(prompt, sys::columns(), (0, 0));
		*shown() = Some(Shown {
			prompt: prompt.to_string(),
			line,
			drawn,
		});
		print!("{draw}");
		io::stdout().flush()?;
		let came = self.keys();
		// (Whatever came of it, the line is this prompt's again.)
		let was = shown().take().expect("the line being read");
		self.line = Some(was.line);
		// Nothing typed from here is shown until what the line leads to
		// is known: it may be a password asked for.
		if raw.hide().is_ok() {
			self.hush.0 = Some(raw);
		}
		came
	}

	/// Takes keys until a line is done.
	fn keys(&mut self) -> io::Result<Option<String>> {
		let mut buf = [0u8; 256];
		loop {
			// A key at a time, each taken out of what was read as it is
			// taken: so that what was typed after a line is done is
			// there for the next.
			while let Some((key, used)) = key(&self.pending) {
				self.pending.drain(..used);
				let Some(key) = key else {
					continue;
				};
				let mut shown = shown();
				let s = shown.as_mut().expect("the line being read");
				let cols = sys::columns();
				let mut out = io::stdout().lock();
				match s.line.key(key) {
					Came::Nothing => {}
					Came::Changed => {
						let (draw, drawn) = s.line.draw(&s.prompt, cols, s.drawn);
						write!(out, "{draw}")?;
						s.drawn = drawn;
					}
					Came::Clear => {
						let (draw, drawn) = s.line.draw(&s.prompt, cols, (0, 0));
						write!(out, "\x1b[H\x1b[2J{draw}")?;
						s.drawn = drawn;
					}
					// What tab could mean, in columns under the line;
					// and the line again under those.
					Came::List(could) => {
						let wide = could.iter().map(|c| c.chars().count()).max().unwrap_or(0) + 2;
						let across = (cols / wide).max(1);
						if s.drawn.1 > s.drawn.0 {
							write!(out, "\x1b[{}B", s.drawn.1 - s.drawn.0)?;
						}
						writeln!(out)?;
						for row in could.chunks(across) {
							let row: String = row.iter().map(|c| format!("{c:<wide$}")).collect();
							writeln!(out, "\r{}", row.trim_end())?;
						}
						let (draw, drawn) = s.line.draw(&s.prompt, cols, (0, 0));
						write!(out, "{draw}")?;
						s.drawn = drawn;
					}
					// Done: the cursor to under the line, and whatever
					// comes next is written from there.
					done @ (Came::Line(_) | Came::End) => {
						if s.drawn.1 > s.drawn.0 {
							write!(out, "\x1b[{}B", s.drawn.1 - s.drawn.0)?;
						}
						write!(out, "\r\n")?;
						out.flush()?;
						return Ok(match done {
							Came::Line(line) => Some(line),
							_ => None,
						});
					}
				}
				out.flush()?;
			}
			match io::stdin().lock().read(&mut buf)? {
				0 => return Ok(None),
				n => self.pending.extend_from_slice(&buf[..n]),
			}
		}
	}
}

#[cfg(test)]
pub(crate) mod test {
	use crate::terminal::{Came, Key, Line, Prompt, Shown, keys, shown};

	/// A line being typed at the prompt, as one is from when it is asked
	/// for until it is done ([`Prompt::read`]): for the tests of what is
	/// told above it, which have no terminal to type at.
	pub(crate) fn typing(prompt: &str) {
		let mut line = Line::new(Box::new(|_| (0, Vec::new())));
		for c in "pay 1.5 to".chars() {
			line.key(Key::Char(c));
		}
		let (_, drawn) = line.draw(prompt, 80, (0, 0));
		*shown() = Some(Shown {
			prompt: prompt.to_string(),
			line,
			drawn,
		});
	}

	/// The same, with `struck` keys typed at it, which the prompt takes
	/// and draws the line for, each in its turn, as it does those of a
	/// terminal ([`Prompt::keys`]): on a thread of its own, as the prompt
	/// is. (When they are all taken it reads for more, and what the tests
	/// read from has none.)
	pub(crate) fn typing_on(prompt: &str, struck: usize) {
		typing(prompt);
		let mut prompt = Prompt {
			line: None,
			edited: true,
			pending: vec![b'x'; struck],
			hush: crate::terminal::Hush::default(),
		};
		std::thread::spawn(move || {
			let _ = prompt.keys();
		});
	}

	fn line(could: &'static [&'static str]) -> Line {
		Line::new(Box::new(move |before: &str| {
			let from = before.rfind(' ').map_or(0, |at| at + 1);
			let begun = &before[from..];
			(
				before[..from].chars().count(),
				could
					.iter()
					.filter(|c| c.starts_with(begun))
					.map(|c| c.to_string())
					.collect(),
			)
		}))
	}

	fn typed(line: &mut Line, text: &str) {
		for c in text.chars() {
			assert_eq!(line.key(Key::Char(c)), Came::Changed);
		}
	}

	#[test]
	fn terminal_hiding() {
		// What is typed is hidden where it is to be and can be; where it
		// cannot be, at a terminal, it is read all the same, and whoever
		// types is told. So too where the system can hide it and this
		// terminal will not have it, as a pipe taken for one will not.
		use crate::terminal::hiding;
		use std::io;
		let set = || Ok(7);
		let refused = || Err::<u8, _>(io::Error::other("no console"));
		let never = || -> io::Result<u8> { panic!("not to be tried") };
		assert_eq!(hiding((true, true, true), set), (Some(7), false));
		assert_eq!(hiding((true, true, true), refused), (None, true));
		assert_eq!(hiding((true, true, false), never), (None, true));
		// Not to be hidden, or no terminal's: read as any line is.
		assert_eq!(hiding((false, true, true), never), (None, false));
		assert_eq!(hiding((true, false, true), never), (None, false));
	}

	#[test]
	fn terminal_hush_keeps_typed_ahead_hidden() {
		// A line is read, and what it leads to is a password asked for:
		// what is typed from the end of the line is hidden, and the
		// password is read under the same setting, the terminal not
		// showing what is typed for a moment between. Where the line
		// leads to nothing, or to a line that is to be seen, what is
		// typed is shown again.
		use crate::terminal::Hush;
		use std::cell::RefCell;
		use std::io;
		let told = RefCell::new(Vec::new());
		/// Hidden while this is kept, as the terminal's [`Raw`] is.
		struct Hidden<'a>(&'a RefCell<Vec<&'static str>>);
		impl Drop for Hidden<'_> {
			fn drop(&mut self) {
				self.0.borrow_mut().push("shown");
			}
		}
		let set = || {
			told.borrow_mut().push("hidden");
			Ok(Hidden(&told))
		};
		let never = || -> io::Result<Hidden> { panic!("not to be hidden again") };
		let mut hush = Hush::default();
		// The command line read: hidden from its end.
		hush.hold_by((true, true), set);
		// A password asked for, and another after it: the same setting.
		assert_eq!(hush.next_by(true, (true, true), never), (true, false));
		hush.hold_by((true, true), never);
		assert_eq!(hush.next_by(true, (true, true), never), (true, false));
		assert_eq!(*told.borrow(), ["hidden"]);
		// A line to be seen: shown for it.
		assert_eq!(hush.next_by(false, (true, true), never), (false, false));
		assert_eq!(*told.borrow(), ["hidden", "shown"]);
		// Known to lead to nothing: shown again.
		hush.hold_by((true, true), set);
		hush.show();
		assert_eq!(*told.borrow(), ["hidden", "shown", "hidden", "shown"]);
		// No terminal's, or a system that cannot hide: nothing held.
		hush.hold_by((false, true), never);
		hush.hold_by((true, false), never);
		assert_eq!(hush.next_by(true, (true, false), never), (false, true));
	}

	/// What is typed is the line; it is edited where the cursor is,
	/// which the arrows and the keys of a shell move.
	#[test]
	fn terminal_edited() {
		let mut l = line(&[]);
		typed(&mut l, "sned 5");
		for _ in 0..5 {
			l.key(Key::Left);
		}
		// Backspace, and ctrl-h, which is the same key; delete.
		assert_eq!(
			(l.key(Key::Backspace), l.text(), l.cursor()),
			(Came::Changed, "ned 5".to_string(), 0)
		);
		assert_eq!(l.key(Key::Backspace), Came::Nothing);
		typed(&mut l, "se");
		l.key(Key::Right);
		l.key(Key::Delete);
		assert_eq!(l.text(), "send 5");
		// (Ctrl-d on a line that is not empty deletes, as delete does.)
		l.key(Key::Left);
		assert_eq!(
			(l.key(Key::EndOfInput), l.text()),
			(Came::Changed, "sed 5".to_string())
		);
		typed(&mut l, "n");
		assert_eq!((l.text(), l.cursor()), ("send 5".to_string(), 3));
		// To the ends, and past neither.
		assert_eq!(
			(l.key(Key::End), l.cursor(), l.key(Key::End)),
			(Came::Changed, 6, Came::Nothing)
		);
		assert_eq!(
			(l.key(Key::Home), l.cursor(), l.key(Key::Left)),
			(Came::Changed, 0, Came::Nothing)
		);
		// Killed: a word, to the end, all of it.
		l.key(Key::End);
		typed(&mut l, " tab1abc  ");
		assert_eq!(
			(l.key(Key::KillWord), l.text()),
			(Came::Changed, "send 5 ".to_string())
		);
		l.key(Key::Home);
		l.key(Key::Right);
		assert_eq!(
			(l.key(Key::KillToEnd), l.text()),
			(Came::Changed, "s".to_string())
		);
		assert_eq!(
			(l.key(Key::KillLine), l.text(), l.key(Key::KillLine)),
			(Came::Changed, String::new(), Came::Nothing)
		);
		// Entered: the line, and an empty one after it. No more to
		// read is said only of an empty line.
		typed(&mut l, "status");
		assert_eq!(l.key(Key::Enter), Came::Line("status".to_string()));
		assert_eq!(
			(l.text(), l.key(Key::EndOfInput)),
			(String::new(), Came::End)
		);
	}

	/// The up arrow brings back what was typed before, a line each
	/// time; the down arrow goes forward again, to the line that was
	/// being typed. The same line twice running is remembered once,
	/// and an empty one not at all.
	#[test]
	fn terminal_history() {
		let mut l = line(&[]);
		assert_eq!(l.key(Key::Up), Came::Nothing);
		for said in ["status", "", "peers", "peers", "  "] {
			typed(&mut l, said);
			assert_eq!(l.key(Key::Enter), Came::Line(said.to_string()));
		}
		typed(&mut l, "bal");
		assert_eq!(
			(l.key(Key::Up), l.text()),
			(Came::Changed, "peers".to_string())
		);
		assert_eq!(
			(l.key(Key::Up), l.text(), l.cursor()),
			(Came::Changed, "status".to_string(), 6)
		);
		assert_eq!(l.key(Key::Up), Came::Nothing);
		assert_eq!(
			(l.key(Key::Down), l.text()),
			(Came::Changed, "peers".to_string())
		);
		assert_eq!(
			(l.key(Key::Down), l.text()),
			(Came::Changed, "bal".to_string())
		);
		assert_eq!(l.key(Key::Down), Came::Nothing);
		// One brought back and changed is a new line: the first is as
		// it was, and the arrows go from the newest again.
		l.key(Key::Up);
		typed(&mut l, " now");
		assert_eq!(l.key(Key::Enter), Came::Line("peers now".to_string()));
		assert_eq!(
			(l.key(Key::Up), l.text()),
			(Came::Changed, "peers now".to_string())
		);
		assert_eq!(
			(l.key(Key::Up), l.text()),
			(Came::Changed, "peers".to_string())
		);
	}

	/// Tab, as a shell has it: one thing that fits is filled in, with
	/// a space; several are filled in as far as they agree; and where
	/// they agree no further, the second tab lists them.
	#[test]
	fn terminal_tab() {
		let mut l = line(&[
			"send",
			"send-file",
			"seed",
			"status",
			"supply",
			"pending",
			"mined",
		]);
		// One: finished.
		typed(&mut l, "sta");
		assert_eq!(
			(l.key(Key::Tab), l.text(), l.cursor()),
			(Came::Changed, "status ".to_string(), 7)
		);
		l.key(Key::KillLine);
		// Several, agreeing further: as far as they agree. Then no
		// further: nothing at the first tab, the list at the second.
		typed(&mut l, "s");
		assert_eq!(
			(l.key(Key::Tab), l.text()),
			(Came::Nothing, "s".to_string())
		);
		typed(&mut l, "en");
		assert_eq!(
			(l.key(Key::Tab), l.text()),
			(Came::Changed, "send".to_string())
		);
		assert_eq!(l.key(Key::Tab), Came::Nothing);
		assert_eq!(
			l.key(Key::Tab),
			Came::List(vec!["send".to_string(), "send-file".to_string()])
		);
		// (A key between two tabs: the next is a first again.)
		assert_eq!(
			l.key(Key::Tab),
			Came::List(vec!["send".to_string(), "send-file".to_string()])
		);
		l.key(Key::Left);
		l.key(Key::Right);
		assert_eq!(l.key(Key::Tab), Came::Nothing);
		typed(&mut l, "-");
		assert_eq!(
			(l.key(Key::Tab), l.text()),
			(Came::Changed, "send-file ".to_string())
		);
		// Nothing fits: nothing.
		typed(&mut l, "zz");
		assert_eq!(l.key(Key::Tab), Came::Nothing);
		// The word under the cursor is the one finished, with what is
		// after the cursor left as it is.
		l.key(Key::KillLine);
		typed(&mut l, "txs pe now");
		for _ in 0..4 {
			l.key(Key::Left);
		}
		assert_eq!(
			(l.key(Key::Tab), l.text(), l.cursor()),
			(Came::Changed, "txs pending  now".to_string(), 12)
		);
	}

	/// The keys of a terminal, as it sends them: characters of more
	/// than one byte, the arrows in their two forms, and a key whose
	/// end has not been read yet, which is left for when it has.
	#[test]
	fn terminal_keys() {
		use Key::*;
		assert_eq!(keys(b"ab\r"), (vec![Char('a'), Char('b'), Enter], 3));
		assert_eq!(
			keys(b"\x7f\x08\t\x04"),
			(vec![Backspace, Backspace, Tab, EndOfInput], 4)
		);
		assert_eq!(
			keys(b"\x1b[A\x1b[B\x1b[C\x1b[D"),
			(vec![Up, Down, Right, Left], 12)
		);
		assert_eq!(
			keys(b"\x1bOA\x1b[H\x1b[F\x1b[1~\x1b[4~\x1b[3~"),
			(vec![Up, Home, End, Home, End, Delete], 21)
		);
		assert_eq!(keys(b"\x1b[1;5C"), (vec![Right], 6));
		assert_eq!(
			keys(b"\x01\x05\x02\x06\x10\x0e\x0b\x15\x17\x0c").0.len(),
			10
		);
		assert_eq!(keys("é€".as_bytes()), (vec![Char('é'), Char('€')], 5));
		// Not whole yet: left over.
		assert_eq!(keys(b"a\x1b"), (vec![Char('a')], 1));
		assert_eq!(keys(b"a\x1b["), (vec![Char('a')], 1));
		assert_eq!(keys(b"a\x1b[1"), (vec![Char('a')], 1));
		assert_eq!(keys(&"é".as_bytes()[..1]), (vec![], 0));
		// What is no key of these is passed over.
		assert_eq!(keys(b"\x1b[5~x\x00y\x1bz"), (vec![Char('x'), Char('y')], 9));
	}

	/// A line is drawn after its prompt, over as many rows as it is
	/// long; the line before it is cleared first, row by row; and the
	/// cursor ends where it is in the line.
	#[test]
	fn terminal_drawn() {
		let mut l = line(&[]);
		typed(&mut l, "status");
		let (draw, at) = l.draw("> ", 20, (0, 0));
		assert_eq!((draw.as_str(), at), ("\r\x1b[0K> status\r\x1b[8C", (1, 1)));
		// The cursor in the middle: back to the row's start and along.
		l.key(Key::Home);
		assert_eq!(
			l.draw("> ", 20, (1, 1)),
			("\r\x1b[0K> status\r\x1b[2C".to_string(), (1, 1))
		);
		// Longer than the terminal is wide: on two rows, the cursor on
		// the second; drawn again, both rows are cleared first.
		l.key(Key::End);
		typed(&mut l, " and more than twenty");
		let (draw, at) = l.draw("> ", 20, (1, 1));
		assert_eq!(at, (2, 2));
		assert!(draw.ends_with("\r\x1b[9C"), "{draw:?}");
		let (again, at) = l.draw("> ", 20, at);
		assert!(
			again.starts_with("\r\x1b[0K\x1b[1A\r\x1b[0K> status"),
			"{again:?}"
		);
		assert_eq!(at, (2, 2));
		// The cursor on the first row of two: up one from the last.
		l.key(Key::Home);
		let (draw, at) = l.draw("> ", 20, at);
		assert!(
			draw.ends_with("\x1b[1A\r\x1b[2C") && at == (1, 2),
			"{draw:?}"
		);
		// And drawn from there, the last row is gone down to first.
		assert!(
			l.draw("> ", 20, at)
				.0
				.starts_with("\x1b[1B\r\x1b[0K\x1b[1A\r\x1b[0K")
		);
		// A line that ends at the right edge: the cursor is on a row
		// of its own, which is made for it.
		let mut l = line(&[]);
		typed(&mut l, "123456");
		let (draw, at) = l.draw("> ", 8, (0, 0));
		assert_eq!((draw.as_str(), at), ("\r\x1b[0K> 123456\n\r\r", (2, 2)));
	}
}
