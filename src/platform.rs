//! All that each system has its own way of. The rest of the node is the
//! same on every system, and asks here for what is not: so to have the
//! node run on another system is to add that system here, and nowhere
//! else.
//!
//! There are two systems: Unix, which Linux and macOS are, and Windows.
//! Each has one module below, `sys`, with the same things in it:
//!
//! - reading and writing at a place in a file ([`FileExt`]);
//! - [`sync_dir`], which has the names in a directory kept;
//! - [`seed`], the random bytes that the system gives;
//! - [`home_dir`], the home directory of the user;
//! - [`strip_prefix`], which takes the first character off an argument
//!   of the command line.
//!
//! And [`terminal`]: the terminal's settings, changed so that keys come
//! one at a time while a line is typed at the prompt
//! ([`crate::terminal`]), and how wide it is. On Linux and macOS; on any
//! other system the prompt reads whole lines, as the system edits them.
//! On Linux and macOS they are put back while the node is stopped from
//! the terminal (Ctrl-Z), and changed again when it goes on.
//!
//! And [`memory`]: how the system's library gives out memory, where that
//! is to be other than it would be. On Linux with the GNU library; on
//! any other system nothing is changed.

use std::io;

pub use sys::{home_dir, private, read_by_others, seed, strip_prefix, sync_dir};

#[cfg(not(any(unix, windows)))]
compile_error!("tabminer does not run on this system: platform.rs has nothing for it");

/// How many random bytes the system is asked for at a time.
pub const SEED_LEN: usize = 32;

/// Reads and writes at a place in a file that is named with each call,
/// so that threads that share a file do not have to take turns at it.
/// It is so only of a file that is read and written in no other way.
pub trait FileExt {
	/// Fills `buf` from what is at `offset`, all of which must be there.
	fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
	/// Writes all of `buf` at `offset`.
	fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;
}

#[cfg(unix)]
mod sys {
	use crate::error::Error;
	use crate::platform::{FileExt, SEED_LEN};
	use std::ffi::{OsStr, OsString};
	use std::fs::File;
	use std::io::{self, Read};
	use std::os::unix::ffi::OsStrExt;
	use std::os::unix::fs::FileExt as Positioned;
	use std::path::{Path, PathBuf};

	impl FileExt for File {
		fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
			Positioned::read_exact_at(self, buf, offset)
		}

		fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
			Positioned::write_all_at(self, buf, offset)
		}
	}

	/// Has the system keep the names of the files in the directory
	/// `dir`, so that one that was just given its name has it after a
	/// crash.
	pub fn sync_dir(dir: &Path) -> io::Result<()> {
		File::open(dir)?.sync_all()
	}

	/// Whether the file `path` is one that others than its owner may
	/// read, by its mode: not, of a file that is not there.
	pub fn read_by_others(path: &Path) -> bool {
		use std::os::unix::fs::PermissionsExt;
		std::fs::metadata(path).is_ok_and(|file| file.permissions().mode() & 0o044 != 0)
	}

	/// Makes the file `path`, which is not there, for its owner alone to
	/// read and write (0600): so that it is never, however briefly, of
	/// anyone else's reading.
	pub fn private(path: &Path) -> io::Result<File> {
		use std::os::unix::fs::OpenOptionsExt;
		std::fs::OpenOptions::new()
			.write(true)
			.create_new(true)
			.mode(0o600)
			.open(path)
	}

	/// Random bytes from the system: what `/dev/urandom` gives.
	pub fn seed() -> Result<[u8; SEED_LEN], Error> {
		let mut seed = [0; SEED_LEN];
		File::open("/dev/urandom")?.read_exact(&mut seed)?;
		Ok(seed)
	}

	/// The home directory of the user, as the environment has it in
	/// `HOME`: none if it does not.
	pub fn home_dir() -> Option<PathBuf> {
		let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
		home.map(PathBuf::from)
	}

	/// What comes after `prefix`, which is an ASCII character, in `arg`,
	/// if `arg` begins with it.
	pub fn strip_prefix(arg: &OsStr, prefix: u8) -> Option<OsString> {
		let rest = arg.as_bytes().strip_prefix(&[prefix])?;
		Some(OsStr::from_bytes(rest).to_os_string())
	}
}

#[cfg(windows)]
mod sys {
	use crate::error::{Code, Error};
	use crate::platform::{FileExt, SEED_LEN};
	use std::ffi::{OsStr, OsString};
	use std::fs::File;
	use std::io;
	use std::os::windows::ffi::{OsStrExt, OsStringExt};
	use std::os::windows::fs::FileExt as Positioned;
	use std::path::{Path, PathBuf};

	// The system moves the place that the file itself is at with each
	// of these, which is why the file is to be read and written in no
	// other way: the place that is given with a call is the one used.
	impl FileExt for File {
		fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
			while !buf.is_empty() {
				match self.seek_read(buf, offset) {
					Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
					Ok(n) => {
						buf = &mut buf[n..];
						offset += n as u64;
					}
					Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
					Err(err) => return Err(err),
				}
			}
			Ok(())
		}

		fn write_all_at(&self, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
			while !buf.is_empty() {
				match self.seek_write(buf, offset) {
					Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
					Ok(n) => {
						buf = &buf[n..];
						offset += n as u64;
					}
					Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
					Err(err) => return Err(err),
				}
			}
			Ok(())
		}
	}

	/// Has the system keep the names of the files in the directory
	/// `dir`. Here nothing is done: a directory is not to be opened as
	/// a file is. So a file that was just given its name may, after a
	/// crash, not have it. The one file that the node gives a name to
	/// is a store that it has just made and that has nothing in it,
	/// which is made again if it is not there.
	pub fn sync_dir(_dir: &Path) -> io::Result<()> {
		Ok(())
	}

	/// Whether the file `path` is one that others than its owner may
	/// read. Here it is not known: who may read a file is as the
	/// directory that it is in says, and is not looked into.
	pub fn read_by_others(_path: &Path) -> bool {
		false
	}

	/// Makes the file `path`, which is not there. Who may read it is as
	/// the directory that it is in says: a file's own mode is not the
	/// system's way.
	pub fn private(path: &Path) -> io::Result<File> {
		std::fs::OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(path)
	}

	/// Random bytes from the system: what `BCryptGenRandom` gives, from
	/// the generator that the system prefers. This is one of the
	/// places in the node where there is unsafe code (the others are
	/// [`super::terminal`], which on Windows hides a password as it is
	/// typed, and [`super::memory`]): there is no way to
	/// ask the system for random bytes but to call it.
	#[allow(unsafe_code)]
	pub fn seed() -> Result<[u8; SEED_LEN], Error> {
		#[link(name = "bcrypt")]
		unsafe extern "system" {
			fn BCryptGenRandom(algorithm: *mut u8, buffer: *mut u8, len: u32, flags: u32) -> i32;
		}
		/// No algorithm is named: the one the system prefers is used.
		const USE_SYSTEM_PREFERRED_RNG: u32 = 2;

		let mut seed = [0u8; SEED_LEN];
		// SAFETY: the buffer is `seed`, which is there for the whole of
		// the call and is as long as the length that is given with it;
		// and no algorithm is to be given when the flag is the one that
		// is.
		let status = unsafe {
			BCryptGenRandom(
				std::ptr::null_mut(),
				seed.as_mut_ptr(),
				SEED_LEN as u32,
				USE_SYSTEM_PREFERRED_RNG,
			)
		};
		// What is not below zero is success. The status is not a number
		// that the rest of the system knows an error by: what is told
		// is that it failed.
		if status < 0 {
			return Err(Code::Io(io::ErrorKind::Other).into());
		}
		Ok(seed)
	}

	/// The home directory of the user, as the environment has it in
	/// `USERPROFILE`, or if not there in `HOME`: none if it has neither.
	pub fn home_dir() -> Option<PathBuf> {
		let home = |name| std::env::var_os(name).filter(|home| !home.is_empty());
		home("USERPROFILE")
			.or_else(|| home("HOME"))
			.map(PathBuf::from)
	}

	/// What comes after `prefix`, which is an ASCII character, in `arg`,
	/// if `arg` begins with it.
	pub fn strip_prefix(arg: &OsStr, prefix: u8) -> Option<OsString> {
		let wide: Vec<u16> = arg.encode_wide().collect();
		let rest = wide.strip_prefix(&[u16::from(prefix)])?;
		Some(OsString::from_wide(rest))
	}
}

/// The terminal, where the prompt edits the line being typed itself
/// ([`crate::terminal`]): its settings, and how wide it is.
///
/// This is one of the places that the node has unsafe code in (the
/// others are the seed on Windows, and [`memory`]): there is no way in the standard library to have a
/// terminal give keys one at a time, and the system is called for it.
/// What is unsafe is no more than the calls themselves, each with what
/// makes it sound beside it.
///
/// And the handlers of signals, which are the system's to call: those
/// that end the node put the terminal back as it was; the one that stops
/// it from the terminal (Ctrl-Z, `SIGTSTP`) puts it back too, and then
/// stops it; and the one that has it go on (`fg`, `SIGCONT`) changes it
/// again as it was changed, as a shell that puts back its own settings
/// while the node is stopped does not. Without that, a password typed
/// after `fg` would be shown. Nothing is done in them but what may be
/// done when a signal comes: the settings are read from statics that are
/// written before the handlers could read them, and the calls are those
/// that the system lets a handler make (`tcsetattr`, `signal`, `raise`),
/// which touch `errno` only where they fail.
#[cfg(any(
	all(
		target_os = "linux",
		any(
			target_arch = "x86_64",
			target_arch = "aarch64",
			target_arch = "riscv64",
			target_arch = "x86",
			target_arch = "arm"
		)
	),
	target_os = "macos"
))]
#[allow(unsafe_code)]
pub mod terminal {
	use std::io;
	use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

	/// Whether the line can be edited here: and whether what is typed
	/// can be hidden ([`Raw::hidden`]).
	pub const CAN: bool = true;
	pub const HIDES: bool = true;

	unsafe extern "C" {
		fn tcgetattr(fd: i32, termios: *mut u8) -> i32;
		fn tcsetattr(fd: i32, when: i32, termios: *const u8) -> i32;
		fn ioctl(fd: i32, request: core::ffi::c_ulong, ...) -> i32;
		fn signal(signal: i32, handler: usize) -> usize;
		fn raise(signal: i32) -> i32;
		fn atexit(call: extern "C" fn()) -> i32;
	}

	// Where the settings that matter lie in what the system keeps of a
	// terminal, which is laid out differently on each: the flags of how
	// what is typed is treated, and the two numbers that say how much
	// is waited for before a read returns. (Linux's is the same on
	// x86-64, arm64 and RISC-V, under glibc and under musl.)
	#[cfg(target_os = "linux")]
	mod at {
		pub const LOCAL: usize = 12;
		pub const FLAG_BYTES: usize = 4;
		pub const ICANON: u64 = 0x2;
		pub const ECHO: u64 = 0x8;
		pub const VMIN: usize = 17 + 6;
		pub const VTIME: usize = 17 + 5;
		pub const WINSZ: core::ffi::c_ulong = 0x5413;
		pub const SIGTSTP: i32 = 20;
		pub const SIGCONT: i32 = 18;
	}
	#[cfg(target_os = "macos")]
	mod at {
		pub const LOCAL: usize = 24;
		pub const FLAG_BYTES: usize = 8;
		pub const ICANON: u64 = 0x100;
		pub const ECHO: u64 = 0x8;
		pub const VMIN: usize = 32 + 16;
		pub const VTIME: usize = 32 + 17;
		pub const WINSZ: core::ffi::c_ulong = 0x4008_7468;
		pub const SIGTSTP: i32 = 18;
		pub const SIGCONT: i32 = 19;
	}

	/// Room for the settings, whatever the system's layout of them: more
	/// than any has, and laid as its widest numbers want.
	#[repr(C, align(8))]
	#[derive(Clone, Copy)]
	struct Settings([u8; 256]);

	/// The settings as they were before the node changed them, to be put
	/// back whenever it ends, however it ends.
	static mut WERE: Settings = Settings([0; 256]);
	static KEPT: AtomicBool = AtomicBool::new(false);
	static CHANGED: AtomicBool = AtomicBool::new(false);
	/// The flags that are off while the terminal is changed: what it is
	/// changed to again when the node goes on after being stopped.
	static OFF: AtomicU64 = AtomicU64::new(0);
	/// Whether the node stops itself when it is told to from the
	/// terminal, having put the terminal back: and not the system for it.
	static STOPS: AtomicBool = AtomicBool::new(false);

	/// Puts the terminal back as it was. (Nothing here but what may be
	/// done when a signal comes.)
	extern "C" fn put_back() {
		if CHANGED.swap(false, Ordering::SeqCst) {
			// SAFETY: the settings were read whole from the system
			// before `CHANGED` was first set, and are not written to
			// after.
			unsafe { tcsetattr(0, 0, (&raw const WERE).cast()) };
		}
	}

	/// A signal that ends the node: the terminal is put back, and the
	/// signal then does what it does.
	extern "C" fn ended(sig: i32) {
		put_back();
		// SAFETY: both may be called when a signal comes; zero is the
		// system's own handling of it.
		unsafe {
			signal(sig, 0);
			raise(sig);
		}
	}

	/// Stopped from the terminal (Ctrl-Z): the terminal is put back as it
	/// was, as for whoever has it while the node is stopped, and the node
	/// then stops, as it would have without this. That it was changed is
	/// not forgotten: it is changed again when the node goes on
	/// ([`continued`]).
	extern "C" fn stopped(_: i32) {
		if CHANGED.load(Ordering::SeqCst) {
			// SAFETY: as in `put_back`.
			unsafe { tcsetattr(0, 0, (&raw const WERE).cast()) };
		}
		// SAFETY: both may be called when a signal comes. The signal is
		// held back while its handler runs, and comes as soon as this
		// returns: the system's own handling of it (zero) then stops the
		// node.
		unsafe {
			signal(at::SIGTSTP, 0);
			raise(at::SIGTSTP);
		}
	}

	/// Going on, after being stopped: the terminal is changed again as it
	/// was ([`OFF`]), whatever whoever had it meanwhile left it as; and
	/// the node stops itself again when it is told to.
	extern "C" fn continued(_: i32) {
		if STOPS.load(Ordering::SeqCst) {
			// SAFETY: may be called when a signal comes.
			unsafe { signal(at::SIGTSTP, stopped as extern "C" fn(i32) as usize) };
		}
		if CHANGED.load(Ordering::SeqCst) {
			let now = changed(OFF.load(Ordering::SeqCst));
			// SAFETY: settings that the system gave ([`changed`]).
			unsafe { tcsetattr(0, 0, now.0.as_ptr()) };
			// (Put back meanwhile, by the thread that changed it: it stays
			// put back.)
			if !CHANGED.load(Ordering::SeqCst) {
				// SAFETY: as in `put_back`.
				unsafe { tcsetattr(0, 0, (&raw const WERE).cast()) };
			}
		}
	}

	/// The settings as they were ([`WERE`]), with the flags `off` off:
	/// once they have been kept ([`KEPT`]). (Nothing here but what may be
	/// done when a signal comes.)
	fn changed(off: u64) -> Settings {
		// SAFETY: written once, before `KEPT` is set, and never after.
		let mut now = unsafe { WERE };
		let mut flags = [0u8; 8];
		let local = at::LOCAL..at::LOCAL + at::FLAG_BYTES;
		flags[..at::FLAG_BYTES].copy_from_slice(&now.0[local.clone()]);
		let flags = (u64::from_ne_bytes(flags) & !off).to_ne_bytes();
		now.0[local].copy_from_slice(&flags[..at::FLAG_BYTES]);
		// (A read of keys one at a time returns as soon as there is a
		// byte.)
		if off & at::ICANON != 0 {
			(now.0[at::VMIN], now.0[at::VTIME]) = (1, 0);
		}
		now
	}

	/// The terminal giving keys one at a time, with nothing shown of
	/// them, for as long as this is kept: or whole lines, with nothing
	/// shown of them, for a password ([`Raw::hidden`]). One is kept at a
	/// time: it is changed from the one to the other in place
	/// ([`Raw::keys`], [`Raw::hide`]), and when it is let go of the
	/// terminal is put back as it was.
	pub struct Raw;

	impl Raw {
		pub fn enter() -> io::Result<Raw> {
			Self::with(at::ECHO | at::ICANON)
		}

		/// Whole lines, as the system edits them, and nothing shown.
		pub fn hidden() -> io::Result<Raw> {
			Self::with(at::ECHO)
		}

		/// Keys one at a time, as [`Raw::enter`], from whatever this was.
		pub fn keys(&mut self) -> io::Result<()> {
			Self::set(at::ECHO | at::ICANON)
		}

		/// Whole lines and nothing shown, as [`Raw::hidden`], from
		/// whatever this was: with nothing shown between.
		pub fn hide(&mut self) -> io::Result<()> {
			Self::set(at::ECHO)
		}

		/// The terminal with the flags `off` off.
		fn with(off: u64) -> io::Result<Raw> {
			Self::set(off).map(|()| Raw)
		}

		/// The terminal as it was before the node changed it, with the
		/// flags `off` off.
		fn set(off: u64) -> io::Result<()> {
			if !KEPT.load(Ordering::SeqCst) {
				let mut now = Settings([0; 256]);
				// SAFETY: room for more than the system writes.
				if unsafe { tcgetattr(0, now.0.as_mut_ptr()) } != 0 {
					return Err(io::Error::last_os_error());
				}
				// SAFETY: written once, here, by the one thread that
				// prompts, before anything reads it (`KEPT` and `CHANGED`
				// are not yet set); the handlers are the system's to call.
				unsafe {
					WERE = now;
					KEPT.store(true, Ordering::SeqCst);
					atexit(put_back);
					// (Interrupt, quit, hang-up and terminate; and stopped
					// from the terminal, and going on. One that the node was
					// begun ignoring, as by whoever began it so that it
					// outlives the terminal, it goes on ignoring: one is the
					// system's ignoring of it.)
					let ending = ended as extern "C" fn(i32);
					let handlers = [
						(2, ending),
						(3, ending),
						(1, ending),
						(15, ending),
						(at::SIGTSTP, stopped as extern "C" fn(i32)),
						(at::SIGCONT, continued as extern "C" fn(i32)),
					];
					for (sig, handler) in handlers {
						if signal(sig, handler as usize) == 1 {
							signal(sig, 1);
						} else if sig == at::SIGTSTP {
							STOPS.store(true, Ordering::SeqCst);
						}
					}
				}
			}
			let now = changed(off);
			OFF.store(off, Ordering::SeqCst);
			CHANGED.store(true, Ordering::SeqCst);
			// SAFETY: the settings that the system gave, changed in a copy.
			if unsafe { tcsetattr(0, 0, now.0.as_ptr()) } != 0 {
				return Err(io::Error::last_os_error());
			}
			Ok(())
		}
	}

	impl Drop for Raw {
		fn drop(&mut self) {
			put_back();
		}
	}

	/// How wide the terminal is: eighty columns, if it does not say.
	pub fn columns() -> usize {
		let mut size = [0u16; 4];
		// SAFETY: the system writes four numbers of sixteen bits.
		let said = unsafe { ioctl(1, at::WINSZ, size.as_mut_ptr()) };
		if said == 0 && size[1] > 0 {
			size[1] as usize
		} else {
			80
		}
	}
}

/// The same, on a system where the line is not edited here: the
/// terminal is left as it is.
#[cfg(not(any(
	all(
		target_os = "linux",
		any(
			target_arch = "x86_64",
			target_arch = "aarch64",
			target_arch = "riscv64",
			target_arch = "x86",
			target_arch = "arm"
		)
	),
	target_os = "macos",
	windows
)))]
pub mod terminal {
	use std::io;

	pub const CAN: bool = false;
	pub const HIDES: bool = false;

	pub struct Raw;

	impl Raw {
		pub fn enter() -> io::Result<Raw> {
			Ok(Raw)
		}

		pub fn hidden() -> io::Result<Raw> {
			Ok(Raw)
		}

		pub fn keys(&mut self) -> io::Result<()> {
			Ok(())
		}

		pub fn hide(&mut self) -> io::Result<()> {
			Ok(())
		}
	}

	pub fn columns() -> usize {
		80
	}
}

/// The same, on Windows: the line is not edited here, but what is typed
/// is not shown while a password is ([`Raw::hidden`]), the console being
/// told not to echo it.
///
/// This is one of the places that the node has unsafe code in: there is
/// no way in the standard library to have the console not show what is
/// typed. What is unsafe is no more than the calls themselves, each with
/// what makes it sound beside it.
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod terminal {
	use core::ffi::c_void;
	use std::io;

	pub const CAN: bool = false;
	pub const HIDES: bool = true;

	#[link(name = "kernel32")]
	unsafe extern "system" {
		fn GetStdHandle(which: u32) -> *mut c_void;
		fn GetConsoleMode(console: *mut c_void, mode: *mut u32) -> i32;
		fn SetConsoleMode(console: *mut c_void, mode: u32) -> i32;
	}

	/// The handle of what is typed (`STD_INPUT_HANDLE`, which is -10),
	/// and the flag of the console's mode by which what is typed is
	/// shown.
	const INPUT: u32 = -10i32 as u32;
	const ECHO: u32 = 0x4;

	/// What is typed not shown, for as long as this is kept: with the
	/// console's mode as it was before, to be put back.
	pub struct Raw(Option<u32>);

	impl Raw {
		pub fn enter() -> io::Result<Raw> {
			Ok(Raw(None))
		}

		/// Whole lines, as the console edits them, and nothing shown.
		pub fn hidden() -> io::Result<Raw> {
			let mut raw = Raw(None);
			raw.hide()?;
			Ok(raw)
		}

		/// As [`Raw::enter`], from whatever this was: the console's mode
		/// as it was.
		pub fn keys(&mut self) -> io::Result<()> {
			self.put_back();
			Ok(())
		}

		/// As [`Raw::hidden`], from whatever this was.
		pub fn hide(&mut self) -> io::Result<()> {
			if self.0.is_some() {
				return Ok(());
			}
			// SAFETY: asks for a handle, of no memory of the node's. One
			// that is no console's is refused by the call after.
			let input = unsafe { GetStdHandle(INPUT) };
			let mut mode = 0u32;
			// SAFETY: the mode is written to `mode`, which is there for the
			// whole of the call.
			if unsafe { GetConsoleMode(input, &mut mode) } == 0 {
				return Err(io::Error::last_os_error());
			}
			// SAFETY: the mode the console gave, with one flag off.
			if unsafe { SetConsoleMode(input, mode & !ECHO) } == 0 {
				return Err(io::Error::last_os_error());
			}
			self.0 = Some(mode);
			Ok(())
		}

		/// The console's mode put back as it was, if it was changed.
		fn put_back(&mut self) {
			if let Some(mode) = self.0.take() {
				// SAFETY: the handle as before, and the mode it had.
				unsafe { SetConsoleMode(GetStdHandle(INPUT), mode) };
			}
		}
	}

	impl Drop for Raw {
		fn drop(&mut self) {
			self.put_back();
		}
	}

	pub fn columns() -> usize {
		80
	}
}

/// How the system's library gives out memory, on Linux with the GNU
/// library: set so that what the node has let go of is not kept many
/// times over.
///
/// That library gives the threads of a program pools of memory of their
/// own, as many as eight to a processor, so that they do not wait on
/// each other for it: and what a thread lets go of stays in its pool,
/// and is not given back to the system. A node applies a block on
/// whichever thread the last of it came to, which takes tens of
/// megabytes for a while: so in time every pool has been as large as
/// that, and stays so. A node that has a hundred megabytes in use then
/// has two thousand of the system's, on a machine of twelve processors.
/// With one pool it has a few hundred, and is no slower for it: what
/// takes much memory is done by one thread at a time, with the chain
/// held.
///
/// This module has unsafe code in it, as [`terminal`] has, and the seed
/// on Windows: the library is told so by a call of its own, which the
/// standard library has none for. What is unsafe is that one call.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[allow(unsafe_code)]
pub mod memory {
	unsafe extern "C" {
		fn mallopt(param: i32, value: i32) -> i32;
	}

	/// What the library calls the most pools that it makes.
	const ARENA_MAX: i32 = -8;

	/// Has the library keep to one pool of memory, from now on: to be
	/// done as the node starts, before it has begun any thread. Where
	/// whoever starts the node says how many there are to be
	/// (`MALLOC_ARENA_MAX`), that is left as it is.
	pub fn spare() {
		if std::env::var_os("MALLOC_ARENA_MAX").is_some() {
			return;
		}
		// SAFETY: a call that sets a number in the library, with a
		// parameter that it knows and a count that it takes; made
		// before any other thread is begun. That it could not be set,
		// which it says by what it returns, changes nothing.
		unsafe { mallopt(ARENA_MAX, 1) };
	}
}

/// The same, on macOS. Its allocator keeps what a thread lets go of, to
/// give it out again, and gives it back to the system only now and
/// then, or when the system is short: and the system counts what it
/// keeps so as the process's own. A node that has a few hundred
/// megabytes in use is so counted as having some hundreds more than on
/// other systems. It is asked to give back what it keeps, every few
/// seconds, by a thread that does nothing else ([`RELIEVE_EVERY`]).
///
/// What is unsafe is that one call, which the standard library has
/// none for.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub mod memory {
	use std::time::Duration;

	unsafe extern "C" {
		fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
	}

	/// How often the allocator is asked to give back what it keeps.
	pub const RELIEVE_EVERY: Duration = Duration::from_secs(5);

	/// Begins the thread that asks the allocator to give back what it
	/// keeps, every so often, for as long as the node runs: to be done
	/// as the node starts. That it could not be begun changes nothing but
	/// what the system counts the node's.
	pub fn spare() {
		let relieving = std::thread::Builder::new().name(String::from("memory"));
		let _ = relieving.spawn(|| {
			loop {
				std::thread::sleep(RELIEVE_EVERY);
				relieve();
			}
		});
	}

	/// Asks the allocator to give back to the system all that it keeps
	/// and has no use for now: how many bytes it gave back.
	pub fn relieve() -> usize {
		// SAFETY: a call of the system's library that takes no pointer
		// to anything of ours: no zone (a null pointer, which it takes
		// as every zone) and how much to give back (none said, which it
		// takes as all that it can). It takes the allocator's own locks,
		// as any allocation does, and may be made from any thread.
		unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) }
	}
}

/// The same, on a system whose library is another: nothing is changed.
#[cfg(not(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos")))]
pub mod memory {
	pub fn spare() {}
}

#[cfg(test)]
mod test {
	use crate::platform::{self, FileExt, SEED_LEN};
	use std::ffi::{OsStr, OsString};
	use std::fs::{self, OpenOptions};
	use std::io::ErrorKind;

	#[test]
	#[cfg(target_os = "macos")]
	fn platform_relieve() {
		// The allocator may be asked to give back what it keeps, from any
		// thread, as often as it is, and the process goes on. (How much it
		// gives back is its own affair: of small things it may be none,
		// where what they were in is shared with what is in use, as it is
		// with the other tests' while they run. What it comes to for a
		// node is seen in the scale tests.)
		let many: Vec<Vec<u8>> = (0..4096).map(|n| vec![n as u8; 1000]).collect();
		drop(many);
		let asked = std::thread::spawn(platform::memory::relieve);
		platform::memory::relieve();
		asked.join().unwrap();
		let after: Vec<u8> = vec![7; 1 << 20];
		assert_eq!(after.iter().map(|b| u64::from(*b)).sum::<u64>(), 7 << 20);
	}

	#[test]
	fn platform_file_at() {
		let dir = crate::testing::scratch("platform_file_at");
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("file");
		let file = OpenOptions::new()
			.read(true)
			.write(true)
			.create(true)
			.truncate(true)
			.open(&path)
			.unwrap();
		file.write_all_at(b"world", 6).unwrap();
		file.write_all_at(b"hello ", 0).unwrap();
		file.write_all_at(b"", 100).unwrap();
		let mut all = [0; 11];
		file.read_exact_at(&mut all, 0).unwrap();
		assert_eq!(&all, b"hello world");
		let mut part = [0; 3];
		file.read_exact_at(&mut part, 4).unwrap();
		assert_eq!(&part, b"o w");
		// What is not all there is not read.
		let err = file.read_exact_at(&mut all, 1).unwrap_err();
		assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
		platform::sync_dir(&dir).unwrap();
		drop(file);
		fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn platform_seed() {
		let a = platform::seed().unwrap();
		let b = platform::seed().unwrap();
		assert_eq!(a.len(), SEED_LEN);
		assert_ne!(a, b);
		assert_ne!(a, [0; SEED_LEN]);
	}

	#[test]
	fn platform_home_dir() {
		// It is what the environment says, where it says: the tests do
		// not set the environment, which other tests read as they run.
		let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
		if let Some(home) = std::env::var_os(name).filter(|home| !home.is_empty()) {
			assert_eq!(platform::home_dir(), Some(home.into()));
		}
	}

	#[test]
	fn platform_strip_prefix() {
		let strip = |arg: &str| platform::strip_prefix(OsStr::new(arg), b'@');
		assert_eq!(strip("@node.cfg"), Some(OsString::from("node.cfg")));
		assert_eq!(strip("@"), Some(OsString::new()));
		assert_eq!(strip("@@x"), Some(OsString::from("@x")));
		assert_eq!(strip("@dir/ö.cfg"), Some(OsString::from("dir/ö.cfg")));
		assert_eq!(strip(""), None);
		assert_eq!(strip("node.cfg"), None);
		assert_eq!(strip("x@"), None);
		assert_eq!(strip("--debug"), None);
	}
}
