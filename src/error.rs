//! What goes wrong, as the node tells of it to itself.
//!
//! An error is a code, and no more: what kind of thing went wrong. It
//! does not say what it went wrong with, the file or the address, as
//! that is known where the error is handled: what asked for a file to be
//! opened knows which file it was. So it is what handles an error that
//! tells of it, and says there what the error does not.
//!
//! What an error has besides its code is where in the program it arose,
//! for whoever is to find the fault: the calls that led there, which are
//! kept only where the environment asks for them, with `RUST_BACKTRACE`.
//! Where it does not, an error costs no more than its code.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::fmt;
use std::io;

/// What kind of thing went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
	/// A file or a directory that is not there.
	NotFound,
	/// What the system does not let this program do.
	PermissionDenied,
	/// Any other failure that the system tells of, by the number that
	/// the system has for it.
	Os(i32),
	/// A failure of reading or of writing that the system has no number
	/// for: a file that ends before what was to be read from it, say.
	Io(io::ErrorKind),
	/// A log that is shared between threads, but was not made with `sync`.
	LogNotSync,
	/// A log that was written to, but could not be put aside first, as
	/// it was time for it to be: with the kind of thing that went wrong.
	LogNotRotated(io::ErrorKind),
	/// A fault in the program itself: a thread of it stopped at what
	/// should never be.
	Fault,
	/// A file that is not a store, or is one that is damaged past use.
	StoreCorrupt,
	/// A store of a version that this program does not know.
	StoreVersion,
	/// A store that is open elsewhere: in another node, most likely.
	StoreLocked,
	/// A store, or a state, of another network's chain than the node's:
	/// another data path is to be given.
	StoreNetwork,
	/// A key that is too long for the store.
	StoreKeyLen,
	/// A value that is too long for the store.
	StoreValueLen,
	/// A store whose last commit failed part way, so that what its file
	/// holds is no longer known here: it is to be opened again.
	StoreFailed,
	/// A file that is not a wallet's, or is one that is not whole.
	WalletCorrupt,
	/// A wallet whose password was not the one given, or none was.
	WalletPassword,
	/// A wallet that is there already, where one is to be made.
	WalletExists,
	/// A wallet whose keys are of another network than the node's.
	WalletNetwork,
	/// What is to be typed at a terminal, where there is none.
	NoTerminal,
}

impl fmt::Display for Code {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Code::NotFound => write!(f, "not found"),
			Code::PermissionDenied => write!(f, "permission denied"),
			// As the system words it, and with the number.
			Code::Os(number) => write!(f, "{}", io::Error::from_raw_os_error(*number)),
			Code::Io(kind) => write!(f, "{}", kind),
			Code::LogNotSync => write!(f, "the log is not one that threads can share"),
			Code::LogNotRotated(kind) => write!(f, "the log could not be put aside: {}", kind),
			Code::Fault => write!(f, "a fault in the program"),
			Code::StoreCorrupt => write!(f, "not a store, or damaged"),
			Code::StoreVersion => write!(f, "a store of a version that is not known"),
			Code::StoreLocked => write!(f, "in use"),
			Code::StoreKeyLen => write!(f, "the key is too long"),
			Code::StoreValueLen => write!(f, "the value is too long"),
			Code::StoreFailed => write!(
				f,
				"a commit failed part way, and the store must be opened again"
			),
			Code::StoreNetwork => write!(
				f,
				"that store is of another network: its chain does not begin with this one's first header"
			),
			Code::WalletCorrupt => write!(f, "not a wallet, or not whole"),
			Code::WalletPassword => write!(f, "that is not the wallet's password"),
			Code::WalletExists => write!(f, "there is a wallet there already"),
			Code::WalletNetwork => write!(
				f,
				"that wallet is of another network: its keys are no keys of this one"
			),
			Code::NoTerminal => write!(
				f,
				"it is to be typed at a terminal, and there is none (a password may be given with --password-file)"
			),
		}
	}
}

/// Something that went wrong: what kind of thing, and where in the
/// program it arose.
pub struct Error {
	code: Code,
	backtrace: Backtrace,
}

impl Error {
	/// An error of the kind `code`, which arises here.
	pub fn new(code: Code) -> Self {
		Self {
			code,
			backtrace: Backtrace::capture(),
		}
	}

	/// What kind of thing went wrong.
	pub fn code(&self) -> Code {
		self.code
	}

	/// The calls that led to where the error arose, if they were kept:
	/// they are where the environment asks for them.
	pub fn backtrace(&self) -> Option<&Backtrace> {
		match self.backtrace.status() {
			BacktraceStatus::Captured => Some(&self.backtrace),
			_ => None,
		}
	}
}

impl From<Code> for Error {
	fn from(code: Code) -> Self {
		Error::new(code)
	}
}

impl From<io::Error> for Error {
	fn from(err: io::Error) -> Self {
		Error::new(match (err.kind(), err.raw_os_error()) {
			(io::ErrorKind::NotFound, _) => Code::NotFound,
			(io::ErrorKind::PermissionDenied, _) => Code::PermissionDenied,
			(_, Some(number)) => Code::Os(number),
			(kind, None) => Code::Io(kind),
		})
	}
}

/// The error as it is told of: what kind of thing went wrong. What it
/// went wrong with is for what handles the error to say.
impl fmt::Display for Error {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "{}", self.code)
	}
}

/// The error for whoever is to find the fault: the code, and the calls
/// that led to where it arose, if they were kept.
impl fmt::Debug for Error {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "{:?}", self.code)?;
		match self.backtrace() {
			Some(backtrace) => write!(f, "\n{}", backtrace),
			None => Ok(()),
		}
	}
}

impl std::error::Error for Error {}

#[cfg(test)]
mod test {
	use crate::error::{Code, Error};
	use std::io;

	#[test]
	fn error_code() {
		let err = Error::new(Code::StoreLocked);
		assert_eq!(err.code(), Code::StoreLocked);
		let err: Error = Code::StoreCorrupt.into();
		assert_eq!(err.code(), Code::StoreCorrupt);
		assert_eq!(err.to_string(), "not a store, or damaged");
		// Whether the calls are kept is for the environment to say:
		// where they are, they are told of after the code.
		let debug = format!("{:?}", err);
		assert!(debug.starts_with("StoreCorrupt"), "{}", debug);
		assert_eq!(err.backtrace().is_some(), debug.contains('\n'));
	}

	#[test]
	fn error_of_io() {
		let code = |err: io::Error| Error::from(err).code();
		assert_eq!(code(io::ErrorKind::NotFound.into()), Code::NotFound);
		assert_eq!(
			code(io::ErrorKind::PermissionDenied.into()),
			Code::PermissionDenied
		);
		// What the system has a number for is known by the number,
		// but for the two that have codes of their own.
		assert_eq!(code(io::Error::from_raw_os_error(28)), Code::Os(28));
		let missing = std::fs::File::open("/there/is/no/such/file").unwrap_err();
		assert_eq!(code(missing), Code::NotFound);
		// And what it has none for, by the kind.
		assert_eq!(
			code(io::ErrorKind::UnexpectedEof.into()),
			Code::Io(io::ErrorKind::UnexpectedEof)
		);
		assert_eq!(
			code(io::Error::other("what")),
			Code::Io(io::ErrorKind::Other)
		);
	}

	#[test]
	fn error_display() {
		let told = |code: Code| Error::new(code).to_string();
		assert_eq!(told(Code::NotFound), "not found");
		assert_eq!(told(Code::PermissionDenied), "permission denied");
		assert_eq!(
			told(Code::LogNotSync),
			"the log is not one that threads can share"
		);
		assert_eq!(told(Code::Fault), "a fault in the program");
		assert_eq!(
			told(Code::LogNotRotated(io::ErrorKind::PermissionDenied)),
			"the log could not be put aside: permission denied"
		);
		assert_eq!(told(Code::StoreCorrupt), "not a store, or damaged");
		assert_eq!(
			told(Code::StoreVersion),
			"a store of a version that is not known"
		);
		assert_eq!(told(Code::StoreLocked), "in use");
		assert_eq!(told(Code::StoreKeyLen), "the key is too long");
		assert_eq!(told(Code::StoreValueLen), "the value is too long");
		assert_eq!(
			told(Code::StoreFailed),
			"a commit failed part way, and the store must be opened again"
		);
		assert_eq!(told(Code::WalletCorrupt), "not a wallet, or not whole");
		assert_eq!(
			told(Code::Io(io::ErrorKind::UnexpectedEof)),
			"unexpected end of file"
		);
		// As the system words it, which is not the same on each.
		let os = told(Code::Os(28));
		assert_eq!(os, io::Error::from_raw_os_error(28).to_string());
		assert!(os.contains("28"), "{}", os);
	}
}
