#[derive(Debug)]
pub enum Error {
	Unimplemented,
	NotFound,
	PermissionDenied,
	IO(std::io::Error),
	/// An argument on the command line that is not known.
	UnknownArg(String),
	/// A flag on the command line that came without its value.
	MissingValue(&'static str),
	/// A flag on the command line, and the value it could not take.
	InvalidValue(&'static str, String),
	/// A flag on the command line, and the directory it needs that is not there.
	NoDirectory(&'static str, std::path::PathBuf),
	/// The home directory of the user is not known: `HOME` is not set.
	NoHome,
	/// The UDP address the node could not listen on, and why.
	Listen(std::net::SocketAddr, std::io::Error),
	/// A file of configuration that could not be read, and why.
	ConfigFile(std::path::PathBuf, std::io::Error),
	/// A file of configuration, the number of a line of it, and what is
	/// wrong with the option on that line.
	ConfigLine(std::path::PathBuf, usize, Box<Error>),
	/// A log that is shared between threads, but was not made with `sync`.
	LogNotSync,
	/// Not a failure: the command line asks for the help message, and so
	/// gives no configuration to run with.
	Help,
	/// Not a failure: the command line asks for the version of the program.
	Version,
}

impl From<std::io::Error> for Error {
	fn from(err: std::io::Error) -> Self {
		match err.kind() {
			std::io::ErrorKind::NotFound => Error::NotFound,
			std::io::ErrorKind::PermissionDenied => Error::PermissionDenied,
			_ => Error::IO(err),
		}
	}
}
