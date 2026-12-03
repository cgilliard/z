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
	/// A directory that could not be made, and why.
	CreateDirectory(std::path::PathBuf, std::io::Error),
	/// The home directory of the user is not known: the environment does
	/// not say.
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
	/// A file that is not a store, or is one that is damaged past use.
	StoreCorrupt(std::path::PathBuf),
	/// A store, and the version of it, which this program does not know.
	StoreVersion(std::path::PathBuf, u32),
	/// A store that is open elsewhere: in another node, most likely.
	StoreLocked(std::path::PathBuf),
	/// The length of a key that is too long for the store.
	StoreKeyLen(usize),
	/// The length of a value that is too long for the store.
	StoreValueLen(usize),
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

/// The error as the user is told of it.
impl std::fmt::Display for Error {
	fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
		match self {
			Error::NotFound => write!(f, "not found"),
			Error::PermissionDenied => write!(f, "permission denied"),
			Error::IO(err) => write!(f, "{}", err),
			Error::UnknownArg(arg) => write!(f, "unknown argument '{}'", arg),
			Error::MissingValue(flag) => write!(f, "{} needs a value", flag),
			Error::InvalidValue(flag, value) => {
				write!(f, "invalid value '{}' for {}", value, flag)
			}
			Error::NoDirectory(flag, dir) => {
				write!(f, "{}: no such directory '{}'", flag, dir.display())
			}
			Error::CreateDirectory(dir, err) => {
				write!(f, "cannot create directory '{}': {}", dir.display(), err)
			}
			Error::ConfigFile(path, err) => {
				write!(f, "cannot read config file '{}': {}", path.display(), err)
			}
			// What is wrong with the line, after where the line is.
			Error::ConfigLine(path, line, err) => {
				write!(f, "{}:{}: {}", path.display(), line, err)
			}
			Error::Listen(addr, err) => write!(f, "cannot listen on udp {}: {}", addr, err),
			Error::NoHome => write!(
				f,
				"the home directory is not known; give the directories with --logs-path and --data-path"
			),
			Error::StoreCorrupt(path) => {
				write!(f, "'{}' is not a store, or is damaged", path.display())
			}
			Error::StoreVersion(path, version) => write!(
				f,
				"store '{}' is of version {}, which is not known",
				path.display(),
				version
			),
			Error::StoreLocked(path) => write!(f, "store '{}' is in use", path.display()),
			err => write!(f, "{:?}", err),
		}
	}
}
