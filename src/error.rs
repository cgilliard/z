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
