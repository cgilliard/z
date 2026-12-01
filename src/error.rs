#[derive(Debug)]
pub enum Error {
	Unimplemented,
	NotFound,
	PermissionDenied,
	IO,
}

impl From<std::io::Error> for Error {
	fn from(err: std::io::Error) -> Self {
		match err.kind() {
			std::io::ErrorKind::NotFound => Error::NotFound,
			std::io::ErrorKind::PermissionDenied => Error::PermissionDenied,
			_ => Error::IO,
		}
	}
}
