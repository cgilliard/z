use std::path::PathBuf;
use std::process::ExitCode;
use tabminer::config::{NodeConfig, check_config, default_data_path, help, version};
use tabminer::error::Error;
use tabminer::server::Server;

fn run() -> Result<(), Error> {
	let config = NodeConfig::from_env()?;
	check_config(&config)?;
	// The directory for the store is made if it is not there, whether it
	// is given or the default one.
	let data_path = match &config.data_path {
		Some(dir) => made(dir.clone())?,
		None => made(default_data_path()?)?,
	};
	// With no directory for the logs given, they go where the store is.
	// One that is given must exist, which `check_config` has seen to.
	let logs_path = match &config.logs_path {
		Some(dir) => dir.clone(),
		None => data_path.clone(),
	};
	let mut server = Server::new(config, logs_path, data_path);
	server.start()
}

/// The directory `dir`, which is made if it is not there, with the
/// directories it is in.
fn made(dir: PathBuf) -> Result<PathBuf, Error> {
	match std::fs::create_dir_all(&dir) {
		Ok(()) => Ok(dir),
		Err(err) => Err(Error::CreateDirectory(dir, err)),
	}
}

/// The exit code for a command line, or a file of configuration, that
/// cannot be used.
const EXIT_USAGE: u8 = 2;
/// The exit code for every other failure.
const EXIT_FAILURE: u8 = 1;

fn main() -> ExitCode {
	match run() {
		Ok(()) => ExitCode::SUCCESS,
		// Asked for, and so not failures: they go to the standard output.
		Err(Error::Help) => {
			print!("{}", help());
			ExitCode::SUCCESS
		}
		Err(Error::Version) => {
			print!("{}", version());
			ExitCode::SUCCESS
		}
		Err(err) => {
			eprintln!("tabminer: {}", err);
			// An argument that is not known, on the command line or on a
			// line of a file of configuration.
			let unknown = match &err {
				Error::UnknownArg(_) => true,
				Error::ConfigLine(_, _, err) => matches!(**err, Error::UnknownArg(_)),
				_ => false,
			};
			if unknown {
				eprintln!("Try 'tabminer --help' for more information.");
			}
			let code = match err {
				Error::UnknownArg(_)
				| Error::MissingValue(_)
				| Error::InvalidValue(..)
				| Error::NoDirectory(..)
				| Error::CreateDirectory(..)
				| Error::ConfigFile(..)
				| Error::ConfigLine(..) => EXIT_USAGE,
				_ => EXIT_FAILURE,
			};
			ExitCode::from(code)
		}
	}
}
