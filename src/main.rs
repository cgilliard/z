use std::process::ExitCode;
use tabminer::config::{
	NodeConfig, check_config, default_data_path, default_logs_path, help, version,
};
use tabminer::error::Error;
use tabminer::server::Server;

fn run() -> Result<(), Error> {
	let config = NodeConfig::from_env()?;
	check_config(&config)?;
	// With no directory for the logs given, they go in the default one,
	// which is made if it is not there. One that is given must exist,
	// which `check_config` has seen to.
	let logs_path = match &config.logs_path {
		Some(dir) => dir.clone(),
		None => {
			let dir = default_logs_path()?;
			std::fs::create_dir_all(&dir)?;
			dir
		}
	};
	// The same of the directory for the store.
	let data_path = match &config.data_path {
		Some(dir) => dir.clone(),
		None => {
			let dir = default_data_path()?;
			std::fs::create_dir_all(&dir)?;
			dir
		}
	};
	let mut server = Server::new(config, logs_path, data_path);
	server.start()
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
			if let Error::UnknownArg(_) = err {
				eprintln!("Try 'tabminer --help' for more information.");
			}
			let code = match err {
				Error::UnknownArg(_)
				| Error::MissingValue(_)
				| Error::InvalidValue(..)
				| Error::NoDirectory(..)
				| Error::ConfigFile(..)
				| Error::ConfigLine(..) => EXIT_USAGE,
				_ => EXIT_FAILURE,
			};
			ExitCode::from(code)
		}
	}
}
