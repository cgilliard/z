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

/// What is told of `err` to the user.
fn message(err: &Error) -> String {
	match err {
		Error::UnknownArg(arg) => format!("unknown argument '{}'", arg),
		Error::MissingValue(flag) => format!("{} needs a value", flag),
		Error::InvalidValue(flag, value) => format!("invalid value '{}' for {}", value, flag),
		Error::NoDirectory(flag, dir) => {
			format!("{}: no such directory '{}'", flag, dir.display())
		}
		Error::ConfigFile(path, err) => {
			format!("cannot read config file '{}': {}", path.display(), err)
		}
		// What is wrong with the line, after where the line is.
		Error::ConfigLine(path, line, err) => {
			format!("{}:{}: {}", path.display(), line, message(err))
		}
		Error::Listen(addr, err) => format!("cannot listen on udp {}: {}", addr, err),
		Error::NoHome => {
			String::from("HOME is not set; give the directories with --logs-path and --data-path")
		}
		Error::StoreCorrupt(path) => format!("'{}' is not a store, or is damaged", path.display()),
		Error::StoreVersion(path, version) => {
			format!(
				"store '{}' is of version {}, which is not known",
				path.display(),
				version
			)
		}
		Error::StoreLocked(path) => format!("store '{}' is in use", path.display()),
		err => format!("{:?}", err),
	}
}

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
			eprintln!("tabminer: {}", message(&err));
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
