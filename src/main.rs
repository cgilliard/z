use std::process::ExitCode;
use tabminer::config::{check_config, default_logs_path, help, version, NodeConfig};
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
	let mut server = Server::new(config, logs_path);
	server.start()
}

/// The exit code for a command line that cannot be used.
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
			let code = match err {
				Error::UnknownArg(_)
				| Error::MissingValue(_)
				| Error::InvalidValue(..)
				| Error::NoDirectory(..) => EXIT_USAGE,
				_ => EXIT_FAILURE,
			};
			match err {
				Error::UnknownArg(arg) => {
					eprintln!("tabminer: unknown argument '{}'", arg);
					eprintln!("Try 'tabminer --help' for more information.");
				}
				Error::MissingValue(flag) => eprintln!("tabminer: {} needs a value", flag),
				Error::InvalidValue(flag, value) => {
					eprintln!("tabminer: invalid value '{}' for {}", value, flag)
				}
				Error::NoDirectory(flag, dir) => {
					eprintln!("tabminer: {}: no such directory '{}'", flag, dir.display())
				}
				Error::Listen(addr, err) => {
					eprintln!("tabminer: cannot listen on udp {}: {}", addr, err)
				}
				Error::NoHome => {
					eprintln!("tabminer: HOME is not set; give the directory with --logs-path")
				}
				err => eprintln!("tabminer: {:?}", err),
			}
			ExitCode::from(code)
		}
	}
}
