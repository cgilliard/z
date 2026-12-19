use std::io::Write;
use std::process::ExitCode;
use tabminer::config::{NodeConfig, Usage, check_config, default_data_path, help, version};
use tabminer::server::Server;

/// The exit code for a command line, or a file of configuration, that
/// cannot be used.
const EXIT_USAGE: u8 = 2;
/// The exit code for every other failure.
const EXIT_FAILURE: u8 = 1;

/// Writes what was asked for to the standard output. That it cannot be
/// written, as when what reads it has gone away, is not a failure of the
/// node, and nothing is said of it.
fn told(text: &str) -> ExitCode {
	let _ = std::io::stdout().write_all(text.as_bytes());
	ExitCode::SUCCESS
}

/// Tells whoever started the node why there is no configuration to run
/// it by, and gives the exit code for that.
fn unusable(usage: &Usage) -> ExitCode {
	match usage {
		// Asked for, and so not failures: they go to the standard output.
		Usage::Help => told(&help()),
		Usage::Version => told(&version()),
		usage => {
			eprintln!("tabminer: {}", usage);
			if usage.is_unknown_arg() {
				eprintln!("Try 'tabminer --help' for more information.");
			}
			ExitCode::from(EXIT_USAGE)
		}
	}
}

fn main() -> ExitCode {
	// (Before any thread is begun.)
	tabminer::platform::memory::spare();
	let config = match NodeConfig::from_env() {
		Ok(config) => config,
		Err(usage) => return unusable(&usage),
	};
	if let Err(usage) = check_config(&config) {
		return unusable(&usage);
	}
	// The directory for the store is made if it is not there, with the
	// directories it is in, whether it is given or the default one.
	let data_path = match &config.data_path {
		Some(dir) => dir.clone(),
		None => match default_data_path() {
			Ok(dir) => dir,
			Err(usage) => return unusable(&usage),
		},
	};
	if let Err(err) = std::fs::create_dir_all(&data_path) {
		let dir = data_path.display();
		eprintln!("tabminer: cannot create directory '{}': {}", dir, err);
		return ExitCode::from(EXIT_USAGE);
	}
	// With no directory for the logs given, they go where the store is.
	// One that is given must exist, which `check_config` has seen to.
	let logs_path = match &config.logs_path {
		Some(dir) => dir.clone(),
		None => data_path.clone(),
	};
	let mut server = Server::new(config, logs_path, data_path);
	let started = server.start();
	// (What waits to be written to the terminal is, before the end.)
	tabminer::terminal::drain();
	match started {
		Ok(()) => ExitCode::SUCCESS,
		// The server has told of it, where it knew what could not be
		// done and with what. What is left to tell is where in the
		// program it arose, if that was kept.
		Err(err) => {
			if let Some(backtrace) = err.backtrace() {
				eprintln!("{}", backtrace);
			}
			ExitCode::from(EXIT_FAILURE)
		}
	}
}
