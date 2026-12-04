//! The program as whoever starts it has it: what it writes, and what it
//! exits with, when it is asked for something that is done at once or
//! cannot run. A node that runs does not stop, and is not started here.

use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Command, Output};
use tabminer::config::{help, version};

/// The exit code for a command line that cannot be used.
const USAGE: i32 = 2;
/// The exit code for every other failure.
const FAILURE: i32 = 1;

/// The program, to be run with `args`. Whether the calls that led to an
/// error are kept is for each test to say, and not for whoever runs the
/// tests.
fn tabminer(args: &[&str]) -> Command {
	let mut command = Command::new(env!("CARGO_BIN_EXE_tabminer"));
	command.args(args).env_remove("RUST_BACKTRACE");
	command
}

/// What the program exits with, and what it writes to the standard
/// output and to the standard error.
fn told(output: &Output) -> (Option<i32>, String, String) {
	let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
	(
		output.status.code(),
		text(&output.stdout),
		text(&output.stderr),
	)
}

/// What the program run with `args` exits with and writes.
fn run(args: &[&str]) -> (Option<i32>, String, String) {
	told(&tabminer(args).output().unwrap())
}

/// An empty directory for the test of this name. The name is one that
/// the tests of the node itself take away when it is left over.
fn fresh(test: &str) -> PathBuf {
	let name = format!("tabnode-test-{}-main-{}", std::process::id(), test);
	let dir = std::env::temp_dir().join(name);
	let _ = fs::remove_dir_all(&dir);
	fs::create_dir_all(&dir).unwrap();
	dir
}

/// A socket that has a port of this machine, so that no node can listen
/// there, and the address of it.
fn taken() -> (UdpSocket, String) {
	let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
	let addr = socket.local_addr().unwrap().to_string();
	(socket, addr)
}

#[test]
fn main_help() {
	// What is asked for goes to the standard output, and is no failure.
	for flag in ["--help", "-h"] {
		assert_eq!(run(&[flag]), (Some(0), help(), String::new()));
	}
	for flag in ["--version", "-V"] {
		assert_eq!(run(&[flag]), (Some(0), version(), String::new()));
	}
	// Whatever else is on the command line.
	assert_eq!(run(&["--threads", "2", "--help"]).0, Some(0));
}

#[test]
fn main_usage() {
	// A command line that cannot be used is told of on the standard
	// error, and nothing is started.
	let (code, out, err) = run(&["--nope"]);
	assert_eq!((code, out.as_str()), (Some(USAGE), ""));
	let lines: Vec<&str> = err.lines().collect();
	assert_eq!(
		lines,
		[
			"tabminer: unknown argument '--nope'",
			"Try 'tabminer --help' for more information.",
		]
	);

	// Only an argument that is not known is answered with where the
	// arguments are told of.
	let (code, out, err) = run(&["--threads", "none"]);
	assert_eq!((code, out.as_str()), (Some(USAGE), ""));
	assert!(err.starts_with("tabminer: invalid value 'none' for --threads"));
	assert_eq!(err.lines().count(), 1, "{}", err);

	// So is a configuration that is read but cannot be run by.
	let dir = fresh("main_usage");
	let missing = dir.join("missing");
	let (code, _, err) = run(&["--logs-path", missing.to_str().unwrap()]);
	assert_eq!(code, Some(USAGE));
	let expected = format!(
		"tabminer: --logs-path: no such directory '{}'\n",
		missing.display()
	);
	assert_eq!(err, expected);

	// And a line of a file of configuration, with where it is.
	let file = dir.join("node.conf");
	fs::write(&file, "--debug\n--nope\n").unwrap();
	let (code, _, err) = run(&[&format!("@{}", file.display())]);
	assert_eq!(code, Some(USAGE));
	let lines: Vec<&str> = err.lines().collect();
	assert_eq!(lines.len(), 2, "{}", err);
	assert!(lines[0].starts_with("tabminer: "), "{}", err);
	assert!(
		lines[0].contains("node.conf:2: unknown argument '--nope'"),
		"{}",
		err
	);
	assert_eq!(lines[1], "Try 'tabminer --help' for more information.");
	let _ = fs::remove_dir_all(&dir);
}

#[test]
fn main_data_path() {
	// The directory for the store is made, with those it is in, and one
	// that cannot be made is told of: there is a file where it is to be.
	let dir = fresh("main_data_path");
	let file = dir.join("file");
	fs::write(&file, b"in the way").unwrap();
	let under = file.join("data");
	let (code, out, err) = run(&["--data-path", under.to_str().unwrap()]);
	assert_eq!((code, out.as_str()), (Some(USAGE), ""));
	let expected = format!("tabminer: cannot create directory '{}': ", under.display());
	assert!(err.starts_with(&expected), "{}", err);
	assert_eq!(err.lines().count(), 1, "{}", err);
	let _ = fs::remove_dir_all(&dir);
}

#[test]
fn main_fails() {
	// A node that cannot start tells of it and exits with a failure:
	// here its port is one that is taken. By then the directory for the
	// store is made, and the logs are there with it.
	let dir = fresh("main_fails");
	let data = dir.join("made").join("data");
	let (_socket, addr) = taken();
	let args = ["--data-path", data.to_str().unwrap(), "--listener", &addr];
	let (code, out, err) = run(&args);
	assert_eq!((code, out.as_str()), (Some(FAILURE), ""));
	let cannot = format!("Cannot listen on udp {}: ", addr);
	assert!(err.contains(&cannot), "{}", err);
	let log = fs::read_to_string(data.join("main.log")).unwrap();
	assert!(log.contains(&cannot), "{}", log);
	assert!(data.join("store").exists());
	// The last that it tells is why it stopped.
	let last = err.lines().last().unwrap();
	assert!(last.contains(&cannot), "{}", err);

	// Where the environment asks for the calls that led to the error,
	// they are told after it.
	let output = tabminer(&args).env("RUST_BACKTRACE", "1").output().unwrap();
	let (code, _, traced) = told(&output);
	assert_eq!(code, Some(FAILURE));
	assert!(traced.contains(&cannot), "{}", traced);
	assert!(traced.lines().count() > err.lines().count(), "{}", traced);
	let last = traced.lines().last().unwrap();
	assert!(!last.contains(&cannot), "{}", traced);
	let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn main_home() {
	// With no directory given, the store and the logs are in `.tabminer`
	// in the home directory, which is made.
	let dir = fresh("main_home");
	let (_socket, addr) = taken();
	let output = tabminer(&["--listener", &addr])
		.env("HOME", &dir)
		.output()
		.unwrap();
	assert_eq!(told(&output).0, Some(FAILURE));
	assert!(dir.join(".tabminer").join("main.log").exists());
	assert!(dir.join(".tabminer").join("store").exists());

	// And with no home directory known, there is nowhere to keep them.
	let output = tabminer(&["--listener", &addr])
		.env_remove("HOME")
		.output()
		.unwrap();
	let (code, out, err) = told(&output);
	assert_eq!((code, out.as_str()), (Some(USAGE), ""));
	assert!(
		err.starts_with("tabminer: the home directory is not known"),
		"{}",
		err
	);
	let _ = fs::remove_dir_all(&dir);
}
