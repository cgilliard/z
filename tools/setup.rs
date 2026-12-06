//! `tabsetup`: makes the names of the chain's programs, which are
//! built into the node.
//!
//! The names are three hashes for each size of leaf
//! ([`tabminer::chained::Setup`]): what every node of the chain knows
//! the chain's programs by, and so checks a block's proof against.
//! They are of the circuits, of the code that compiles them, and of
//! the work that the chain goes by. To make them is some twenty
//! seconds and a gigabyte of memory, which no node is to spend each
//! time that it starts: so they are made here, written to a file of
//! text, and the node is built with that file in it
//! (`resources/setup.txt`).
//!
//! They are to be made again whenever a circuit is other than it was.
//! A node that is built with names that are not its programs' proves
//! no block and takes none: it does not go another way than the
//! others, but it does not go.
//!
//! This is no part of building the node: `scripts/setup.sh` runs it,
//! and says what is to be done after.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;
use tabminer::chained::{Prover, Setup};
use tabminer::work::Params;

const USAGE: &str = "\
Usage: tabsetup [FILE]
       tabsetup --check

Makes the names of the chain's programs, as this build's circuits have them: some twenty
seconds, and a gigabyte of memory.

  FILE          Write them to this file, as text: with none, to what this is run from
  --check       Say whether the names that this build has built in are those: and end with 1
                if they are not
  --help, -h    Print this message and exit

The node has them from resources/setup.txt, as it is when the node is built: see
scripts/setup.sh.
";

/// The names, as they are made: which is long.
fn made() -> Setup {
	eprintln!("Making the names of the chain's programs: some twenty seconds, and a gigabyte");
	let began = Instant::now();
	let setup = Setup {
		work: Params::MAIN,
		names: Prover::new(&Params::MAIN).names(),
	};
	eprintln!("Made in {:.1} s", began.elapsed().as_secs_f64());
	setup
}

/// Whether the names that are built in are those that are made: said,
/// with which sizes are other if any are.
fn check() -> ExitCode {
	let made = made();
	let Some(built) = Setup::built_in() else {
		eprintln!("What is built in is no setup: resources/setup.txt is to be made");
		return ExitCode::from(1);
	};
	if built == made {
		println!("The names that are built in are those of this build's programs.");
		return ExitCode::SUCCESS;
	}
	if built.work != made.work || built.names.len() != made.names.len() {
		eprintln!("The names that are built in are of other work, or of other sizes of leaf.");
	}
	for (size, (built, made)) in built.names.iter().zip(&made.names).enumerate() {
		if built != made {
			eprintln!("The names of size {} are not this build's.", size);
		}
	}
	eprintln!("They are to be made again: scripts/setup.sh");
	ExitCode::from(1)
}

fn main() -> ExitCode {
	let args: Vec<String> = std::env::args().skip(1).collect();
	let args: Vec<&str> = args.iter().map(String::as_str).collect();
	match args[..] {
		["--help" | "-h"] => {
			print!("{}", USAGE);
			ExitCode::SUCCESS
		}
		["--check"] => check(),
		[] => {
			print!("{}", made().to_text());
			ExitCode::SUCCESS
		}
		[file] if !file.starts_with('-') => {
			let path = PathBuf::from(file);
			// Written beside itself, and then put in its place: so
			// that the file is never there in part.
			let beside = path.with_extension("new");
			let written = std::fs::write(&beside, made().to_text());
			match written.and_then(|()| std::fs::rename(&beside, &path)) {
				Ok(()) => {
					eprintln!("Written to '{}'", path.display());
					ExitCode::SUCCESS
				}
				Err(err) => {
					eprintln!("tabsetup: cannot write '{}': {}", path.display(), err);
					ExitCode::from(1)
				}
			}
		}
		_ => {
			eprint!("{}", USAGE);
			ExitCode::from(2)
		}
	}
}
