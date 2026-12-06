//! `tabpay`: makes keys and transactions for a node, for trying it
//! out. It is no wallet: it keeps nothing, knows nothing of any chain,
//! and is told everything that it needs each time.
//!
//! A key is made from a seed, which is 32 bytes that whoever holds the
//! key keeps secret. An output is paid to the hash of a key
//! (`tabpay key`), which a node is given to mine to with `--mine-to`.
//!
//! A transaction (`tabpay pay`) spends outputs of one key, each named
//! by its position and its amount, and makes outputs, each paid to the
//! hash of a key. A node tells of the position and the amount of what
//! it mines, in its main log. What is spent and not paid to anyone is
//! left for whoever mines the transaction.
//!
//! A key is sixteen one-time keys, and each signs one transaction and
//! no other, ever: which of them signs is said with `--leaf`, and it is
//! for whoever uses the tool to give each transaction of a key another.
//!
//! The transaction is given to a node by being put in the directory
//! that the node takes them from, which is in the directory of its
//! data: or is written to a file, to be put there later.

use std::path::PathBuf;
use std::process::ExitCode;
use tabminer::body;
use tabminer::chain::COIN;
use tabminer::display;
use tabminer::payment::{Input, MEMO, Output, Transaction, commitment};
use tabminer::server::{SUBMIT_DIR, SUBMIT_ENDING};
use tabminer::signature::{PLAIN, Secret};

const USAGE: &str = "\
Usage: tabpay key --seed <hex>
       tabpay pay --seed <hex> [--leaf <n>] --spend <position>:<amount>...
                  [--to <key>:<amount>...] (--node <dir> | --out <file>)

Commands:
  key                   Print the hash of the key that a seed makes: what an output is paid to
  pay                   Make a transaction that spends outputs of that key, signed

Options:
  --seed <hex>          Seed of the key: 32 bytes, as 64 digits of base sixteen. To be kept secret
  --leaf <n>            Which of the key's 16 one-time keys signs; each signs one transaction only
                        [default: 0]
  --spend <pos>:<amt>   An output to spend: its position and its amount. May be given many times
  --to <key>:<amt>      An output to make: the hash of a key, and an amount. May be given many times
  --node <dir>          Give the transaction to the node whose data is in this directory
  --out <file>          Write the transaction to this file
  --help, -h            Print this message and exit

An amount is a whole number of the smallest unit, of which a coin is 10,000,000,000, or a number
of coins with 'c' after it, as 1500c or 0.25c. What is spent and paid to nobody is left for
whoever mines the transaction.
";

/// What the tool is asked to do.
#[derive(Debug, PartialEq, Eq)]
enum Command {
	/// To print the hash of the key of this seed.
	Key([u8; 32]),
	Pay(Pay),
}

/// A transaction that is asked for.
#[derive(Debug, Default, PartialEq, Eq)]
struct Pay {
	seed: [u8; 32],
	leaf: u32,
	/// The outputs to spend, each a position and an amount.
	spends: Vec<(u64, u64)>,
	/// The outputs to make, each the hash of a key and an amount.
	pays: Vec<([u8; 32], u64)>,
	node: Option<PathBuf>,
	out: Option<PathBuf>,
}

/// Why there is nothing to do.
#[derive(Debug, PartialEq, Eq)]
enum NoCommand {
	Help,
	Wrong(String),
}

/// The 32 bytes that `text` is, as 64 digits of base sixteen.
fn hash(text: &str) -> Option<[u8; 32]> {
	if text.len() != 64 || !text.is_ascii() {
		return None;
	}
	let byte = |at: usize| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).ok();
	let bytes: Option<Vec<u8>> = (0..32).map(byte).collect();
	bytes?.try_into().ok()
}

/// The amount that `text` is: a whole number of units, which may have
/// commas in it, or a number of coins with `c` after it, which may
/// have as many digits after its point as a coin has.
fn amount(text: &str) -> Option<u64> {
	let text = text.replace(',', "");
	let Some(coins) = text.strip_suffix('c') else {
		return text.parse().ok();
	};
	let (whole, part) = coins.split_once('.').unwrap_or((coins, ""));
	let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
	if whole.is_empty() || part.len() > 10 || !digits(whole) || !digits(part) {
		return None;
	}
	let part: u64 = format!("{:0<10}", part).parse().ok()?;
	whole
		.parse::<u64>()
		.ok()?
		.checked_mul(COIN)?
		.checked_add(part)
}

impl Command {
	/// What `args` ask for: the arguments alone, without the name of
	/// the program.
	fn parse(args: impl Iterator<Item = String>) -> Result<Self, NoCommand> {
		let wrong = |why: String| NoCommand::Wrong(why);
		let mut args = args.peekable();
		let command = args.next().ok_or(NoCommand::Help)?;
		if command == "--help" || command == "-h" {
			return Err(NoCommand::Help);
		}
		let (mut pay, mut seed) = (Pay::default(), None);
		while let Some(flag) = args.next() {
			if flag == "--help" || flag == "-h" {
				return Err(NoCommand::Help);
			}
			let known = ["--seed", "--leaf", "--spend", "--to", "--node", "--out"];
			if !known.contains(&flag.as_str()) {
				return Err(wrong(format!("unexpected argument '{}'", flag)));
			}
			let value = args
				.next()
				.ok_or_else(|| wrong(format!("{} needs a value", flag)))?;
			let invalid = || wrong(format!("invalid value '{}' for {}", value, flag));
			// Two things with a colon between them: the second an
			// amount.
			let pair = || {
				value
					.rsplit_once(':')
					.and_then(|(first, second)| Some((first, amount(second)?)))
			};
			match flag.as_str() {
				"--seed" => seed = Some(hash(&value).ok_or_else(invalid)?),
				"--leaf" => {
					pay.leaf = value
						.parse()
						.ok()
						.filter(|leaf| *leaf < 1 << PLAIN)
						.ok_or_else(invalid)?
				}
				"--spend" => {
					let (position, amount) = pair().ok_or_else(invalid)?;
					pay.spends.push((
						position.replace(',', "").parse().map_err(|_| invalid())?,
						amount,
					));
				}
				"--to" => {
					let (key, amount) = pair().ok_or_else(invalid)?;
					pay.pays.push((hash(key).ok_or_else(invalid)?, amount));
				}
				"--node" => pay.node = Some(PathBuf::from(value)),
				_ => pay.out = Some(PathBuf::from(value)),
			}
		}
		pay.seed = seed.ok_or_else(|| wrong(String::from("--seed is needed")))?;
		match command.as_str() {
			"key"
				if pay
					== (Pay {
						seed: pay.seed,
						..Pay::default()
					}) =>
			{
				Ok(Command::Key(pay.seed))
			}
			"key" => Err(wrong(String::from("'key' takes --seed and nothing else"))),
			"pay" if pay.spends.is_empty() => Err(wrong(String::from(
				"a transaction spends something: --spend is needed",
			))),
			"pay" if pay.node.is_some() == pay.out.is_some() => {
				Err(wrong(String::from("one of --node and --out is needed")))
			}
			"pay" => Ok(Command::Pay(pay)),
			other => Err(wrong(format!("unknown command '{}'", other))),
		}
	}
}

/// The transaction that `pay` asks for, signed.
fn transaction(pay: &Pay) -> Result<Transaction, String> {
	let (spent, made) = (pay.spends.iter(), pay.pays.iter());
	let spent: u128 = spent.map(|(_, amount)| u128::from(*amount)).sum();
	let made: u128 = made.map(|(_, amount)| u128::from(*amount)).sum();
	if made > spent {
		let (made, spent) = (display::commas(made as u64), display::commas(spent as u64));
		return Err(format!(
			"it makes {}, which is more than the {} that it spends",
			made, spent
		));
	}
	if pay.pays.iter().any(|(_, amount)| *amount == 0) {
		return Err(String::from("an output of no amount"));
	}
	let secret = Secret::new(&pay.seed, PLAIN);
	let key = secret.public();
	let outputs: Vec<Output> = pay
		.pays
		.iter()
		.map(|(key, amount)| Output {
			key: *key,
			amount: *amount,
			memo: [0; MEMO],
		})
		.collect();
	let named: Vec<_> = pay
		.spends
		.iter()
		.map(|(position, amount)| (commitment(&key.hash(), *amount), *position))
		.collect();
	let id = Transaction::id_of(&named, &outputs);
	// One signature of the id, by the one-time key that was asked
	// for: every input has it.
	let signature = secret.sign(pay.leaf, &id);
	let input = |(position, amount): &(u64, u64)| Input {
		key,
		amount: *amount,
		position: *position,
		signature: signature.clone(),
	};
	Ok(Transaction {
		inputs: pay.spends.iter().map(input).collect(),
		outputs,
	})
}

/// Does what `command` asks, and gives what is to be told of it.
fn run(command: &Command) -> Result<String, String> {
	let pay = match command {
		Command::Key(seed) => {
			let key = Secret::new(seed, PLAIN).public().hash();
			return Ok(format!("{}\n", display::hex(&key)));
		}
		Command::Pay(pay) => pay,
	};
	let transaction = transaction(pay)?;
	let id = display::hex(&transaction.id());
	let bytes = body::encode(std::slice::from_ref(&transaction));
	// To a node: written beside where the node looks, and then moved
	// there, so that the node never reads the half of it.
	let path = match (&pay.node, &pay.out) {
		(Some(node), _) => {
			let dir = node.join(SUBMIT_DIR);
			let made = std::fs::create_dir_all(&dir);
			made.map_err(|err| format!("cannot create directory '{}': {}", dir.display(), err))?;
			let (part, whole) = (
				dir.join(format!("{}.part", id)),
				dir.join(format!("{}.{}", id, SUBMIT_ENDING)),
			);
			let written =
				std::fs::write(&part, &bytes).and_then(|()| std::fs::rename(&part, &whole));
			written.map_err(|err| format!("cannot write '{}': {}", whole.display(), err))?;
			whole
		}
		(None, Some(out)) => {
			let written = std::fs::write(out, &bytes);
			written.map_err(|err| format!("cannot write '{}': {}", out.display(), err))?;
			out.clone()
		}
		(None, None) => return Err(String::from("nowhere to put the transaction")),
	};
	let count = |count: usize| display::commas(count as u64);
	let mut told = format!("transaction {}\n", id);
	told += &format!(
		"spends {}, makes {}, leaves {}\n",
		count(transaction.inputs.len()),
		count(transaction.outputs.len()),
		display::commas(transaction.fee())
	);
	told += &format!(
		"written to '{}', {} bytes\n",
		path.display(),
		count(bytes.len())
	);
	Ok(told)
}

fn main() -> ExitCode {
	let command = match Command::parse(std::env::args().skip(1)) {
		Ok(command) => command,
		Err(NoCommand::Help) => {
			print!("{}", USAGE);
			return ExitCode::SUCCESS;
		}
		Err(NoCommand::Wrong(why)) => {
			eprintln!("tabpay: {}", why);
			eprintln!("Try 'tabpay --help' for more information.");
			return ExitCode::from(2);
		}
	};
	match run(&command) {
		Ok(told) => {
			print!("{}", told);
			ExitCode::SUCCESS
		}
		Err(why) => {
			eprintln!("tabpay: {}", why);
			ExitCode::FAILURE
		}
	}
}

#[cfg(test)]
mod test {
	use super::*;

	fn parsed(args: &[&str]) -> Result<Command, NoCommand> {
		Command::parse(args.iter().map(|arg| String::from(*arg)))
	}

	fn wrong(args: &[&str]) -> String {
		match parsed(args) {
			Err(NoCommand::Wrong(why)) => why,
			other => panic!("{:?}", other),
		}
	}

	const SEED: &str = "0101010101010101010101010101010101010101010101010101010101010101";
	const KEY: &str = "00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff";

	#[test]
	fn pay_amounts() {
		// Units, with commas or without: or coins, with a point or
		// without.
		assert_eq!(amount("0"), Some(0));
		assert_eq!(amount("15,000,000,000,000"), Some(1500 * COIN));
		assert_eq!(amount("1500c"), Some(1500 * COIN));
		assert_eq!(amount("0.25c"), Some(COIN / 4));
		assert_eq!(amount("1.0000000001c"), Some(COIN + 1));
		assert_eq!(amount("1,000c"), Some(1000 * COIN));
		assert_eq!(amount("18446744073709551615"), Some(u64::MAX));
		for text in [
			"",
			"c",
			".5c",
			"1.c5",
			"1.00000000001c",
			"-1",
			"1.5",
			"x",
			"1e3",
			"1844674408c",
			"18446744073709551616",
		] {
			assert_eq!(amount(text), None, "{}", text);
		}
		assert_eq!(hash(SEED), Some([1; 32]));
		for text in [
			"",
			"01",
			&SEED[1..],
			&format!("{}0", SEED),
			&"g".repeat(64),
			&"é".repeat(32),
		] {
			assert_eq!(hash(text), None, "{}", text);
		}
	}

	#[test]
	fn pay_commands() {
		assert_eq!(parsed(&["key", "--seed", SEED]), Ok(Command::Key([1; 32])));
		let to = format!("{}:2.5c", KEY);
		let pay = parsed(&[
			"pay", "--seed", SEED, "--leaf", "3", "--spend", "7:1500c", "--spend", "1,000:5",
			"--to", &to, "--node", "/tmp/n",
		]);
		let mut key = [0u8; 32];
		key.iter_mut()
			.skip(1)
			.step_by(2)
			.for_each(|byte| *byte = 0xff);
		let expected = Pay {
			seed: [1; 32],
			leaf: 3,
			spends: vec![(7, 1500 * COIN), (1000, 5)],
			pays: vec![(key, 5 * COIN / 2)],
			node: Some(PathBuf::from("/tmp/n")),
			out: None,
		};
		assert_eq!(pay, Ok(Command::Pay(expected)));
		// What is asked for help, anywhere.
		for args in [
			&[][..],
			&["--help"],
			&["-h"],
			&["pay", "--seed", SEED, "-h"],
		] {
			assert_eq!(parsed(args), Err(NoCommand::Help));
		}
		// And what cannot be done, with why.
		assert_eq!(wrong(&["mine", "--seed", SEED]), "unknown command 'mine'");
		assert_eq!(wrong(&["key"]), "--seed is needed");
		assert_eq!(wrong(&["key", "--seed"]), "--seed needs a value");
		assert_eq!(
			wrong(&["key", "--seed", "01"]),
			"invalid value '01' for --seed"
		);
		assert_eq!(
			wrong(&["key", "--seed", SEED, "--leaf", "1"]),
			"'key' takes --seed and nothing else"
		);
		assert_eq!(
			wrong(&["key", "--sed", SEED]),
			"unexpected argument '--sed'"
		);
		assert_eq!(
			wrong(&["pay", "--seed", SEED, "--out", "f"]),
			"a transaction spends something: --spend is needed"
		);
		assert_eq!(
			wrong(&["pay", "--seed", SEED, "--spend", "1:1"]),
			"one of --node and --out is needed"
		);
		assert_eq!(
			wrong(&[
				"pay", "--seed", SEED, "--spend", "1:1", "--node", "a", "--out", "b"
			]),
			"one of --node and --out is needed"
		);
		assert_eq!(
			wrong(&["pay", "--seed", SEED, "--leaf", "16"]),
			"invalid value '16' for --leaf"
		);
		for spend in ["1", "1:", ":1", "x:1", "1:x"] {
			assert_eq!(
				wrong(&["pay", "--seed", SEED, "--spend", spend]),
				format!("invalid value '{}' for --spend", spend)
			);
		}
		assert_eq!(
			wrong(&["pay", "--seed", SEED, "--to", "ab:1"]),
			"invalid value 'ab:1' for --to"
		);
	}

	#[test]
	fn pay_transaction() {
		// The transaction that is asked for: signed by the key of the
		// seed, with the one-time key that was said.
		let Ok(Command::Pay(mut pay)) = parsed(&[
			"pay",
			"--seed",
			SEED,
			"--leaf",
			"2",
			"--spend",
			"7:10",
			"--spend",
			"9:5",
			"--to",
			&format!("{}:12", KEY),
			"--out",
			"x",
		]) else {
			panic!("no command");
		};
		let made = transaction(&pay).unwrap();
		assert!(made.signed());
		assert_eq!(
			(made.inputs.len(), made.outputs.len(), made.fee()),
			(2, 1, 3)
		);
		let key = Secret::new(&[1; 32], PLAIN).public();
		assert!(
			made.inputs
				.iter()
				.all(|input| input.key == key && input.signature.leaf == 2)
		);
		assert_eq!((made.inputs[1].position, made.inputs[1].amount), (9, 5));
		assert_eq!(
			(made.outputs[0].amount, made.outputs[0].memo),
			(12, [0; MEMO])
		);
		// One that makes more than it spends, or an output of nothing.
		pay.pays[0].1 = 16;
		assert_eq!(
			transaction(&pay).unwrap_err(),
			"it makes 16, which is more than the 15 that it spends"
		);
		pay.pays[0].1 = 0;
		assert_eq!(transaction(&pay).unwrap_err(), "an output of no amount");
		// With no output, all that it spends is left.
		pay.pays.clear();
		assert_eq!(transaction(&pay).unwrap().fee(), 15);
	}

	#[test]
	fn pay_runs() {
		// The hash of a key, as a node is told to mine to.
		let told = run(&Command::Key([1; 32])).unwrap();
		let key = Secret::new(&[1; 32], PLAIN).public().hash();
		assert_eq!(told, format!("{}\n", display::hex(&key)));
		// A transaction to a file, and to a node's directory: where it
		// is what the node reads.
		let dir =
			std::env::temp_dir().join(format!("tabnode-test-{}-pay_runs", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let mut pay = Pay {
			seed: [1; 32],
			spends: vec![(0, 100)],
			pays: vec![([2; 32], 90)],
			out: Some(dir.join("one.tx")),
			..Pay::default()
		};
		let expected = transaction(&pay).unwrap();
		let told = run(&Command::Pay(Pay { ..clone(&pay) })).unwrap();
		let id = display::hex(&expected.id());
		assert!(
			told.starts_with(&format!(
				"transaction {}\nspends 1, makes 1, leaves 10\nwritten to '",
				id
			)),
			"{}",
			told
		);
		let read = std::fs::read(dir.join("one.tx")).unwrap();
		assert_eq!(body::decode(&read), Some(vec![expected.clone()]));
		(pay.out, pay.node) = (None, Some(dir.join("node")));
		run(&Command::Pay(clone(&pay))).unwrap();
		let file = dir
			.join("node")
			.join(SUBMIT_DIR)
			.join(format!("{}.{}", id, SUBMIT_ENDING));
		assert_eq!(
			body::decode(&std::fs::read(&file).unwrap()),
			Some(vec![expected])
		);
		assert_eq!(
			std::fs::read_dir(file.parent().unwrap()).unwrap().count(),
			1
		);
		// What cannot be written is told of, and what cannot be made.
		pay.node = Some(dir.join("one.tx"));
		assert!(
			run(&Command::Pay(clone(&pay)))
				.unwrap_err()
				.starts_with("cannot create directory '")
		);
		(pay.node, pay.out) = (None, Some(dir.join("none").join("x")));
		assert!(
			run(&Command::Pay(clone(&pay)))
				.unwrap_err()
				.starts_with("cannot write '")
		);
		pay.out = None;
		assert_eq!(
			run(&Command::Pay(clone(&pay))).unwrap_err(),
			"nowhere to put the transaction"
		);
		pay.pays[0].1 = 101;
		assert!(
			run(&Command::Pay(clone(&pay)))
				.unwrap_err()
				.starts_with("it makes 101")
		);
		let _ = std::fs::remove_dir_all(&dir);
	}

	fn clone(pay: &Pay) -> Pay {
		Pay {
			seed: pay.seed,
			leaf: pay.leaf,
			spends: pay.spends.clone(),
			pays: pay.pays.clone(),
			node: pay.node.clone(),
			out: pay.out.clone(),
		}
	}
}
