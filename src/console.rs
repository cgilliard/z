//! The node's commands: what is typed at its prompt, and what the node
//! says of each.
//!
//! A command is a line of words. [`Console::run`] takes one and gives
//! what is to be said of it: it prints nothing, and reads nothing but
//! the node as it is, so that it is tried by the tests as it is used.
//! [`prompt`] is the loop about it: it reads lines from whatever it is
//! given, which is a terminal when the node runs, and writes what is
//! said to whatever it is given.
//!
//! Some commands are the node's own, which need no wallet: how far
//! the chain has come, the peers, the pool, a block, an output, a
//! name. They are for whoever runs a node to see what it has done.
//! The others are the wallet's ([`crate::wallet`]): what it is paid
//! to, what it has, paying, taking names, and spending under
//! policies. A node that has no wallet says so of each of them.
//!
//! Nothing of the terminal is here. A line is read whole, as the
//! terminal gives it: there is no recalling of what was typed before,
//! and no finishing of a word, yet.

use crate::address::{self, Invoice};
use crate::auxiliary::{self, LEAVES, Leaves};
use crate::chain::COIN;
use crate::consensus;
use crate::display;
use crate::hash::Digest;
use crate::name::{self, Name, Op, REVEAL_FROM, REVEAL_UNTIL, Record};
use crate::payment::{MEMO, Transaction};
use crate::peers::Peers;
use crate::pool;
use crate::proofs::{Beneficiary, Claim, Proof};
use crate::server::{Purse, Shared, Submit, chained, purse};
use crate::slate::Slate;
use crate::subname;
use crate::terminal::Prompt;
use crate::wallet::{ALL_INPUTS, All, Fee, Given, Kind, Payee, Row, Stage, State, Unable, Wallet};
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::sync::Arc;

/// What the prompt says its commands are.
pub const HELP: &str = "\
Commands:
  status            How far the chain has come, the peers, the pool, and whether the node mines
  peers             The peers that the node knows, and which of them it hears from
  pool              The transactions that are in no block yet
  block [HEIGHT]    A block of the chain: the last, or the one at HEIGHT
  output POSITION   The output at a position, if it is there to be spent
  name NAME         What a name is registered as
  mine [on|off]     Whether the node mines: or have it mine, or stop
  leaves [HEIGHT]   The leaves that the node's blocks are made with, or those of the block at
                    HEIGHT: what a header's miner's bytes are the root of, which the chain does
                    not read, but what is built over it may
  leaf INDEX VALUE  Make the node's blocks with leaf INDEX (0 to 15) set to VALUE (64 digits),
                    or to nothing with 'none'
  leaf-file INDEX FILE
                    Make the node's blocks with leaf INDEX set to the hash of the file FILE. Leaf
                    0 is the vote for the consensus file: FILE is to be one there, and the node
                    holds it and gives it to its peers
  consensus         The consensus file in force, which the miners vote for with leaf 0 of their
                    blocks' leaves: and the votes of the last blocks
  address           The wallet's address (tab1…): what a wallet that pays it online is given
  key               A key of the wallet's for a name to be given to: its hash and its memo, for
                    'name-give' at the wallet that has the name. Another each time
  balance           What the wallet has to spend, and what it has sent that is in no block yet
  outputs [--all]   Each unspent output of the wallet's, a line: its commitment, its amount, the
                    row of 'txs' that it came of, where it lies, and its key. With --all, those
                    that a block spent of late as well, and in which block
  txs [ROW|pending|all]
                    What the wallet did and was paid, a row each with a number that stays: the
                    last thirty, those in no block yet, or all. ROW, wherever a command takes
                    one, is that number, or the first digits of the payment's id
  fees              What a payment is to pay for its weight, to be in a block soon, within the
                    hour, or within the day. FEE, wherever a command takes one, is coins in all,
                    or N/unit: base units a unit of weight. With none, what is said for soon
  cancel ROW [FEE]  Take back a row, if it can be: a payment begun is given up; one sent and in
                    no block yet has another take its place, which pays it all back to this
                    wallet (FEE, at least what replaces it); one to come is waited for no longer
  bump ROW [FEE]    Have a payment sent and in no block yet pay a higher fee, from its change:
                    the least that replaces it, if no FEE is said
  resend ROW        Give the pool a payment sent and in no block yet again, as it was signed
  send AMOUNT [FEE] FILE [\"NOTE\"]
                    Begin a payment by file: write a slate to FILE (a name that ends in '.slate'),
                    for the wallet that is to be paid to 'receive'. Its answer is then given to
                    'finalize' here. NOTE, between quotes, is what the payment is for (an
                    invoice, a deposit): the wallet that is paid signs for it. AMOUNT, here
                    and for 'pay', may be 'all': all that can be spent, less the fee, in one
                    output, of as many inputs as one payment that is mined beside others has.
                    What is left out is said: sending again, once that is in a block, pays it
  receive FILE [OUT]
                    Answer a slate: say what is to be paid, a key of this wallet's. Written to
                    OUT, or to FILE with '.answer' before its '.slate'. A slate that this wallet
                    began itself is answered as a payment to itself, which 'finalize' makes
  finalize FILE     Make the payment that an answered slate is of, and give it to the node
  seed              The wallet's phrase, its 12 words: asked for with its password, if it has one
  password          Give the wallet a password, or change it, or take it away
  relays            Where the wallet is reached, for its address and each name under a name
                    it holds: each node (by its relay's id, in onion mode, and whether the way to
                    it is open), and whether it has the wallet's announcement
  pay AMOUNT TO [FEE] [\"NOTE\"]
                    Pay AMOUNT coins online to TO: a wallet's address (tab1…), or @NAME, a name
                    on the chain, paid at the address it stands for. A slate goes to the wallet
                    through the nodes it is reached at, and its answer back. What comes of it is
                    told here as it comes. NOTE, between quotes, is what the payment is for.
                    To this wallet's own address, or a name that stands for it, it is made at
                    once, to a key of its own: 'pay all' so gathers many outputs into one
  pay [AMOUNT] INVOICE [FEE]
                    Pay an invoice (tabi1…): what it asks, or AMOUNT where it asks for none (else
                    it is asked for). Asked before it is paid; an invoice is paid once
  invoice [AMOUNT] [\"NOTE\"]
                    Ask to be paid: an invoice (tabi1…) to hand to whoever is to pay, for AMOUNT
                    or what they say, open for a week unless the node is told otherwise. NOTE is
                    this wallet's own, shown with its row. 'cancel' gives it up
  payments          The payments made by slate and the coins burned, the block that has each,
                    and whether its proof is ready
  payment-proof ROW [FILE]
                    The proof of a payment: that a block had the output, and the paid wallet's
                    word that it was paid, for its note. Text, said or written to FILE; for
                    whoever has the chain's headers. It shows this wallet's address to whoever
                    it is given to
  burn AMOUNT \"PURPOSE\" [FOR [FEE]]
                    Burn AMOUNT, which nobody can spend from then on, for PURPOSE, to the credit
                    of FOR: an address, @NAME or LABEL@NAME (this wallet's address, if not said)
  burn-proof ROW [FILE]
                    The proof of a burn, as 'payment-proof' says one of a payment
  verify-proof FILE Check a proof against this node's chain, and say what it shows
  names             The names that the wallet has, and those that it has committed to
  subnames          The names under names (label@name) that the wallet gave, and those it is
                    reached by
  subname set LABEL@NAME ADDRESS | subname drop LABEL@NAME
                    Give LABEL@NAME, a name under a name that stands for this wallet, to the
                    wallet of ADDRESS: it is then reached, and paid, by it. The certificate holds a
                    week, and is signed again each day. Or stop giving it, or being reached by it
  name-commit NAME [VALUE [FEE]]
                    Begin to take a name: commit to it, which says nothing of what name it is.
                    VALUE is what the name is to stand for: 64 digits, or - for the wallet's
                    address (which it is, if nothing is said)
  name-reveal NAME [VALUE] [FEE]
                    Take a name that the wallet committed to, once a block has the commitment.
                    VALUE is what it was committed to as standing for, if not the wallet's
                    address: for a wallet made again from its phrase, which is to be told
  name-update NAME [VALUE [FEE]]
                    Have a name of the wallet's stand for VALUE (the wallet's address, if
                    nothing is said), under another key of its own
  name-give NAME TO [FEE]
                    Give a name of the wallet's to TO, a key and its memo: what another
                    wallet's 'key' gives. It stands for what it stood for, till its new owner
                    says otherwise
  sweep POSITION [FEE]
                    Take out a commitment to a name that was not revealed in its time. Or pay an
                    output of the wallet's that it would not find again from its seed (paid
                    under a memo that is not its own) back to itself, under its own
  scan              Find the wallet's outputs and names again, by reading all that the chain has
  supply            What the blocks so far were given, by the schedule, and what the unspent
                    outputs come to: the two are the same, or it says by how much they are not.
                    And how much of it is burned. It reads every output: slow on a long chain
  help              This
  quit              Stop the node
";

/// What the prompt shows before each line.
pub const PROMPT: &str = "> ";

/// What is said before the first prompt, and when there is no more to
/// read though the node was not told to stop.
pub const GREETING: &str = "Type 'help' for the commands, and 'quit' to stop the node.\n";
pub const CLOSED: &str = "\nThe prompt is closed: the node runs on.\n";

/// What is said of a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
	/// Text, of one line or of many: each ends with a newline.
	Said(String),
	/// Nothing: the line had no word in it.
	Nothing,
	/// The node is to stop.
	Quit,
	/// What is to be asked for before the command is done ([`asked`]).
	Ask(Asking),
}

/// What a command asks for at the prompt, which is no part of the
/// command and is kept by nothing: a password is not seen as it is
/// typed, and whether to go on, or an amount, is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asking {
	/// The wallet's password, to say its phrase ([`Console::phrase`]).
	Phrase,
	/// The password that the wallet has, if it has one, and a new one,
	/// twice ([`Console::new_password`]).
	Password,
	/// Whether to pay an invoice, and how much where it does not say:
	/// with what is to be left, if that was said.
	Pay(Invoice, Option<u64>, Option<Fee>),
	/// Whether to give up the invoice of a row that a slate has answered
	/// already, which may be paid yet.
	Cancel(u32),
}

impl Asking {
	/// Whether what it asks for is hidden as it is typed: a password.
	pub fn hides(&self) -> bool {
		matches!(self, Asking::Phrase | Asking::Password)
	}
}

/// Whether `line`, run ([`Console::run`]), may ask for what is hidden as
/// it is typed ([`Asking::hides`]): as `seed` and `password` may, and
/// nothing else. Known from the line before it is run, so that what is
/// typed while it runs is hidden only where it may be a password typed
/// ahead ([`crate::terminal::Hush`]), and is shown otherwise.
pub fn may_hide(line: &str) -> bool {
	let words = words_of(line).unwrap_or_default();
	let words: Vec<&str> = words.iter().map(|(word, _)| word.as_str()).collect();
	matches!(words[..], ["seed"] | ["password"])
}

/// How long `seconds` is, as it is told: in days, where it is whole
/// days.
fn lasting(seconds: u64) -> String {
	match (seconds / 86_400, seconds % 86_400) {
		(1, 0) => String::from("1 day"),
		(days, 0) if days > 1 => format!("{} days", days),
		_ => display::age(seconds * 1000),
	}
}

/// Whether what was typed says yes.
fn yes(typed: &str) -> bool {
	matches!(typed.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Does what `asking` is for, with what `read` gives for each thing
/// that it asks, after the words that ask for it, hidden as it is typed
/// where it is told to be: and what is to be said of it. None, if nothing
/// more could be read.
pub fn asked(
	console: &Console,
	asking: Asking,
	read: &mut dyn FnMut(&str, bool) -> Option<String>,
) -> Option<String> {
	Some(match asking {
		Asking::Phrase => console.phrase(&read("Wallet password: ", true)?),
		Asking::Password => {
			let old = match console.locked() {
				true => read("Wallet password: ", true)?,
				false => String::new(),
			};
			let new = read("A new password (nothing, for none): ", true)?;
			let again = match new.is_empty() {
				true => String::new(),
				false => read("The same again: ", true)?,
			};
			console.new_password(&old, &new, &again)
		}
		Asking::Pay(invoice, amount, fee) => {
			let amount = match amount {
				Some(amount) => amount,
				None => match Console::amount_of(&read("How much to pay: ", false)?) {
					Ok(amount) => amount,
					Err(why) => return Some(format!("{}\n", why)),
				},
			};
			let question = format!(
				"Pay {} to address {} for invoice {}? [y/n] ",
				coins(amount),
				address::encode(&invoice.id),
				display::hex(&invoice.number)
			);
			match yes(&read(&question, false)?) {
				true => outcome(console.pay_invoice(&invoice, amount, fee)),
				false => String::from("Not paid\n"),
			}
		}
		Asking::Cancel(number) => {
			let question = "This invoice has already been received. Are you sure you want to \
			                cancel it? [y/n] ";
			match yes(&read(question, false)?) {
				true => outcome(console.cancel_row(number, None)),
				false => format!("Row {} is waited for still\n", number),
			}
		}
	})
}

/// What is said of what a command came to: what it says, or why it
/// could not be done.
fn outcome(done: Result<String, String>) -> String {
	match done {
		Ok(said) => said,
		Err(why) => format!("{}\n", why),
	}
}

/// The wallet's phrase as it is shown: its words on a line, as they are
/// typed, to be copied whole.
pub fn shown_phrase(words: &str) -> String {
	format!("Recovery phrase: {}\n", words)
}

/// The node, as its prompt has it.
pub struct Console {
	pub(crate) chain: Shared,
	pub(crate) peers: Arc<Peers>,
	/// The hash of the key that the node mines to, if it was given
	/// one: with none, it mines to the wallet, if it has one.
	pub(crate) mine_to: Option<Digest>,
	/// The wallet, if the node has one: and what gives a transaction
	/// to the node.
	pub(crate) wallet: Option<Purse>,
	pub(crate) submit: Option<Submit>,
	/// The time, in milliseconds since the start of 1970.
	pub(crate) now: fn() -> u64,
	/// What tells the node to look to its ways and its wallet now, and
	/// not when the second is over.
	pub(crate) timer: Arc<crate::server::Timer>,
}

/// An amount as coins: whole coins with commas between the thousands,
/// and what is less than a coin after a point, without the zeros that
/// would end it.
pub fn coins(amount: u64) -> String {
	let (whole, part) = (amount / COIN, amount % COIN);
	match part {
		0 => display::commas(whole),
		part => {
			let digits = format!("{:010}", part);
			format!(
				"{}.{}",
				display::commas(whole),
				digits.trim_end_matches('0')
			)
		}
	}
}

/// The amount that `text` says, in coins: a whole number of them,
/// which may have commas in it, with as many digits after a point as
/// a coin has parts. None, if it is not that, or is more than there
/// can be.
pub fn amount(text: &str) -> Option<u64> {
	let text = text.replace(',', "");
	let (whole, part) = text.split_once('.').unwrap_or((&text, ""));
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

/// The thirty-two bytes that `text` is, as sixty-four digits of base
/// sixteen.
pub fn hash_of(text: &str) -> Option<Digest> {
	if text.len() != 64 || !text.is_ascii() {
		return None;
	}
	let byte = |at: usize| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).ok();
	let bytes: Option<Vec<u8>> = (0..32).map(byte).collect();
	bytes?.try_into().ok()
}

/// The key that `text` is, as 'key' gives it: its hash and its memo, as
/// 104 digits of base sixteen.
fn key_given(text: &str) -> Option<(Digest, [u8; MEMO])> {
	if text.len() != 2 * (32 + MEMO) || !text.is_ascii() {
		return None;
	}
	let (key, memo) = text.split_at(64);
	let byte = |at: usize| u8::from_str_radix(&memo[2 * at..2 * at + 2], 16).ok();
	let memo: Option<Vec<u8>> = (0..MEMO).map(byte).collect();
	Some((hash_of(key)?, memo?.try_into().ok()?))
}

/// The first eight bytes of a hash, as it is told of: enough to know
/// one by.
pub(crate) fn short(hash: &Digest) -> String {
	display::hex(&hash[..8])
}

/// `count` of a thing: with `one` for one of it, and `many` for any
/// other number.
fn counted(count: usize, one: &str, many: &str) -> String {
	let name = if count == 1 { one } else { many };
	format!("{} {}", display::commas(count as u64), name)
}

/// What a transaction does, in a line: how much it spends, makes and
/// leaves, with how many of its inputs are under policies and how many
/// operations on names it has, if any.
fn transaction_line(transaction: &Transaction) -> String {
	let policies = transaction.policies.len();
	let mut told = format!(
		"{}: spends {}",
		short(&transaction.id()),
		display::commas((transaction.inputs.len() + policies) as u64)
	);
	if policies > 0 {
		told += &format!(" ({} under policies)", policies);
	}
	told += &format!(
		", makes {}",
		display::commas(transaction.outputs.len() as u64)
	);
	if !transaction.operations.is_empty() {
		let kinds = transaction
			.operations
			.iter()
			.map(|operation| match operation {
				Op::Commit { .. } => "commit",
				Op::Reveal { .. } => "reveal",
				Op::Update { .. } => "update",
				Op::Sweep { .. } => "sweep",
			});
		told += &format!(", on names: {}", kinds.collect::<Vec<_>>().join(" "));
	}
	let spent = transaction.inputs.is_empty() && policies == 0;
	if !spent {
		told += &format!(", leaves {}", coins(transaction.fee()));
	}
	told
}

impl Console {
	/// Does what `line` asks, and gives what is to be said of it.
	pub fn run(&self, line: &str) -> Reply {
		let Some(tokens) = words_of(line) else {
			return Reply::Said(String::from("a quote is not closed\n"));
		};
		let words: Vec<&str> = tokens.iter().map(|(word, _)| word.as_str()).collect();
		let Some((command, args)) = words.split_first() else {
			return Reply::Nothing;
		};
		// Whether the word `at` after the command was between quotes.
		let q = |at: usize| tokens.get(at + 1).is_some_and(|(_, quoted)| *quoted);
		// Paying an invoice, and giving up one that was answered, are
		// asked about first.
		if let Some(reply) = self.asks_first(command, args) {
			return reply;
		}
		let said = match (*command, args) {
			("quit" | "exit", []) => return Reply::Quit,
			("seed", []) => return self.seed(),
			("password", []) => match self.wallet() {
				Ok(_) => return Reply::Ask(Asking::Password),
				Err(why) => Err(why),
			},
			("help", []) => Ok(String::from(HELP)),
			("status", []) => Ok(self.status()),
			("peers", []) => Ok(self.peers()),
			("pool", []) => Ok(self.pool()),
			("block", []) => self.block(None),
			("block", [height]) => self.block(Some(height)),
			("output", [position]) => self.output(position),
			("name", [name]) => self.name(name),
			("mine", []) => Ok(self.mine(None)),
			("mine", ["on"]) => Ok(self.mine(Some(true))),
			("mine", ["off"]) => Ok(self.mine(Some(false))),
			("leaves", []) => Ok(self.leaves()),
			("leaves", [height]) => self.leaves_of(height),
			("leaf", [index, value]) => self.leaf(index, value),
			("leaf-file", [index, file]) => self.leaf_file(index, file),
			("consensus", []) => Ok(self.consensus()),
			("address", []) => self.address(),
			("key", []) => self.key(),
			("balance", []) => self.balance(),
			("outputs", []) => self.outputs(false),
			("outputs", ["--all"]) => self.outputs(true),
			("txs", []) => self.txs(None),
			("txs", [which]) => self.txs(Some(which)),
			("fees", []) => Ok(self.fees()),
			("invoice", []) => self.invoice(None, ""),
			("invoice", [note]) if q(0) || amount(note).is_none() => self.invoice(None, note),
			("invoice", [sum]) => self.invoice(Some(sum), ""),
			("invoice", [sum, note]) => self.invoice(Some(sum), note),
			("cancel", [row]) => self.cancel(row, None),
			("cancel", [row, fee]) => self.cancel(row, Some(fee)),
			("bump", [row]) => self.bump(row, None),
			("bump", [row, fee]) => self.bump(row, Some(fee)),
			("resend", [row]) => self.resend(row),
			("send", [amount, file, note]) if q(2) => self.send(amount, None, file, note),
			("send", [amount, fee, file, note]) if q(3) => self.send(amount, Some(fee), file, note),
			("send", [amount, file]) => self.send(amount, None, file, ""),
			("send", [amount, fee, file]) => self.send(amount, Some(fee), file, ""),
			("receive", [file]) => self.receive(file, None),
			("receive", [file, out]) => self.receive(file, Some(out)),
			("finalize", [file]) => self.finalize(file),
			("relays", []) => self.relays(),
			("pay", [amount, to, note]) if q(2) => self.pay(amount, to, None, note),
			("pay", [amount, to, fee, note]) if q(3) => self.pay(amount, to, Some(fee), note),
			("pay", [amount, to]) => self.pay(amount, to, None, ""),
			("pay", [amount, to, fee]) => self.pay(amount, to, Some(fee), ""),
			("payments", []) => self.payments(),
			("payment-proof" | "burn-proof", [row]) => self.proof(command, row, None),
			("payment-proof" | "burn-proof", [row, file]) => self.proof(command, row, Some(file)),
			("burn", [amount, purpose]) if q(1) => self.burn(amount, purpose, None, None),
			("burn", [amount, purpose, to]) if q(1) => self.burn(amount, purpose, Some(to), None),
			("burn", [amount, purpose, to, fee]) if q(1) => {
				self.burn(amount, purpose, Some(to), Some(fee))
			}
			("verify-proof", [file]) => self.verify_proof(file),
			("names", []) => self.names(),
			("subnames", []) => self.subnames(),
			("subname", ["set", full, to]) => self.subname_set(full, to),
			("subname", ["drop", full]) => self.subname_drop(full),
			("name-commit", [name]) => self.name_commit(name, None, None),
			("name-commit", [name, value]) => self.name_commit(name, Some(value), None),
			("name-commit", [name, value, fee]) => self.name_commit(name, Some(value), Some(fee)),
			("name-reveal", [name]) => self.name_reveal(name, None, None),
			// (A fee is a sum, and a value is not: so either may come
			// after the name alone.)
			("name-reveal", [name, value]) if value_of(Some(value)).is_ok() => {
				self.name_reveal(name, Some(value), None)
			}
			("name-reveal", [name, fee]) => self.name_reveal(name, None, Some(fee)),
			("name-reveal", [name, value, fee]) => self.name_reveal(name, Some(value), Some(fee)),
			("name-update", [name]) => self.name_update(name, None, None),
			("name-update", [name, value]) => self.name_update(name, Some(value), None),
			("name-update", [name, value, fee]) => self.name_update(name, Some(value), Some(fee)),
			("name-give", [name, to]) => self.name_give(name, to, None),
			("name-give", [name, to, fee]) => self.name_give(name, to, Some(fee)),
			("sweep", [position]) => self.sweep(position, None),
			("sweep", [position, fee]) => self.sweep(position, Some(fee)),
			("scan", []) => self.scan(),
			("supply", []) => self.supply(),
			(command, _) if HELP.lines().any(|line| is_of(line, command)) => {
				Err(format!("'{}' is not given so: see 'help'", command))
			}
			(command, _) => Err(format!("no command '{}': see 'help'", command)),
		};
		// Each ends with a newline, whatever it is.
		let mut said = said.unwrap_or_else(|why| why);
		if !said.ends_with('\n') {
			said.push('\n');
		}
		Reply::Said(said)
	}

	/// How long ago `time` was, which is in seconds: as it is told.
	fn ago(&self, time: u64) -> String {
		let now = (self.now)() / 1000;
		match now.checked_sub(time) {
			Some(seconds) => format!("{} ago", display::age(seconds * 1000)),
			None => format!("{} from now", display::age((time - now) * 1000)),
		}
	}

	fn status(&self) -> String {
		let guard = chained(&self.chain);
		let chain = &guard.chain;
		let best = chain.best();
		let mut told = format!(
			"Chain:   height {}, block {}",
			display::commas(u64::from(chain.height())),
			short(&best)
		);
		if let Some(header) = chain.header(&best).filter(|header| header.height > 0) {
			told += &format!(", made {}", self.ago(header.time));
		}
		told.push('\n');
		if chain.begun() > 0 {
			told += &format!(
				"         begun from the proof of block {}\n",
				display::commas(u64::from(chain.begun()))
			);
		}
		told += &format!(
			"Outputs: the next position is {}\n",
			display::commas(chain.outputs().next())
		);
		told += &format!(
			"Peers:   {} known, {} heard from\n",
			display::commas(self.peers.known_len() as u64),
			display::commas(self.peers.len() as u64)
		);
		told += &format!(
			"Pool:    {}\n",
			counted(guard.pool.len(), "transaction", "transactions")
		);
		let to = match (&self.mine_to, &self.wallet) {
			(Some(key), _) => format!("to the key {}", short(key)),
			(None, Some(_)) => String::from("to the wallet"),
			(None, None) => String::from("to no key: what it is paid, nobody can spend"),
		};
		told += &match guard.mining {
			true => format!("Mining:  on, {}\n", to),
			false => String::from("Mining:  off\n"),
		};
		// Where the wallet is reached online, and what passes through
		// this node, if it is a relay.
		if let Some(online) = &guard.online {
			let all = reached(&guard, &self.peers, online);
			let nodes: usize = all.iter().map(|reached| reached.nodes.len()).sum();
			let has: usize = all.iter().map(Reached::has).sum();
			told += &format!("Online:  reached at {} of {} nodes", has, nodes);
			// (As its address, and as each name under a name it holds.)
			if all.len() > 1 {
				let names = counted(all.len() - 1, "name", "names");
				told += &format!(", for its address and {}", names);
			}
			if online.paying() > 0 {
				let paying = counted(online.paying(), "payment", "payments");
				told += &format!(", {} being made", paying);
			}
			told.push('\n');
		}
		if let Some(relay) = &guard.relay {
			told += &format!(
				"Relay:   sessions for {}, passing on {}\n",
				counted(relay.sessions(), "wallet", "wallets"),
				counted(relay.held(), "message", "messages")
			);
		}
		drop(guard);
		if let Some(wallet) = &self.wallet {
			let balance = purse(wallet).balance();
			told += &format!(
				"Wallet:  {} to spend, in {}\n",
				coins(balance.spendable),
				counted(balance.outputs, "output", "outputs")
			);
		}
		told
	}

	/// The wallet: or why there is none to ask.
	fn wallet(&self) -> Result<&Purse, String> {
		let none = "this node has no wallet: it was started with --no-wallet";
		self.wallet.as_ref().ok_or_else(|| String::from(none))
	}

	/// The wallet's phrase: asked for with its password, if it has one,
	/// and said at once if it has none.
	fn seed(&self) -> Reply {
		match self.wallet().map(|wallet| purse(wallet).locked()) {
			Ok(true) => Reply::Ask(Asking::Phrase),
			Ok(false) => Reply::Said(self.phrase("")),
			Err(why) => Reply::Said(format!("{}\n", why)),
		}
	}

	/// Whether the wallet's secret is locked under a password.
	pub fn locked(&self) -> bool {
		self.wallet
			.as_ref()
			.is_some_and(|wallet| purse(wallet).locked())
	}

	/// What is said of the wallet's phrase, with `password`.
	pub fn phrase(&self, password: &str) -> String {
		let Ok(wallet) = self.wallet() else {
			return String::from("this node has no wallet: it was started with --no-wallet\n");
		};
		let wallet = purse(wallet);
		let unlocked = !wallet.locked();
		match wallet.phrase(password) {
			Ok(words) if unlocked => format!(
				"{}This wallet has no password: 'password' gives it one, which this then asks for.\n",
				shown_phrase(&words)
			),
			Ok(words) => shown_phrase(&words),
			Err(err) => format!("{}\n", err),
		}
	}

	/// What is said of the wallet's password, changed from `old` to
	/// `new`, which was typed `again`.
	pub fn new_password(&self, old: &str, new: &str, again: &str) -> String {
		let Ok(wallet) = self.wallet() else {
			return String::from("this node has no wallet: it was started with --no-wallet\n");
		};
		if new != again {
			return String::from("The two are not the same: the password is as it was.\n");
		}
		match (purse(wallet).set_password(old, new), new.is_empty()) {
			(Ok(None), false) => String::from("The wallet's password is changed.\n"),
			(Ok(None), true) => String::from("The wallet has no password now.\n"),
			// (The file has the new password: it is what opens the wallet
			// from now on, though the folder may not keep its name yet.)
			(Ok(Some(err)), _) => format!(
				"The password is changed, but the folder could not be synced ({}): the new \
				 password opens the wallet from now on\n",
				err
			),
			(Err(err), _) => format!("{}: the password is as it was\n", err),
		}
	}

	/// The wallet's address: its id online, which is of its seed.
	fn address(&self) -> Result<String, String> {
		let wallet = self.wallet()?;
		// (Of the wallet itself, where it is not online yet: which it is
		// a little after the node is ready.)
		let online = chained(&self.chain)
			.online
			.as_ref()
			.map(|online| online.id());
		let own = || crate::sealed::id_of(crate::server::signing_key(wallet).public_key());
		let id = online.unwrap_or_else(own);
		Ok(format!("{}\n", address::encode(&id)))
	}

	/// The hash of the wallet's current key: which is another once
	/// something is paid to it.
	fn key(&self) -> Result<String, String> {
		let mut wallet = purse(self.wallet()?);
		let (key, memo) = wallet.owner_key().map_err(unable)?;
		Ok(format!("{}{}\n", display::hex(&key), display::hex(&memo)))
	}

	fn balance(&self) -> Result<String, String> {
		let balance = purse(self.wallet()?).balance();
		// What there is to spend, first; and then, of what is in no
		// block yet, what is coming back, what is told of as coming,
		// and what is leaving: each where there is some.
		let mut told = format!(
			"spendable   {}  (in {})\n",
			coins(balance.spendable),
			counted(balance.outputs, "output", "outputs")
		);
		told += &gather_said(balance.outputs);
		// What was paid under a memo that is not the wallet's.
		if balance.unrecoverable > 0 {
			told += &format!(
				"unrecoverable  {}  (in {}: of what is above, which a wallet made again from its \
				 seed would not find: 'sweep' each, as 'outputs' says)\n",
				coins(balance.unrecoverable),
				counted(balance.unrecoverable_outputs, "output", "outputs")
			);
		}
		// What is in a block, but too new to be spent yet.
		if balance.young > 0 {
			told += &format!(
				"confirming  {}  (in {}: in a block, but too new to be spent yet)\n",
				coins(balance.young),
				counted(balance.young_outputs, "output", "outputs")
			);
		}
		let rest = [
			(
				"pending",
				balance.pending,
				"paid back by what this wallet sent, which is in no block yet",
			),
			(
				"unverified",
				balance.unverified,
				"to be paid by slates this wallet answered, which no block has paid",
			),
			(
				"locked",
				balance.locked,
				"spent by what this wallet sent, which is in no block yet",
			),
		];
		for (what, amount, why) in rest {
			if amount > 0 {
				told += &format!("{:<11} {}  ({})\n", what, coins(amount), why);
			}
		}
		Ok(told)
	}

	/// The wallet's outputs that no block has spent: or, with `all`,
	/// those that a block spent of late too, which the wallet keeps for
	/// as long as that block may be taken back.
	fn outputs(&self, all: bool) -> Result<String, String> {
		let wallet = purse(self.wallet()?);
		let mut told = String::new();
		let any = wallet.outputs().next().is_some();
		// A line each: what the chain knows it by, its amount, the row
		// of 'txs' that it came of, where it lies, and the wallet's key
		// that it is paid to. With `all`, whether it is spent, and by
		// the block of which height.
		let mut head = format!(
			"{:<64}  {:>18}  {:>4}  {:>10}  {:>4}",
			"commitment", "amount", "tx", "position", "key"
		);
		if all {
			head += "  status   spent in";
		}
		head += "\n";
		for (position, owned) in wallet.outputs() {
			let spent = match owned.state {
				State::Spent(height) => Some(height),
				_ => None,
			};
			if !all && spent.is_some() {
				continue;
			}
			let commitment = wallet.commitment_of(position).unwrap_or_default();
			let row = wallet.row_of_output(position);
			let mut line = format!(
				"{}  {:>18}  {:>4}  {:>10}  {:>4}",
				display::hex(&commitment),
				coins(owned.amount),
				row.map_or_else(|| String::from("-"), |row| row.to_string()),
				display::commas(position),
				owned.key
			);
			if all {
				line += &match spent {
					Some(height) => format!("  spent    {}", display::commas(u64::from(height))),
					None => String::from("  unspent"),
				};
			}
			// What is not to be spent yet, and why.
			match owned.state {
				State::Sent(id) => line += &format!("  (sent, in {})", short(&id)),
				State::Unspent => match wallet.waits(owned.made) {
					0 => {}
					1 => line += "  (spendable in 1 block)",
					blocks => line += &format!("  (spendable in {} blocks)", blocks),
				},
				State::Spent(_) => {}
			}
			told += &line;
			told += "\n";
			if owned.state == State::Unspent && !wallet.is_recoverable(position) {
				told += &format!(
					"  not recoverable from the seed, paid under another memo: 'sweep {}'\n",
					position
				);
			}
		}
		if !any {
			return Ok(String::from("The wallet has no outputs.\n"));
		}
		let mut told = match told.is_empty() {
			true => String::from("The wallet has no unspent outputs.\n"),
			false => head + &told,
		};
		if !all {
			told += "To see spent outputs as well, use 'outputs --all'\n";
		}
		told += &gather_said(wallet.balance().outputs);
		Ok(told)
	}

	/// What `sum` says is to be paid, and what is to be left (`fee`, as
	/// [`Console::fee`] says it): of `all`, all that the wallet can spend,
	/// less the fee, in one output ([`Wallet::all`]), which is given too:
	/// what it leaves out is to be said.
	fn paid_of(
		&self,
		wallet: &Purse,
		sum: &str,
		fee: Option<&str>,
	) -> Result<(u64, Fee, Option<All>), String> {
		let fee = self.fee(fee)?;
		if sum != "all" {
			return Ok((Self::amount_of(sum)?, fee, None));
		}
		let all = purse(wallet).all(fee).map_err(unable)?;
		Ok((all.paid, Fee::Total(all.fee), Some(all)))
	}

	/// What is said of a payment of `paid`, leaving `fee`: of all that
	/// can be spent (`all`), what it left out, if anything, and how that
	/// is paid (`again`, what is done again); and of a set amount, if it
	/// spends more inputs than one that is mined beside others, that it
	/// may wait. Nothing, if there is nothing to say.
	fn left_said(wallet: &Purse, (paid, fee): (u64, Fee), all: Option<All>, again: &str) -> String {
		match all {
			Some(all) if all.left > 0 => format!(
				"  Of {} that can be spent, this pays {}: {} ({}) are left out, as one payment \
				 spends {} inputs at the most, so that it is mined beside others. {} once this \
				 one is in a block, to pay the rest.\n",
				coins(
					all.paid
						.saturating_add(all.fee)
						.saturating_add(all.left_amount)
				),
				coins(all.paid),
				counted(all.left, "output", "outputs"),
				coins(all.left_amount),
				ALL_INPUTS,
				again
			),
			Some(_) => String::new(),
			None => match purse(wallet).inputs_for(paid, fee) {
				Ok(inputs) if inputs > ALL_INPUTS => many_inputs(inputs),
				_ => String::new(),
			},
		}
	}

	/// The amount that `sum` says, in coins.
	fn amount_of(sum: &str) -> Result<u64, String> {
		amount(sum).ok_or_else(|| format!("'{}' is no amount of coins", sum))
	}

	/// The fee that `fee` says ([`fee_said`]): with none said, so much
	/// a unit of weight as the pool says a payment is to pay to be in a
	/// block soon. (The chain is taken for that, and let go.)
	fn fee(&self, fee: Option<&str>) -> Result<Fee, String> {
		match fee {
			Some(fee) => fee_said(fee),
			None => {
				let now = (self.now)() / 1000;
				Ok(Fee::PerUnit(
					chained(&self.chain).pool.suggest(pool::TARGET_BLOCK, now),
				))
			}
		}
	}

	fn send(&self, sum: &str, fee: Option<&str>, file: &str, note: &str) -> Result<String, String> {
		slate_named(file)?;
		let wallet = self.wallet()?;
		let (paid, fee, all) = self.paid_of(wallet, sum, fee)?;
		let left = Self::left_said(wallet, (paid, fee), all, "Send again");
		let slate = purse(wallet)
			.begin(paid, fee, note.as_bytes(), b"")
			.map_err(unable)?;
		written(file, &slate)?;
		let mut told = format!(
			"Slate written to '{}': to pay {}, leaving {}\n",
			file,
			coins(paid),
			coins(slate.fee)
		);
		told += &left;
		told += "  Have the wallet that is to be paid 'receive' it: and 'finalize' its answer \
		         here. (This wallet may 'receive' it itself, to pay itself.)\n";
		Ok(told)
	}

	fn receive(&self, file: &str, out: Option<&str>) -> Result<String, String> {
		let stem = slate_named(file)?;
		let out = out.map_or_else(|| format!("{}.answer{}", stem, SLATE), String::from);
		slate_named(&out)?;
		let wallet = self.wallet()?;
		let slate = read(file)?;
		// (What it signs, it signs with neither the wallet nor the chain
		// held.) A slate that this wallet began, given back to it as a
		// file, is a payment to itself: answered so here alone, and never
		// as it comes over the network, where it is the payee's.
		let now = (self.now)() / 1000;
		let began = purse(wallet).began(&slate.id);
		let answer = match began {
			true => {
				let (answer, digest) = purse(wallet).answer_own(&slate).map_err(unable)?;
				let key = crate::server::signing_key(wallet);
				Slate {
					receipt: Some(crate::proofs::Receipt::signed(&key, &digest)),
					..answer
				}
			}
			false => {
				crate::server::answer_slate(wallet, &self.chain, &slate, now).map_err(unable)?
			}
		};
		written(&out, &answer)?;
		let to = answer.to.as_ref().map_or_else(String::new, short);
		let mut told = match began {
			true => format!(
				"Answered as a payment to this wallet itself: {} is to be paid to its key {}\n",
				coins(answer.amount),
				to
			),
			false => format!(
				"Answered: {} is to be paid to this wallet's key {}\n",
				coins(answer.amount),
				to
			),
		};
		told += &match began {
			true => format!("  Written to '{}': 'finalize' it here.\n", out),
			false => format!(
				"  Written to '{}': give it to whoever pays, to 'finalize'.\n",
				out
			),
		};
		Ok(told)
	}

	fn finalize(&self, file: &str) -> Result<String, String> {
		slate_named(file)?;
		let wallet = self.wallet()?;
		let submit = self
			.submit
			.as_ref()
			.ok_or("the node takes no transactions")?;
		let slate = read(file)?;
		// (What it signs, it signs with the wallet let go of.)
		let transaction = crate::server::finish_slate(wallet, &slate, None).map_err(unable)?;
		let id = transaction.id();
		let (spends, makes) = (transaction.inputs.len(), transaction.outputs.len());
		if let Err(unwanted) = submit(transaction) {
			// It is the wallet's again, and the slate is to be
			// finished yet.
			let mut wallet = purse(wallet);
			wallet.release(&id);
			wallet.reopen(&slate);
			let _ = wallet.save();
			return Err(format!("the pool did not take it: {}", unwanted));
		}
		let to = slate.to.unwrap_or_default();
		let mut told = sent(slate.amount, slate.fee, &to, &id, (spends, makes));
		if spends > ALL_INPUTS {
			told += &many_inputs(spends);
		}
		Ok(told)
	}

	/// The nodes that the wallet is reached at, and whether each has
	/// what it last announced.
	/// Where the wallet is reached, for each that it is paid as: its
	/// address, and each name under a name that it holds. Of each node:
	/// the relay it is, by its id, in onion mode, and whether the way to
	/// it is open; and whether it has the wallet's announcement.
	fn relays(&self) -> Result<String, String> {
		self.wallet()?;
		let guard = chained(&self.chain);
		let online = guard.online.as_ref().ok_or("the node has no wallet")?;
		let mut told = String::new();
		for reached in reached(&guard, &self.peers, online) {
			told += &format!(
				"Paid as {}: reached at {} of {}\n",
				reached.said,
				reached.has(),
				reached.nodes.len()
			);
			if reached.nodes.is_empty() {
				told += "  none: no node that wallets are reached at is looked up yet\n";
			}
			for (at, relay, way, has) in &reached.nodes {
				let relay =
					relay.map_or_else(String::new, |id| format!("{}  ", address::short(&id)));
				let how = match way {
					Some(true) => "by a way, ",
					Some(false) => "by a way that is opening, ",
					None => "",
				};
				let state = match has {
					true => "has it",
					false => "is being told of it",
				};
				told += &format!("  {}{}  {}{}\n", relay, at, how, state);
			}
		}
		Ok(told)
	}

	fn pay(&self, sum: &str, to: &str, fee: Option<&str>, note: &str) -> Result<String, String> {
		let wallet = self.wallet()?;
		let payee = self.payee(to)?;
		if self.is_own(wallet, &payee) {
			return self.pay_own(wallet, sum, fee);
		}
		let (paid, fee, all) = self.paid_of(wallet, sum, fee)?;
		let left = Self::left_said(wallet, (paid, fee), all, "Pay again");
		// The name it is paid to, as it is written: for the receipt to
		// say, if the wallet that is paid says it is its own.
		let name = match (payee.label, payee.name) {
			(Some(label), Some(name)) => format!("{}@{}", label, name),
			(None, Some(name)) => format!("@{}", name),
			_ => String::new(),
		};
		// The wallet first, and then the chain: as wherever both are
		// taken.
		let slate = purse(wallet)
			.begin(paid, fee, note.as_bytes(), name.as_bytes())
			.map_err(unable)?;
		Ok(self.offer(slate, payee)? + &left)
	}

	/// The wallet's own address: its id online, which is of its seed
	/// (where it is not online yet, of the wallet itself).
	fn own_id(&self, wallet: &Purse) -> Digest {
		let online = chained(&self.chain)
			.online
			.as_ref()
			.map(|online| online.id());
		online.unwrap_or_else(|| {
			crate::sealed::id_of(crate::server::signing_key(wallet).public_key())
		})
	}

	/// Whether `payee` is this wallet itself: its address, a name that
	/// stands for it (whose payee is then that address), a name under a
	/// name whose certificate it holds, or the hash of a key of its own.
	fn is_own(&self, wallet: &Purse, payee: &Payee) -> bool {
		if payee.id == self.own_id(wallet) {
			return true;
		}
		let held = purse(wallet);
		held.held_names().contains_key(&payee.id)
			|| (payee.name.is_none() && held.key_of(&payee.id).is_some())
	}

	/// Pays `sum` (or all that can be spent) to the wallet itself, leaving
	/// `fee`, at once and with no slate ([`Wallet::pay_own`]): to a key of
	/// its own, which gathers what it spends into one output. The
	/// transaction is given to the node as any that it sends.
	fn pay_own(&self, wallet: &Purse, sum: &str, fee: Option<&str>) -> Result<String, String> {
		let submit = self.submit()?;
		let (paid, fee, all) = self.paid_of(wallet, sum, fee)?;
		let left = Self::left_said(
			wallet,
			(paid, fee),
			all,
			"Pay all to this wallet's address again",
		);
		let mut held = purse(wallet);
		let transaction = held.pay_own(paid, fee).map_err(unable)?;
		let (spends, left_fee) = (transaction.inputs.len(), transaction.fee());
		let line = given(submit, &mut held, transaction)?;
		let mut told = format!(
			"Paid {} to this wallet itself, leaving {}: {} gathered into one\n",
			coins(paid),
			coins(left_fee),
			counted(spends, "output", "outputs")
		);
		told += &line;
		told += &left;
		Ok(told)
	}

	/// What is asked about before it is done, if `command` with `args` is
	/// such a thing: paying an invoice (`pay tabi1…`, `pay <amount>
	/// tabi1…`, with a fee after it if one is said), whose amount is asked
	/// for where neither it nor the command says it; and giving up an
	/// invoice that a slate has answered, which may be paid yet. None for
	/// anything else, which is done as it is.
	fn asks_first(&self, command: &str, args: &[&str]) -> Option<Reply> {
		let refused = |why: String| Some(Reply::Said(format!("{}\n", why)));
		match command {
			"pay" => {
				let at = args
					.iter()
					.position(|arg| arg.to_ascii_lowercase().starts_with("tabi1"))?;
				let Some(invoice) = Invoice::decode(args[at]) else {
					return refused(format!(
						"'{}' is no invoice: it is not written as it was",
						args[at]
					));
				};
				if let Err(why) = self.wallet() {
					return refused(why);
				}
				let (sum, fee) = match (at, args) {
					(0, [_]) => (None, None),
					(1, [sum, _]) => (Some(*sum), None),
					(1, [sum, _, fee]) => (Some(*sum), Some(*fee)),
					_ => {
						return refused(String::from(
							"an invoice is paid as 'pay <invoice>', or 'pay <amount> <invoice> [fee]'",
						));
					}
				};
				let said = match sum.map(Self::amount_of).transpose() {
					Ok(said) => said,
					Err(why) => return refused(why),
				};
				let amount = match (invoice.amount, said) {
					(0, said) => said,
					(asked, None) => Some(asked),
					(asked, Some(said)) if said == asked => Some(said),
					(asked, Some(said)) => {
						return refused(format!(
							"the invoice asks for {}, not {}",
							coins(asked),
							coins(said)
						));
					}
				};
				let fee = match fee.map(fee_said).transpose() {
					Ok(fee) => fee,
					Err(why) => return refused(why),
				};
				Some(Reply::Ask(Asking::Pay(invoice, amount, fee)))
			}
			"cancel" => {
				let said = args.first()?;
				let wallet = self.wallet().ok()?;
				let row = Self::row_of(&purse(wallet), said).ok()?;
				let answered =
					row.kind == Kind::Invoice && row.stage == Stage::Begun && row.key.is_some();
				answered.then_some(Reply::Ask(Asking::Cancel(row.number)))
			}
			_ => None,
		}
	}

	/// Makes an invoice, for `sum` (or for what the one who pays says) and
	/// for `note`: what is to be handed to whoever is to pay, and its row.
	fn invoice(&self, sum: Option<&str>, note: &str) -> Result<String, String> {
		let wallet = self.wallet()?;
		let amount = sum.map(Self::amount_of).transpose()?.unwrap_or(0);
		let (id, lasts) = {
			let guard = chained(&self.chain);
			(
				guard.online.as_ref().map(|online| online.id()),
				guard.invoice_for,
			)
		};
		let own = || crate::sealed::id_of(crate::server::signing_key(wallet).public_key());
		let id = id.unwrap_or_else(own);
		let until = (self.now)() / 1000 + lasts;
		let (number, row) = purse(wallet)
			.invoice(amount, note.as_bytes(), until)
			.map_err(unable)?;
		let invoice = Invoice { id, amount, number };
		let asked = match amount {
			0 => String::from("what the one who pays says"),
			amount => coins(amount),
		};
		let noted = match note.is_empty() {
			true => String::new(),
			false => format!(", for \"{}\"", display::plain(note.as_bytes())),
		};
		Ok(format!(
			"Invoice {} made, row {}: {}{}, open for {}\n{}\n",
			display::hex(&number),
			row,
			asked,
			noted,
			lasting(lasts),
			invoice.encode()
		))
	}

	/// Pays `amount` for the invoice `invoice`, leaving `fee`: as any
	/// payment to its address, by a slate of the invoice's number.
	fn pay_invoice(
		&self,
		invoice: &Invoice,
		amount: u64,
		fee: Option<Fee>,
	) -> Result<String, String> {
		let wallet = self.wallet()?;
		let fee = match fee {
			Some(fee) => fee,
			None => self.fee(None)?,
		};
		let slate = purse(wallet)
			.pay_invoice(invoice.number, amount, fee)
			.map_err(unable)?;
		let payee = Payee {
			id: invoice.id,
			name: None,
			label: None,
		};
		self.offer(slate, payee)
	}

	/// Sends `slate`, which the wallet began, to the wallet of `payee`,
	/// where it is reached: and what is to be said of it.
	fn offer(&self, slate: Slate, payee: Payee) -> Result<String, String> {
		let wallet = self.wallet()?;
		let (to, paid) = (payee.id, slate.amount);
		// Of the nodes it is reached at, those that are peers: which are
		// all that can be asked, but by ways, through relays.
		let reachable = self.peers.reachable();
		let peer = |node: &SocketAddr| reachable.iter().any(|(at, _)| at == node);
		let begun = {
			let mut guard = chained(&self.chain);
			let mut nodes = guard.reached_at(&to);
			match guard.by_ways() {
				true => guard.routed.prefer(&mut nodes),
				false => nodes.retain(peer),
			}
			let now = (self.now)();
			match guard.online.as_mut() {
				Some(online) => online.pay((to, payee.label.is_some()), slate.clone(), nodes, now),
				None => Err(String::from("the node has no wallet online")),
			}
		};
		if let Err(why) = begun {
			purse(wallet).abandon(&slate.id);
			return Err(why);
		}
		purse(wallet).paying(&slate.id, payee);
		// (Its way is gone on with now, and the wallet it pays asked after.)
		self.timer.hurry();
		Ok(format!(
			"Payment {} begun: {} to {}, leaving {}. It goes to that wallet through the nodes it \
			 is reached at, and what comes of it is told here\n",
			display::hex(&slate.id[..4]),
			coins(paid),
			payee_said(&payee),
			coins(slate.fee)
		))
	}

	/// Whom `to` says to pay: an address (`tab1…`), a name registered on
	/// the chain (`@name`), whose record says the address, or a name under
	/// a name (`label@name`), whose holder is found where it is reached
	/// ([`crate::subname`]).
	fn payee(&self, to: &str) -> Result<Payee, String> {
		if !to.starts_with('@') && to.contains('@') {
			let none = || format!("'{}' is no name under a name: label@name", to);
			let (label, name) = subname::split(to).ok_or_else(none)?;
			let record = self.record(&name);
			let record = record.ok_or_else(|| format!("'@{}' is not registered", name))?;
			if record.value == [0; 32] {
				return Err(format!("'@{}' says no address", name));
			}
			return Ok(Payee {
				id: subname::point(&label, &name),
				name: Some(name),
				label: Some(label),
			});
		}
		if let Some(name) = to.strip_prefix('@') {
			let name = name_of(name)?;
			let record = self.record(&name);
			let record = record.ok_or_else(|| format!("'@{}' is not registered", name))?;
			if record.value == [0; 32] {
				return Err(format!("'@{}' says no address", name));
			}
			return Ok(Payee {
				id: record.value,
				name: Some(name),
				label: None,
			});
		}
		let none = || format!("'{}' is no address (tab1…) and no @name", to);
		let id = address::decode(to).ok_or_else(none)?;
		Ok(Payee {
			id,
			name: None,
			label: None,
		})
	}

	/// The row of the wallet's list that `said` is.
	fn row_of(wallet: &Wallet, said: &str) -> Result<Row, String> {
		wallet
			.row_said(said)
			.ok_or_else(|| format!("'{}' is no row of 'txs'", said))
	}

	fn txs(&self, which: Option<&str>) -> Result<String, String> {
		// The wallet first, and then the chain: as wherever both are
		// taken.
		let wallet = purse(self.wallet()?);
		let guard = chained(&self.chain);
		let pooled = |row: &Row| {
			row.transaction
				.is_some_and(|id| guard.pool.get(&id).is_some())
		};
		let rows = wallet.rows();
		let shown: Vec<&Row> = match which {
			None => rows.iter().skip(rows.len().saturating_sub(TXS)).collect(),
			Some("all") => rows.iter().collect(),
			Some("pending") => {
				let pending = |row: &&Row| matches!(row.stage, Stage::Begun | Stage::Sent);
				rows.iter().filter(pending).collect()
			}
			Some(said) => {
				let row = Self::row_of(&wallet, said)?;
				return Ok(row_line(&row, wallet.note(row.number), pooled(&row), true));
			}
		};
		if shown.is_empty() {
			return Ok(String::from("No rows.\n"));
		}
		let mut told = String::new();
		if which.is_none() && rows.len() > TXS {
			told += &format!(
				"(The last {} of {}: 'txs all' for every one.)\n",
				TXS,
				rows.len()
			);
		}
		for row in shown {
			told += &row_line(row, wallet.note(row.number), pooled(row), false);
		}
		Ok(told)
	}

	fn fees(&self) -> String {
		let now = (self.now)() / 1000;
		let guard = chained(&self.chain);
		let pool = &guard.pool;
		let per = |rate: u64| format!("{} a unit", display::commas(rate));
		let soon = pool.suggest(pool::TARGET_BLOCK, now);
		let weights = pool::Weights::DEFAULT;
		let mut told = format!(
			"Fees, in base units a unit of weight (an input weighs {}, an output {}):\n",
			weights.input, weights.output
		);
		told += &format!(
			"  the least the pool takes  {}\n",
			per(pool.admission_fee(now))
		);
		told += &format!("  soon, in a block or so    {}\n", per(soon));
		told += &format!(
			"  within the hour           {}\n",
			per(pool.suggest(pool::TARGET_HOUR, now))
		);
		told += &format!(
			"  within the day            {}\n",
			per(pool.suggest(pool::TARGET_DAY, now))
		);
		let weight = weights.of(1, 2);
		told += &format!(
			"A payment of one input, and an output paid and one of change, weighs {}: {} soon.\n",
			weight,
			coins(soon.saturating_mul(weight))
		);
		if let Some(blocks) = pool.reserve_wait() {
			told += &format!(
				"What has waited longest has a tenth of each block, whatever it pays: one sent now waits \
				 {} for that at the most.\n",
				counted(blocks as usize, "block", "blocks")
			);
		}
		told
	}

	fn cancel(&self, said: &str, fee: Option<&str>) -> Result<String, String> {
		let wallet = self.wallet()?;
		let fee = fee.map(fee_said).transpose()?;
		let number = Self::row_of(&purse(wallet), said)?.number;
		self.cancel_row(number, fee)
	}

	/// Gives up the row `number`, or takes it back with `fee` left, if it
	/// was sent.
	fn cancel_row(&self, number: u32, fee: Option<Fee>) -> Result<String, String> {
		let wallet = self.wallet()?;
		let mut wallet = purse(wallet);
		let row = wallet
			.row_of(number)
			.ok_or_else(|| format!("no row {}", number))?;
		let made = wallet.cancel(row.number, fee).map_err(unable)?;
		let Some(transaction) = made else {
			let answered = row.key.is_some();
			return Ok(match row.kind {
				Kind::Received => format!("Row {} is waited for no longer\n", row.number),
				Kind::Invoice if answered => {
					format!("Row {} is waited for no longer\n", row.number)
				}
				_ => format!("Row {} given up\n", row.number),
			});
		};
		let (back, left) = (transaction.outputs[0].amount, transaction.fee());
		let line = self.replaced(&mut wallet, transaction)?;
		let number = wallet.rows().last().map_or(0, |row| row.number);
		Ok(format!(
			"Row {} taken back, by row {}: {} back to this wallet, leaving {}\n{}",
			row.number,
			number,
			coins(back),
			coins(left),
			line
		))
	}

	fn bump(&self, said: &str, fee: Option<&str>) -> Result<String, String> {
		let wallet = self.wallet()?;
		let fee = fee.map(fee_said).transpose()?;
		let mut wallet = purse(wallet);
		let row = Self::row_of(&wallet, said)?;
		let transaction = wallet.bump(row.number, fee).map_err(unable)?;
		let left = transaction.fee();
		let line = self.replaced(&mut wallet, transaction)?;
		let number = wallet.rows().last().map_or(0, |row| row.number);
		Ok(format!(
			"Row {} sped up, by row {}: leaving {}, where it left {}\n{}",
			row.number,
			number,
			coins(left),
			coins(row.fee),
			line
		))
	}

	/// Gives `transaction`, which `wallet` signed to take another's
	/// place, to the node: what is said of it, a line. If the node does
	/// not take it, the other is as it was, and why is given.
	fn replaced(&self, wallet: &mut Wallet, transaction: Transaction) -> Result<String, String> {
		let submit = self.submit()?;
		let id = transaction.id();
		let mut line = format!("  transaction {}\n", transaction_line(&transaction));
		// What it spends can be signed for no more: it is the last that
		// takes the place of what was sent.
		if wallet.last_signed(&transaction) {
			line += "  the last that can take its place: what it spends is signed for no more\n";
		}
		if let Err(unwanted) = submit(transaction) {
			wallet.unreplace(&id);
			return Err(format!("the pool did not take it: {}", unwanted));
		}
		Ok(line)
	}

	fn resend(&self, said: &str) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let wallet = purse(wallet);
		let row = Self::row_of(&wallet, said)?;
		let transaction = wallet.resend(row.number).map_err(unable)?;
		let line = format!("  transaction {}\n", transaction_line(&transaction));
		submit(transaction)
			.map_err(|unwanted| format!("the pool did not take it: {}", unwanted))?;
		Ok(format!(
			"Row {} given to the pool again\n{}",
			row.number, line
		))
	}

	/// What gives a transaction to the node: or why nothing does.
	fn submit(&self) -> Result<&Submit, String> {
		let none = "the node takes no transactions";
		self.submit.as_ref().ok_or_else(|| String::from(none))
	}

	/// The record that the chain has for `name`, if it is registered.
	fn record(&self, name: &Name) -> Option<Record> {
		chained(&self.chain).chain.names().record(name)
	}

	fn subnames(&self) -> Result<String, String> {
		let wallet = purse(self.wallet()?);
		let now = (self.now)() / 1000;
		let days = |expires: u64| expires.saturating_sub(now).div_ceil(86_400);
		let mut told = String::new();
		for given in wallet.given_names().values() {
			let state = match given.given {
				true => "given",
				false => "not passed on yet",
			};
			told += &format!(
				"{}@{}: given to {}, {}: holds {} more days\n",
				given.label,
				given.name,
				address::short(&given.holder),
				state,
				days(given.expires)
			);
		}
		for held in wallet.held_names().values() {
			let Some(cert) = subname::read(&held.cert, now) else {
				continue;
			};
			told += &format!(
				"{}@{}: this wallet's, given by {}: holds {} more days\n",
				cert.label,
				cert.name,
				address::short(&cert.by),
				days(held.expires)
			);
		}
		if told.is_empty() {
			told = String::from("The wallet has given no names under names, and holds none.\n");
		}
		Ok(told)
	}

	fn subname_set(&self, full: &str, to: &str) -> Result<String, String> {
		let none = || format!("'{}' is no name under a name: label@name", full);
		let (label, name) = subname::split(full).ok_or_else(none)?;
		let none = || format!("'{}' is no address (tab1…)", to);
		let holder = address::decode(to).ok_or_else(none)?;
		// (The wallet and the chain are taken one after the other, and
		// never both; and the certificate is signed with neither.)
		let wallet = self.wallet()?;
		let (own, value) = {
			let guard = chained(&self.chain);
			let own = guard.online.as_ref().map(|online| online.id());
			let value = guard.chain.names().record(&name).map(|record| record.value);
			(own.ok_or("the node has no wallet online")?, value)
		};
		if value != Some(own) {
			return Err(format!(
				"'@{}' does not stand for this wallet's address: it gives no names under it",
				name
			));
		}
		let now = (self.now)();
		let seconds = now / 1000;
		let point = subname::point(&label, &name);
		let seq = (purse(wallet).given_names().get(&point))
			.map_or(0, |given| given.seq + 1)
			.max(seconds);
		let expires = seconds + subname::HOLDS;
		let identity = crate::server::signing_key(wallet);
		let cert = subname::certify(&identity, (&label, &name), &holder, (seq, expires));
		let given = Given {
			label,
			name,
			holder,
			seq,
			expires,
			given: false,
		};
		purse(wallet).give_name(point, given).map_err(unable)?;
		chained(&self.chain).naming.insert(point, now);
		let reachable = self.peers.reachable();
		let given = (point, given);
		let not_now = crate::server::give_cert(wallet, &self.chain, &reachable, given, cert, now);
		let sent = match (holder == own, not_now) {
			(true, _) => String::from("this wallet is reached by it"),
			(false, None) => {
				String::from("it is sent to that wallet, and what comes of it is told")
			}
			(false, Some(why)) => why,
		};
		Ok(format!(
			"Name {}@{} given to {}: the certificate holds a week, and is signed again each day: {}\n",
			label,
			name,
			address::short(&holder),
			sent
		))
	}

	fn subname_drop(&self, full: &str) -> Result<String, String> {
		let none = || format!("'{}' is no name under a name: label@name", full);
		let (label, name) = subname::split(full).ok_or_else(none)?;
		let point = subname::point(&label, &name);
		let mut wallet = purse(self.wallet()?);
		let mut told = String::new();
		if let Some(given) = wallet.stop_giving(&point) {
			told += &format!(
				"{}@{} is signed again no more: what was given holds as long as it does, a week at the most\n",
				given.label, given.name
			);
		}
		if wallet.let_go_name(&point) {
			let mut guard = chained(&self.chain);
			if let Some(online) = guard.online.as_mut() {
				online.let_go(&point);
			}
			told += &format!("{}@{}: this wallet is reached by it no more\n", label, name);
		}
		match told.is_empty() {
			true => Err(format!(
				"'{}@{}' is no name that this wallet gave, or holds",
				label, name
			)),
			false => Ok(told),
		}
	}

	fn names(&self) -> Result<String, String> {
		// The wallet first, and then the chain: as wherever both
		// are taken.
		let wallet = purse(self.wallet()?);
		let guard = chained(&self.chain);
		let next = guard.chain.height().saturating_add(1);
		let mut told = String::new();
		for named in wallet.names() {
			let record = guard.chain.names().record(&named.name);
			let state = match (record, named.committed.zip(named.until())) {
				// Whose a name is, is the chain's to say.
				(Some(record), _) => match wallet.key_of(&record.owner) {
					Some(key) => {
						let paid = match wallet.key_of(&record.value) {
							_ if record.value == wallet.online_id() => {
								String::from(", this wallet's address")
							}
							Some(key) => format!(", this wallet's key {}", key),
							None => String::new(),
						};
						format!(
							"this wallet's, under its key {}: stands for {}{}",
							key,
							address::short(&record.value),
							paid
						)
					}
					None => format!("another's: its owner is {}", short(&record.owner)),
				},
				(None, Some(((position, made), until))) if next <= until => format!(
					"committed to in block {}, at position {}: 'name-reveal {}' until block {}",
					display::commas(u64::from(made)),
					display::commas(position),
					named.name,
					display::commas(u64::from(until))
				),
				(None, Some(((_, made), _))) => format!(
					"committed to in block {}, too long ago: 'name-commit {}' again",
					display::commas(u64::from(made)),
					named.name
				),
				(None, None) => String::from("committed to, in no block yet"),
			};
			told += &format!("{}: {}\n", named.name, state);
		}
		match told.is_empty() {
			true => Ok(String::from("The wallet has no names.\n")),
			false => Ok(told),
		}
	}

	fn name_commit(
		&self,
		name: &str,
		value: Option<&str>,
		fee: Option<&str>,
	) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let (name, value, fee) = (name_of(name)?, value_of(value)?, self.fee(fee)?);
		let mut wallet = purse(wallet);
		if self.record(&name).is_some() {
			return Err(format!("the name '{}' is registered already", name));
		}
		let transaction = wallet.commit(name, value, fee).map_err(unable)?;
		let line = match given(submit, &mut wallet, transaction) {
			Ok(line) => line,
			Err(why) => {
				wallet.forget(&name);
				let _ = wallet.save();
				return Err(why);
			}
		};
		let key = wallet.names().find(|named| named.name == name);
		let key = key.map_or(0, |named| named.key);
		let mut told = format!(
			"Committed to the name '{}': to be owned by this wallet's key {}\n{}",
			name, key, line
		);
		told += &format!(
			"  When a block has it, 'name-reveal {}': from {} blocks after that one, and within {} of it.\n",
			name, REVEAL_FROM, REVEAL_UNTIL
		);
		Ok(told)
	}

	fn name_reveal(
		&self,
		name: &str,
		value: Option<&str>,
		fee: Option<&str>,
	) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let (name, value, fee) = (name_of(name)?, value_of(value)?, self.fee(fee)?);
		let mut wallet = purse(wallet);
		if let Some(record) = self.record(&name) {
			return Err(match wallet.key_of(&record.owner) {
				Some(_) => format!("the name '{}' is this wallet's already", name),
				None => format!(
					"the name '{}' is another's: its owner is {}",
					name,
					short(&record.owner)
				),
			});
		}
		let transaction = wallet.reveal_as(&name, value, fee).map_err(unable)?;
		let position = transaction.operations.iter().find_map(Op::takes);
		let line = given(submit, &mut wallet, transaction)?;
		Ok(format!(
			"Revealed the name '{}', committed to at position {}\n{}",
			name,
			display::commas(position.unwrap_or_default()),
			line
		))
	}

	/// Puts a name of the wallet's under another key: one of its
	/// own, or `owner`.
	fn name_put(
		&self,
		name: &str,
		owner: Option<(Digest, [u8; MEMO])>,
		value: Option<Digest>,
		fee: Option<&str>,
	) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let (name, fee) = (name_of(name)?, self.fee(fee)?);
		let mut wallet = purse(wallet);
		let now = self.record(&name);
		let now = now.ok_or_else(|| format!("the name '{}' is not registered", name))?;
		let made = wallet.update(&now, owner, value, fee);
		let transaction = made.map_err(|why| match why {
			Unable::Unowned => format!(
				"the name '{}' is not this wallet's: its owner is {}",
				name,
				short(&now.owner)
			),
			why => unable(why),
		})?;
		let becomes = transaction
			.operations
			.iter()
			.find_map(|operation| match operation {
				Op::Update { record, .. } => Some(*record),
				_ => None,
			});
		let becomes = becomes.unwrap_or(now);
		let line = given(submit, &mut wallet, transaction)?;
		let first = match (owner, wallet.key_of(&becomes.owner)) {
			(None, Some(key)) => format!(
				"The name '{}' is to stand for {}, under this wallet's key {}\n",
				name,
				address::short(&becomes.value),
				key
			),
			_ => format!(
				"The name '{}' is given to the key {}, and is to stand for {}\n",
				name,
				short(&becomes.owner),
				address::short(&becomes.value)
			),
		};
		Ok(first + &line)
	}

	fn name_update(
		&self,
		name: &str,
		value: Option<&str>,
		fee: Option<&str>,
	) -> Result<String, String> {
		self.name_put(name, None, value_of(value)?, fee)
	}

	fn name_give(&self, name: &str, to: &str, fee: Option<&str>) -> Result<String, String> {
		let none = format!("'{}' is no key: 104 digits, as 'key' gives them", to);
		let to = key_given(to).ok_or(none)?;
		self.name_put(name, Some(to), None, fee)
	}

	fn sweep(&self, position: &str, fee: Option<&str>) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let number = position.replace(',', "").parse::<u64>();
		let position = number.map_err(|_| format!("'{}' is no position", position))?;
		let fee = self.fee(fee)?;
		let mut wallet = purse(wallet);
		// An output of the wallet's own: paid back to it, under its
		// memo.
		if wallet.owns(position) && !wallet.is_recoverable(position) {
			let transaction = wallet.sweep_output(position, fee).map_err(unable)?;
			let line = given(submit, &mut wallet, transaction)?;
			return Ok(format!(
				"Swept the output at position {} back to this wallet, under its own memo\n{}",
				display::commas(position),
				line
			));
		}
		{
			let guard = chained(&self.chain);
			let record = guard.chain.outputs().record(position);
			let record = record.filter(|record| record.amount == 0);
			let record = record.ok_or("no commitment to a name is at that position")?;
			let until = record.made.saturating_add(REVEAL_UNTIL);
			if guard.chain.height() < until {
				return Err(format!(
					"that commitment may be revealed until block {}: it is swept after",
					display::commas(u64::from(until))
				));
			}
		}
		let transaction = wallet.sweep(position, fee).map_err(unable)?;
		let line = given(submit, &mut wallet, transaction)?;
		Ok(format!(
			"Swept the commitment at position {}\n{}",
			display::commas(position),
			line
		))
	}

	/// The payments that the wallet made by slate, and the coins that it
	/// burned: a line each, with the block that has it and whether its
	/// proof is ready.
	fn payments(&self) -> Result<String, String> {
		// The wallet first, and then the chain: as wherever both are
		// taken.
		let wallet = purse(self.wallet()?);
		let height = chained(&self.chain).chain.height();
		if wallet.payments().is_empty() {
			return Ok(String::from(
				"No payments made by slate, and no coins burned.\n",
			));
		}
		let mut told = String::new();
		for (number, payment) in wallet.payments() {
			let Some(row) = wallet.row_of(*number) else {
				continue;
			};
			let proof = &payment.proof;
			let (kind, whom) = match &proof.claim {
				Claim::Payment { receipt, name, .. } => {
					let at = address::short(&receipt.signer());
					let whom = match name.is_empty() {
						true => at,
						false => format!("{} ({})", display::plain(name), at),
					};
					("paid", format!("to {}", whom))
				}
				Claim::Burn(burn) => ("burned", format!("for {}", burn.beneficiary.said())),
			};
			// Of one in no block: whether it was taken back.
			let taken_back = match row.stage {
				Stage::Cancelled => true,
				Stage::Replaced(by) => wallet.row_of(by).is_some_and(|by| by.kind == Kind::Cancel),
				_ => false,
			};
			let state = match (payment.landed, payment.proven) {
				(Some((made, _)), true) => format!(
					"in block {} ({}): proof ready",
					display::commas(u64::from(made)),
					confirmations(height, made)
				),
				(Some((made, _)), false) => format!(
					"in block {}: its proof is not made yet",
					display::commas(u64::from(made))
				),
				(None, _) if taken_back => String::from("taken back"),
				(None, _) => String::from("in no block yet"),
			};
			told += &format!(
				"{:>4}  {:<6} {:>16}  {}, {}\n",
				number,
				kind,
				coins(proof.output.amount),
				whom,
				state
			);
		}
		Ok(told)
	}

	/// The proof of the payment, or the burn, of the row `said`: as text,
	/// or written to `file`.
	fn proof(&self, command: &str, said: &str, file: Option<&str>) -> Result<String, String> {
		let wallet = purse(self.wallet()?);
		let number = Self::row_of(&wallet, said)?.number;
		let (_, payment) = wallet
			.payment_of(number)
			.ok_or("that row is no payment by slate, and no burn")?;
		let burn = matches!(payment.proof.claim, Claim::Burn(_));
		match (burn, command) {
			(true, "payment-proof") => {
				return Err(String::from("that row is a burn: 'burn-proof' it"));
			}
			(false, "burn-proof") => {
				return Err(String::from("that row is a payment: 'payment-proof' it"));
			}
			_ => {}
		}
		if !payment.proven {
			return Err(String::from(match payment.landed {
				None => "no block has it yet: its proof is made when one has",
				Some(_) => "its proof is not made yet: the state of its block is being looked for",
			}));
		}
		let text = payment.proof.to_text();
		let Some(file) = file else {
			return Ok(text);
		};
		let mut opened = std::fs::OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(file)
			.map_err(|err| format!("cannot write '{}': {}", file, err))?;
		opened
			.write_all(text.as_bytes())
			.map_err(|err| format!("cannot write '{}': {}", file, err))?;
		Ok(format!("Proof written to '{}'\n", file))
	}

	/// Burns `sum`, for `purpose`, to the credit of `to` (the wallet's own
	/// address, if nothing is said).
	fn burn(
		&self,
		sum: &str,
		purpose: &str,
		to: Option<&str>,
		fee: Option<&str>,
	) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let amount = Self::amount_of(sum)?;
		let beneficiary = match to {
			Some(to) => Beneficiary::read(to).ok_or_else(|| {
				format!(
					"'{}' is no one to burn to the credit of: an address (tab1…), @NAME or LABEL@NAME",
					to
				)
			})?,
			None => {
				let key = crate::server::signing_key(wallet);
				Beneficiary::Address(crate::sealed::id_of(key.public_key()))
			}
		};
		let fee = self.fee(fee)?;
		let mut wallet = purse(wallet);
		let transaction = wallet
			.burn(amount, purpose, beneficiary.clone(), fee)
			.map_err(unable)?;
		let line = given(submit, &mut wallet, transaction)?;
		Ok(format!(
			"Burned {} for \"{}\", to the credit of {}\n{}",
			coins(amount),
			purpose,
			beneficiary.said(),
			line
		))
	}

	/// Checks the proof in `file` against the chain, and says what it
	/// shows: a payment, from whom to whom, of how much, for what, in
	/// which block; or a burn.
	fn verify_proof(&self, file: &str) -> Result<String, String> {
		let text = std::fs::read_to_string(file);
		let text = text.map_err(|err| format!("cannot read '{}': {}", file, err))?;
		let proof = Proof::from_text(&text)
			.ok_or_else(|| format!("'{}' has no proof in it, whole", file))?;
		let now = (self.now)() / 1000;
		let guard = chained(&self.chain);
		let chain = &guard.chain;
		let header = chain.header_at(proof.at);
		let header = header.ok_or_else(|| {
			format!(
				"this node's chain has no block {} yet",
				display::commas(u64::from(proof.at))
			)
		})?;
		proof
			.check(&header.before, &header.statement)
			.map_err(|why| format!("the proof does not hold: {}", why))?;
		let made = chain.at(proof.made).unwrap_or_default();
		let block = format!(
			"{} ({}) ({})",
			display::commas(u64::from(proof.made)),
			display::hex(&made[..4]),
			confirmations(chain.height(), proof.made)
		);
		let value = |name: &Name| chain.names().record(name).map(|record| record.value);
		let mut told = String::from("The proof holds:\n");
		match &proof.claim {
			Claim::Payment {
				note, name, bundle, ..
			} => {
				let (from, to) = proof.parties().expect("a payment's");
				told += &format!("From: {}\n", address::encode(&from));
				let said = String::from_utf8_lossy(name);
				let named = match name.is_empty() {
					true => String::new(),
					false if holds_name(&said, bundle, &to, &value, now) => {
						format!(" ({})", display::plain(name))
					}
					false => format!(
						" (paid as {}, which no longer says so)",
						display::plain(name)
					),
				};
				told += &format!("To: {}{}\n", address::encode(&to), named);
				told += &format!("Amount: {}\n", coins(proof.output.amount));
				if !note.is_empty() {
					told += &format!("Note: {}\n", display::plain(note));
				}
			}
			Claim::Burn(burn) => {
				told += &format!("Burned: {}\n", coins(proof.output.amount));
				let whom = burn.beneficiary.said();
				told += &format!("For: {}\n", display::plain(whom.as_bytes()));
				told += &format!("Purpose: {}\n", display::plain(burn.purpose.as_bytes()));
			}
		}
		told += &format!("Block: {}\n", block);
		Ok(told)
	}

	/// What the blocks were given and what is unspent, which are to be
	/// the same ([`crate::chain::issued`]): read of the outputs copied out
	/// of the chain, with it let go.
	fn supply(&self) -> Result<String, String> {
		const AT_ONCE: u64 = 1 << 12;
		// (As of the last block alone: the blocks before it are not
		// gone through, and those far down a long chain are not in mind.)
		let seen = {
			let guard = chained(&self.chain);
			guard.chain.seen(guard.chain.height(), &[])
		};
		let (outputs, height) = (seen.outputs(), seen.height());
		let expected = crate::chain::issued(height);
		let (mut unspent, mut burned, mut count) = (0u128, 0u128, 0u64);
		let mut from = 0;
		while from < outputs.next() {
			for (_, record) in outputs.range(from, from + AT_ONCE) {
				if record.amount == 0 {
					continue;
				}
				count += 1;
				unspent += u128::from(record.amount);
				let nobodys = crate::payment::commitment(&crate::proofs::BURN_KEY, record.amount);
				if record.commitment == nobodys {
					burned += u128::from(record.amount);
				}
			}
			from += AT_ONCE;
		}
		let big = |amount: u128| coins(u64::try_from(amount).unwrap_or(u64::MAX));
		let mut told = format!(
			"Block:        {}\nExpected:     {}  (what the blocks so far were given)\n",
			display::commas(u64::from(height)),
			big(expected)
		);
		told += &format!(
			"Unspent:      {}  (in {})\n",
			big(unspent),
			counted(count as usize, "output", "outputs")
		);
		told += &format!(
			"Burned:       {}  (of them, which nobody can spend)\nCirculating:  {}\n",
			big(burned),
			big(unspent - burned)
		);
		match unspent.cmp(&expected) {
			std::cmp::Ordering::Equal => told += "The supply is as expected\n",
			order => {
				let which = match order {
					std::cmp::Ordering::Greater => "more",
					_ => "less",
				};
				told += &format!(
					"THE SUPPLY IS WRONG: the unspent outputs come to {} {} than was given\n",
					big(unspent.abs_diff(expected)),
					which
				);
			}
		}
		Ok(told)
	}

	fn scan(&self) -> Result<String, String> {
		let mut wallet = purse(self.wallet()?);
		// All that the chain has is read with the chain let go: by
		// what was copied out of it.
		// (As of the last block alone: the blocks before it are not
		// gone through, and those far down a long chain are not in mind.)
		let seen = {
			let guard = chained(&self.chain);
			guard.chain.seen(guard.chain.height(), &[])
		};
		let found = wallet.scan(&seen);
		wallet
			.save()
			.map_err(|err| format!("the wallet's file could not be written: {}", err))?;
		let balance = wallet.balance();
		Ok(format!(
			"Found {}: {} to spend\n",
			counted(found, "output", "outputs"),
			coins(balance.spendable)
		))
	}

	fn peers(&self) -> String {
		// Those that the node hears from: and how many more it knows
		// of, that do not answer.
		let mut peers = self.peers.peers();
		let silent = self.peers.known_len().saturating_sub(peers.len());
		let more = match silent {
			0 => String::new(),
			silent => format!(
				"{} more known of, that {} not answer.\n",
				display::commas(silent as u64),
				if silent == 1 { "does" } else { "do" }
			),
		};
		if peers.is_empty() {
			return format!("No peers are heard from.\n{}", more);
		}
		peers.sort_by_key(|(addr, _)| *addr);
		let now = (self.now)();
		let mut told = String::new();
		for (addr, peer) in &peers {
			told += &format!(
				"{}  node {}  last heard {} ago\n",
				addr,
				display::hex(&peer.id[..8]),
				display::age(now.saturating_sub(peer.last_seen))
			);
		}
		told + &more
	}

	fn pool(&self) -> String {
		let guard = chained(&self.chain);
		let ids = guard.pool.ids(usize::MAX);
		if ids.is_empty() {
			return String::from("The pool is empty.\n");
		}
		let lines = ids.iter().filter_map(|id| guard.pool.get(id));
		lines
			.map(|transaction| transaction_line(transaction) + "\n")
			.collect()
	}

	fn block(&self, height: Option<&str>) -> Result<String, String> {
		let guard = chained(&self.chain);
		let chain = &guard.chain;
		let height = match height {
			Some(text) => {
				let number = text.replace(',', "").parse::<u32>();
				number.map_err(|_| format!("'{}' is no height", text))?
			}
			None => chain.height(),
		};
		let Some(id) = chain.at(height) else {
			let last = display::commas(u64::from(chain.height()));
			return Err(format!("no block at that height: the last is {}", last));
		};
		let header = chain
			.header(&id)
			.ok_or("that block's header is not known")?;
		let mut told = format!(
			"Block {}: {}\n",
			display::commas(u64::from(height)),
			display::hex(&id)
		);
		if height > 0 {
			told += &format!("  made {}\n", self.ago(header.time));
			told += &format!("  after {}\n", short(&header.before));
		}
		// The first block is of nothing: it is where the chain begins.
		let body = match height {
			0 => None,
			_ => chain.body(&id),
		};
		match body {
			Some(body) => {
				// What it spent and made, and the names that it put:
				// its transactions are not in it, as its proof stands
				// for them.
				let proof = chain.proof(&id).map_or(0, |proof| proof.len());
				let commits = body.made.iter().filter(|made| made.amount == 0).count();
				told += &format!(
					"  spends {}, makes {}",
					counted(body.spent.len(), "output", "outputs"),
					counted(body.made.len() - commits, "output", "outputs")
				);
				if commits > 0 {
					told += &format!(
						", {}",
						counted(commits, "commitment to a name", "commitments to names")
					);
				}
				if !body.named.is_empty() {
					told += &format!(", puts {}", counted(body.named.len(), "name", "names"));
				}
				told += &match proof {
					0 => String::from(", no proof\n"),
					bytes => format!(", a proof of {}\n", display::size(bytes as u64)),
				};
				for (_, record) in &body.named {
					told += &format!("  name '{}': owner {}\n", record.name, short(&record.owner));
				}
			}
			None if height == 0 => told += "  the first block: it has nothing in it\n",
			None => told += "  it is not kept here\n",
		}
		Ok(told)
	}

	fn output(&self, position: &str) -> Result<String, String> {
		let number = position.replace(',', "").parse::<u64>();
		let position = number.map_err(|_| format!("'{}' is no position", position))?;
		let guard = chained(&self.chain);
		let outputs = guard.chain.outputs();
		let Some(record) = outputs.record(position) else {
			let why = match position < outputs.next() {
				true => "it is spent",
				false => "none has been made there yet",
			};
			return Err(format!("no output at that position: {}", why));
		};
		let mut told = format!("Output at position {}:\n", display::commas(position));
		told += &match record.amount {
			0 => String::from("  a commitment to a name, of no amount\n"),
			amount => format!("  amount {}\n", coins(amount)),
		};
		told += &format!(
			"  made in block {}\n",
			display::commas(u64::from(record.made))
		);
		told += &format!("  commitment {}\n", display::hex(&record.commitment));
		if record.memo.iter().any(|byte| *byte != 0) {
			told += &format!("  bytes {}\n", display::hex(&record.memo));
		}
		Ok(told)
	}

	fn name(&self, name: &str) -> Result<String, String> {
		let name = name_of(name)?;
		let guard = chained(&self.chain);
		let Some(record) = guard.chain.names().record(&name) else {
			return Err(format!("the name '{}' is not registered", name));
		};
		let mut told = format!("Name '{}':\n", name);
		told += &format!("  owner {}\n", display::hex(&record.owner));
		told += &format!("  value {}\n", address::encode(&record.value));
		if record.memo.iter().any(|byte| *byte != 0) {
			told += &format!("  bytes {}\n", display::hex(&record.memo));
		}
		Ok(told)
	}

	fn mine(&self, to_be: Option<bool>) -> String {
		let mut guard = chained(&self.chain);
		if let Some(to_be) = to_be {
			guard.mining = to_be;
		}
		match guard.mining {
			true => String::from("The node mines.\n"),
			false => String::from("The node does not mine.\n"),
		}
	}

	fn leaves(&self) -> String {
		let own = *chained(&self.chain).aux.own();
		match own == auxiliary::NONE {
			true => String::from(
				"The node's blocks are made with no leaves: their miner's bytes are zero.\n",
			),
			false => {
				let root = short(&auxiliary::root(&own));
				let told = format!(
					"The node's blocks are made with these leaves, the root {}:\n",
					root
				);
				told + &leaves_lines(&own)
			}
		}
	}

	fn leaves_of(&self, height: &str) -> Result<String, String> {
		let guard = chained(&self.chain);
		let chain = &guard.chain;
		let number = height.replace(',', "").parse::<u32>();
		let number = number.map_err(|_| format!("'{}' is no height", height))?;
		let Some(id) = chain.at(number) else {
			let last = display::commas(u64::from(chain.height()));
			return Err(format!("no block at that height: the last is {}", last));
		};
		let header = chain
			.header(&id)
			.ok_or("that block's header is not known")?;
		let block = format!("Block {}", display::commas(u64::from(number)));
		if header.aux == [0; 32] {
			return Ok(format!(
				"{}'s miner's bytes are zero: it has no leaves.\n",
				block
			));
		}
		Ok(match guard.aux.of(chain, &id) {
			Some(leaves) => {
				let told = format!(
					"{}'s miner's bytes are the root {} of:\n",
					block,
					short(&header.aux)
				);
				told + &leaves_lines(&leaves)
			}
			None => format!(
				"{}'s miner's bytes are {}: the leaves they are the root of are not had.\n",
				block,
				short(&header.aux)
			),
		})
	}

	fn leaf(&self, index: &str, value: &str) -> Result<String, String> {
		let index = leaf_index(index)?;
		let value = match value {
			"none" => [0; 32],
			value => hash_of(value)
				.ok_or_else(|| format!("'{}' is not sixty-four digits, nor 'none'", value))?,
		};
		let root = chained(&self.chain).aux.set(index, value);
		Ok(match root == [0; 32] {
			true => String::from(
				"The node's blocks are made with no leaves now: their miner's bytes are zero.\n",
			),
			false => format!(
				"The node's blocks are made with leaf {} so now: the root {}.\n",
				index,
				short(&root)
			),
		})
	}
}

impl Console {
	fn consensus(&self) -> String {
		let guard = chained(&self.chain);
		let consensus = &guard.consensus;
		let height = guard.chain.height();
		let (current, at) = consensus.current();
		// Decided again since, of the same file: each day's window does.
		let at = match consensus.decided_at() {
			again if again > at => format!(
				"{}, and again at block {}",
				display::commas(u64::from(at)),
				display::commas(u64::from(again))
			),
			_ => display::commas(u64::from(at)),
		};
		let mut told = match (&current.winner, &current.file) {
			(Some((hash, votes)), Some(file)) => format!(
				"In force:  {} mode, by the file {} of {} votes, with {}: decided at block {}\n",
				file.mode,
				short(hash),
				display::commas(u64::from(*votes)),
				counted(file.relays.len(), "relay", "relays"),
				at
			),
			_ => format!(
				"In force:  init mode, with no file: decided at block {}\n",
				at
			),
		};
		if let Some((hash, from, preferred)) = consensus.before(height) {
			let file = hash.map_or(String::from("init mode"), |hash| {
				format!("the file {}", short(hash))
			});
			let until = display::commas(u64::from(from + consensus::GRACE - 1));
			let now = if preferred {
				"the new one preferred now"
			} else {
				"the new one not yet preferred"
			};
			told += &format!(
				"Before:    {} stands until block {}, {}\n",
				file, until, now
			);
		}
		let (running, _, lacking) = consensus.votes();
		if let Some((files, missing)) = lacking {
			told += &format!(
				"Not known: {} and the votes of {} are wanted\n",
				counted(files.len(), "file", "files"),
				counted(*missing as usize, "block", "blocks")
			);
		}
		told += &format!(
			"Votes:     {} of the last {} voted",
			display::commas(u64::from(running.cast())),
			counted(running.blocks as usize, "block", "blocks")
		);
		told += &match running.missing.len() {
			0 => String::from("\n"),
			missing => format!(
				", and the votes of {} are not known\n",
				counted(missing, "block", "blocks")
			),
		};
		for (hash, votes, last) in &running.counts {
			let held = match consensus.file(&guard.chain, hash) {
				Some(bytes) => match consensus::File::parse(&bytes) {
					Ok(file) => format!("{} mode", file.mode),
					Err(invalid) => format!("no file: {}", invalid),
				},
				None => String::from("not had"),
			};
			told += &format!(
				"           {}: {}, the last at block {}: {}\n",
				short(hash),
				counted(*votes as usize, "vote", "votes"),
				display::commas(u64::from(*last)),
				held
			);
		}
		let own = guard.aux.own()[consensus::VOTE];
		told += &match own == [0; 32] {
			true => String::from("This node: votes for no file\n"),
			false => format!("This node: votes for {}\n", display::hex(&own)),
		};
		told + &format!(
			"Held:      {}\n",
			counted(consensus.held(), "file", "files")
		)
	}

	/// Sets leaf `index` to the hash of the file at `path`. Leaf
	/// [`consensus::VOTE`] is a vote: the file is to be a consensus
	/// file, which the node then holds and gives to its peers. (Any
	/// other is the file's hash, and no more: the node holds nothing
	/// of it.)
	fn leaf_file(&self, index: &str, path: &str) -> Result<String, String> {
		let index = leaf_index(index)?;
		let bytes =
			std::fs::read(path).map_err(|err| format!("'{}' cannot be read: {}", path, err))?;
		let mut guard = chained(&self.chain);
		let (hash, vote) = match index == consensus::VOTE {
			true => {
				let held = guard.consensus.hold(bytes).map_err(|invalid| {
					format!(
						"'{}' is no consensus file, which leaf {} is a vote for: {}",
						path,
						consensus::VOTE,
						invalid
					)
				})?;
				let (hash, file) = held;
				let relays = counted(file.relays.len(), "relay", "relays");
				let said = format!(
					"\nA vote for it as the consensus file ({} mode, with {}): the node holds it and gives it to its peers.",
					file.mode, relays
				);
				(hash, said)
			}
			false => (consensus::file_hash(&bytes), String::new()),
		};
		guard.aux.set(index, hash);
		Ok(format!(
			"The node's blocks are made with leaf {} set to the hash of '{}': {}.{}\n",
			index,
			path,
			display::hex(&hash),
			vote
		))
	}
}

/// The leaf that `index` says, if it says one.
fn leaf_index(index: &str) -> Result<usize, String> {
	let index = index.parse::<usize>().ok().filter(|index| *index < LEAVES);
	index.ok_or_else(|| format!("a leaf is 0 to {}", LEAVES - 1))
}

/// Each leaf of `leaves` that is not zero, a line each, with its place.
fn leaves_lines(leaves: &Leaves) -> String {
	let set = leaves
		.iter()
		.enumerate()
		.filter(|(_, leaf)| **leaf != [0; 32]);
	set.map(|(index, leaf)| format!("  {:>2}: {}\n", index, display::hex(leaf)))
		.collect()
}

/// Why the wallet does not make a payment, as it is said.
pub(crate) fn unable(unable: Unable) -> String {
	match unable {
		Unable::Amount => String::from("nothing is paid by that"),
		Unable::Short(have) => format!("the wallet has {} to spend", coins(have)),
		Unable::Unkept => String::from("the wallet's file could not be written"),
		Unable::Answered => String::from("that slate is answered already: it is for 'finalize'"),
		Unable::Unanswered => {
			String::from("that slate is not answered: the wallet to be paid is to 'receive' it")
		}
		Unable::Unknown => {
			String::from("this wallet did not begin that slate, or has finished it already")
		}
		Unable::Changed => {
			String::from("that slate is not of the amount that this wallet began it with")
		}
		Unable::Committed => {
			String::from("the wallet has committed to that name already: it is for 'name-reveal'")
		}
		Unable::Unnamed => {
			String::from("the wallet has not committed to that name: 'name-commit' it first")
		}
		Unable::Uncommitted => {
			String::from("the wallet's commitment to that name is in no block yet")
		}
		Unable::Young(blocks) => format!(
			"what it would spend is too new: wait {} more {} (--min-confirmations)",
			blocks,
			match blocks {
				1 => "block",
				_ => "blocks",
			}
		),
		Unable::Soon(blocks) => format!(
			"the commitment is too new: a name is revealed from {} blocks after its commitment's, \
			 which is in {} more",
			name::REVEAL_FROM,
			blocks
		),
		Unable::Late => String::from(
			"the wallet's commitment to that name is past its time: 'name-commit' it again",
		),
		Unable::Unowned => String::from("that name is not this wallet's"),
		Unable::Worn => {
			String::from("a key of this wallet's that is to sign has no one-time key left for it")
		}
		Unable::Fee { min } => format!(
			"that fee is less than what takes its place: {} at the least",
			coins(min)
		),
		Unable::Landed => String::from("a block has it already: it is not to be taken back"),
		Unable::Unpending => {
			String::from("that row is of nothing begun, or sent and in no block yet")
		}
		Unable::NoChange => {
			String::from("that payment has no change to pay a higher fee from: 'cancel' it instead")
		}
		Unable::Note => format!(
			"what is said of it is too long, or has what is not text in it: {} bytes at the most",
			crate::proofs::MAX_NOTE
		),
		Unable::NotOwned => String::from("no unspent output of this wallet's is at that position"),
		Unable::Recoverable => String::from(
			"that output is found again from the seed as it is: there is nothing to sweep",
		),
		Unable::Receipt => String::from(
			"the answer's receipt is not of what it says is paid, or not of the wallet paid: \
			 nothing is signed",
		),
		Unable::Invoiced => String::from("that invoice is answered already, or given up"),
		Unable::Expired => String::from("that invoice's time is past"),
		Unable::Paying => String::from("that invoice is being paid, or was paid, by this wallet"),
		Unable::Wide(fewest) => format!(
			"each key of this wallet's that holds something holds {} outputs or more, and a key's \
			 outputs are spent all at once: one payment spends {} at the most, so that it is mined \
			 beside others. Pay an amount instead, which may wait while blocks are full",
			fewest, ALL_INPUTS
		),
	}
}

/// The name that `text` is: or why it is none.
fn name_of(text: &str) -> Result<Name, String> {
	let rule = "one to thirty-two of a-z, 0-9 and _";
	Name::new(text).ok_or_else(|| format!("'{}' is no name: a name is {}", text, rule))
}

/// What `text` says a name is to stand for: thirty-two bytes, or
/// none, where nothing is said or `-` is, which is for a key of the
/// wallet's.
fn value_of(text: Option<&str>) -> Result<Option<Digest>, String> {
	match text {
		None | Some("-") => Ok(None),
		Some(text) => {
			let none = format!(
				"'{}' is no value: an address (tab1…), sixty-four digits, or - for this wallet's address",
				text
			);
			address::id_of(text).map(Some).ok_or(none)
		}
	}
}

/// Whom a payment was to, as it is told of: the name it was paid by, if
/// any, and the address cut short.
pub(crate) fn payee_said(to: &Payee) -> String {
	let at = address::short(&to.id);
	match (to.label, to.name) {
		(Some(label), Some(name)) => format!("{}@{} ({})", label, name, at),
		(None, Some(name)) => format!("@{} ({})", name, at),
		_ => at,
	}
}

/// What `text` says is to be left for whoever mines a transaction, in
/// coins: with nothing said, nothing.
/// How many rows of the wallet's list 'txs' says, the last of them.
const TXS: usize = 30;

/// What is said of `row` of the wallet's list: a line, and with `whole`
/// the ids it is of besides. `pooled` says whether its transaction is
/// in the pool.
fn row_line(row: &Row, note: Option<&[u8]>, pooled: bool, whole: bool) -> String {
	let kind = match row.kind {
		Kind::Sent => "sent",
		Kind::Received => "received",
		Kind::Commit => "commit",
		Kind::Reveal => "reveal",
		Kind::Update => "update",
		Kind::Give => "give",
		Kind::Sweep => "sweep",
		Kind::Cancel => "cancel",
		Kind::Bump => "bump",
		Kind::Burn => "burn",
		Kind::Invoice => "invoice",
		Kind::Own => "to self",
	};
	let stage = match (row.stage, row.kind) {
		(Stage::Begun, Kind::Received) => String::from("to come, in no block yet"),
		(Stage::Begun, Kind::Invoice) if row.key.is_some() => {
			String::from("answered, to come, in no block yet")
		}
		(Stage::Begun, Kind::Invoice) => String::from("open, not paid"),
		(Stage::Begun, Kind::Own) => String::from("answered by this wallet, to 'finalize'"),
		(Stage::Begun, _) => String::from("begun, not signed"),
		(Stage::Sent, _) if pooled => String::from("sent, in the pool"),
		(Stage::Sent, _) => String::from("sent, not in the pool: 'resend' it"),
		(Stage::Confirmed(height), _) => format!("in block {}", display::commas(u64::from(height))),
		(Stage::Cancelled, _) => String::from("given up"),
		(Stage::Replaced(by), _) => format!("replaced by row {}", by),
		(Stage::Orphaned, _) => String::from("in a block that was taken back"),
		(Stage::By(height), _) => format!(
			"in a block, no later than block {}",
			display::commas(u64::from(height))
		),
		(Stage::Otherwise(height), _) => format!(
			"in block {}, but not as answered: no proof of it",
			display::commas(u64::from(height))
		),
	};
	let of = row
		.of
		.map_or_else(String::new, |of| format!(" (of row {})", of));
	// (Whom it was to, with the address whole: to be paid again by.)
	let whom = |to: Payee| {
		let at = address::encode(&to.id);
		match (to.label, to.name) {
			(Some(label), Some(name)) => format!("{}@{} ({})", label, name, at),
			(None, Some(name)) => format!("@{} ({})", name, at),
			_ => at,
		}
	};
	let to = row
		.to
		.map_or_else(String::new, |to| format!(", to {}", whom(to)));
	// (An invoice's number, whole: what whoever made it knows what was
	// paid by; and whoever paid it, what it paid.)
	let invoice = row
		.slate
		.filter(|_| row.kind == Kind::Invoice || row.invoice);
	let to = match invoice {
		Some(number) => format!("{}, invoice {}", to, display::hex(&number)),
		None => to,
	};
	let to = match note {
		Some(note) => format!("{}, for \"{}\"", to, display::plain(note)),
		None => to,
	};
	let mut told = format!(
		"{:>4}  {:<8} {:>16}  fee {:<12} {}{}{}\n",
		row.number,
		kind,
		coins(row.amount),
		coins(row.fee),
		stage,
		of,
		to
	);
	if whole {
		if let Some(slate) = row.slate.filter(|_| invoice.is_none()) {
			told += &format!("      slate {}\n", display::hex(&slate));
		}
		if let Some(id) = row.transaction {
			told += &format!("      transaction {}\n", display::hex(&id));
		}
	}
	told
}

/// The fee that `text` says: coins in all, or `N/unit`, base units a
/// unit of weight.
fn fee_said(text: &str) -> Result<Fee, String> {
	let wrong = || format!("'{}' is no fee: coins in all, or N/unit", text);
	match text.strip_suffix("/unit") {
		Some(rate) => rate
			.replace(',', "")
			.parse()
			.map(Fee::PerUnit)
			.map_err(|_| wrong()),
		None => amount(text).map(Fee::Total).ok_or_else(wrong),
	}
}

/// Gives `transaction`, which `wallet` made, to the node by `submit`:
/// what is said of it, a line. If the node does not take it, what it
/// spends is the wallet's again, and why is given.
fn given(submit: &Submit, wallet: &mut Wallet, transaction: Transaction) -> Result<String, String> {
	let id = transaction.id();
	let line = format!("  transaction {}\n", transaction_line(&transaction));
	if let Err(unwanted) = submit(transaction) {
		wallet.release(&id);
		let _ = wallet.save();
		return Err(format!("the pool did not take it: {}", unwanted));
	}
	Ok(line)
}

/// What is said of a wallet of `outputs` that can be spent: if they are
/// more than one payment that is mined beside others spends, how they are
/// gathered. Nothing, if they are not.
fn gather_said(outputs: usize) -> String {
	match outputs > ALL_INPUTS {
		true => format!(
			"  {} are more than one payment spends ({} at the most, so that it is mined beside \
			 others): 'pay all' to this wallet's own address gathers them into one, so many at a \
			 time\n",
			counted(outputs, "output", "outputs"),
			ALL_INPUTS
		),
		false => String::new(),
	}
}

/// What is said of a payment that spends `inputs` inputs, more than one
/// that is mined beside others spends ([`ALL_INPUTS`]).
fn many_inputs(inputs: usize) -> String {
	format!(
		"  It spends {} inputs, more than the {} of a payment that is mined beside others: it may \
		 wait while blocks are full. Paying in smaller parts is had sooner; or gather this \
		 wallet's outputs first, with 'pay all' to its own address.\n",
		inputs, ALL_INPUTS
	)
}

/// What is said of a payment that the node took: of `paid` to `to`,
/// leaving `fee`, by the transaction of the id `id`, which spends and
/// makes so many outputs.
fn sent(paid: u64, fee: u64, to: &Digest, id: &Digest, counts: (usize, usize)) -> String {
	let mut told = format!("Sent {} to {}\n", coins(paid), short(to));
	told += &format!(
		"  transaction {}: spends {}, makes {}, leaves {}\n",
		short(id),
		counted(counts.0, "output", "outputs"),
		counts.1,
		coins(fee)
	);
	told
}

/// What the name of a file that is a slate ends in: so that a slate is
/// not written over a file of anything else, nor read from one, as one
/// would be that was named for what it pays (`send 5 f880e2…`).
const SLATE: &str = ".slate";

/// Whether `file` is named as a slate's file is: what is before its
/// '.slate', if it is.
/// What the wallet is paid as ([`Console::relays`]): as it is said, and
/// each node it is reached at for that, with the id of the relay that it
/// is (of onion mode), whether the way to it is open (none, where it is
/// reached directly), and whether it has the wallet's announcement.
struct Reached {
	said: String,
	nodes: Vec<(SocketAddr, Option<Digest>, Option<bool>, bool)>,
}

impl Reached {
	fn has(&self) -> usize {
		self.nodes.iter().filter(|(_, _, _, has)| *has).count()
	}
}

/// Where the wallet `online` is reached, by the chain as `guard` has it
/// and the peers `peers`: for its address, and for each name under a name
/// that it holds.
fn reached(
	guard: &crate::server::Chained,
	peers: &Peers,
	online: &crate::online::Online,
) -> Vec<Reached> {
	let peers: Vec<SocketAddr> = peers.reachable().iter().map(|(at, _)| *at).collect();
	let open = guard.routed.ends(crate::way::Purpose::Session);
	let mut ids = vec![(
		online.id(),
		format!("{} (this wallet's address)", address::short(&online.id())),
	)];
	for point in online.names() {
		let cert = online.cert(point).unwrap_or_default();
		let name = |at: usize| {
			cert.get(at..at + 32)
				.and_then(|bytes| Name::from_bytes(bytes.try_into().ok()?))
		};
		let said = match (name(0), name(32)) {
			(Some(label), Some(name)) => format!("{}@{}", label, name),
			_ => String::from("a name under a name"),
		};
		ids.push((*point, said));
	}
	let has = |at: &SocketAddr, id: &Digest| {
		online
			.point(at, id)
			.is_some_and(|point| point.held == online.seq())
	};
	ids.into_iter()
		.map(|(id, said)| {
			let (ways, direct) = guard.own_points(&id, &peers);
			let ways = ways.into_iter().map(|(relay, at)| {
				let ready = open
					.iter()
					.find(|(end, _)| *end == at)
					.map(|(_, ready)| *ready);
				(at, Some(relay), Some(ready.unwrap_or(false)), has(&at, &id))
			});
			let direct = direct.into_iter().map(|at| (at, None, None, has(&at, &id)));
			Reached {
				said,
				nodes: ways.chain(direct).collect(),
			}
		})
		.collect()
}

/// How many confirmations a block of the height `made` has, of a chain
/// at the height `height`: as it is said.
fn confirmations(height: u32, made: u32) -> String {
	let count = u64::from(height.saturating_sub(made)) + 1;
	match count {
		1 => String::from("1 confirmation"),
		_ => format!("{} confirmations", display::commas(count)),
	}
}

/// Whether the name `said` (`@name`, or `label@name`) is the wallet of
/// the address `to` still, by the chain (`value`) and, of a name under a
/// name, its certificate `bundle`, at the time `now` (in seconds).
fn holds_name(
	said: &str,
	bundle: &[u8],
	to: &Digest,
	value: &dyn Fn(&Name) -> Option<Digest>,
	now: u64,
) -> bool {
	if let Some(name) = said.strip_prefix('@') {
		return Name::new(name).is_some_and(|name| value(&name) == Some(*to));
	}
	let (Some((label, name)), Some(cert)) = (subname::split(said), subname::read(bundle, now))
	else {
		return false;
	};
	let of = (cert.label, cert.name, cert.holder) == (label, name, *to);
	of && value(&name) == Some(cert.by)
}

/// The words of `line`, each with whether it was between quotes: a word
/// between double quotes is all that is between them, spaces and all.
/// None, if a quote is not closed.
fn words_of(line: &str) -> Option<Vec<(String, bool)>> {
	let mut words = Vec::new();
	let mut rest = line.trim_start();
	while !rest.is_empty() {
		match rest.strip_prefix('"') {
			Some(quoted) => {
				let (word, after) = quoted.split_once('"')?;
				words.push((word.to_string(), true));
				rest = after;
			}
			None => {
				let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
				words.push((rest[..end].to_string(), false));
				rest = &rest[end..];
			}
		}
		rest = rest.trim_start();
	}
	Some(words)
}

fn slate_named(file: &str) -> Result<&str, String> {
	match file.strip_suffix(SLATE) {
		Some(stem) if !stem.is_empty() && !stem.ends_with('/') => Ok(stem),
		_ => Err(format!(
			"'{}' is no slate's file: the name of one ends in '{}', as pay.slate does",
			file, SLATE
		)),
	}
}

/// The slate that the file `file` has.
fn read(file: &str) -> Result<Slate, String> {
	let text = std::fs::read_to_string(file);
	let text = text.map_err(|err| format!("cannot read '{}': {}", file, err))?;
	Slate::from_text(&text).ok_or_else(|| format!("'{}' has no slate in it, whole", file))
}

/// Writes `slate` to the file `file`, as text.
fn written(file: &str, slate: &Slate) -> Result<(), String> {
	let written = std::fs::write(file, slate.to_text());
	written.map_err(|err| format!("cannot write '{}': {}", file, err))
}

/// The command that `line` of [`HELP`] is the first line of, if it
/// is of one: such a line begins two spaces in, and the lines that
/// go on with what a command does begin further in.
fn command_of(line: &str) -> Option<&str> {
	let rest = line.strip_prefix("  ")?;
	rest.split_whitespace()
		.next()
		.filter(|_| !rest.starts_with(' '))
}

/// Whether `line` of [`HELP`] is the line of the command `command`.
fn is_of(line: &str, command: &str) -> bool {
	command_of(line) == Some(command)
}

/// The commands that take a file: for which tab finishes the names
/// of files.
const OF_FILES: [&str; 4] = ["send", "receive", "finalize", "leaf-file"];

/// What a word begun at the prompt could be, for tab
/// ([`crate::terminal`]): of `before`, the line up to the cursor, where
/// the word begins (in characters), and each word that it could be,
/// whole. The first word is a command; a word after a command that
/// takes a file, or that is a path, is the name of a file, or of a
/// directory with a stroke after it.
pub fn complete(before: &str) -> (usize, Vec<String>) {
	let begins = before.rfind(' ').map_or(0, |at| at + 1);
	let (from, word) = (before[..begins].chars().count(), &before[begins..]);
	let Some(command) = before[..begins].split_whitespace().next() else {
		let commands = HELP.lines().filter_map(command_of);
		let fit = commands.filter(|command| command.starts_with(word));
		return (from, fit.map(String::from).collect());
	};
	let mut fit = Vec::new();
	let path = word.contains('/') || word.starts_with('.') || word.starts_with('~');
	if path || OF_FILES.contains(&command) {
		// The files of the directory that the word is in that begin as
		// it does: each as the word would be written. (Those whose
		// names begin with a dot only if the word does, and none with
		// a space in it, which could not be said at the prompt.)
		let (dir, begun) = word
			.rfind('/')
			.map_or(("", word), |at| word.split_at(at + 1));
		let home = std::env::var("HOME").unwrap_or_default();
		let read = match dir {
			"" => String::from("."),
			dir if dir.starts_with("~/") && !home.is_empty() => format!("{}/{}", home, &dir[2..]),
			dir => String::from(dir),
		};
		for entry in std::fs::read_dir(read).into_iter().flatten().flatten() {
			let Ok(name) = entry.file_name().into_string() else {
				continue;
			};
			let shown = begun.starts_with('.') || !name.starts_with('.');
			if name.starts_with(begun) && shown && !name.contains(' ') {
				let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
				let stroke = if is_dir { "/" } else { "" };
				fit.push(format!("{}{}{}", dir, name, stroke));
			}
		}
	}
	(from, fit)
}

/// The prompt at a terminal that the line is edited at
/// ([`crate::terminal::Prompt`]): as [`prompt`], with what was typed
/// before brought back with the arrows, words finished with tab, and
/// what the node tells as it runs written above the line being typed.
pub fn prompt_edited(console: &Console, edited: &mut Prompt, mut output: impl Write) -> Ended {
	loop {
		let line = match edited.read(PROMPT) {
			Ok(Some(line)) => line,
			Ok(None) | Err(_) => return Ended::Closed,
		};
		let reply = match console.run(&line) {
			// What is asked for is not seen as it is typed, where it is to
			// be hidden.
			Reply::Ask(asking) => {
				let mut read = |asking: &str, hidden: bool| match hidden {
					true => edited.read_secret(asking).ok().flatten(),
					false => edited.read(asking).ok().flatten(),
				};
				match asked(console, asking, &mut read) {
					Some(said) => Reply::Said(said),
					None => return Ended::Closed,
				}
			}
			reply => reply,
		};
		// (What was typed since the line was not shown, while what it led
		// to was not known: it is now.)
		edited.settled();
		match reply {
			Reply::Quit => return Ended::Quit,
			Reply::Nothing | Reply::Ask(_) => {}
			Reply::Said(said) => {
				let written = write!(output, "{}", said).and_then(|()| output.flush());
				if written.is_err() {
					return Ended::Closed;
				}
			}
		}
	}
}

/// What the prompt ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
	/// It was told to stop the node.
	Quit,
	/// There was no more to read: whoever typed went away. The node
	/// is not stopped by that.
	Closed,
}

/// The prompt: reads a line at a time from `input`, has `console` do
/// what each asks, and writes what is said to `output`, until the node
/// is told to stop or there is no more to read. That nothing can be
/// written, or read, is the end of it, as there being no more is.
/// `terminal`: whether `input` is a terminal's, where what is asked for
/// is hidden as it is typed; stdin's is, when it is one.
pub fn prompt(
	console: &Console,
	mut input: impl BufRead,
	mut output: impl Write,
	terminal: bool,
) -> Ended {
	let mut line = String::new();
	// (What is typed hidden from the end of a line that may ask for a
	// password until the next is asked for, while what the line leads
	// to is not known. What is typed during any other is shown.)
	let mut hush = crate::terminal::Hush::default();
	loop {
		let shown = write!(output, "{}", PROMPT).and_then(|()| output.flush());
		line.clear();
		match shown.and_then(|()| input.read_line(&mut line)) {
			Ok(0) | Err(_) => return Ended::Closed,
			Ok(_) => {}
		}
		hush.hold(terminal && may_hide(&line));
		let reply = match console.run(&line) {
			// What is asked for is read as any line is: not shown, where
			// it is typed at a terminal that this knows how to set.
			Reply::Ask(asking) => {
				let mut warned = false;
				let mut read = |asking: &str, hide: bool| {
					// (Hidden before it is asked for, as since the line
					// before. Whoever types at a terminal where what is to
					// be hidden cannot be, or will not be, is told so
					// first.)
					let (hidden, shown) = hush.next(hide, terminal);
					if shown && !warned {
						let _ = writeln!(output, "{}", crate::terminal::SHOWN_AS_TYPED);
						warned = true;
					}
					write!(output, "{}", asking)
						.and_then(|()| output.flush())
						.ok()?;
					let mut typed = String::new();
					let read = input.read_line(&mut typed);
					// (A password hidden until the next is asked for, which
					// may be another password. The end of the line was not
					// shown either.)
					hush.hold(terminal && hide);
					if hidden {
						let _ = writeln!(output);
					}
					match read {
						Ok(0) | Err(_) => None,
						Ok(_) => Some(String::from(typed.trim_end_matches(['\n', '\r']))),
					}
				};
				match asked(console, asking, &mut read) {
					Some(said) => Reply::Said(said),
					None => return Ended::Closed,
				}
			}
			reply => reply,
		};
		// (What the line led to is known: what is typed is shown again.)
		hush.show();
		match reply {
			Reply::Quit => return Ended::Quit,
			Reply::Nothing | Reply::Ask(_) => {}
			Reply::Said(said) => {
				if write!(output, "{}", said).is_err() {
					return Ended::Closed;
				}
			}
		}
	}
}

#[cfg(test)]
mod test {
	use crate::address;
	use crate::address::Invoice;
	use crate::auxiliary::{self, Aux};
	use crate::chain::test::Stamped;
	use crate::chain::{COIN, Chain, Network, Proofs, subsidy};
	use crate::consensus;
	use crate::console::{
		Asking, Console, Ended, HELP, PROMPT, Reply, amount, asked, coins, command_of, complete,
		fee_said, holds_name, key_given, prompt, row_line, shown_phrase, unable,
	};
	use crate::display;
	use crate::message::Message;
	use crate::name::{Name, Op, Record};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::peers::Peers;
	use crate::policy::{Condition, Policy, Shown, Spend};
	use crate::pool::{self, Pool};
	use crate::server::{Chained, Purse, Submit, chained, purse};
	use crate::signature::{PLAIN, Secret};
	use crate::sync::Sync;
	use crate::target::{Schedule, Target};
	use crate::wallet::{Fee, Stage, Unable, Wallet};
	use crate::work::Params;
	use std::io::Cursor;
	use std::sync::{Arc, Mutex};

	/// The time of the tests: ten minutes after the tenth block is
	/// due, in milliseconds.
	const BEGAN: u64 = 1_000_000;
	const NOW: u64 = (BEGAN + 600 * 11) * 1000;

	fn network() -> Network {
		let first = Target::of_zeros(4);
		Network {
			start: None,
			began: BEGAN,
			named: [7; 32],
			nonce: [0; 32],
			schedule: Schedule {
				spacing: 600,
				half_life: 600,
				first,
				most: first,
			},
			work: Params {
				steps: 2,
				reads: 2,
				log_items: 6,
				log_most: 8,
				epoch: 10,
				log_cache: 6,
			},
		}
	}

	/// A console over a chain of no blocks, with no peers: which mines
	/// to `key`.
	fn console(key: &Secret) -> Console {
		let chain = Chain::new(network()).proven_by(Stamped::new(true));
		let chained = Chained {
			chain,
			sync: Sync::new(),
			pool: Pool::new(),
			mining: true,
			idle: false,
			aux: crate::auxiliary::Aux::new(crate::auxiliary::NONE),
			consensus: crate::consensus::Consensus::new(Vec::new()),
			relay: None,
			online: None,
			seeds: Vec::new(),
			routed: crate::routed::Routed::new(0),
			relay_key: None,
			handshakes: None,
			aside: Vec::new(),
			asked: std::collections::VecDeque::new(),
			asked_most: crate::server::ASKED_A_MINUTE,
			untold: crate::server::Untold::default(),
			invoice_for: crate::wallet::DEFAULT_INVOICE_FOR,
			auto_receive: true,
			resolved: std::collections::HashMap::new(),
			onion: Default::default(),
			publishing: std::collections::HashMap::new(),
			max_names: crate::subname::DEFAULT_MAX_NAMES,
			naming: std::collections::HashMap::new(),
			pool_file: None,
			pool_kept: (0, (0, 0, 0)),
			told: (0, [0; 32]),
			mine_until: None,
		};
		Console {
			chain: Arc::new(Mutex::new(chained)),
			peers: Arc::new(Peers::new([3; 32], [4; 32])),
			mine_to: Some(key.public().hash()),
			wallet: None,
			submit: None,
			now: || NOW,
			timer: Arc::default(),
		}
	}

	/// The console's chain takes a block of `body`, with the
	/// transaction that pays `key` what the block is given and what
	/// the others leave after them.
	fn grow(console: &Console, key: &Secret, body: Vec<Transaction>) {
		grow_to(console, &key.public().hash(), body);
	}

	/// The same, with that transaction paying what has the hash `to`.
	fn grow_to(console: &Console, to: &[u8; 32], body: Vec<Transaction>) {
		// Under the memo of the console's wallet's key, if it is one: as
		// what a wallet is paid is. (The wallet before the chain.)
		let wallet = console.wallet.as_ref();
		let memo = wallet.and_then(|wallet| purse(wallet).memo_for(to));
		grow_under(console, to, memo.unwrap_or([0; 20]), body);
	}

	/// The same, under the memo `memo`.
	fn grow_under(console: &Console, to: &[u8; 32], memo: [u8; 20], body: Vec<Transaction>) {
		grow_among(console, &[(*to, memo)], body);
	}

	/// The same, with what the block is given and what its transactions
	/// leave shared among `to`, each a key and its memo: the first has
	/// what does not share evenly.
	fn grow_among(console: &Console, to: &[([u8; 32], [u8; 20])], mut body: Vec<Transaction>) {
		let mut guard = chained(&console.chain);
		let chain = &mut guard.chain;
		let height = chain.height() + 1;
		let fees: u64 = body.iter().map(Transaction::fee).sum();
		let all = subsidy(height) + fees;
		let each = all / to.len() as u64;
		let outputs = (to.iter().enumerate())
			.map(|(at, (key, memo))| Output {
				key: *key,
				amount: if at == 0 {
					all - each * (to.len() as u64 - 1)
				} else {
					each
				},
				memo: *memo,
			})
			.collect();
		body.push(Transaction {
			outputs,
			..Transaction::default()
		});
		let time = BEGAN + 600 * u64::from(height);
		// With the node's own leaves, as its miner makes a block.
		let own = *guard.aux.own();
		let chain = &mut guard.chain;
		let mut block = chain.build(body, time, auxiliary::root(&own)).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain.take_header(&block.header, NOW / 1000).unwrap();
		let before = *chain.header(&block.header.before).unwrap();
		let proofs = Stamped::new(true);
		let (outputs, names) = (chain.outputs(), chain.names());
		let proof = proofs.make(outputs, names, &before, &block.body, None);
		assert_eq!(chain.take_block(&id, block.body, proof.unwrap()), Ok(true));
		chain.changes();
		guard.aux.mined(&id, &own);
	}

	fn said(console: &Console, line: &str) -> String {
		match console.run(line) {
			Reply::Said(said) => said,
			other => panic!("{:?}", other),
		}
	}

	#[test]
	fn console_coins() {
		assert_eq!(coins(0), "0");
		assert_eq!(coins(1500 * COIN), "1,500");
		assert_eq!(coins(COIN / 4), "0.25");
		assert_eq!(coins(1_234_567 * COIN + 1), "1,234,567.0000000001");
		assert_eq!(coins(u64::MAX), "1,844,674,407.3709551615");
		// And an amount as it is typed: coins, with what is less
		// than one after a point.
		assert_eq!(amount("0"), Some(0));
		assert_eq!(amount("1,500"), Some(1500 * COIN));
		assert_eq!(amount("0.25"), Some(COIN / 4));
		assert_eq!(amount("2."), Some(2 * COIN));
		assert_eq!(amount("1234567.0000000001"), Some(1_234_567 * COIN + 1));
		assert_eq!(amount("1844674407.3709551615"), Some(u64::MAX));
		for none in [
			"",
			".5",
			"1.00000000001",
			"-1",
			"1e3",
			"x",
			"1844674407.3709551616",
		] {
			assert_eq!(amount(none), None, "{}", none);
		}
	}

	#[test]
	fn console_commands() {
		// What is no command, and what is one but not as it is given:
		// each is said, and nothing stops. A line of no word says
		// nothing.
		let key = Secret::new(&[5; 32], PLAIN);
		let console = console(&key);
		assert_eq!(console.run(""), Reply::Nothing);
		assert_eq!(console.run("  \t \n"), Reply::Nothing);
		assert_eq!(console.run("quit"), Reply::Quit);
		assert_eq!(console.run(" exit \n"), Reply::Quit);
		assert_eq!(said(&console, "help"), HELP);
		assert_eq!(said(&console, "sing"), "no command 'sing': see 'help'\n");
		for line in [
			"status now",
			"block 1 2",
			"output",
			"name",
			"mine maybe",
			"leaf 1",
			"leaf-file 1",
			"quit now",
		] {
			let command = line.split(' ').next().unwrap();
			let told = format!("'{}' is not given so: see 'help'\n", command);
			assert_eq!(said(&console, line), told, "{}", line);
		}
		// Every command of the help is one: and a word of what the
		// help says of a command is none.
		let commands: Vec<&str> = HELP.lines().filter_map(command_of).collect();
		assert_eq!(commands.len(), 46);
		assert!(commands.contains(&"send") && commands.contains(&"quit"));
		for command in commands {
			let unknown = format!("no command '{}'", command);
			let known = match console.run(command) {
				Reply::Said(said) => !said.starts_with(&unknown),
				_ => true,
			};
			assert!(known, "{}", command);
		}
		assert_eq!(said(&console, "Pay"), "no command 'Pay': see 'help'\n");
		assert_eq!(
			said(&console, "Commands:"),
			"no command 'Commands:': see 'help'\n"
		);
	}

	#[test]
	fn console_leaf_file() {
		// The node's blocks vote for a consensus file, with leaf 0 set
		// to its hash, which it then holds: and what is in force, and
		// the votes, are told of.
		let key = Secret::new(&[5; 32], PLAIN);
		let console = console(&key);
		let dir = crate::testing::scratch("console_leaf_file");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let relay = |at: u8| format!("relay {} 10.0.0.{}:3737\n", address::encode(&[at; 32]), at);
		let text = format!("mode onion\n{}{}{}", relay(1), relay(2), relay(3));
		let path = dir.join("consensus.txt");
		std::fs::write(&path, &text).unwrap();
		let hash = consensus::file_hash(text.as_bytes());
		let told = said(&console, &format!("leaf-file 0 {}", path.display()));
		let voted = format!(
			"The node's blocks are made with leaf 0 set to the hash of '{}': {}.\nA vote for it as the consensus file (onion mode, with 3 relays): the node holds it and gives it to its peers.\n",
			path.display(),
			display::hex(&hash)
		);
		assert_eq!(told, voted);
		assert_eq!(chained(&console.chain).aux.own()[consensus::VOTE], hash);
		// Three blocks that vote for it, counted as a node counts them
		// each second.
		for _ in 0..3 {
			grow(&console, &key, Vec::new());
		}
		{
			let mut guard = chained(&console.chain);
			let Chained {
				chain,
				aux,
				consensus,
				..
			} = &mut *guard;
			consensus.look(chain, aux);
		}
		let short = display::hex(&hash[..8]);
		let status = [
			String::from("In force:  init mode, with no file: decided at block 0\n"),
			String::from("Votes:     3 of the last 3 blocks voted\n"),
			format!(
				"           {}: 3 votes, the last at block 3: onion mode\n",
				short
			),
			format!("This node: votes for {}\n", display::hex(&hash)),
			String::from("Held:      1 file\n"),
		];
		assert_eq!(said(&console, "consensus"), status.concat());
		// What is no consensus file is not voted for, nor what is not
		// there, nor a leaf that there is not.
		let wrong = dir.join("wrong.txt");
		std::fs::write(&wrong, "relay x y\n").unwrap();
		let told = said(&console, &format!("leaf-file 0 {}", wrong.display()));
		let no_file = "is no consensus file, which leaf 0 is a vote for: the first directive is to be 'mode init' or 'mode onion'\n";
		assert!(told.ends_with(no_file), "{}", told);
		let missing = dir.join("missing.txt");
		let told = said(&console, &format!("leaf-file 0 {}", missing.display()));
		assert!(
			told.starts_with(&format!("'{}' cannot be read: ", missing.display())),
			"{}",
			told
		);
		let told = said(&console, &format!("leaf-file 16 {}", path.display()));
		assert_eq!(told, "a leaf is 0 to 15\n");
		assert_eq!(chained(&console.chain).aux.own()[consensus::VOTE], hash);
		// Any other leaf is any file's hash: and the node holds nothing
		// more for it.
		let told = said(&console, &format!("leaf-file 3 {}", wrong.display()));
		let wrong_hash = consensus::file_hash(b"relay x y\n");
		let set = format!(
			"The node's blocks are made with leaf 3 set to the hash of '{}': {}.\n",
			wrong.display(),
			display::hex(&wrong_hash)
		);
		assert_eq!(told, set);
		let own = *chained(&console.chain).aux.own();
		assert_eq!((own[3], own[consensus::VOTE]), (wrong_hash, hash));
		assert!(said(&console, "consensus").ends_with("Held:      1 file\n"));
		// And no vote.
		said(&console, "leaf 0 none");
		assert_eq!(chained(&console.chain).aux.own()[consensus::VOTE], [0; 32]);
		let _ = std::fs::remove_dir_all(&dir);
	}

	#[test]
	fn console_leaves() {
		// The leaves that the node's blocks are made with: none, and
		// then some, set leaf by leaf. And those of a block.
		let key = Secret::new(&[5; 32], PLAIN);
		let console = console(&key);
		let none = "The node's blocks are made with no leaves: their miner's bytes are zero.\n";
		assert_eq!(said(&console, "leaves"), none);
		grow(&console, &key, Vec::new());
		let zero = "Block 1's miner's bytes are zero: it has no leaves.\n";
		assert_eq!(said(&console, "leaves 1"), zero);
		let (three, fifteen) = ([0xab; 32], [0x01; 32]);
		let mut set = auxiliary::NONE;
		set[3] = three;
		let root = display::hex(&auxiliary::root(&set)[..8]);
		let told = format!(
			"The node's blocks are made with leaf 3 so now: the root {}.\n",
			root
		);
		assert_eq!(
			said(&console, &format!("leaf 3 {}", display::hex(&three))),
			told
		);
		set[15] = fifteen;
		said(&console, &format!("leaf 15 {}", display::hex(&fifteen)));
		let root = display::hex(&auxiliary::root(&set)[..8]);
		let lines = format!(
			"   3: {}\n  15: {}\n",
			display::hex(&three),
			display::hex(&fifteen)
		);
		let made = format!(
			"The node's blocks are made with these leaves, the root {}:\n",
			root
		);
		assert_eq!(said(&console, "leaves"), made.clone() + &lines);
		// A block made with them has them.
		grow(&console, &key, Vec::new());
		let of = format!("Block 2's miner's bytes are the root {} of:\n", root);
		assert_eq!(said(&console, "leaves 2"), of + &lines);
		// One whose leaves are not had says what its bytes are: as a
		// node's that started again, with no store, would.
		chained(&console.chain).aux = Aux::new(set);
		let unhad = format!(
			"Block 2's miner's bytes are {}: the leaves they are the root of are not had.\n",
			root
		);
		assert_eq!(said(&console, "leaves 2"), unhad);
		// Set back to none, one leaf at a time.
		said(&console, "leaf 3 none");
		let none_now =
			"The node's blocks are made with no leaves now: their miner's bytes are zero.\n";
		assert_eq!(said(&console, "leaf 15 none"), none_now);
		assert_eq!(said(&console, "leaves"), none);
		// What is not a leaf, or not a value.
		for (line, told) in [
			("leaf 16 none", "a leaf is 0 to 15\n"),
			("leaf x none", "a leaf is 0 to 15\n"),
			("leaf 0 abc", "'abc' is not sixty-four digits, nor 'none'\n"),
			("leaves x", "'x' is no height\n"),
			("leaves 9", "no block at that height: the last is 2\n"),
		] {
			assert_eq!(said(&console, line), told, "{}", line);
		}
	}

	#[test]
	fn console_status() {
		// How far the chain has come, the peers, the pool, and whether
		// the node mines: as the node is.
		let key = Secret::new(&[5; 32], PLAIN);
		let console = console(&key);
		let none = display::hex(&chained(&console.chain).chain.best()[..8]);
		let mining = format!(
			"Mining:  on, to the key {}\n",
			display::hex(&key.public().hash()[..8])
		);
		let first = [
			format!("Chain:   height 0, block {}\n", none),
			String::from("Outputs: the next position is 0\n"),
			String::from("Peers:   0 known, 0 heard from\n"),
			String::from("Pool:    0 transactions\n"),
			mining.clone(),
		];
		assert_eq!(said(&console, "status"), first.concat());
		for _ in 0..10 {
			grow(&console, &key, Vec::new());
		}
		let best = display::hex(&chained(&console.chain).chain.best()[..8]);
		let told = said(&console, "status");
		let chain = format!("Chain:   height 10, block {}, made 10 min ago\n", best);
		assert!(told.starts_with(&chain), "{}", told);
		assert!(told.contains("Outputs: the next position is 10\n"));
		// The miner, stopped and started: and with no key to mine to.
		assert_eq!(said(&console, "mine"), "The node mines.\n");
		assert_eq!(said(&console, "mine off"), "The node does not mine.\n");
		assert!(!chained(&console.chain).mining);
		assert!(said(&console, "status").ends_with("Mining:  off\n"));
		assert_eq!(said(&console, "mine"), "The node does not mine.\n");
		assert_eq!(said(&console, "mine on"), "The node mines.\n");
		assert!(said(&console, "status").ends_with(&mining));
		let nobody = Console {
			mine_to: None,
			..console
		};
		assert!(said(&nobody, "status").contains("on, to no key"));
		// The peers: those that it hears from, and how many more it
		// knows of.
		assert_eq!(said(&nobody, "peers"), "No peers are heard from.\n");
		let silent = "127.0.0.1:3739".parse().unwrap();
		nobody.peers.know(&[(silent, NOW - 90_000, true)]);
		let none = "No peers are heard from.\n1 more known of, that does not answer.\n";
		assert_eq!(said(&nobody, "peers"), none);
		// One that answers the node's hello is heard from.
		let addr = "127.0.0.1:3738".parse().unwrap();
		let Message::Hello { cookie, .. } = nobody.peers.hello(&addr, NOW - 90_000) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [9; 32],
			echo: cookie,
			cookie: [0; 16],
		};
		nobody.peers.handle(addr, ack, NOW - 90_000);
		let told = said(&nobody, "peers");
		let heard = "127.0.0.1:3738  node 0909090909090909  last heard 1.5 min ago\n";
		assert_eq!(
			told,
			format!("{}1 more known of, that does not answer.\n", heard)
		);
		assert!(said(&nobody, "status").contains("Peers:   2 known, 1 heard from\n"));
	}

	#[test]
	fn console_chain() {
		// A block, an output and a name, as the chain has them: and
		// the pool. A payment, a name committed to and revealed, and
		// an output under a policy that is spent.
		let key = Secret::new(&[5; 32], PLAIN);
		let console = console(&key);
		let owner = key.public().hash();
		assert_eq!(said(&console, "pool"), "The pool is empty.\n");
		let told = said(&console, "block");
		assert!(told.starts_with("Block 0: ") && told.contains("the first block"));
		for _ in 0..3 {
			grow(&console, &key, Vec::new());
		}
		// A transaction that spends what the block of the height
		// `spent` paid, makes `outputs` and has `operations`.
		let spending = |spent: u32, outputs: Vec<Output>, operations: Vec<Op>| {
			let position = u64::from(spent) - 1;
			let named = [(commitment(&owner, subsidy(spent)), position)];
			let id = Transaction::id_with(&named, &outputs, &operations);
			Transaction {
				inputs: vec![Input {
					key: key.public(),
					amount: subsidy(spent),
					position,
					signature: key.sign(spent, &id),
				}],
				outputs,
				operations,
				..Transaction::default()
			}
		};
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner,
			value: [3; 32],
			memo: [0; 32],
		};
		let policy = Policy(vec![vec![Condition::Lock(crate::policy::lock(&[9; 32]))]]);
		let under = Output {
			key: policy.root(),
			amount: subsidy(1) - COIN / 2,
			memo: [6; 20],
		};
		let commit = Op::Commit {
			commit: alice.commit(&[8; 32]),
			memo: [0; 20],
		};
		let pays = spending(1, vec![under], vec![commit]);
		// In the pool, as it waits: and in a block.
		let state = chained(&console.chain);
		let height = state.chain.height() + 1;
		drop(state);
		{
			let mut guard = chained(&console.chain);
			let Chained { chain, pool, .. } = &mut *guard;
			pool.take(pays.clone(), (chain.outputs(), chain.names()), height, 0)
				.unwrap();
		}
		let line = format!(
			"{}: spends 1, makes 1, on names: commit, leaves 0.5\n",
			display::hex(&pays.id()[..8])
		);
		assert_eq!(said(&console, "pool"), line);
		assert!(said(&console, "status").contains("Pool:    1 transaction\n"));
		grow(&console, &key, vec![pays.clone()]);
		let told = said(&console, "block");
		let id = chained(&console.chain).chain.best();
		assert!(told.starts_with(&format!("Block 4: {}\n", display::hex(&id))));
		assert!(told.contains("  made 1.17 hr ago\n"), "{}", told);
		// What it spent and made: the payment's output and the
		// miner's, and the commitment. Its transactions are not in
		// it, as its proof stands for them.
		let what = "  spends 1 output, makes 2 outputs, 1 commitment to a name, a proof of 32 B\n";
		assert!(told.contains(what), "{}", told);
		assert!(!told.contains("transaction"), "{}", told);
		assert_eq!(said(&console, "block 4"), told);
		assert!(said(&console, "block 1").starts_with("Block 1: "));
		assert_eq!(
			said(&console, "block 5"),
			"no block at that height: the last is 4\n"
		);
		assert_eq!(said(&console, "block x"), "'x' is no height\n");
		// The outputs: the one under the policy, the commitment, and
		// what the block paid. One that is spent, and one that is not
		// yet made.
		let told = said(&console, "output 3");
		assert!(told.contains("  amount 1,499.5\n") && told.contains("  made in block 4\n"));
		let paid_to = commitment(&policy.root(), subsidy(1) - COIN / 2);
		assert!(told.contains(&format!("  commitment {}\n", display::hex(&paid_to))));
		assert!(told.contains(&format!("  bytes {}\n", "06".repeat(20))));
		let told = said(&console, "output 4");
		assert!(
			told.contains("a commitment to a name, of no amount"),
			"{}",
			told
		);
		assert!(said(&console, "output 5").contains("  amount 1,500.5\n"));
		assert_eq!(
			said(&console, "output 0"),
			"no output at that position: it is spent\n"
		);
		assert_eq!(
			said(&console, "output 6"),
			"no output at that position: none has been made there yet\n"
		);
		assert_eq!(said(&console, "output -1"), "'-1' is no position\n");
		// The name: not registered until it is revealed.
		assert_eq!(
			said(&console, "name alice"),
			"the name 'alice' is not registered\n"
		);
		let reveal = Op::Reveal {
			record: alice,
			salt: [8; 32],
			position: 4,
		};
		let mut spends = Transaction {
			outputs: vec![Output {
				key: owner,
				amount: subsidy(1) - COIN,
				memo: [0; 20],
			}],
			policies: vec![Spend::of(&policy, 0, subsidy(1) - COIN / 2, 3).unwrap()],
			operations: vec![reveal],
			..Transaction::default()
		};
		spends.policies[0].shown = vec![Shown::Opened([9; 32])];
		// (As many blocks on as a name may be revealed after its
		// commitment.)
		for _ in 1..crate::name::REVEAL_FROM {
			grow(&console, &key, Vec::new());
		}
		grow(&console, &key, vec![spends.clone()]);
		let told = said(&console, "name alice");
		assert!(told.starts_with("Name 'alice':\n"), "{}", told);
		assert!(told.contains(&format!("  owner {}\n", display::hex(&owner))));
		assert!(told.contains(&format!("  value {}\n", address::encode(&[3; 32]))));
		assert!(!told.contains("bytes"));
		assert!(said(&console, "name Alice").starts_with("'Alice' is no name: "));
		// And the block that did both: what it spent, made and
		// named.
		let told = said(&console, "block");
		let what = "  spends 2 outputs, makes 2 outputs, puts 1 name, a proof of 32 B\n";
		assert!(told.contains(what), "{}", told);
		let line = format!("  name 'alice': owner {}\n", display::hex(&owner[..8]));
		assert!(told.contains(&line), "{}", told);
	}

	#[test]
	fn console_phrase() {
		// The wallet's phrase is said at the prompt: at once, of a wallet
		// that has no password, and with its password, of one that has.
		// What is typed for a password is read as a line is, and said
		// nowhere.
		let key = Secret::new(&[5; 32], PLAIN);
		let entropy = [6; 16];
		let wallet = Wallet::of_phrase(&entropy, "").unwrap();
		let words = crate::phrase::phrase(&entropy);
		let wallet: Purse = Arc::new(Mutex::new(wallet));
		let at = Console {
			wallet: Some(Arc::clone(&wallet)),
			..console(&key)
		};
		let run = |typed: &str| {
			let mut written = Vec::new();
			prompt(&at, Cursor::new(typed), &mut written, false);
			String::from_utf8(written).unwrap()
		};
		let told = run("seed\n");
		assert!(told.contains(&shown_phrase(&words)), "{}", told);
		assert!(told.contains("This wallet has no password: 'password' gives it one"));
		// On a line of its own, as it is typed.
		let line = format!("Recovery phrase: {}\n", words);
		assert_eq!(shown_phrase(&words), line);
		// A password: typed twice, the same.
		let told = run("password\nnew\nold\n");
		let not_same = "The same again: The two are not the same: the password is as it was.\n";
		assert!(told.contains(not_same), "{}", told);
		assert!(!purse(&wallet).locked());
		let told = run("password\nnew\nnew\n");
		assert!(
			told.contains("The wallet's password is changed.\n"),
			"{}",
			told
		);
		assert!(purse(&wallet).locked() && at.locked());
		// The phrase, with it: and not with another.
		let told = run("seed\nwrong\n");
		assert!(
			told.contains("Wallet password: that is not the wallet's password\n"),
			"{}",
			told
		);
		assert!(!told.contains(&words));
		let told = run("seed\nnew\n");
		assert!(told.contains(&shown_phrase(&words)), "{}", told);
		assert!(!told.contains("no password"));
		// Changed: with the one it has, first.
		let told = run("password\nwrong\nother\nother\n");
		assert!(told.contains("that is not the wallet's password: the password is as it was"));
		let told = run("password\nnew\n\n");
		assert!(
			told.contains("The wallet has no password now.\n"),
			"{}",
			told
		);
		assert!(!purse(&wallet).locked());
		// Nothing more to read, while it is asked for: the prompt ends.
		let mut written = Vec::new();
		let ended = prompt(&at, Cursor::new("password\n"), &mut written, false);
		assert_eq!(ended, Ended::Closed);
		// A node with no wallet.
		let none = console(&key);
		let told = "this node has no wallet: it was started with --no-wallet\n";
		assert_eq!(said(&none, "seed"), told);
		assert_eq!(said(&none, "password"), told);
	}

	#[test]
	fn console_prompt() {
		// The prompt reads a line at a time, and says what the console
		// says of each: until it is told to stop, or there is no more
		// to read.
		let key = Secret::new(&[5; 32], PLAIN);
		let console = console(&key);
		let mut written = Vec::new();
		let typed = "mine off\n\nsing\nquit\nmine on\n";
		let ended = prompt(&console, Cursor::new(typed), &mut written, false);
		assert_eq!(ended, Ended::Quit);
		let told = [
			PROMPT,
			"The node does not mine.\n",
			PROMPT,
			PROMPT,
			"no command 'sing': see 'help'\n",
			PROMPT,
		];
		assert_eq!(String::from_utf8(written).unwrap(), told.concat());
		// What was typed after is not done.
		assert!(!chained(&console.chain).mining);
		// With no more to read, the prompt ends: and the node is not
		// told to stop. A last line with no end is done.
		let mut written = Vec::new();
		let ended = prompt(&console, Cursor::new("mine on"), &mut written, false);
		assert_eq!(ended, Ended::Closed);
		assert!(chained(&console.chain).mining);
		let told = [PROMPT, "The node mines.\n", PROMPT];
		assert_eq!(String::from_utf8(written).unwrap(), told.concat());
		assert_eq!(
			prompt(&console, Cursor::new(""), Vec::new(), false),
			Ended::Closed
		);
	}

	#[test]
	fn console_hides_typed_ahead_only_where_a_password_may_be_asked() {
		// What is typed while a line runs at the prompt is hidden only
		// where the line may ask for a password, which whoever knows that
		// it will may type ahead: not while any other runs, which asks
		// for nothing hidden, or for what is seen as it is typed.
		use crate::console::may_hide;
		let key = Secret::new(&[7; 32], crate::signature::PLAIN);
		let (console, _wallet) = walleted(&key);
		let invoice = said(&console, "invoice 5");
		let invoice = invoice.trim_end().lines().last().unwrap().to_string();
		let lines = [
			"status".to_string(),
			"balance".to_string(),
			"help".to_string(),
			"mine off".to_string(),
			"txs".to_string(),
			format!("pay {invoice}"),
			"cancel 1".to_string(),
			"seed".to_string(),
			" password \n".to_string(),
			"seed now".to_string(),
			"\"seed".to_string(),
		];
		for line in &lines {
			let hidden = matches!(console.run(line), Reply::Ask(asking) if asking.hides());
			assert!(
				!hidden || may_hide(line),
				"'{line}' asks for a password, and what is typed ahead of it is shown"
			);
		}
		for line in ["status", "balance", "pay 5 x", "cancel 1", "mine off", ""] {
			assert!(
				!may_hide(line),
				"what is typed while '{line}' runs, which asks for no password, is not shown"
			);
		}
		assert!(may_hide("seed\n") && may_hide("password"));
	}

	/// The console of [`console`], with a wallet of its own that the
	/// node mines to: and what gives a transaction to the node takes
	/// it into the pool.
	fn walleted(key: &Secret) -> (Console, Purse) {
		let wallet: Purse = Arc::new(Mutex::new(Wallet::new([1; 16])));
		let console = console(key);
		let chain = Arc::clone(&console.chain);
		let submit: Submit = Arc::new(move |transaction| {
			let mut guard = chained(&chain);
			let Chained { chain, pool, .. } = &mut *guard;
			let height = chain.height() + 1;
			pool.take(transaction, (chain.outputs(), chain.names()), height, 0)
		});
		let console = Console {
			mine_to: None,
			wallet: Some(Arc::clone(&wallet)),
			submit: Some(submit),
			..console
		};
		(console, wallet)
	}

	#[test]
	fn console_invoices() {
		// An invoice is made, and handed over as `tabi1…`: paying it asks
		// first, and how much where it does not say; giving up one that
		// was answered asks first too.
		let key = Secret::new(&[7; 32], crate::signature::PLAIN);
		let (console, wallet) = walleted(&key);
		let made = said(&console, "invoice 5 \"order 7\"");
		let (head, written) = made.trim_end().split_once('\n').unwrap();
		let invoice = Invoice::decode(written).unwrap();
		assert_eq!(invoice.amount, 5 * COIN);
		assert!(
			head.starts_with("Invoice ")
				&& head.ends_with("row 1: 5, for \"order 7\", open for 7 days"),
			"{head}"
		);
		// Its row says its number, whole, by which it is found too.
		let number = head.split(' ').nth(1).unwrap();
		let line = said(&console, "txs");
		assert!(
			line.contains(&format!(
				"open, not paid, invoice {number}, for \"order 7\""
			)),
			"{line}"
		);
		assert_eq!(
			said(&console, &format!("txs {}", &number[..8])),
			said(&console, "txs 1")
		);
		assert!(!said(&console, "txs 1").contains("slate"));
		// Paid: as it says, or for what it says and no other amount.
		let to = invoice.encode();
		let asks = Asking::Pay(invoice, Some(5 * COIN), None);
		assert_eq!(console.run(&format!("pay {to}")), Reply::Ask(asks));
		assert_eq!(console.run(&format!("pay 5 {to}")), Reply::Ask(asks));
		assert!(said(&console, &format!("pay 4 {to}")).contains("asks for 5, not 4"));
		let fee = fee_said("1/unit").ok();
		let asks = Asking::Pay(invoice, Some(5 * COIN), fee);
		assert_eq!(console.run(&format!("pay 5 {to} 1/unit")), Reply::Ask(asks));
		// One written wrongly is none.
		let wrong = format!("{}q{}", &to[..20], &to[21..]);
		let wrong = match wrong == to {
			true => format!("{}p{}", &to[..20], &to[21..]),
			false => wrong,
		};
		assert!(said(&console, &format!("pay {wrong}")).contains("is no invoice"));
		// Of what asks for no amount, the amount is asked for; and
		// nothing is paid but on yes.
		let any = said(&console, "invoice");
		let any = Invoice::decode(any.trim_end().lines().last().unwrap()).unwrap();
		assert_eq!(any.amount, 0);
		let asks = Asking::Pay(any, None, None);
		assert_eq!(
			console.run(&format!("pay {}", any.encode())),
			Reply::Ask(asks)
		);
		let mut questions = Vec::new();
		let mut typed = vec!["n", "3"];
		let mut read = |question: &str, hidden: bool| {
			assert!(!hidden);
			questions.push(question.to_string());
			typed.pop().map(String::from)
		};
		assert_eq!(
			asked(&console, asks, &mut read).as_deref(),
			Some("Not paid\n")
		);
		assert_eq!(questions[0], "How much to pay: ");
		let number = display::hex(&any.number);
		assert!(
			questions[1].starts_with("Pay 3 to address tab1")
				&& questions[1].ends_with(&format!("for invoice {number}? [y/n] ")),
			"{}",
			questions[1]
		);
		// One that no slate answered is given up at once; one that was is
		// asked about, and is given up on yes alone.
		let made = said(&console, "invoice 2 note");
		let row = made
			.split("row ")
			.nth(1)
			.unwrap()
			.split(':')
			.next()
			.unwrap();
		let given_up = said(&console, &format!("cancel {row}"));
		assert_eq!(given_up, format!("Row {row} given up\n"));
		let slate = crate::slate::Slate::begun(any.number, (3 * COIN, 1), [0; 32], b"", b"");
		purse(&wallet)
			.answer(&slate, &|_: &Name| None, NOW / 1000)
			.unwrap();
		assert_eq!(console.run("cancel 2"), Reply::Ask(Asking::Cancel(2)));
		let mut no = |_: &str, _: bool| Some(String::from("no"));
		let kept = asked(&console, Asking::Cancel(2), &mut no);
		assert_eq!(kept.as_deref(), Some("Row 2 is waited for still\n"));
		let mut yes = |_: &str, _: bool| Some(String::from("y"));
		let gone = asked(&console, Asking::Cancel(2), &mut yes);
		assert_eq!(gone.as_deref(), Some("Row 2 is waited for no longer\n"));
		assert!(said(&console, "txs 2").contains("given up"));
		// A word that is no amount is a note.
		assert!(said(&console, "invoice deposit").contains(", for \"deposit\""));
	}

	/// The wallet comes to where the chain is, as it does in a node
	/// when the chain has another last block.
	fn follow(console: &Console, wallet: &Purse) {
		let mut wallet = purse(wallet);
		let guard = chained(&console.chain);
		wallet.follow(&guard.chain);
	}

	#[test]
	fn console_replaces() {
		// What a payment is to pay; the wallet's list; and a payment in
		// no block yet sped up, taken back, and given to the pool again.
		let key = Secret::new(&[5; 32], PLAIN);
		let (console, wallet) = walleted(&key);
		follow(&console, &wallet);
		for _ in 0..2 {
			let to = purse(&wallet).address();
			grow_to(&console, &to, Vec::new());
			follow(&console, &wallet);
		}
		let fees = said(&console, "fees");
		assert!(
			fees.contains("  the least the pool takes  25,000 a unit\n"),
			"{}",
			fees
		);
		assert!(fees.contains("weighs 7: 0.0000175 soon"), "{}", fees);
		assert_eq!(said(&console, "txs"), "No rows.\n");
		// A payment, at what the pool asks: a row.
		let made = purse(&wallet).pay(&[0xab; 32], COIN, Fee::PerUnit(pool::MIN_FEE_PER_UNIT));
		let payment = made.unwrap();
		assert!(console.submit.clone().unwrap()(payment.clone()).is_ok());
		let told = said(&console, "txs");
		assert!(told.starts_with("   1  sent"), "{}", told);
		assert!(told.contains("fee 0.0000175"), "{}", told);
		assert!(told.ends_with("sent, in the pool\n"), "{}", told);
		let whole = said(&console, "txs 1");
		assert!(
			whole.contains(&format!("transaction {}", display::hex(&payment.id()))),
			"{}",
			whole
		);
		assert_eq!(said(&console, "txs 9"), "'9' is no row of 'txs'\n");
		// Sped up: its fee and the increment for its weight, from its
		// change; the pool has that in its place.
		let told = said(&console, "bump 1");
		assert!(
			told.starts_with(
				"Row 1 sped up, by row 2: leaving 0.000035, where it left 0.0000175\n"
			),
			"{}",
			told
		);
		let pooled = chained(&console.chain).pool.ids(8);
		assert_eq!(pooled.len(), 1);
		assert_ne!(pooled[0], payment.id());
		assert_eq!(
			said(&console, "bump 1"),
			"that row is of nothing begun, or sent and in no block yet\n"
		);
		let told = said(&console, "bump 2 0.00001");
		assert!(
			told.starts_with("that fee is less than what takes its place"),
			"{}",
			told
		);
		// Taken back: all of it to this wallet.
		let told = said(&console, "cancel 2");
		assert!(told.starts_with("Row 2 taken back, by row 3: "), "{}", told);
		assert_eq!(chained(&console.chain).pool.len(), 1);
		let pending = said(&console, "txs pending");
		assert!(pending.starts_with("   3  cancel"), "{}", pending);
		assert!(pending.contains("(of row 2)"), "{}", pending);
		assert_eq!(pending.lines().count(), 1);
		// Given to the pool again: it has it already, and has it again
		// once it is let go.
		let told = said(&console, "resend 3");
		assert_eq!(
			told,
			"the pool did not take it: it is in the pool already\n"
		);
		let id = chained(&console.chain).pool.ids(1)[0];
		chained(&console.chain).pool.remove(&id);
		let told = said(&console, "txs 3");
		assert!(
			told.contains("sent, not in the pool: 'resend' it"),
			"{}",
			told
		);
		assert!(said(&console, "resend 3").starts_with("Row 3 given to the pool again\n"));
		// Once a block has it, it is not to be taken back.
		let current = purse(&wallet).address();
		let back = chained(&console.chain).pool.get(&id).cloned().unwrap();
		grow_to(&console, &current, vec![back]);
		follow(&console, &wallet);
		assert!(said(&console, "txs 3").contains("in block 3"));
		assert_eq!(
			said(&console, "cancel 3"),
			"a block has it already: it is not to be taken back\n"
		);
		assert_eq!(
			said(&console, "fees 1"),
			"'fees' is not given so: see 'help'\n"
		);
	}

	#[test]
	fn console_wallet() {
		// The wallet's commands: what it is paid to, what it has, and
		// paying.
		let key = Secret::new(&[5; 32], PLAIN);
		let (console, wallet) = walleted(&key);
		follow(&console, &wallet);
		let told = said(&console, "status");
		assert!(told.contains("Mining:  on, to the wallet\n"), "{}", told);
		assert!(
			told.ends_with("Wallet:  0 to spend, in 0 outputs\n"),
			"{}",
			told
		);
		assert_eq!(said(&console, "balance"), "spendable   0  (in 0 outputs)\n");
		assert_eq!(said(&console, "outputs"), "The wallet has no outputs.\n");
		// What it is paid to: the hash of its current key, which is
		// another once something is paid to it.
		let first = purse(&wallet).address();
		for _ in 0..3 {
			let to = purse(&wallet).address();
			grow_to(&console, &to, Vec::new());
			follow(&console, &wallet);
		}
		assert_ne!(purse(&wallet).address(), first);
		assert_eq!(
			said(&console, "balance"),
			"spendable   4,500  (in 3 outputs)\n"
		);
		assert!(said(&console, "status").ends_with("Wallet:  4,500 to spend, in 3 outputs\n"));
		// Its outputs, a line each under what each thing is: what the
		// chain knows it by, its amount, the row that it came of (none,
		// of what a block gave), where it lies, and its key.
		let hint = "To see spent outputs as well, use 'outputs --all'\n";
		let head = format!(
			"{:<64}  {:>18}  {:>4}  {:>10}  {:>4}",
			"commitment", "amount", "tx", "position", "key"
		);
		let line = |position: u64, amount: &str, row: &str, key: u32| {
			let commitment = purse(&wallet).commitment_of(position).unwrap();
			let hex = display::hex(&commitment);
			format!(
				"{}  {:>18}  {:>4}  {:>10}  {:>4}",
				hex, amount, row, position, key
			)
		};
		let listed = [
			format!("{}\n", head),
			format!("{}\n", line(0, "1,500", "-", 0)),
			format!("{}\n", line(1, "1,500", "-", 1)),
			format!("{}\n", line(2, "1,500", "-", 2)),
			String::from(hint),
		];
		assert_eq!(said(&console, "outputs"), listed.concat());
		// (As the chain has each: by the same commitment.)
		let known = display::hex(&purse(&wallet).commitment_of(0).unwrap());
		assert!(said(&console, "output 0").contains(&format!("commitment {}\n", known)));
		// With none that a block spent, all of them are those.
		let all = said(&console, "outputs --all");
		assert!(
			all.starts_with(&format!("{}  status   spent in\n", head)),
			"{}",
			all
		);
		assert!(
			all.contains(&format!("{}  unspent\n", line(0, "1,500", "-", 0))),
			"{}",
			all
		);
		assert!(!all.contains(hint));

		// A payment, made by the wallet and given to the node, which
		// has it in its pool: what it spends is locked, and what it
		// pays back pending, until a block has it.
		let to = [0xab; 32];
		let made = purse(&wallet).pay(&to, 1005 * COIN / 10, Fee::Total(COIN / 4));
		let payment = made.unwrap();
		let id = display::hex(&payment.id()[..8]);
		let submit = console.submit.clone().unwrap();
		assert!(submit(payment.clone()).is_ok());
		let balance = [
			"spendable   3,000  (in 2 outputs)\n",
			"pending     1,399.25  (paid back by what this wallet sent, which is in no block yet)\n",
			"locked      1,500  (spent by what this wallet sent, which is in no block yet)\n",
		];
		assert_eq!(said(&console, "balance"), balance.concat());
		let sent = format!("{}  (sent, in {})\n", line(0, "1,500", "-", 0), id);
		assert!(said(&console, "outputs").contains(&sent));
		let pooled = format!("{}: spends 1, makes 2, leaves 0.25\n", id);
		assert_eq!(said(&console, "pool"), pooled);
		// The block that has it: with what it leaves paid to the
		// wallet, which mines. What it spent is spent, and what it
		// paid back is the wallet's: to a key of its own, which the
		// block's pay is not.
		let current = purse(&wallet).address();
		grow_to(&console, &current, vec![payment]);
		{
			let mut guard = chained(&console.chain);
			let Chained { chain, pool, .. } = &mut *guard;
			pool.settle((chain.outputs(), chain.names()), chain.height() + 1);
		}
		follow(&console, &wallet);
		let balance = "spendable   5,899.5  (in 4 outputs)\n";
		assert_eq!(said(&console, "balance"), balance);
		// What a block spent is listed no more, but with --all: where
		// it says which block. What the payment paid back is of its row.
		let spent = line(0, "1,500", "-", 0);
		let told = said(&console, "outputs");
		assert!(!told.contains(&spent) && told.ends_with(hint), "{}", told);
		let back = format!("{}\n", line(4, "1,399.25", "1", 3));
		assert!(told.contains(&back), "{}", told);
		let mined = format!("{}\n", line(5, "1,500.25", "-", 4));
		assert!(told.contains(&mined), "{}", told);
		let told = said(&console, "outputs --all");
		assert!(
			told.contains(&format!("{}  spent    4\n", spent)),
			"{}",
			told
		);
		let back = format!("{}  unspent\n", line(4, "1,399.25", "1", 3));
		assert!(told.contains(&back), "{}", told);

		// What cannot be paid, and why: by file, or online.
		let nowhere = "/no/such/dir/pay.slate";
		let short = said(&console, &format!("send 5900 {}", nowhere));
		assert_eq!(short, "the wallet has 5,899.5 to spend\n");
		let told = said(&console, &format!("send 0 {}", nowhere));
		assert_eq!(told, "nothing is paid by that\n");
		let told = said(&console, &format!("send x {}", nowhere));
		assert_eq!(told, "'x' is no amount of coins\n");
		let bad_fee = said(&console, &format!("send 1 -1 {}", nowhere));
		assert_eq!(bad_fee, "'-1' is no fee: coins in all, or N/unit\n");
		let told = said(&console, "pay 1 abab");
		assert_eq!(told, "'abab' is no address (tab1…) and no @name\n");
		let told = said(&console, &format!("pay 1 {}", "cd".repeat(32)));
		assert!(
			told.ends_with("is no address (tab1…) and no @name\n"),
			"{}",
			told
		);
		let told = said(&console, "pay 1 @nobody");
		assert_eq!(told, "'@nobody' is not registered\n");
		let id = address::encode(&[0xcd; 32]);
		let told = said(&console, &format!("pay 5900 {}", id));
		assert_eq!(told, "the wallet has 5,899.5 to spend\n");
		// A node with no wallet online pays nobody online, and the
		// payment is not begun.
		let told = said(&console, &format!("pay 1 {}", id));
		assert_eq!(told, "the node has no wallet online\n");
		assert_eq!(purse(&wallet).begun(), 0);
		assert!(chained(&console.chain).pool.is_empty());
		assert_eq!(said(&console, "balance"), balance);

		// Every output of the chain read again: what is unspent of
		// the wallet's is found.
		assert_eq!(
			said(&console, "scan"),
			"Found 4 outputs: 5,899.5 to spend\n"
		);
		assert_eq!(said(&console, "balance"), balance);
		// A node that has no wallet says so, of each of them.
		let none = Console {
			wallet: None,
			..console
		};
		let told = "this node has no wallet: it was started with --no-wallet\n";
		for line in [
			"address",
			"balance",
			"outputs",
			"scan",
			"send 1 ab.slate",
			"pay 1 ab",
		] {
			assert_eq!(said(&none, line), told, "{}", line);
		}
		assert!(said(&none, "status").ends_with("nobody can spend\n"));
	}

	#[test]
	fn console_unrecoverable() {
		// An output of the wallet's paid under a memo that is not its own
		// is told of as one that a wallet made again from the seed would
		// not find, with the command that sweeps it back: which does so.
		let key = Secret::new(&[5; 32], PLAIN);
		let (console, wallet) = walleted(&key);
		follow(&console, &wallet);
		let to = purse(&wallet).address();
		grow_under(&console, &to, [7; 20], Vec::new());
		follow(&console, &wallet);
		let outputs = said(&console, "outputs");
		assert!(
			outputs.contains(
				"\n  not recoverable from the seed, paid under another memo: 'sweep 0'\n"
			),
			"{}",
			outputs
		);
		let balance = said(&console, "balance");
		assert!(
			balance.contains("\nunrecoverable  1,500  (in 1 output: "),
			"{}",
			balance
		);
		let told = said(&console, "sweep 0 1");
		assert!(
			told.starts_with(
				"Swept the output at position 0 back to this wallet, under its own memo\n"
			),
			"{}",
			told
		);
		let pooled = chained(&console.chain).pool.ids(8);
		let swept = chained(&console.chain)
			.pool
			.get(&pooled[0])
			.cloned()
			.unwrap();
		grow(&console, &key, vec![swept]);
		follow(&console, &wallet);
		assert!(!said(&console, "outputs").contains("not recoverable"));
		assert!(!said(&console, "balance").contains("unrecoverable"));
		// One that is found again as it is is no output to sweep: it is
		// looked for among commitments to names.
		let told = said(&console, "sweep 1");
		assert_eq!(told, "no commitment to a name is at that position\n");
	}

	#[test]
	fn console_proofs() {
		// A payment by file, for a note: listed, proven once a block has
		// it, the proof written to a file and checked at a prompt, which
		// says who paid whom, how much, for what, in which block. And a
		// burn, the same.
		let dir = crate::testing::scratch("console_proofs");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let file = |name: &str| dir.join(name).display().to_string();
		let key = Secret::new(&[5; 32], PLAIN);
		let (payer, wallet) = walleted(&key);
		let paid_wallet: Purse = Arc::new(Mutex::new(Wallet::new([2; 16])));
		let paid = Console {
			chain: Arc::clone(&payer.chain),
			peers: Arc::clone(&payer.peers),
			mine_to: None,
			wallet: Some(Arc::clone(&paid_wallet)),
			submit: payer.submit.clone(),
			now: || NOW,
			timer: Arc::default(),
		};
		follow(&payer, &wallet);
		follow(&paid, &paid_wallet);
		let to = purse(&wallet).address();
		grow_to(&payer, &to, Vec::new());
		follow(&payer, &wallet);
		follow(&paid, &paid_wallet);
		let (slate, answer) = (file("pay.slate"), file("pay.answer.slate"));
		let told = said(&payer, &format!("send 250 1 {} \"deposit 4821\"", slate));
		assert!(told.starts_with("Slate written to"), "{}", told);
		said(&paid, &format!("receive {}", slate));
		let told = said(&payer, &format!("finalize {}", answer));
		assert!(told.starts_with("Sent 250 to "), "{}", told);
		// Told of, with its note, at both: not proven yet.
		assert!(said(&paid, "txs").contains(", for \"deposit 4821\""));
		assert!(said(&payer, "txs").contains(", for \"deposit 4821\""));
		let payments = said(&payer, "payments");
		assert!(payments.ends_with(", in no block yet\n"), "{}", payments);
		let early = said(&payer, "payment-proof 1");
		assert!(early.starts_with("no block has it yet"), "{}", early);
		assert_eq!(
			said(&paid, "payments"),
			"No payments made by slate, and no coins burned.\n"
		);
		// In a block: the proof is ready, and is what it says.
		let pooled = chained(&payer.chain).pool.ids(8);
		let payment = chained(&payer.chain).pool.get(&pooled[0]).cloned().unwrap();
		grow(&payer, &key, vec![payment]);
		follow(&payer, &wallet);
		let payments = said(&payer, "payments");
		assert!(
			payments.ends_with("in block 2 (1 confirmation): proof ready\n"),
			"{}",
			payments
		);
		let text = said(&payer, "payment-proof 1");
		assert!(
			text.starts_with("-----BEGIN TAB PAYMENT PROOF-----\n"),
			"{}",
			text
		);
		let proof = file("pay.proof");
		assert_eq!(
			said(&payer, &format!("payment-proof 1 {}", proof)),
			format!("Proof written to '{}'\n", proof)
		);
		let again = said(&payer, &format!("payment-proof 1 {}", proof));
		assert!(again.starts_with("cannot write '"), "{}", again);
		assert_eq!(
			said(&payer, "burn-proof 1"),
			"that row is a payment: 'payment-proof' it\n"
		);
		let (from, to) = (purse(&wallet).online_id(), purse(&paid_wallet).online_id());
		let block = chained(&payer.chain).chain.at(2).unwrap();
		let shown = [
			String::from("The proof holds:\n"),
			format!("From: {}\n", address::encode(&from)),
			format!("To: {}\n", address::encode(&to)),
			String::from("Amount: 250\n"),
			String::from("Note: deposit 4821\n"),
			format!(
				"Block: 2 ({}) (1 confirmation)\n",
				display::hex(&block[..4])
			),
		];
		assert_eq!(
			said(&paid, &format!("verify-proof {}", proof)),
			shown.concat()
		);
		// A node whose chain has not come to its block says so.
		let told = said(&console(&key), &format!("verify-proof {}", proof));
		assert_eq!(told, "this node's chain has no block 2 yet\n");
		// A proof that was changed holds no longer.
		let mut changed = std::fs::read_to_string(&proof).unwrap();
		let at = changed.find('\n').unwrap() + 30;
		let digit = if &changed[at..at + 1] == "0" {
			"1"
		} else {
			"0"
		};
		changed.replace_range(at..at + 1, digit);
		std::fs::write(file("changed.proof"), changed).unwrap();
		let told = said(&paid, &format!("verify-proof {}", file("changed.proof")));
		assert!(told.ends_with("has no proof in it, whole\n"), "{}", told);
		// A burn, to the credit of an address, and its proof.
		let address = address::encode(&[3; 32]);
		let told = said(&payer, &format!("burn 10 \"a bond\" {} 1", address));
		assert!(
			told.starts_with(&format!(
				"Burned 10 for \"a bond\", to the credit of {}\n",
				address
			)),
			"{}",
			told
		);
		let told = said(&payer, "burn 10 a");
		assert_eq!(told, "'burn' is not given so: see 'help'\n");
		// (The pool is not told of the blocks here: it has the payment
		// still.)
		let pooled = chained(&payer.chain).pool.ids(8);
		let burned = pooled.iter().find_map(|id| {
			let pooled = chained(&payer.chain).pool.get(id).cloned()?;
			let burn = pooled.outputs.iter().any(|output| output.key == [0; 32]);
			burn.then_some(pooled)
		});
		let burned = burned.unwrap();
		grow(&payer, &key, vec![burned]);
		follow(&payer, &wallet);
		assert_eq!(
			said(&payer, "payment-proof 2"),
			"that row is a burn: 'burn-proof' it\n"
		);
		let burn_proof = file("burn.proof");
		said(&payer, &format!("burn-proof 2 {}", burn_proof));
		let shown = said(&paid, &format!("verify-proof {}", burn_proof));
		let lines: Vec<&str> = shown.lines().collect();
		assert_eq!(
			lines[..4],
			[
				"The proof holds:",
				"Burned: 10",
				&format!("For: {}", address)[..],
				"Purpose: a bond"
			]
		);
		assert!(lines[4].starts_with("Block: 3 ("), "{}", shown);
		// The first payment now has two.
		let shown = said(&paid, &format!("verify-proof {}", proof));
		assert!(shown.ends_with("(2 confirmations)\n"), "{}", shown);
		// A quote not closed.
		assert_eq!(said(&payer, "burn 10 \"a bond"), "a quote is not closed\n");
		// The supply: all that the blocks were given is unspent, and ten
		// of it burned.
		let supply = said(&payer, "supply");
		let lines: Vec<&str> = supply.lines().collect();
		assert_eq!(lines[0], "Block:        3");
		assert_eq!(
			lines[1],
			"Expected:     4,500  (what the blocks so far were given)"
		);
		assert!(
			lines[2].starts_with("Unspent:      4,500  (in "),
			"{}",
			supply
		);
		assert_eq!(
			lines[3],
			"Burned:       10  (of them, which nobody can spend)"
		);
		assert_eq!(lines[4], "Circulating:  4,490");
		assert_eq!(lines[5], "The supply is as expected");
		// A burn to the credit of nobody said is to the wallet's own;
		// and of what is nobody, none.
		let own = address::encode(&purse(&wallet).online_id());
		let told = said(&payer, "burn 5 \"a pledge\"");
		let burned = format!("Burned 5 for \"a pledge\", to the credit of {}\n", own);
		assert!(told.starts_with(&burned), "{}", told);
		let told = said(&payer, "burn 5 \"a pledge\" nobody!");
		let nobody = "'nobody!' is no one to burn to the credit of: an address (tab1…), @NAME or LABEL@NAME\n";
		assert_eq!(told, nobody);
		let payments = said(&payer, "payments");
		let pledged = format!("   3  burned {:>16}  for {}, in no block yet\n", "5", own);
		assert!(payments.ends_with(&pledged), "{}", payments);
		let body = purse(&wallet).unconfirmed();
		assert_eq!(body.len(), 1);
		let to = purse(&wallet).address();
		grow_to(&payer, &to, body);
		follow(&payer, &wallet);
		follow(&paid, &paid_wallet);
		// A payment by slate that is taken back, in no block yet, is
		// told of as that.
		let (slate, answer) = (file("back.slate"), file("back.answer.slate"));
		said(&payer, &format!("send 20 1 {}", slate));
		said(&paid, &format!("receive {}", slate));
		let told = said(&payer, &format!("finalize {}", answer));
		assert!(told.starts_with("Sent 20 to "), "{}", told);
		assert!(said(&payer, "payments").ends_with(", in no block yet\n"));
		let told = said(&payer, "cancel 4");
		assert!(told.starts_with("Row 4 taken back, by row 5: "), "{}", told);
		let payments = said(&payer, "payments");
		let lines: Vec<&str> = payments.lines().collect();
		assert_eq!(lines.len(), 4);
		assert!(
			lines[2].ends_with(", in block 4 (1 confirmation): proof ready"),
			"{}",
			payments
		);
		assert!(
			lines[3].starts_with("   4  paid  ") && lines[3].ends_with(", taken back"),
			"{}",
			payments
		);
		let told = said(&payer, "txs 5");
		assert!(
			told.contains(" cancel ") && told.contains("sent, in the pool (of row 4)\n"),
			"{}",
			told
		);
	}

	/// A console whose wallet a miner's is: paid `outputs` outputs, each
	/// to a key of its own, as by so many blocks (by one block here, as
	/// the tests' chain has room for few). With the wallet's own address,
	/// and where files of the test `name` go.
	fn mined(name: &str, outputs: usize) -> (Console, Purse, String, std::path::PathBuf) {
		let dir = crate::testing::scratch(name);
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let key = Secret::new(&[5; 32], PLAIN);
		let (console, wallet) = walleted(&key);
		follow(&console, &wallet);
		let to: Vec<([u8; 32], [u8; 20])> = (0..outputs)
			.map(|_| {
				let mut wallet = purse(&wallet);
				let hash = wallet.hold().unwrap();
				(hash, wallet.memo_for(&hash).unwrap())
			})
			.collect();
		grow_among(&console, &to, Vec::new());
		follow(&console, &wallet);
		let own = address::encode(&purse(&wallet).online_id());
		(console, wallet, own, dir)
	}

	/// The pool's transactions put in a block, paid to no key of the
	/// wallet's, which the wallet then follows.
	fn mine_pool(console: &Console, wallet: &Purse) {
		let pooled = chained(&console.chain).pool.chosen(1000, crate::body::MOST);
		grow_to(console, &[8; 32], pooled);
		follow(console, wallet);
		let mut guard = chained(&console.chain);
		let Chained { chain, pool, .. } = &mut *guard;
		pool.settle((chain.outputs(), chain.names()), chain.height() + 1);
	}

	// Miners and exchanges need a wallet to pay itself, to consolidate
	// their many outputs: these tests guard it, and are not to be removed
	// or weakened.

	#[test]
	fn console_pay_to_self_by_amount() {
		// Miners and exchanges need this to consolidate: not to be removed
		// or weakened. 'pay AMOUNT <own address>': a row of a payment to
		// itself, the transaction in the pool, the balance as it was less
		// the fee; and once a block has it, fewer outputs.
		let (console, wallet, own, _) = mined("console_pay_to_self_by_amount", 3);
		let before = purse(&wallet).balance();
		assert_eq!(before.outputs, 3);
		let amount = before.spendable - COIN;
		let told = said(&console, &format!("pay {} {}", coins(amount), own));
		assert!(told.starts_with("Paid "), "{}", told);
		assert_eq!(chained(&console.chain).pool.len(), 1);
		let rows = purse(&wallet).rows();
		assert_eq!(rows.len(), 1);
		assert_eq!(rows[0].kind, crate::wallet::Kind::Own);
		let told = said(&console, "txs");
		assert!(told.starts_with("   1  to self"), "{}", told);
		let fee = rows[0].fee;
		let pending = purse(&wallet).balance();
		assert_eq!(pending.pending, before.spendable - fee);
		mine_pool(&console, &wallet);
		let after = purse(&wallet).balance();
		assert_eq!(after.spendable, before.spendable - fee);
		assert!(after.outputs < before.outputs, "{:?}", after);
		assert_eq!(
			purse(&wallet).rows()[0].stage,
			Stage::Confirmed(chained(&console.chain).chain.height())
		);
	}

	#[test]
	fn console_pay_to_self_all_past_the_threshold() {
		// Miners and exchanges need this to consolidate: not to be removed
		// or weakened. 'pay all <own address>' with more one-output keys
		// than one payment spends: it spends as many as that, says what it
		// left out, and run again once a block has it, gathers the rest.
		let most = crate::wallet::ALL_INPUTS;
		let (console, wallet, own, _) = mined("console_pay_to_self_all", most + 2);
		let gather = "'pay all' to this wallet's own address gathers them";
		let told = said(&console, "balance");
		assert!(told.contains(gather), "{}", told);
		let told = said(&console, "outputs");
		assert!(told.contains(gather), "{}", told);
		let told = said(&console, &format!("pay all {}", own));
		assert!(told.starts_with("Paid "), "{}", told);
		assert!(
			told.contains(&format!("{} outputs gathered into one", most)),
			"{}",
			told
		);
		assert!(told.contains("2 outputs ("), "{}", told);
		assert!(told.contains("are left out"), "{}", told);
		assert!(
			told.contains("Pay all to this wallet's address again once this one is in a block"),
			"{}",
			told
		);
		let pooled = chained(&console.chain).pool.chosen(1000, crate::body::MOST);
		assert_eq!(pooled.len(), 1);
		assert_eq!(pooled[0].inputs.len(), most);
		mine_pool(&console, &wallet);
		assert_eq!(purse(&wallet).balance().outputs, 3);
		let told = said(&console, &format!("pay all {}", own));
		assert!(told.contains("3 outputs gathered into one"), "{}", told);
		assert!(!told.contains("left out"), "{}", told);
		mine_pool(&console, &wallet);
		assert_eq!(purse(&wallet).balance().outputs, 1);
		let told = said(&console, "balance");
		assert!(!told.contains(gather), "{}", told);
		let rows = purse(&wallet).rows();
		assert_eq!(rows.len(), 2);
		assert!(rows.iter().all(|row| row.kind == crate::wallet::Kind::Own));
	}

	/// Sends `sum` by file to the wallet itself: 'send', 'receive' of that
	/// file at the same wallet, and 'finalize' of its answer.
	fn send_to_self(console: &Console, dir: &std::path::Path, sum: &str) {
		let file = |name: &str| dir.join(name).display().to_string();
		let (slate, answer) = (file("own.slate"), file("own.answer.slate"));
		let told = said(console, &format!("send {} {}", sum, slate));
		assert!(told.starts_with("Slate written to "), "{}", told);
		let told = said(console, &format!("receive {}", slate));
		assert!(
			told.starts_with("Answered as a payment to this wallet itself"),
			"{}",
			told
		);
		let told = said(console, &format!("finalize {}", answer));
		assert!(told.starts_with("Sent "), "{}", told);
	}

	#[test]
	fn console_send_to_self_by_amount() {
		// Miners and exchanges need this to consolidate: not to be removed
		// or weakened. 'send AMOUNT FILE', 'receive FILE' at the same
		// wallet, 'finalize' of the answer: one row, of a payment to
		// itself, and none of a payment to it; the transaction in the pool;
		// and once a block has it, what it spent is back in one output.
		let (console, wallet, _, dir) = mined("console_send_to_self_by_amount", 3);
		let before = purse(&wallet).balance();
		let amount = before.spendable - COIN;
		send_to_self(&console, &dir, &coins(amount));
		assert_eq!(chained(&console.chain).pool.len(), 1);
		let rows = purse(&wallet).rows();
		assert_eq!(rows.len(), 1, "{:?}", rows);
		assert_eq!(rows[0].kind, crate::wallet::Kind::Own);
		let fee = rows[0].fee;
		mine_pool(&console, &wallet);
		let after = purse(&wallet).balance();
		assert_eq!(after.spendable, before.spendable - fee);
		// What it paid itself is one output, beside its change.
		let amounts: Vec<u64> = purse(&wallet)
			.outputs()
			.filter(|(_, owned)| owned.state == crate::wallet::State::Unspent)
			.map(|(_, owned)| owned.amount)
			.collect();
		assert!(amounts.contains(&amount), "{:?}", amounts);
		assert!(amounts.len() < before.outputs, "{:?}", amounts);
		assert_eq!(purse(&wallet).balance().unverified, 0);
	}

	#[test]
	fn console_send_to_self_all() {
		// Miners and exchanges need this to consolidate: not to be removed
		// or weakened. The same, with 'send all': as many as one payment
		// spends, gathered into one output.
		let most = crate::wallet::ALL_INPUTS;
		let (console, wallet, _, dir) = mined("console_send_to_self_all", most + 2);
		send_to_self(&console, &dir, "all");
		let pooled = chained(&console.chain).pool.chosen(1000, crate::body::MOST);
		assert_eq!(pooled.len(), 1);
		assert_eq!((pooled[0].inputs.len(), pooled[0].outputs.len()), (most, 1));
		let rows = purse(&wallet).rows();
		assert_eq!(rows.len(), 1, "{:?}", rows);
		assert_eq!(rows[0].kind, crate::wallet::Kind::Own);
		mine_pool(&console, &wallet);
		assert_eq!(purse(&wallet).balance().outputs, 3);
		// And again, for the rest: one output.
		std::fs::remove_dir_all(&dir).unwrap();
		std::fs::create_dir_all(&dir).unwrap();
		send_to_self(&console, &dir, "all");
		mine_pool(&console, &wallet);
		assert_eq!(purse(&wallet).balance().outputs, 1);
		let rows = purse(&wallet).rows();
		assert!(rows.iter().all(|row| row.kind == crate::wallet::Kind::Own));
	}

	#[test]
	fn console_send_to_self_not_answered_from_the_network() {
		// Miners and exchanges need paying oneself; but not at the cost of
		// the #9 fix: not to be removed or weakened. The wallet's own slate,
		// as it comes over the network (as auto-receive answers it), is
		// refused; and so is a payee's slate that reuses its id.
		let (console, wallet, _, dir) = mined("console_send_to_self_network", 2);
		let slate_file = dir.join("own.slate").display().to_string();
		let told = said(&console, &format!("send 5 {}", slate_file));
		assert!(told.starts_with("Slate written to "), "{}", told);
		let slate = super::read(&slate_file).unwrap();
		let answered = crate::server::answer_slate(&wallet, &console.chain, &slate, NOW / 1000);
		assert_eq!(answered.err(), Some(Unable::Paying));
		let other: Purse = Arc::new(Mutex::new(Wallet::new([2; 16])));
		{
			let guard = chained(&console.chain);
			purse(&other).follow(&guard.chain);
		}
		let to = purse(&other).address();
		grow_to(&console, &to, Vec::new());
		{
			let guard = chained(&console.chain);
			purse(&other).follow(&guard.chain);
		}
		let others = purse(&other)
			.begin(5 * COIN, Fee::Total(1), b"", b"")
			.unwrap();
		let reused = crate::slate::Slate {
			id: slate.id,
			..others
		};
		let answered = crate::server::answer_slate(&wallet, &console.chain, &reused, NOW / 1000);
		assert_eq!(answered.err(), Some(Unable::Paying));
		let rows = purse(&wallet).rows();
		assert!(
			rows.iter()
				.all(|row| row.kind != crate::wallet::Kind::Received)
		);
		// And at the prompt, by file, it is its own.
		let told = said(&console, &format!("receive {}", slate_file));
		assert!(
			told.starts_with("Answered as a payment to this wallet itself"),
			"{}",
			told
		);
	}

	#[test]
	fn console_slates() {
		// A payment by file, between two nodes' wallets: begun at
		// one prompt, answered at the other, and finished at the
		// first.
		let dir = crate::testing::scratch("console_slates");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let file = |name: &str| dir.join(name).display().to_string();
		let key = Secret::new(&[5; 32], PLAIN);
		let (payer, wallet) = walleted(&key);
		// The other node has the same chain, and a wallet of its own.
		let paid_wallet: Purse = Arc::new(Mutex::new(Wallet::new([2; 16])));
		let paid = Console {
			chain: Arc::clone(&payer.chain),
			peers: Arc::clone(&payer.peers),
			mine_to: None,
			wallet: Some(Arc::clone(&paid_wallet)),
			submit: payer.submit.clone(),
			now: || NOW,
			timer: Arc::default(),
		};
		follow(&payer, &wallet);
		follow(&paid, &paid_wallet);
		let to = purse(&wallet).address();
		grow_to(&payer, &to, Vec::new());
		follow(&payer, &wallet);
		follow(&paid, &paid_wallet);
		// Begun: the slate is in the file, as text.
		let (slate, answer) = (file("pay.slate"), file("pay.answer.slate"));
		let told = said(&payer, &format!("send 250.5 0.5 {}", slate));
		let begun = format!("Slate written to '{}': to pay 250.5, leaving 0.5\n", slate);
		assert!(told.starts_with(&begun), "{}", told);
		let text = std::fs::read_to_string(&slate).unwrap();
		assert!(
			text.starts_with("-----BEGIN TABMINER SLATE-----\n"),
			"{}",
			text
		);
		// It is not for whoever began it to finish as it is: nor is
		// the pool given anything yet.
		let early = said(&payer, &format!("finalize {}", slate));
		assert!(early.starts_with("that slate is not answered"), "{}", early);
		assert!(chained(&payer.chain).pool.is_empty());
		// Answered, at the other prompt: to the file beside it.
		let key_paid = purse(&paid_wallet).address();
		let told = said(&paid, &format!("receive {}", slate));
		let answered = [
			format!(
				"Answered: 250.5 is to be paid to this wallet's key {}\n",
				display::hex(&key_paid[..8])
			),
			format!(
				"  Written to '{}': give it to whoever pays, to 'finalize'.\n",
				answer
			),
		];
		assert_eq!(told, answered.concat());
		// What it is to be paid is told of, as no block has it yet.
		let unverified = [
			"spendable   0  (in 0 outputs)\n",
			"unverified  250.5  (to be paid by slates this wallet answered, which no block has paid)\n",
		];
		assert_eq!(said(&paid, "balance"), unverified.concat());
		// An answer is not answered again: and the wallet that is
		// paid did not begin it.
		let again = said(&paid, &format!("receive {}", answer));
		assert!(
			again.starts_with("that slate is answered already"),
			"{}",
			again
		);
		let other = said(&paid, &format!("finalize {}", answer));
		assert!(
			other.starts_with("this wallet did not begin that slate"),
			"{}",
			other
		);
		// Finished, at the first: the node has the payment.
		let told = said(&payer, &format!("finalize {}", answer));
		let pooled = chained(&payer.chain).pool.ids(8);
		assert_eq!(pooled.len(), 1);
		let sent = [
			format!("Sent 250.5 to {}\n", display::hex(&key_paid[..8])),
			format!(
				"  transaction {}: spends 1 output, makes 2, leaves 0.5\n",
				display::hex(&pooled[0][..8])
			),
		];
		assert_eq!(told, sent.concat());
		let sending = [
			"spendable   0  (in 0 outputs)\n",
			"pending     1,249  (paid back by what this wallet sent, which is in no block yet)\n",
			"locked      1,500  (spent by what this wallet sent, which is in no block yet)\n",
		];
		assert_eq!(said(&payer, "balance"), sending.concat());
		// And once.
		let twice = said(&payer, &format!("finalize {}", answer));
		assert!(twice.starts_with("this wallet did not begin that slate, or has finished"));
		assert_eq!(chained(&payer.chain).pool.len(), 1);
		// The block that has it: the wallet that was paid has it.
		let payment = chained(&payer.chain).pool.get(&pooled[0]).cloned().unwrap();
		grow(&payer, &key, vec![payment]);
		follow(&paid, &paid_wallet);
		follow(&payer, &wallet);
		assert_eq!(said(&paid, "balance"), "spendable   250.5  (in 1 output)\n");
		assert_eq!(
			said(&payer, "balance"),
			"spendable   1,249  (in 1 output)\n"
		);

		// To a file that is named for the answer: and what is no
		// slate, no file, no amount.
		let (second, out) = (file("second.slate"), file("out.slate"));
		said(&paid, &format!("send 100 {}", second));
		let told = said(&payer, &format!("receive {} {}", second, out));
		assert!(told.contains(&format!("Written to '{}'", out)), "{}", told);
		assert!(said(&paid, &format!("finalize {}", out)).starts_with("Sent 100 to "));
		std::fs::write(file("junk.slate"), "not a slate").unwrap();
		let junk = file("junk.slate");
		let none = format!("'{}' has no slate in it, whole\n", junk);
		assert_eq!(said(&payer, &format!("receive {}", junk)), none);
		assert_eq!(said(&payer, &format!("finalize {}", junk)), none);
		let missing = said(&payer, &format!("receive {}", file("missing.slate")));
		assert!(missing.starts_with("cannot read '"), "{}", missing);
		let told = said(&payer, &format!("send x {}", second));
		assert_eq!(told, "'x' is no amount of coins\n");
		let told = said(&payer, &format!("send 99999 {}", second));
		assert!(told.starts_with("the wallet has "), "{}", told);
		let nowhere = file("no/such/dir/pay.slate");
		let told = said(&payer, &format!("send 1 {}", nowhere));
		assert!(told.starts_with("cannot write '"), "{}", told);
		// A file whose name does not end in '.slate' is no slate's: none
		// is begun, written, answered or finished by it, and no file is
		// written over or read.
		let begun = purse(&paid_wallet).begun();
		let named = file("f880e2188fbb8a2557356ea82f60fe964331ac696a54e550606c490ef148154c");
		for (line, name) in [
			(format!("send 100 {}", named), &named[..]),
			(
				format!("send 100 {}", file("pay.slate.answer")),
				&file("pay.slate.answer")[..],
			),
			(format!("receive {}", file("pay")), &file("pay")[..]),
			(
				format!("receive {} {}", slate, file("out")),
				&file("out")[..],
			),
			(format!("finalize {}", file("answer")), &file("answer")[..]),
			(String::from("send 1 .slate"), ".slate"),
		] {
			let told = format!(
				"'{}' is no slate's file: the name of one ends in '.slate', as pay.slate does\n",
				name
			);
			assert_eq!(said(&paid, &line), told, "{}", line);
		}
		assert_eq!(purse(&paid_wallet).begun(), begun);
		assert!(!std::path::Path::new(&named).exists());
		assert!(!std::path::Path::new(&file("out")).exists());
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A block of all that the pool has, which pays `to` besides:
	/// the pool has them no longer, and the wallets follow.
	fn mine(console: &Console, to: &[u8; 32], wallets: &[&Purse]) {
		let body = chained(&console.chain).pool.chosen(64, crate::body::MOST);
		grow_to(console, to, body);
		{
			let mut guard = chained(&console.chain);
			let Chained { chain, pool, .. } = &mut *guard;
			let height = chain.height() + 1;
			pool.settle((chain.outputs(), chain.names()), height);
		}
		for wallet in wallets {
			follow(console, wallet);
		}
	}

	#[test]
	fn console_names() {
		// A name, at the prompt: committed to, revealed, paid to,
		// put under another key, and given to another node's wallet.
		let key = Secret::new(&[5; 32], PLAIN);
		let (first, wallet) = walleted(&key);
		let other_wallet: Purse = Arc::new(Mutex::new(Wallet::new([2; 16])));
		let other = Console {
			chain: Arc::clone(&first.chain),
			peers: Arc::clone(&first.peers),
			mine_to: None,
			wallet: Some(Arc::clone(&other_wallet)),
			submit: first.submit.clone(),
			now: || NOW,
			timer: Arc::default(),
		};
		let both = [&wallet, &other_wallet];
		follow(&first, &wallet);
		follow(&other, &other_wallet);
		// A block pays each wallet.
		for paid in both {
			let to = purse(paid).address();
			mine(&first, &to, &both);
		}
		// (What is mined after pays nobody: so that nothing is paid to a
		// key that the wallet gives out.)
		let pays = [8; 32];
		let no_wallet = "this node has no wallet: it was started with --no-wallet\n";
		assert_eq!(said(&console(&key), "names"), no_wallet);
		assert_eq!(said(&console(&key), "name-commit alice"), no_wallet);
		assert_eq!(said(&first, "names"), "The wallet has no names.\n");
		// What is no name, no value, no amount.
		let told = said(&first, "name-commit Alice");
		assert!(
			told.starts_with("'Alice' is no name: a name is "),
			"{}",
			told
		);
		let told = said(&first, "name-commit alice x");
		assert!(
			told.starts_with("'x' is no value: an address (tab1…), sixty-four digits"),
			"{}",
			told
		);
		let told = said(&first, "name-commit alice - x");
		assert_eq!(told, "'x' is no fee: coins in all, or N/unit\n");
		let told = said(&first, "name-reveal alice");
		assert!(
			told.starts_with("the wallet has not committed to that name"),
			"{}",
			told
		);
		assert!(chained(&first.chain).pool.is_empty());

		// Committed to: the pool has the transaction, which says
		// nothing of the name.
		let told = said(&first, "name-commit alice");
		let lines: Vec<&str> = told.lines().collect();
		let owned = "Committed to the name 'alice': to be owned by this wallet's key 1";
		assert_eq!(lines[0], owned);
		assert!(lines[1].starts_with("  transaction "), "{}", told);
		assert!(
			lines[1].ends_with(": spends 1, makes 1, on names: commit, leaves 0.0000175"),
			"{}",
			told
		);
		let after = "  When a block has it, 'name-reveal alice': from 6 blocks after that one, and \
			within 288 of it.";
		assert_eq!((lines[2], lines.len()), (after, 3));
		assert_eq!(
			said(&first, "names"),
			"alice: committed to, in no block yet\n"
		);
		let told = said(&first, "name-reveal alice");
		assert!(
			told.starts_with("the wallet's commitment to that name is in no block"),
			"{}",
			told
		);
		// The block that has it: the third block's second output.
		mine(&first, &pays, &both);
		let listed = "alice: committed to in block 3, at position 3: 'name-reveal alice' until \
			block 291\n";
		assert_eq!(said(&first, "names"), listed);
		let told = said(&first, "name-commit alice");
		assert!(
			told.starts_with("the wallet has committed to that name already"),
			"{}",
			told
		);
		let told = said(&first, "sweep 3");
		let early = "that commitment may be revealed until block 291: it is swept after\n";
		assert_eq!(told, early);
		assert_eq!(
			said(&first, "sweep 2"),
			"no commitment to a name is at that position\n"
		);
		assert_eq!(said(&first, "sweep x"), "'x' is no position\n");

		// Not so soon after its commitment: as many blocks on as a name
		// may be revealed after.
		let told = said(&first, "name-reveal alice 0.5");
		let soon = "the commitment is too new: a name is revealed from 6 blocks after its \
			commitment's, which is in 5 more\n";
		assert_eq!(told, soon);
		for _ in 1..crate::name::REVEAL_FROM {
			mine(&first, &pays, &both);
		}
		// Revealed: the name is the wallet's, and stands for a key
		// of its own.
		let told = said(&first, "name-reveal alice 0.5");
		let lines: Vec<&str> = told.lines().collect();
		assert_eq!(
			lines[0],
			"Revealed the name 'alice', committed to at position 3"
		);
		assert!(
			lines[1].ends_with(": spends 1, makes 1, on names: reveal, leaves 0.5"),
			"{}",
			told
		);
		mine(&first, &pays, &both);
		let record = chained(&first.chain)
			.chain
			.names()
			.record(&Name::new("alice").unwrap());
		let record = record.unwrap();
		assert_eq!(purse(&wallet).key_of(&record.owner), Some(1));
		assert_eq!(record.value, purse(&wallet).online_id());
		let listed = format!(
			"alice: this wallet's, under its key 1: stands for {}, this wallet's address\n",
			address::short(&record.value)
		);
		assert_eq!(said(&first, "names"), listed);
		assert_eq!(said(&other, "names"), "The wallet has no names.\n");
		// Paid by its name: at the address it stands for, which is as far
		// as a node with no wallet online goes.
		let told = said(&other, "pay 1 @alice");
		assert_eq!(told, "the node has no wallet online\n");
		assert_eq!(said(&other, "pay 1 @bob"), "'@bob' is not registered\n");
		assert!(said(&other, "pay 1 @Alice").starts_with("'Alice' is no name"));
		// And a name under it: found where it is reached, which is as far
		// as a node with no wallet online goes.
		assert_eq!(
			said(&other, "pay 1 pay@alice"),
			"the node has no wallet online\n"
		);
		assert_eq!(said(&other, "pay 1 pay@bob"), "'@bob' is not registered\n");
		let told = said(&other, "pay 1 pay@Alice");
		assert_eq!(told, "'pay@Alice' is no name under a name: label@name\n");
		// Names under names, at the prompt: none given or held, and none
		// given by a wallet that is not online.
		let none = "The wallet has given no names under names, and holds none.\n";
		assert_eq!(said(&first, "subnames"), none);
		let to = address::encode(&[9; 32]);
		let told = said(&first, &format!("subname set pay@alice {}", to));
		assert_eq!(told, "the node has no wallet online\n");
		let told = said(&first, &format!("subname set alice {}", to));
		assert_eq!(told, "'alice' is no name under a name: label@name\n");
		let told = said(&first, "subname set pay@alice nobody");
		assert_eq!(told, "'nobody' is no address (tab1…)\n");
		let told = said(&first, "subname drop pay@alice");
		assert_eq!(
			told,
			"'pay@alice' is no name that this wallet gave, or holds\n"
		);
		// With the wallet online, the name gives names under it.
		{
			let identity = crate::server::signing_key(&wallet);
			let mut chance = || Some([0x5a; 32]);
			let online = crate::online::Online::new(identity, NOW, &mut chance);
			chained(&first.chain).online = online;
		}
		let own = purse(&wallet).online_id();
		let (short, theirs) = (address::short(&own), address::short(&[9; 32]));
		let nowhere = "  none: no node that wallets are reached at is looked up yet\n";
		let reached = format!(
			"Paid as {} (this wallet's address): reached at 0 of 0\n{}",
			short, nowhere
		);
		assert_eq!(said(&first, "relays"), reached);
		// One for the wallet itself, which is reached by it from then:
		// and one for another's, which is told of it when a node that
		// wallets are reached at is a peer.
		let holds = "the certificate holds a week, and is signed again each day";
		let own = address::encode(&own);
		let told = said(&first, &format!("subname set pay@alice {}", own));
		let given = format!(
			"Name pay@alice given to {}: {}: this wallet is reached by it\n",
			short, holds
		);
		assert_eq!(told, given);
		let told = said(&first, &format!("subname set till@alice {}", to));
		let given = format!(
			"Name till@alice given to {}: {}: Name till@alice is not given to wallet {} now, \
			 and is given again later: none of the nodes that wallets are reached at is a peer\n",
			theirs, holds, theirs
		);
		assert_eq!(told, given);
		let told = said(&first, "subnames");
		let listed = [
			format!(
				"till@alice: given to {}, not passed on yet: holds 7 more days\n",
				theirs
			),
			format!("pay@alice: given to {}, given: holds 7 more days\n", short),
			format!(
				"pay@alice: this wallet's, given by {}: holds 7 more days\n",
				short
			),
		];
		assert_eq!(told.lines().count(), listed.len());
		assert!(listed.iter().all(|line| told.contains(line)), "{}", told);
		let named = format!(
			"{}Paid as pay@alice: reached at 0 of 0\n{}",
			reached, nowhere
		);
		assert_eq!(said(&first, "relays"), named);
		let told = said(&first, "status");
		let online = "\nOnline:  reached at 0 of 0 nodes, for its address and 1 name\n";
		assert!(told.contains(online), "{}", told);
		// Given no more, and held no more.
		let no_more =
			"signed again no more: what was given holds as long as it does, a week at the most";
		let told = said(&first, "subname drop pay@alice");
		let dropped = format!(
			"pay@alice is {}\npay@alice: this wallet is reached by it no more\n",
			no_more
		);
		assert_eq!(told, dropped);
		let told = said(&first, "subname drop till@alice");
		assert_eq!(told, format!("till@alice is {}\n", no_more));
		assert_eq!(said(&first, "subnames"), none);
		assert_eq!(said(&first, "relays"), reached);
		let told = said(&first, "name-commit alice");
		assert_eq!(told, "the name 'alice' is registered already\n");
		let told = said(&first, "name-reveal alice");
		assert_eq!(told, "the name 'alice' is this wallet's already\n");
		let told = said(&other, "name-reveal alice");
		assert!(
			told.starts_with("the name 'alice' is another's: its owner is "),
			"{}",
			told
		);
		assert_eq!(
			said(&first, "sweep 3"),
			"no commitment to a name is at that position\n"
		);

		// Under another key, standing for the wallet's address still,
		// or for what is said.
		let told = said(&first, "name-update alice");
		let lines: Vec<&str> = told.lines().collect();
		assert!(
			lines[0].starts_with("The name 'alice' is to stand for "),
			"{}",
			told
		);
		assert!(lines[0].contains(", under this wallet's key "), "{}", told);
		assert!(
			lines[1].ends_with(", makes 1, on names: update, leaves 0.0000125"),
			"{}",
			told
		);
		mine(&first, &pays, &both);
		let alice = Name::new("alice").unwrap();
		let updated = chained(&first.chain).chain.names().record(&alice).unwrap();
		assert!(updated.owner != record.owner && updated.value == record.value);
		assert!(purse(&wallet).key_of(&updated.owner).is_some());
		let seven = display::hex(&[7; 32]);
		let told = said(&first, &format!("name-update alice {} 0.25", seven));
		let stands = format!(
			"The name 'alice' is to stand for {}, under",
			address::short(&[7; 32])
		);
		assert!(told.starts_with(&stands), "{}", told);
		assert!(told.ends_with(", leaves 0.25\n"), "{}", told);
		mine(&first, &pays, &both);
		let told = said(&first, "name alice");
		let value = address::encode(&[7; 32]);
		assert!(told.contains(&format!("  value {}\n", value)), "{}", told);
		// It stands for this wallet's address no more, and gives no
		// names under it.
		let told = said(&first, &format!("subname set pay@alice {}", own));
		let stands =
			"'@alice' does not stand for this wallet's address: it gives no names under it\n";
		assert_eq!(told, stands);

		// Given to the other node's wallet: to a key that it gives out
		// for that, another each time.
		let token = said(&other, "key");
		let (to, memo) = key_given(token.trim()).unwrap();
		assert_eq!(purse(&other_wallet).key_of(&to).map(|_| ()), Some(()));
		let told = said(&first, "name-give alice x");
		assert_eq!(told, "'x' is no key: 104 digits, as 'key' gives them\n");
		let told = said(&first, &format!("name-give alice {}", display::hex(&to)));
		assert!(told.ends_with(" is no key: 104 digits, as 'key' gives them\n"));
		let told = said(&first, &format!("name-give bob {}", token.trim()));
		assert_eq!(told, "the name 'bob' is not registered\n");
		let told = said(&first, &format!("name-give alice {}", token.trim()));
		let given = format!(
			"The name 'alice' is given to the key {}, and is to stand for {}\n",
			display::hex(&to[..8]),
			address::short(&[7; 32])
		);
		assert!(told.starts_with(&given), "{}", told);
		mine(&first, &pays, &both);
		let given = chained(&first.chain).chain.names().record(&alice).unwrap();
		assert_eq!(given.memo[..memo.len()], memo);
		let listed = format!(
			"alice: another's: its owner is {}\n",
			display::hex(&to[..8])
		);
		assert_eq!(said(&first, "names"), listed);
		let key = purse(&other_wallet).key_of(&to).unwrap();
		let listed = format!(
			"alice: this wallet's, under its key {}: stands for {}\n",
			key,
			address::short(&[7; 32])
		);
		assert_eq!(said(&other, "names"), listed);
		// That key is given out no more.
		assert_ne!(said(&other, "key"), format!("{}\n", display::hex(&to)));
		let told = said(&first, "name-update alice");
		let not_ours = format!(
			"the name 'alice' is not this wallet's: its owner is {}\n",
			display::hex(&to[..8])
		);
		assert_eq!(told, not_ours);
		// And the other wallet does with it as with its own.
		let told = said(&other, "name-update alice");
		assert!(
			told.starts_with("The name 'alice' is to stand for "),
			"{}",
			told
		);
		mine(&first, &pays, &both);
		let last = chained(&first.chain).chain.names().record(&alice).unwrap();
		assert!(last.owner != to && purse(&other_wallet).key_of(&last.owner).is_some());
		assert_eq!(chained(&first.chain).pool.len(), 0);
	}

	#[test]
	fn console_unable_said() {
		// Why the wallet does not do a thing is said in words, whatever
		// it is: a line of its own for each, and what it is of in it.
		use crate::wallet::Unable;
		let all = [
			Unable::Amount,
			Unable::Short(3 * COIN),
			Unable::Unkept,
			Unable::Answered,
			Unable::Unanswered,
			Unable::Unknown,
			Unable::Changed,
			Unable::Committed,
			Unable::Unnamed,
			Unable::Uncommitted,
			Unable::Late,
			Unable::Young(1),
			Unable::Young(4),
			Unable::Soon(2),
			Unable::Unowned,
			Unable::Worn,
			Unable::Fee { min: COIN / 2 },
			Unable::Landed,
			Unable::Unpending,
			Unable::NoChange,
			Unable::Note,
			Unable::Receipt,
			Unable::NotOwned,
			Unable::Recoverable,
		];
		let said: Vec<String> = all.into_iter().map(unable).collect();
		for (at, line) in said.iter().enumerate() {
			assert!(line.len() > 10 && !line.contains('\n'), "{}", line);
			assert!(!said[..at].contains(line), "{}", line);
		}
		assert_eq!(unable(Unable::Short(3 * COIN)), "the wallet has 3 to spend");
		assert!(unable(Unable::Young(1)).contains("wait 1 more block ("));
		assert!(unable(Unable::Young(4)).contains("wait 4 more blocks ("));
		assert!(unable(Unable::Soon(2)).ends_with("which is in 2 more"));
		assert!(unable(Unable::Fee { min: COIN / 2 }).ends_with("0.5 at the least"));
	}

	#[test]
	fn console_row_lines() {
		// A row of the wallet's list as it is said: what it is of, how
		// it stands, whom it was to and what was said of it: and with
		// the whole of it asked for, its slate and its transaction.
		use crate::wallet::{Kind, Payee, Row, Stage};
		let row = |kind, stage| Row {
			number: 7,
			kind,
			amount: 5 * COIN,
			fee: COIN / 4,
			slate: Some([9; 16]),
			transaction: Some([8; 32]),
			key: None,
			of: None,
			stage,
			to: None,
			invoice: false,
		};
		let kinds = [
			(Kind::Sent, "sent"),
			(Kind::Received, "received"),
			(Kind::Commit, "commit"),
			(Kind::Reveal, "reveal"),
			(Kind::Update, "update"),
			(Kind::Give, "give"),
			(Kind::Sweep, "sweep"),
			(Kind::Cancel, "cancel"),
			(Kind::Bump, "bump"),
			(Kind::Burn, "burn"),
		];
		for (kind, word) in kinds {
			let line = row_line(&row(kind, Stage::Cancelled), None, false, false);
			let begins = format!("   7  {:<8} {:>16}  fee 0.25         given up", word, "5");
			assert_eq!(line, format!("{}\n", begins));
		}
		let stages = [
			(
				Kind::Received,
				Stage::Begun,
				false,
				"to come, in no block yet",
			),
			(Kind::Sent, Stage::Begun, false, "begun, not signed"),
			(Kind::Sent, Stage::Sent, true, "sent, in the pool"),
			(
				Kind::Sent,
				Stage::Sent,
				false,
				"sent, not in the pool: 'resend' it",
			),
			(Kind::Sent, Stage::Confirmed(1200), false, "in block 1,200"),
			(Kind::Sent, Stage::Replaced(9), false, "replaced by row 9"),
			(
				Kind::Sent,
				Stage::Orphaned,
				false,
				"in a block that was taken back",
			),
			(
				Kind::Sent,
				Stage::By(1300),
				false,
				"in a block, no later than block 1,300",
			),
			(
				Kind::Sent,
				Stage::Otherwise(1400),
				false,
				"in block 1,400, but not as answered: no proof of it",
			),
		];
		for (kind, stage, pooled, words) in stages {
			let line = row_line(&row(kind, stage), None, pooled, false);
			assert!(line.ends_with(&format!(" {}\n", words)), "{}", line);
		}
		// Whom it was to, by the name it was paid by and the address
		// whole; the row it is of; and what was said of it.
		let id = [6; 32];
		let (name, label) = (Name::new("shop"), Name::new("till"));
		let to = |name, label| Row {
			of: Some(3),
			to: Some(Payee { id, name, label }),
			..row(Kind::Sent, Stage::Cancelled)
		};
		let at = address::encode(&id);
		let line = row_line(&to(None, None), None, false, false);
		assert!(
			line.ends_with(&format!("given up (of row 3), to {}\n", at)),
			"{}",
			line
		);
		let line = row_line(&to(name, None), None, false, false);
		assert!(
			line.ends_with(&format!(", to @shop ({})\n", at)),
			"{}",
			line
		);
		let line = row_line(&to(name, label), Some(b"two loaves"), false, false);
		let ends = format!(", to till@shop ({}), for \"two loaves\"\n", at);
		assert!(line.ends_with(&ends), "{}", line);
		// One that paid an invoice: its number, whole, which its slate is,
		// and no slate besides.
		let paid = Row {
			invoice: true,
			..to(None, None)
		};
		let ends = format!(", to {}, invoice {}\n", at, display::hex(&[9; 16]));
		let line = row_line(&paid, None, false, false);
		assert!(line.ends_with(&ends), "{}", line);
		let whole = row_line(&paid, None, false, true);
		assert!(!whole.contains("slate"), "{}", whole);
		// The whole of it.
		let whole = row_line(&row(Kind::Sent, Stage::Cancelled), None, false, true);
		let lines: Vec<&str> = whole.lines().collect();
		assert_eq!(lines.len(), 3);
		assert_eq!(lines[1], format!("      slate {}", display::hex(&[9; 16])));
		assert_eq!(
			lines[2],
			format!("      transaction {}", display::hex(&[8; 32]))
		);
	}

	#[test]
	fn console_fees_said() {
		// A fee as it is typed: coins in all, or base units a unit of
		// weight.
		assert_eq!(fee_said("0.25"), Ok(Fee::Total(COIN / 4)));
		assert_eq!(fee_said("3/unit"), Ok(Fee::PerUnit(3)));
		assert_eq!(fee_said("1,200/unit"), Ok(Fee::PerUnit(1200)));
		for none in ["", "x", "/unit", "1.5/unit", "-1/unit", "3/units"] {
			let why = format!("'{}' is no fee: coins in all, or N/unit", none);
			assert_eq!(fee_said(none), Err(why));
		}
	}

	#[test]
	fn console_completes() {
		// What tab finishes: the first word as a command, and a word
		// after a command that takes a file, or one that is a path, as
		// the name of a file: with where the word begins.
		assert_eq!(complete("bal"), (0, vec![String::from("balance")]));
		let (from, fit) = complete("name-");
		let names = ["name-commit", "name-reveal", "name-update", "name-give"];
		assert_eq!((from, fit.len()), (0, names.len()));
		assert!(names.iter().all(|name| fit.iter().any(|fit| fit == name)));
		assert_eq!(complete("nothing-such"), (0, Vec::new()));
		// (Every command, of nothing typed.)
		let all = HELP.lines().filter_map(command_of).count();
		assert_eq!(complete("").1.len(), all);
		// A word after a command that takes no file is finished as
		// nothing.
		assert_eq!(complete("block 1"), (6, Vec::new()));

		let dir = crate::testing::scratch("console_completes");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(dir.join("slates")).unwrap();
		for file in ["slate.one", "slate.two", ".hidden", "other", "with space"] {
			std::fs::write(dir.join(file), b"").unwrap();
		}
		let at = format!("{}/", dir.display());
		let sorted = |before: &str| {
			let (from, mut fit) = complete(before);
			fit.sort();
			(from, fit)
		};
		let of = |names: &[&str]| -> Vec<String> {
			names.iter().map(|name| format!("{}{}", at, name)).collect()
		};
		// Of a command that takes a file: the files that begin so, and
		// a directory with a stroke after it. One of a dot is not
		// shown, unless a dot is typed; and one with a space in it is
		// not.
		let fit = sorted(&format!("receive {}sl", at));
		assert_eq!(fit, (8, of(&["slate.one", "slate.two", "slates/"])));
		let fit = sorted(&format!("receive {}", at));
		let all = of(&["other", "slate.one", "slate.two", "slates/"]);
		assert_eq!(fit, (8, all));
		assert_eq!(sorted(&format!("send 5 {}.", at)), (7, of(&[".hidden"])));
		// And of any command, a word that is a path.
		assert_eq!(sorted(&format!("block {}o", at)), (6, of(&["other"])));
		assert_eq!(sorted(&format!("block {}none", at)), (6, Vec::new()));
		// A word of no directory is of the one the node runs in: and
		// `~` is the user's own.
		let (from, here) = complete("finalize ");
		assert_eq!(from, 9);
		assert!(
			here.iter()
				.all(|name| !name.contains(' ') && !name.starts_with('.'))
		);
		assert_eq!(complete("finalize ~/").0, 9);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn console_wallet_edges() {
		// What the wallet's commands say where there is little to say:
		// of what is too new to spend, of all of it paid, of rows given
		// up, and of more rows than are listed.
		let key = Secret::new(&[5; 32], PLAIN);
		let (payer, wallet) = walleted(&key);
		let paid_wallet: Purse = Arc::new(Mutex::new(Wallet::new([2; 16])));
		let paid = Console {
			chain: Arc::clone(&payer.chain),
			peers: Arc::clone(&payer.peers),
			mine_to: None,
			wallet: Some(Arc::clone(&paid_wallet)),
			submit: payer.submit.clone(),
			now: || NOW,
			timer: Arc::default(),
		};
		let follow_both = || {
			follow(&payer, &wallet);
			follow(&paid, &paid_wallet);
		};
		let dir = crate::testing::scratch("console_wallet_edges");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let file = |name: &str| dir.join(name).display().to_string();
		follow_both();
		purse(&wallet).min_confirmations(3);
		let to = purse(&wallet).address();
		grow_to(&payer, &to, Vec::new());
		follow_both();
		// What a block has, but too few blocks after it: it is told of
		// apart, with how long it is until it is spent.
		let young = [
			"spendable   0  (in 0 outputs)\n",
			"confirming  1,500  (in 1 output: in a block, but too new to be spent yet)\n",
		];
		assert_eq!(said(&payer, "balance"), young.concat());
		let told = said(&payer, "outputs");
		assert!(told.contains("  (spendable in 2 blocks)\n"), "{}", told);
		grow(&payer, &key, Vec::new());
		follow_both();
		let told = said(&payer, "outputs");
		assert!(told.contains("  (spendable in 1 block)\n"), "{}", told);
		grow(&payer, &key, Vec::new());
		follow_both();
		assert_eq!(
			said(&payer, "balance"),
			"spendable   1,500  (in 1 output)\n"
		);

		// A row begun and given up, as often as there are more rows
		// than are listed: with a fee said or with none, as nothing is
		// sent of it.
		let slate = file("pay.slate");
		let rows = super::TXS + 1;
		for row in 1..=rows {
			let told = said(&payer, &format!("send 1 0.5 {}", slate));
			assert!(told.starts_with("Slate written to "), "{}", told);
			let cancel = match row {
				1 => String::from("cancel 1 0.25"),
				row => format!("cancel {}", row),
			};
			assert_eq!(said(&payer, &cancel), format!("Row {} given up\n", row));
		}
		let told = said(&payer, "txs");
		let first = format!(
			"(The last {} of {}: 'txs all' for every one.)\n",
			super::TXS,
			rows
		);
		assert!(told.starts_with(&first), "{}", told);
		assert_eq!(told.lines().count(), super::TXS + 1);
		assert_eq!(said(&payer, "txs all").lines().count(), rows);
		assert_eq!(said(&payer, "txs pending"), "No rows.\n");

		// What a wallet is to be paid, waited for no longer.
		let told = said(&payer, &format!("send 1 0.5 {}", slate));
		assert!(told.starts_with("Slate written to "), "{}", told);
		let told = said(&paid, &format!("receive {}", slate));
		assert!(told.starts_with("Answered: 1 is to be paid"), "{}", told);
		assert_eq!(said(&paid, "cancel 1"), "Row 1 is waited for no longer\n");
		assert_eq!(
			said(&payer, &format!("cancel {}", rows + 1)),
			format!("Row {} given up\n", rows + 1)
		);

		// All that the wallet has, paid: less what is left for whoever
		// mines it. With a block that has it, the wallet has nothing
		// unspent.
		let told = said(&payer, &format!("send all 0.5 {}", slate));
		let all = format!(
			"Slate written to '{}': to pay 1,499.5, leaving 0.5\n",
			slate
		);
		assert!(told.starts_with(&all), "{}", told);
		let told = said(&paid, &format!("receive {}", slate));
		assert!(
			told.starts_with("Answered: 1,499.5 is to be paid"),
			"{}",
			told
		);
		let told = said(&payer, &format!("finalize {}", file("pay.answer.slate")));
		assert!(!chained(&payer.chain).pool.is_empty(), "{}", told);
		let body: Vec<Transaction> = purse(&wallet).unconfirmed();
		assert_eq!(body.len(), 1);
		grow(&payer, &key, body);
		follow_both();
		assert_eq!(
			said(&payer, "outputs"),
			"The wallet has no unspent outputs.\nTo see spent outputs as well, use 'outputs --all'\n"
		);
		assert_eq!(said(&payer, "balance"), "spendable   0  (in 0 outputs)\n");
		// And one with no outputs at all, and so nothing to pay all of.
		let (empty, _) = walleted(&key);
		assert_eq!(said(&empty, "outputs"), "The wallet has no outputs.\n");
		let told = said(&empty, &format!("send all 0.5 {}", slate));
		assert!(told.starts_with("the wallet has 0 to spend"), "{}", told);

		// A node with no wallet has no phrase and no password.
		let none = Console {
			wallet: None,
			..payer
		};
		let told = "this node has no wallet: it was started with --no-wallet\n";
		assert_eq!(none.phrase(""), told);
		assert_eq!(none.new_password("", "a", "a"), told);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn console_holds_name() {
		// Whether a name that a payment was made by is the wallet's
		// that was paid, still: by what the chain says the name stands
		// for, and of a name under a name, by its certificate.
		use crate::subname;
		let (alice, bob) = (Name::new("alice").unwrap(), Name::new("bob").unwrap());
		let identity = crate::sealed::identity_of(&[4; 32]);
		let by = crate::sealed::id_of(identity.public_key());
		let (to, now) = ([6; 32], NOW / 1000);
		// (The chain: alice stands for the wallet that gives names under
		// it, and bob for the wallet that was paid.)
		let value = |name: &Name| match name {
			name if *name == alice => Some(by),
			name if *name == bob => Some(to),
			_ => None,
		};
		assert!(holds_name("@bob", &[], &to, &value, now));
		assert!(!holds_name("@alice", &[], &to, &value, now));
		assert!(!holds_name("@carol", &[], &to, &value, now));
		assert!(!holds_name("@Bob", &[], &to, &value, now));
		// A name under a name: its certificate is to be of that name,
		// for the wallet paid, in its time, and by the wallet that the
		// name stands for.
		let pay = Name::new("pay").unwrap();
		let expires = now + subname::HOLDS;
		let cert = subname::certify(&identity, (&pay, &alice), &to, (1, expires));
		assert!(holds_name("pay@alice", &cert, &to, &value, now));
		assert!(!holds_name("till@alice", &cert, &to, &value, now));
		assert!(!holds_name("pay@alice", &cert, &[7; 32], &value, now));
		assert!(!holds_name("pay@alice", &cert, &to, &value, expires));
		assert!(!holds_name("pay@alice", &cert[1..], &to, &value, now));
		assert!(!holds_name("pay", &cert, &to, &value, now));
		let other = subname::certify(&identity, (&pay, &bob), &to, (1, expires));
		assert!(!holds_name("pay@bob", &other, &to, &value, now));
	}
}
