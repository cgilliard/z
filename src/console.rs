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

use crate::auxiliary::{self, LEAVES, Leaves};
use crate::chain::COIN;
use crate::consensus;
use crate::display;
use crate::hash::Digest;
use crate::name::{Name, Op, REVEAL_UNTIL, Record};
use crate::payment::{MEMO, Output, Transaction, commitment};
use crate::peers::Peers;
use crate::platform;
use crate::policy::{Condition, Shown, Spend, lock};
use crate::server::{Purse, Shared, Submit, chained, purse};
use crate::slate::Slate;
use crate::terms::{self, Terms};
use crate::tree::EMPTY;
use crate::wallet::{State, Unable, Wallet};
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
  consensus         The consensus file in force, which the miners vote for in their blocks'
                    leaves: and the votes of the last blocks
  vote FILE         Have the node's blocks vote for the consensus file FILE, which it then holds
                    and gives to its peers: or for none, with 'none'
  address           What the wallet is paid to now: the hash of its current key
  balance           What the wallet has to spend, and what it has sent that is in no block yet
  outputs           Each output of the wallet's: where it lies, its amount, and what became of it
  send AMOUNT TO [FEE]
                    Pay AMOUNT coins to TO, the hash of a key (64 digits) or @NAME for what a
                    name stands for: leaving FEE coins for whoever mines it (nothing, if not said)
  send-file AMOUNT [FEE] FILE
                    Begin a payment by file: write a slate to FILE, for the wallet that is to be
                    paid to 'receive'. Its answer is then given to 'finalize' here
  receive FILE [OUT]
                    Answer a slate: say what is to be paid, a key of this wallet's. Written to
                    OUT, or to FILE with '.answer' after it
  finalize FILE     Make the payment that an answered slate is of, and give it to the node
  id                The wallet's id, which is what a wallet that pays it online is given: and
                    the nodes it is reached at, and whether each has it
  pay AMOUNT ID [FEE]
                    Pay AMOUNT coins online to the wallet of ID (64 digits): a slate goes to it
                    through the nodes it is reached at, and its answer back. The main log tells
                    what comes of it
  names             The names that the wallet has, and those that it has committed to
  name-commit NAME [VALUE [FEE]]
                    Begin to take a name: commit to it, which says nothing of what name it is.
                    VALUE is what the name is to stand for: 64 digits, or - for a key of this
                    wallet's, so that the name is paid by (which it is, if nothing is said)
  name-reveal NAME [FEE]
                    Take a name that the wallet committed to, once a block has the commitment
  name-update NAME [VALUE [FEE]]
                    Have a name of the wallet's stand for VALUE, under another key of its own
  name-give NAME TO [FEE]
                    Give a name of the wallet's to TO, the hash of a key: another wallet's
                    'address'. The name then stands for that key too
  sweep POSITION [FEE]
                    Take out a commitment to a name that was not revealed in its time
  policy-key        A key of this wallet's to put in a policy: its hash. It is held for that
  policy-lock [SECRET]
                    A lock to put in a policy, and the secret that opens it: SECRET (64 digits),
                    or a new one
  policy FILE       The policy that FILE writes, a leaf to a line: its root, which is what is
                    paid ('send AMOUNT ROOT'), its leaves, and the outputs under it
  policy-spend FILE POSITION LEAF [to KEY:AMOUNT]... [fee FEE] [open SECRET] [state N] [out OUT]
                    Spend the output at POSITION under the policy of FILE, by its leaf LEAF:
                    paying each KEY:AMOUNT, leaving FEE, and what is over to this wallet. Signed
                    with this wallet's keys: if more are to sign, the transaction is written to
                    OUT (FILE with '.spend' after it) for 'policy-sign' at another wallet
  policy-sign FILE  Sign the transaction of FILE with this wallet's keys: and give it to the
                    node, if no more are to sign
  scan              Find the wallet's outputs and names again, by reading all that the chain has
  help              This
  quit              Stop the node
";

/// What the prompt shows before each line.
pub const PROMPT: &str = "tabminer> ";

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
		let words: Vec<&str> = line.split_whitespace().collect();
		let Some((command, args)) = words.split_first() else {
			return Reply::Nothing;
		};
		let said = match (*command, args) {
			("quit" | "exit", []) => return Reply::Quit,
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
			("consensus", []) => Ok(self.consensus()),
			("vote", ["none"]) => Ok(self.vote_none()),
			("vote", [file]) => self.vote(file),
			("address", []) => self.address(),
			("balance", []) => self.balance(),
			("outputs", []) => self.outputs(),
			("send", [amount, to]) => self.send(amount, to, None),
			("send", [amount, to, fee]) => self.send(amount, to, Some(fee)),
			("send-file", [amount, file]) => self.send_file(amount, None, file),
			("send-file", [amount, fee, file]) => self.send_file(amount, Some(fee), file),
			("receive", [file]) => self.receive(file, None),
			("receive", [file, out]) => self.receive(file, Some(out)),
			("finalize", [file]) => self.finalize(file),
			("id", []) => self.id(),
			("pay", [amount, to]) => self.pay(amount, to, None),
			("pay", [amount, to, fee]) => self.pay(amount, to, Some(fee)),
			("names", []) => self.names(),
			("name-commit", [name]) => self.name_commit(name, None, None),
			("name-commit", [name, value]) => self.name_commit(name, Some(value), None),
			("name-commit", [name, value, fee]) => self.name_commit(name, Some(value), Some(fee)),
			("name-reveal", [name]) => self.name_reveal(name, None),
			("name-reveal", [name, fee]) => self.name_reveal(name, Some(fee)),
			("name-update", [name]) => self.name_update(name, None, None),
			("name-update", [name, value]) => self.name_update(name, Some(value), None),
			("name-update", [name, value, fee]) => self.name_update(name, Some(value), Some(fee)),
			("name-give", [name, to]) => self.name_give(name, to, None),
			("name-give", [name, to, fee]) => self.name_give(name, to, Some(fee)),
			("sweep", [position]) => self.sweep(position, None),
			("sweep", [position, fee]) => self.sweep(position, Some(fee)),
			("policy-key", []) => self.policy_key(),
			("policy-lock", []) => policy_lock(None),
			("policy-lock", [secret]) => policy_lock(Some(secret)),
			("policy", [file]) => self.policy(file),
			("policy-spend", [file, position, leaf, told @ ..]) => {
				self.policy_spend(file, position, leaf, told)
			}
			("policy-sign", [file]) => self.policy_sign(file),
			("scan", []) => self.scan(),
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
		drop(guard);
		if let Some(wallet) = &self.wallet {
			let balance = purse(wallet).balance();
			told += &format!(
				"Wallet:  {} to spend, in {}\n",
				coins(balance.unspent),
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

	fn address(&self) -> Result<String, String> {
		let mut wallet = purse(self.wallet()?);
		Ok(format!("{}\n", display::hex(&wallet.address())))
	}

	fn balance(&self) -> Result<String, String> {
		let balance = purse(self.wallet()?).balance();
		let mut told = format!(
			"{} to spend, in {}\n",
			coins(balance.unspent),
			counted(balance.outputs, "output", "outputs")
		);
		if balance.sent > 0 {
			told += &format!(
				"{} spent by what the wallet sent, which is in no block yet\n",
				coins(balance.sent)
			);
		}
		Ok(told)
	}

	fn outputs(&self) -> Result<String, String> {
		let wallet = purse(self.wallet()?);
		let mut told = String::new();
		for (position, owned) in wallet.outputs() {
			let state = match owned.state {
				State::Unspent => String::from("unspent"),
				State::Sent(id) => format!("sent, in {}", short(&id)),
				State::Spent(height) => {
					format!("spent in block {}", display::commas(u64::from(height)))
				}
			};
			told += &format!(
				"position {}: {}, made in block {}, key {}: {}\n",
				display::commas(position),
				coins(owned.amount),
				display::commas(u64::from(owned.made)),
				owned.key,
				state
			);
		}
		match told.is_empty() {
			true => Ok(String::from("The wallet has no outputs.\n")),
			false => Ok(told),
		}
	}

	/// What `to` says is to be paid: the hash of a key, or what a
	/// name stands for.
	fn paid(&self, to: &str) -> Result<Digest, String> {
		let Some(name) = to.strip_prefix('@') else {
			let none = format!("'{}' is no key's hash: sixty-four digits, or @NAME", to);
			return hash_of(to).ok_or(none);
		};
		let Some(name) = Name::new(name) else {
			return Err(format!("'{}' is no name", name));
		};
		let guard = chained(&self.chain);
		let record = guard.chain.names().record(&name);
		let record = record.ok_or_else(|| format!("the name '{}' is not registered", name))?;
		Ok(record.value)
	}

	fn send(&self, sum: &str, to: &str, fee: Option<&str>) -> Result<String, String> {
		let wallet = self.wallet()?;
		let submit = self
			.submit
			.as_ref()
			.ok_or("the node takes no transactions")?;
		let (paid, fee) = Self::amounts(sum, fee)?;
		let to = self.paid(to)?;
		// The wallet first, and then the chain: as wherever both
		// are taken.
		let mut wallet = purse(wallet);
		let transaction = wallet.pay(&to, paid, fee).map_err(unable)?;
		let id = transaction.id();
		let (spends, makes) = (transaction.inputs.len(), transaction.outputs.len());
		if let Err(unwanted) = submit(transaction) {
			wallet.release(&id);
			let _ = wallet.save();
			return Err(format!("the pool did not take it: {:?}", unwanted));
		}
		Ok(sent(paid, fee, &to, &id, (spends, makes)))
	}

	/// The amount and the fee that `sum` and `fee` say, in coins:
	/// with no fee said, none.
	fn amounts(sum: &str, fee: Option<&str>) -> Result<(u64, u64), String> {
		let no_amount = |text: &str| format!("'{}' is no amount of coins", text);
		let paid = amount(sum).ok_or_else(|| no_amount(sum))?;
		let fee = match fee {
			Some(fee) => amount(fee).ok_or_else(|| no_amount(fee))?,
			None => 0,
		};
		Ok((paid, fee))
	}

	fn send_file(&self, sum: &str, fee: Option<&str>, file: &str) -> Result<String, String> {
		let wallet = self.wallet()?;
		let (paid, fee) = Self::amounts(sum, fee)?;
		let slate = purse(wallet).begin(paid, fee).map_err(unable)?;
		written(file, &slate)?;
		let mut told = format!(
			"Slate written to '{}': to pay {}, leaving {}\n",
			file,
			coins(paid),
			coins(fee)
		);
		told +=
			"  Have the wallet that is to be paid 'receive' it: and 'finalize' its answer here.\n";
		Ok(told)
	}

	fn receive(&self, file: &str, out: Option<&str>) -> Result<String, String> {
		let wallet = self.wallet()?;
		let slate = read(file)?;
		let answer = purse(wallet).answer(&slate).map_err(unable)?;
		let out = out.map_or_else(|| format!("{}.answer", file), String::from);
		written(&out, &answer)?;
		let to = answer.to.as_ref().map_or_else(String::new, short);
		let mut told = format!(
			"Answered: {} is to be paid to this wallet's key {}\n",
			coins(answer.amount),
			to
		);
		told += &format!(
			"  Written to '{}': give it to whoever pays, to 'finalize'.\n",
			out
		);
		Ok(told)
	}

	fn finalize(&self, file: &str) -> Result<String, String> {
		let wallet = self.wallet()?;
		let submit = self
			.submit
			.as_ref()
			.ok_or("the node takes no transactions")?;
		let slate = read(file)?;
		// The wallet first, and then the chain: as wherever both
		// are taken.
		let mut wallet = purse(wallet);
		let transaction = wallet.finish(&slate).map_err(unable)?;
		let id = transaction.id();
		let (spends, makes) = (transaction.inputs.len(), transaction.outputs.len());
		if let Err(unwanted) = submit(transaction) {
			// It is the wallet's again, and the slate is to be
			// finished yet.
			wallet.release(&id);
			wallet.reopen(&slate);
			let _ = wallet.save();
			return Err(format!("the pool did not take it: {:?}", unwanted));
		}
		let to = slate.to.unwrap_or_default();
		Ok(sent(slate.amount, slate.fee, &to, &id, (spends, makes)))
	}

	fn id(&self) -> Result<String, String> {
		let guard = chained(&self.chain);
		let online = guard.online.as_ref().ok_or("the node has no wallet")?;
		let id = online.id();
		let mut told = format!("{}\n", display::hex(&id));
		let nodes = guard.reached_at(&id);
		if nodes.is_empty() {
			told += "  Reached at no node: none that wallets are reached at is looked up yet\n";
		}
		for node in nodes {
			let state = match online.points().get(&node) {
				Some(point) if point.held == online.seq() => "has it",
				Some(point) if point.answered => "is told of it again",
				_ => "is being told of it",
			};
			told += &format!("  Reached at {}, which {}\n", node, state);
		}
		if online.paying() > 0 {
			let paying = counted(online.paying(), "payment", "payments");
			told += &format!("  {} being made online\n", paying);
		}
		if let Some(relay) = &guard.relay {
			told += &format!(
				"This node is a relay: it holds sessions for {}, and passes on {}\n",
				counted(relay.sessions(), "wallet", "wallets"),
				counted(relay.held(), "message", "messages")
			);
		}
		Ok(told)
	}

	fn pay(&self, sum: &str, to: &str, fee: Option<&str>) -> Result<String, String> {
		let wallet = self.wallet()?;
		let (paid, fee) = Self::amounts(sum, fee)?;
		let none = || format!("'{}' is no wallet's id: sixty-four digits", to);
		let to = hash_of(to).ok_or_else(none)?;
		// The wallet first, and then the chain: as wherever both are
		// taken.
		let slate = purse(wallet).begin(paid, fee).map_err(unable)?;
		// Of the nodes it is reached at, those that are peers: which are
		// all that can be asked.
		let reachable = self.peers.reachable();
		let peer = |node: &SocketAddr| reachable.iter().any(|(at, _)| at == node);
		let begun = {
			let mut guard = chained(&self.chain);
			let mut nodes = guard.reached_at(&to);
			nodes.retain(peer);
			let now = (self.now)();
			match guard.online.as_mut() {
				Some(online) => online.pay(to, slate, nodes, now),
				None => Err(String::from("the node has no wallet online")),
			}
		};
		if let Err(why) = begun {
			purse(wallet).abandon(&slate.id);
			return Err(why);
		}
		Ok(format!(
			"Paying {} to wallet {}, leaving {}: the slate goes to it through the nodes it is \
			 reached at. The main log tells what comes of it\n",
			coins(paid),
			short(&to),
			coins(fee)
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
							Some(key) => format!(", this wallet's key {}", key),
							None => String::new(),
						};
						format!(
							"this wallet's, under its key {}: stands for {}{}",
							key,
							short(&record.value),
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
		let (name, value, fee) = (name_of(name)?, value_of(value)?, fee_of(fee)?);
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
			"  When a block has it, 'name-reveal {}': in a later block, within {} of that one.\n",
			name, REVEAL_UNTIL
		);
		Ok(told)
	}

	fn name_reveal(&self, name: &str, fee: Option<&str>) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let (name, fee) = (name_of(name)?, fee_of(fee)?);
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
		let transaction = wallet.reveal(&name, fee).map_err(unable)?;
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
		owner: Option<Digest>,
		value: Option<Digest>,
		fee: Option<&str>,
	) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let (name, fee) = (name_of(name)?, fee_of(fee)?);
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
				short(&becomes.value),
				key
			),
			_ => format!(
				"The name '{}' is given to the key {}, and is to stand for {}\n",
				name,
				short(&becomes.owner),
				short(&becomes.value)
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
		let none = format!("'{}' is no key's hash: sixty-four digits", to);
		let to = hash_of(to).ok_or(none)?;
		self.name_put(name, Some(to), None, fee)
	}

	fn sweep(&self, position: &str, fee: Option<&str>) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let number = position.replace(',', "").parse::<u64>();
		let position = number.map_err(|_| format!("'{}' is no position", position))?;
		let fee = fee_of(fee)?;
		let mut wallet = purse(wallet);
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

	fn policy_key(&self) -> Result<String, String> {
		let hash = purse(self.wallet()?).hold().map_err(unable)?;
		Ok(format!("{}\n", display::hex(&hash)))
	}

	fn policy(&self, file: &str) -> Result<String, String> {
		let terms = terms_of(file)?;
		let root = terms.policy.root();
		let leaves = &terms.policy.0;
		let mut told = format!(
			"Policy of {}: what is paid is its root\n  {}\n",
			counted(leaves.len(), "leaf", "leaves"),
			display::hex(&root)
		);
		// The wallet first, and then the chain: as wherever both
		// are taken.
		let wallet = self.wallet.as_ref().map(purse);
		for (index, (conditions, pays)) in leaves.iter().zip(&terms.pays).enumerate() {
			let said: Vec<String> = conditions.iter().map(|of| condition(of, pays)).collect();
			let own = |key: &&Digest| {
				wallet
					.as_ref()
					.is_some_and(|wallet| wallet.key_of(key).is_some())
			};
			let keys = conditions.iter().flat_map(|condition| match condition {
				Condition::Signed { keys, .. } | Condition::Rebind { keys, .. } => &keys[..],
				_ => &[],
			});
			let own = match keys.filter(own).count() {
				0 => String::new(),
				own => format!(" ({} of this wallet's)", counted(own, "key", "keys")),
			};
			told += &format!("  leaf {}: {}{}\n", index, said.join(", "), own);
		}
		// Each output of the chain, tried against the root: an
		// output says what it is paid to only by its commitment.
		// Of a copy of them, which is of what is in mind and no
		// more: read with the chain let go.
		const AT_ONCE: u64 = 1 << 12;
		let outputs = chained(&self.chain).chain.outputs().clone();
		let (mut from, mut under) = (0, String::new());
		while from < outputs.next() {
			for (position, record) in outputs.range(from, from + AT_ONCE) {
				if record.amount > 0 && commitment(&root, record.amount) == record.commitment {
					under += &format!(
						"  position {}: {}, made in block {}\n",
						display::commas(position),
						coins(record.amount),
						display::commas(u64::from(record.made))
					);
				}
			}
			from += AT_ONCE;
		}
		told += &match under.is_empty() {
			true => String::from("No output is under it.\n"),
			false => format!("Outputs under it:\n{}", under),
		};
		Ok(told)
	}

	fn policy_spend(
		&self,
		file: &str,
		position: &str,
		leaf: &str,
		told: &[&str],
	) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let terms = terms_of(file)?;
		let number = position.replace(',', "").parse::<u64>();
		let position = number.map_err(|_| format!("'{}' is no position", position))?;
		let leaves = terms.policy.0.len();
		let index = leaf
			.parse::<u32>()
			.ok()
			.filter(|index| (*index as usize) < leaves);
		let index = index.ok_or_else(|| {
			format!(
				"'{}' is no leaf of that policy: its leaves are 0 to {}",
				leaf,
				leaves - 1
			)
		})?;
		// What else is told: a word, and what it is of.
		let (mut to, mut fee, mut opens, mut state) = (Vec::new(), 0, None, 0);
		let mut out = format!("{}.spend", file);
		for pair in told.chunks(2) {
			let [word, of] = pair else {
				return Err(format!("'{}' is told nothing: see 'help'", pair[0]));
			};
			match *word {
				"to" => to.push(terms::output(of)?),
				"fee" => fee = fee_of(Some(of))?,
				"open" => {
					let none = format!("'{}' is no secret: sixty-four digits", of);
					opens = Some(hash_of(of).ok_or(none)?);
				}
				"state" => {
					let number = of.replace(',', "").parse::<u32>();
					state = number.map_err(|_| format!("'{}' is no state's number", of))?;
				}
				"out" => out = String::from(*of),
				word => return Err(format!("'{}' is nothing that it is told: see 'help'", word)),
			}
		}
		let conditions = &terms.policy.0[index as usize];
		let root = terms.policy.root();
		let mut wallet = purse(wallet);
		let (record, next) = {
			let guard = chained(&self.chain);
			let record = guard.chain.outputs().record(position);
			(record, guard.chain.height().saturating_add(1))
		};
		let under = |record: &crate::outputs::Record| {
			record.amount > 0 && commitment(&root, record.amount) == record.commitment
		};
		let record = record.filter(under);
		let record = record.ok_or("no output under that policy is at that position")?;
		let mut spend = Spend::of(&terms.policy, index, record.amount, position);
		let spend = spend.as_mut().ok_or("the policy has no such leaf")?;
		spend.state = state;
		let shown = terms::unsigned(conditions, opens);
		spend.shown = shown.ok_or("that leaf has a lock: say 'open SECRET'")?;
		// What it makes: the outputs that the leaf's covenant names,
		// those that are said, and what is over to this wallet. The
		// policy is held to the covenant's: or, where the leaf's keys
		// sign outputs, to those that are said.
		let covenant = &terms.pays[index as usize];
		let signs = |condition: &Condition| matches!(condition, Condition::Rebind { .. });
		let covered = match covenant.len() {
			0 if conditions.iter().any(signs) => to.len(),
			covenant => covenant,
		};
		let mut outputs = covenant.clone();
		outputs.extend(to);
		let made = outputs
			.iter()
			.try_fold(fee, |sum, output| sum.checked_add(output.amount));
		let over = made.and_then(|made| record.amount.checked_sub(made));
		let over = over.ok_or_else(|| {
			format!(
				"the output is of {}: less than that pays and leaves",
				coins(record.amount)
			)
		})?;
		if over > 0 {
			outputs.push(Output {
				key: wallet.address(),
				amount: over,
				memo: [0; MEMO],
			});
		}
		let transaction = Transaction {
			policies: vec![spend.clone()],
			outputs,
			covered: covered as u32,
			..Transaction::default()
		};
		unmet(
			&transaction.policies[0],
			next,
			record.made,
			&transaction.cover(),
		)?;
		let wanted = terms::wanted(&transaction);
		let (signed, given) = passed(submit, &mut wallet, transaction, &out)?;
		let of = format!(
			"the output at position {}, by leaf {} of the policy",
			display::commas(position),
			index
		);
		Ok(match given {
			Some(line) => format!("Spent {}\n{}", of, line),
			None => format!(
				"Began to spend {}: signed with {}, of {} that are to sign\n  \
				Written to '{}': for 'policy-sign', at a wallet that has another of the keys.\n",
				of,
				counted(signed, "key", "keys"),
				wanted,
				out
			),
		})
	}

	fn policy_sign(&self, file: &str) -> Result<String, String> {
		let (wallet, submit) = (self.wallet()?, self.submit()?);
		let text = std::fs::read_to_string(file);
		let text = text.map_err(|err| format!("cannot read '{}': {}", file, err))?;
		let transaction = terms::read(&text);
		let transaction =
			transaction.ok_or_else(|| format!("'{}' has no transaction in it, whole", file))?;
		if transaction.policies.is_empty() {
			return Err(String::from(
				"that transaction spends nothing under a policy",
			));
		}
		let mut wallet = purse(wallet);
		// Whether it would hold, but for who has signed: before a
		// one-time key is used on it.
		let cover = transaction.cover();
		for spend in &transaction.policies {
			let (record, next) = {
				let guard = chained(&self.chain);
				let record = guard.chain.outputs().record(spend.position);
				(record, guard.chain.height().saturating_add(1))
			};
			let record = record.filter(|record| record.commitment == spend.commitment());
			let record = record.ok_or("it spends what is not there to be spent")?;
			unmet(spend, next, record.made, &cover)?;
		}
		let wanted = terms::wanted(&transaction);
		let mut told = format!(
			"The transaction spends {} under a policy, and leaves {}. It pays:\n",
			counted(transaction.policies.len(), "output", "outputs"),
			coins(transaction.fee())
		);
		for output in &transaction.outputs {
			let own = match wallet.key_of(&output.key) {
				Some(key) => format!(", this wallet's key {}", key),
				None => String::new(),
			};
			told += &format!(
				"  {} to {}{}\n",
				coins(output.amount),
				short(&output.key),
				own
			);
		}
		let (signed, given) = passed(submit, &mut wallet, transaction, file)?;
		Ok(told
			+ &match given {
				Some(line) => format!(
					"Signed with {}: given to the node\n{}",
					counted(signed, "key", "keys"),
					line
				),
				None if signed == 0 => {
					return Err(format!(
						"no key of this wallet's is to sign that, which wants {} more",
						wanted
					));
				}
				None => format!(
					"Signed with {}: {} more to sign. Written to '{}', for the next.\n",
					counted(signed, "key", "keys"),
					wanted - signed,
					file
				),
			})
	}

	fn scan(&self) -> Result<String, String> {
		let mut wallet = purse(self.wallet()?);
		// All that the chain has is read with the chain let go: by
		// what was copied out of it.
		let seen = chained(&self.chain).chain.seen(0, &[]);
		let found = wallet.scan(&seen);
		wallet
			.save()
			.map_err(|err| format!("the wallet's file could not be written: {}", err))?;
		let balance = wallet.balance();
		Ok(format!(
			"Found {}: {} to spend\n",
			counted(found, "output", "outputs"),
			coins(balance.unspent)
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
		told += &format!("  value {}\n", display::hex(&record.value));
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
		let index = index.parse::<usize>().ok().filter(|index| *index < LEAVES);
		let index = index.ok_or_else(|| format!("a leaf is 0 to {}", LEAVES - 1))?;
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
		let at = display::commas(u64::from(at));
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

	fn vote(&self, path: &str) -> Result<String, String> {
		let bytes =
			std::fs::read(path).map_err(|err| format!("'{}' cannot be read: {}", path, err))?;
		let mut guard = chained(&self.chain);
		let held = guard.consensus.hold(bytes);
		let (hash, file) =
			held.map_err(|invalid| format!("'{}' is no consensus file: {}", path, invalid))?;
		guard.aux.set(consensus::VOTE, hash);
		Ok(format!(
			"The node's blocks vote for {} now: {} mode, with {}\n",
			display::hex(&hash),
			file.mode,
			counted(file.relays.len(), "relay", "relays")
		))
	}

	fn vote_none(&self) -> String {
		chained(&self.chain).aux.set(consensus::VOTE, [0; 32]);
		String::from("The node's blocks vote for no consensus file now\n")
	}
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
		Unable::Late => String::from(
			"the wallet's commitment to that name is past its time: 'name-commit' it again",
		),
		Unable::Unowned => String::from("that name is not this wallet's"),
		Unable::Worn => {
			String::from("a key of this wallet's that is to sign has no one-time key left for it")
		}
	}
}

fn policy_lock(secret: Option<&str>) -> Result<String, String> {
	let secret = match secret {
		Some(text) => {
			let none = format!("'{}' is no secret: sixty-four digits", text);
			hash_of(text).ok_or(none)?
		}
		None => platform::seed().map_err(|err| format!("the system gave no secret: {}", err))?,
	};
	Ok(format!(
		"secret {}\nlock   {}\n",
		display::hex(&secret),
		display::hex(&lock(&secret))
	))
}

/// The policy that the file `file` writes.
fn terms_of(file: &str) -> Result<Terms, String> {
	let text = std::fs::read_to_string(file);
	let text = text.map_err(|err| format!("cannot read '{}': {}", file, err))?;
	Terms::from_text(&text).map_err(|why| format!("'{}' writes no policy: {}", file, why))
}

/// A condition, as it is told of: `pays` being the outputs that the
/// leaf's covenant names, if it has one.
fn condition(condition: &Condition, pays: &[Output]) -> String {
	match condition {
		Condition::Signed { by, keys } => format!("signed by {} of {}", by, keys.len()),
		Condition::Lock(lock) => format!("the lock {} opened", short(lock)),
		Condition::After(height) => {
			format!("from block {}", display::commas(u64::from(*height)))
		}
		Condition::Older(blocks) => format!(
			"{} after the output was made",
			counted(*blocks as usize, "block", "blocks")
		),
		Condition::State(above) => format!("a state above {}", above),
		Condition::Outputs(_) => {
			let sum = pays
				.iter()
				.fold(0u64, |sum, output| sum.saturating_add(output.amount));
			format!(
				"pays {} that it names, of {}",
				counted(pays.len(), "output", "outputs"),
				coins(sum)
			)
		}
		Condition::Rebind { by, keys, channel } => format!(
			"its outputs signed by {} of {}, for the channel {}",
			by,
			keys.len(),
			short(channel)
		),
	}
}

/// Why the leaf that `spend` shows does not hold, whoever signs: in
/// a block of the height `height`, for an output made at the height
/// `made`, in a transaction whose covered outputs have the hash
/// `cover`. Nothing, if it holds but for who has signed.
fn unmet(spend: &Spend, height: u32, made: u32, cover: &Digest) -> Result<(), String> {
	for (condition, shown) in spend.conditions.iter().zip(&spend.shown) {
		let why = match (condition, shown) {
			(Condition::After(at), _) if height < *at => format!(
				"that leaf holds from block {}: the next is {}",
				display::commas(u64::from(*at)),
				display::commas(u64::from(height))
			),
			(Condition::Older(blocks), _) if height.saturating_sub(made) < *blocks => format!(
				"that leaf holds {} after the output was made: from block {}",
				counted(*blocks as usize, "block", "blocks"),
				display::commas(u64::from(made) + u64::from(*blocks))
			),
			(Condition::State(above), _) if spend.state <= *above => {
				format!(
					"that leaf wants a state above {}: say 'state NUMBER'",
					above
				)
			}
			(Condition::Lock(of), Shown::Opened(opens)) if lock(opens) != *of => {
				String::from("that secret does not open the leaf's lock")
			}
			(Condition::Outputs(of), _) if cover != of => {
				String::from("the transaction's outputs are not those that the leaf names")
			}
			(Condition::Rebind { .. }, _) if *cover == EMPTY => {
				String::from("that leaf's keys sign outputs: say 'to KEY:AMOUNT'")
			}
			_ => continue,
		};
		return Err(why);
	}
	Ok(())
}

/// Has `wallet` sign `transaction`, which spends under policies, with
/// what keys of its own are wanted: and gives it to the node by
/// `submit`, if no more are to sign, or writes it to the file `file`
/// for the next signer, if any did. How many keys signed, and what is
/// said of the transaction if the node has it.
fn passed(
	submit: &Submit,
	wallet: &mut Wallet,
	mut transaction: Transaction,
	file: &str,
) -> Result<(usize, Option<String>), String> {
	let before = terms::wanted(&transaction);
	let signed = wallet.sign(&mut transaction).map_err(unable)?;
	if terms::wanted(&transaction) > 0 {
		// Written, where there is anything new to write: or where
		// nothing was, which is a transaction begun for others.
		if signed > 0 || before == terms::wanted(&transaction) {
			let written = std::fs::write(file, terms::written(&transaction));
			written.map_err(|err| format!("cannot write '{}': {}", file, err))?;
		}
		return Ok((signed, None));
	}
	let line = format!("  transaction {}\n", transaction_line(&transaction));
	match submit(transaction) {
		Ok(_) => Ok((signed, Some(line))),
		Err(unwanted) => Err(format!("the pool did not take it: {:?}", unwanted)),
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
				"'{}' is no value: sixty-four digits, or - for a key of this wallet's",
				text
			);
			hash_of(text).map(Some).ok_or(none)
		}
	}
}

/// What `text` says is to be left for whoever mines a transaction, in
/// coins: with nothing said, nothing.
fn fee_of(text: Option<&str>) -> Result<u64, String> {
	match text {
		Some(text) => amount(text).ok_or_else(|| format!("'{}' is no amount of coins", text)),
		None => Ok(0),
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
		return Err(format!("the pool did not take it: {:?}", unwanted));
	}
	Ok(line)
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
pub fn prompt(console: &Console, mut input: impl BufRead, mut output: impl Write) -> Ended {
	let mut line = String::new();
	loop {
		let shown = write!(output, "{}", PROMPT).and_then(|()| output.flush());
		line.clear();
		match shown.and_then(|()| input.read_line(&mut line)) {
			Ok(0) | Err(_) => return Ended::Closed,
			Ok(_) => {}
		}
		match console.run(&line) {
			Reply::Quit => return Ended::Quit,
			Reply::Nothing => {}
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
	use crate::auxiliary::{self, Aux};
	use crate::chain::test::Stamped;
	use crate::chain::{COIN, Chain, Network, Proofs, subsidy};
	use crate::consensus;
	use crate::console::{Console, Ended, HELP, PROMPT, Reply, amount, coins, command_of, prompt};
	use crate::display;
	use crate::message::Message;
	use crate::name::{Name, Op, Record};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::peers::Peers;
	use crate::policy::{Condition, Policy, Shown, Spend};
	use crate::pool::Pool;
	use crate::server::{Chained, Purse, Submit, chained, purse};
	use crate::signature::{PLAIN, Secret};
	use crate::sync::Sync;
	use crate::target::{Schedule, Target};
	use crate::wallet::Wallet;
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
			aux: crate::auxiliary::Aux::new(crate::auxiliary::NONE),
			consensus: crate::consensus::Consensus::new(Vec::new()),
			relay: None,
			online: None,
			seeds: Vec::new(),
		};
		Console {
			chain: Arc::new(Mutex::new(chained)),
			peers: Arc::new(Peers::new([3; 32], [4; 32])),
			mine_to: Some(key.public().hash()),
			wallet: None,
			submit: None,
			now: || NOW,
		}
	}

	/// The console's chain takes a block of `body`, with the
	/// transaction that pays `key` what the block is given and what
	/// the others leave after them.
	fn grow(console: &Console, key: &Secret, body: Vec<Transaction>) {
		grow_to(console, &key.public().hash(), body);
	}

	/// The same, with that transaction paying what has the hash `to`.
	fn grow_to(console: &Console, to: &[u8; 32], mut body: Vec<Transaction>) {
		let mut guard = chained(&console.chain);
		let chain = &mut guard.chain;
		let height = chain.height() + 1;
		let fees: u64 = body.iter().map(Transaction::fee).sum();
		body.push(Transaction {
			outputs: vec![Output {
				key: *to,
				amount: subsidy(height) + fees,
				memo: [0; 20],
			}],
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
			"vote",
			"quit now",
		] {
			let command = line.split(' ').next().unwrap();
			let told = format!("'{}' is not given so: see 'help'\n", command);
			assert_eq!(said(&console, line), told, "{}", line);
		}
		// Every command of the help is one: and a word of what the
		// help says of a command is none.
		let commands: Vec<&str> = HELP.lines().filter_map(command_of).collect();
		assert_eq!(commands.len(), 34);
		assert!(commands.contains(&"send-file") && commands.contains(&"quit"));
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
	fn console_vote() {
		// The node's blocks vote for a consensus file, which it then
		// holds: and what is in force, and the votes, are told of.
		let key = Secret::new(&[5; 32], PLAIN);
		let console = console(&key);
		let dir = crate::testing::scratch("console_vote");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let relay = |at: u8| format!("relay {} 10.0.0.{}:3737\n", display::hex(&[at; 32]), at);
		let text = format!("mode onion\n{}{}{}", relay(1), relay(2), relay(3));
		let path = dir.join("consensus.txt");
		std::fs::write(&path, &text).unwrap();
		let hash = consensus::file_hash(text.as_bytes());
		let told = said(&console, &format!("vote {}", path.display()));
		let voted = format!(
			"The node's blocks vote for {} now: onion mode, with 3 relays\n",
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
		// What is no file is not voted for, nor what is not there.
		let wrong = dir.join("wrong.txt");
		std::fs::write(&wrong, "relay x y\n").unwrap();
		let told = said(&console, &format!("vote {}", wrong.display()));
		let no_file =
			"is no consensus file: the first directive is to be 'mode init' or 'mode onion'\n";
		assert!(told.ends_with(no_file), "{}", told);
		let missing = dir.join("missing.txt");
		let told = said(&console, &format!("vote {}", missing.display()));
		assert!(
			told.starts_with(&format!("'{}' cannot be read: ", missing.display())),
			"{}",
			told
		);
		assert_eq!(chained(&console.chain).aux.own()[consensus::VOTE], hash);
		// And none.
		let none = "The node's blocks vote for no consensus file now\n";
		assert_eq!(said(&console, "vote none"), none);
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
			pool.take(pays.clone(), (chain.outputs(), chain.names()), height)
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
		grow(&console, &key, vec![spends.clone()]);
		let told = said(&console, "name alice");
		assert!(told.starts_with("Name 'alice':\n"), "{}", told);
		assert!(told.contains(&format!("  owner {}\n", display::hex(&owner))));
		assert!(told.contains(&format!("  value {}\n", "03".repeat(32))));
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
	fn console_prompt() {
		// The prompt reads a line at a time, and says what the console
		// says of each: until it is told to stop, or there is no more
		// to read.
		let key = Secret::new(&[5; 32], PLAIN);
		let console = console(&key);
		let mut written = Vec::new();
		let typed = "mine off\n\nsing\nquit\nmine on\n";
		let ended = prompt(&console, Cursor::new(typed), &mut written);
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
		let ended = prompt(&console, Cursor::new("mine on"), &mut written);
		assert_eq!(ended, Ended::Closed);
		assert!(chained(&console.chain).mining);
		let told = [PROMPT, "The node mines.\n", PROMPT];
		assert_eq!(String::from_utf8(written).unwrap(), told.concat());
		assert_eq!(prompt(&console, Cursor::new(""), Vec::new()), Ended::Closed);
	}

	/// The console of [`console`], with a wallet of its own that the
	/// node mines to: and what gives a transaction to the node takes
	/// it into the pool.
	fn walleted(key: &Secret) -> (Console, Purse) {
		let wallet: Purse = Arc::new(Mutex::new(Wallet::new([1; 32])));
		let console = console(key);
		let chain = Arc::clone(&console.chain);
		let submit: Submit = Arc::new(move |transaction| {
			let mut guard = chained(&chain);
			let Chained { chain, pool, .. } = &mut *guard;
			let height = chain.height() + 1;
			pool.take(transaction, (chain.outputs(), chain.names()), height)
		});
		let console = Console {
			mine_to: None,
			wallet: Some(Arc::clone(&wallet)),
			submit: Some(submit),
			..console
		};
		(console, wallet)
	}

	/// The wallet comes to where the chain is, as it does in a node
	/// when the chain has another last block.
	fn follow(console: &Console, wallet: &Purse) {
		let mut wallet = purse(wallet);
		let guard = chained(&console.chain);
		wallet.follow(&guard.chain, &|id| guard.pool.get(id).is_some());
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
		assert_eq!(said(&console, "balance"), "0 to spend, in 0 outputs\n");
		assert_eq!(said(&console, "outputs"), "The wallet has no outputs.\n");
		// What it is paid to: the hash of its current key, which is
		// another once something is paid to it.
		let first = purse(&wallet).address();
		assert_eq!(
			said(&console, "address"),
			format!("{}\n", display::hex(&first))
		);
		for _ in 0..3 {
			let to = purse(&wallet).address();
			grow_to(&console, &to, Vec::new());
			follow(&console, &wallet);
		}
		assert_ne!(
			said(&console, "address"),
			format!("{}\n", display::hex(&first))
		);
		assert_eq!(said(&console, "balance"), "4,500 to spend, in 3 outputs\n");
		assert!(said(&console, "status").ends_with("Wallet:  4,500 to spend, in 3 outputs\n"));
		let listed = [
			"position 0: 1,500, made in block 1, key 0: unspent\n",
			"position 1: 1,500, made in block 2, key 1: unspent\n",
			"position 2: 1,500, made in block 3, key 2: unspent\n",
		];
		assert_eq!(said(&console, "outputs"), listed.concat());

		// A payment: to the hash of a key. It is given to the node,
		// which has it in its pool; what it spends is sent.
		let to = "ab".repeat(32);
		let told = said(&console, &format!("send 100.5 {} 0.25", to));
		let pooled = chained(&console.chain).pool.ids(8);
		assert_eq!(pooled.len(), 1);
		let id = display::hex(&pooled[0][..8]);
		let sent = [
			String::from("Sent 100.5 to abababababababab\n"),
			format!(
				"  transaction {}: spends 1 output, makes 2, leaves 0.25\n",
				id
			),
		];
		assert_eq!(told, sent.concat());
		let balance = [
			"3,000 to spend, in 2 outputs\n",
			"1,500 spent by what the wallet sent, which is in no block yet\n",
		];
		assert_eq!(said(&console, "balance"), balance.concat());
		let line = format!(
			"position 0: 1,500, made in block 1, key 0: sent, in {}\n",
			id
		);
		assert!(said(&console, "outputs").starts_with(&line));
		let line = format!("{}: spends 1, makes 2, leaves 0.25\n", id);
		assert_eq!(said(&console, "pool"), line);
		// The block that has it: with what it leaves paid to the
		// wallet, which mines. What it spent is spent, and what it
		// paid back is the wallet's.
		let payment = chained(&console.chain)
			.pool
			.get(&pooled[0])
			.cloned()
			.unwrap();
		let current = purse(&wallet).address();
		grow_to(&console, &current, vec![payment]);
		{
			let mut guard = chained(&console.chain);
			let Chained { chain, pool, .. } = &mut *guard;
			pool.settle((chain.outputs(), chain.names()), chain.height() + 1);
		}
		follow(&console, &wallet);
		assert_eq!(
			said(&console, "balance"),
			"5,899.5 to spend, in 4 outputs\n"
		);
		let told = said(&console, "outputs");
		assert!(told.starts_with("position 0: 1,500, made in block 1, key 0: spent in block 4\n"));
		assert!(
			told.contains("position 4: 1,399.25, made in block 4, key 3: unspent\n"),
			"{}",
			told
		);
		assert!(
			told.contains("position 5: 1,500.25, made in block 4, key 3: unspent\n"),
			"{}",
			told
		);

		// What cannot be paid, and why.
		let short = said(&console, &format!("send 5900 {}", to));
		assert_eq!(short, "the wallet has 5,899.5 to spend\n");
		assert_eq!(
			said(&console, &format!("send 0 {}", to)),
			"nothing is paid by that\n"
		);
		assert_eq!(
			said(&console, &format!("send x {}", to)),
			"'x' is no amount of coins\n"
		);
		let bad_fee = said(&console, &format!("send 1 {} -1", to));
		assert_eq!(bad_fee, "'-1' is no amount of coins\n");
		let told = said(&console, "send 1 abab");
		assert_eq!(
			told,
			"'abab' is no key's hash: sixty-four digits, or @NAME\n"
		);
		assert_eq!(said(&console, "send 1 @Bob"), "'Bob' is no name\n");
		let told = said(&console, "send 1 @bob");
		assert_eq!(told, "the name 'bob' is not registered\n");
		assert!(chained(&console.chain).pool.is_empty());
		assert_eq!(
			said(&console, "balance"),
			"5,899.5 to spend, in 4 outputs\n"
		);
		// One that the pool does not take is the wallet's again.
		let refusing: Submit = Arc::new(|_| Err(crate::pool::Unwanted::Full));
		let other = Console {
			chain: Arc::clone(&console.chain),
			peers: Arc::clone(&console.peers),
			wallet: Some(Arc::clone(&wallet)),
			submit: Some(refusing),
			..console
		};
		let told = said(&other, &format!("send 1 {}", to));
		assert_eq!(told, "the pool did not take it: Full\n");
		assert_eq!(said(&other, "balance"), "5,899.5 to spend, in 4 outputs\n");

		// Every output of the chain read again: what is unspent of
		// the wallet's is found.
		assert_eq!(said(&other, "scan"), "Found 4 outputs: 5,899.5 to spend\n");
		assert_eq!(said(&other, "balance"), "5,899.5 to spend, in 4 outputs\n");
		// A node that has no wallet says so, of each of them.
		let none = Console {
			wallet: None,
			..other
		};
		let told = "this node has no wallet: it was started with --no-wallet\n";
		for line in ["address", "balance", "outputs", "scan", "send 1 ab"] {
			assert_eq!(said(&none, line), told, "{}", line);
		}
		assert!(said(&none, "status").ends_with("nobody can spend\n"));
	}

	#[test]
	fn console_pays_name() {
		// A payment to a name: to what the name stands for, which is
		// the hash of a key.
		let key = Secret::new(&[5; 32], PLAIN);
		let (console, wallet) = walleted(&key);
		follow(&console, &wallet);
		let to = purse(&wallet).address();
		grow_to(&console, &to, Vec::new());
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: [1; 32],
			value: [0xcd; 32],
			memo: [0; 32],
		};
		let named = |operation: Op| Transaction {
			outputs: Vec::new(),
			operations: vec![operation],
			..Transaction::default()
		};
		let commit = Op::Commit {
			commit: alice.commit(&[8; 32]),
			memo: [0; 20],
		};
		grow(&console, &key, vec![named(commit)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [8; 32],
			position: 1,
		};
		grow(&console, &key, vec![named(reveal)]);
		follow(&console, &wallet);
		let told = said(&console, "send 7 @alice");
		assert!(told.starts_with("Sent 7 to cdcdcdcdcdcdcdcd\n"), "{}", told);
		let pooled = chained(&console.chain).pool.ids(8);
		let payment = chained(&console.chain)
			.pool
			.get(&pooled[0])
			.cloned()
			.unwrap();
		assert_eq!(payment.outputs[0].key, [0xcd; 32]);
		assert_eq!(payment.outputs[0].amount, 7 * COIN);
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
		let paid_wallet: Purse = Arc::new(Mutex::new(Wallet::new([2; 32])));
		let paid = Console {
			chain: Arc::clone(&payer.chain),
			peers: Arc::clone(&payer.peers),
			mine_to: None,
			wallet: Some(Arc::clone(&paid_wallet)),
			submit: payer.submit.clone(),
			now: || NOW,
		};
		follow(&payer, &wallet);
		follow(&paid, &paid_wallet);
		let to = purse(&wallet).address();
		grow_to(&payer, &to, Vec::new());
		follow(&payer, &wallet);
		follow(&paid, &paid_wallet);
		// Begun: the slate is in the file, as text.
		let (slate, answer) = (file("pay.slate"), file("pay.slate.answer"));
		let told = said(&payer, &format!("send-file 250.5 0.5 {}", slate));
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
		// And once.
		let twice = said(&payer, &format!("finalize {}", answer));
		assert!(twice.starts_with("this wallet did not begin that slate, or has finished"));
		assert_eq!(chained(&payer.chain).pool.len(), 1);
		// The block that has it: the wallet that was paid has it.
		let payment = chained(&payer.chain).pool.get(&pooled[0]).cloned().unwrap();
		grow(&payer, &key, vec![payment]);
		follow(&paid, &paid_wallet);
		follow(&payer, &wallet);
		assert_eq!(said(&paid, "balance"), "250.5 to spend, in 1 output\n");
		assert_eq!(said(&payer, "balance"), "1,249 to spend, in 1 output\n");

		// To a file that is named for the answer: and what is no
		// slate, no file, no amount.
		let (second, out) = (file("second"), file("out"));
		said(&paid, &format!("send-file 100 {}", second));
		let told = said(&payer, &format!("receive {} {}", second, out));
		assert!(told.contains(&format!("Written to '{}'", out)), "{}", told);
		assert!(said(&paid, &format!("finalize {}", out)).starts_with("Sent 100 to "));
		std::fs::write(file("junk"), "not a slate").unwrap();
		let junk = file("junk");
		let none = format!("'{}' has no slate in it, whole\n", junk);
		assert_eq!(said(&payer, &format!("receive {}", junk)), none);
		assert_eq!(said(&payer, &format!("finalize {}", junk)), none);
		let missing = said(&payer, &format!("receive {}", file("missing")));
		assert!(missing.starts_with("cannot read '"), "{}", missing);
		let told = said(&payer, &format!("send-file x {}", second));
		assert_eq!(told, "'x' is no amount of coins\n");
		let told = said(&payer, &format!("send-file 99999 {}", second));
		assert!(told.starts_with("the wallet has "), "{}", told);
		let nowhere = file("no/such/dir/slate");
		let told = said(&payer, &format!("send-file 1 {}", nowhere));
		assert!(told.starts_with("cannot write '"), "{}", told);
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
		let other_wallet: Purse = Arc::new(Mutex::new(Wallet::new([2; 32])));
		let other = Console {
			chain: Arc::clone(&first.chain),
			peers: Arc::clone(&first.peers),
			mine_to: None,
			wallet: Some(Arc::clone(&other_wallet)),
			submit: first.submit.clone(),
			now: || NOW,
		};
		let both = [&wallet, &other_wallet];
		follow(&first, &wallet);
		follow(&other, &other_wallet);
		// A block pays each wallet.
		for paid in both {
			let to = purse(paid).address();
			mine(&first, &to, &both);
		}
		let pays = purse(&wallet).address();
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
			told.starts_with("'x' is no value: sixty-four digits"),
			"{}",
			told
		);
		let told = said(&first, "name-commit alice - x");
		assert_eq!(told, "'x' is no amount of coins\n");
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
			lines[1].ends_with(": spends 1, makes 1, on names: commit, leaves 0"),
			"{}",
			told
		);
		let after = "  When a block has it, 'name-reveal alice': in a later block, within 288 of \
			that one.";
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
		assert_eq!(purse(&wallet).key_of(&record.value), Some(2));
		let listed = format!(
			"alice: this wallet's, under its key 1: stands for {}, this wallet's key 2\n",
			display::hex(&record.value[..8])
		);
		assert_eq!(said(&first, "names"), listed);
		assert_eq!(said(&other, "names"), "The wallet has no names.\n");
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

		// Paid by its name, from the other node: to that key.
		let told = said(&other, "send 5 @alice");
		assert!(told.starts_with(&format!("Sent 5 to {}\n", display::hex(&record.value[..8]))));
		mine(&first, &pays, &both);
		let paid = |owned: (u64, &crate::wallet::Owned)| (owned.1.key, owned.1.amount);
		assert!(
			purse(&wallet)
				.outputs()
				.map(paid)
				.any(|paid| paid == (2, 5 * COIN))
		);

		// Under another key, with another value: one of the
		// wallet's own, or one that is said.
		let told = said(&first, "name-update alice");
		let lines: Vec<&str> = told.lines().collect();
		assert!(
			lines[0].starts_with("The name 'alice' is to stand for "),
			"{}",
			told
		);
		assert!(lines[0].contains(", under this wallet's key "), "{}", told);
		assert!(
			lines[1].ends_with(", makes 1, on names: update, leaves 0"),
			"{}",
			told
		);
		mine(&first, &pays, &both);
		let alice = Name::new("alice").unwrap();
		let updated = chained(&first.chain).chain.names().record(&alice).unwrap();
		assert!(updated.owner != record.owner && updated.value != record.value);
		assert!(purse(&wallet).key_of(&updated.owner).is_some());
		assert!(purse(&wallet).key_of(&updated.value).is_some());
		let seven = display::hex(&[7; 32]);
		let told = said(&first, &format!("name-update alice {} 0.25", seven));
		assert!(told.starts_with("The name 'alice' is to stand for 0707070707070707, under"));
		assert!(told.ends_with(", leaves 0.25\n"), "{}", told);
		mine(&first, &pays, &both);
		let told = said(&first, "name alice");
		assert!(told.contains(&format!("  value {}\n", seven)), "{}", told);

		// Given to the other node's wallet: by what that wallet
		// says it is paid to.
		let to = purse(&other_wallet).address();
		assert_eq!(said(&other, "address"), format!("{}\n", display::hex(&to)));
		let told = said(&first, "name-give alice x");
		assert_eq!(told, "'x' is no key's hash: sixty-four digits\n");
		let told = said(&first, &format!("name-give bob {}", display::hex(&to)));
		assert_eq!(told, "the name 'bob' is not registered\n");
		let told = said(&first, &format!("name-give alice {}", display::hex(&to)));
		let given = format!(
			"The name 'alice' is given to the key {}, and is to stand for {}\n",
			display::hex(&to[..8]),
			display::hex(&to[..8])
		);
		assert!(told.starts_with(&given), "{}", told);
		mine(&first, &pays, &both);
		let listed = format!(
			"alice: another's: its owner is {}\n",
			display::hex(&to[..8])
		);
		assert_eq!(said(&first, "names"), listed);
		let key = purse(&other_wallet).key_of(&to).unwrap();
		let listed = format!(
			"alice: this wallet's, under its key {}: stands for {}, this wallet's key {}\n",
			key,
			display::hex(&to[..8]),
			key
		);
		assert_eq!(said(&other, "names"), listed);
		// That key is what the other wallet is paid to no longer.
		assert_ne!(said(&other, "address"), format!("{}\n", display::hex(&to)));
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

	/// Two nodes of one chain, each with a wallet that a block has
	/// paid: and what the first is paid to, for the blocks after.
	fn pair(key: &Secret) -> ([Console; 2], [Purse; 2], [u8; 32]) {
		let (first, wallet) = walleted(key);
		let other_wallet: Purse = Arc::new(Mutex::new(Wallet::new([2; 32])));
		let other = Console {
			chain: Arc::clone(&first.chain),
			peers: Arc::clone(&first.peers),
			mine_to: None,
			wallet: Some(Arc::clone(&other_wallet)),
			submit: first.submit.clone(),
			now: || NOW,
		};
		follow(&first, &wallet);
		follow(&other, &other_wallet);
		for paid in [&other_wallet, &wallet, &wallet] {
			let to = purse(paid).address();
			mine(&first, &to, &[&wallet, &other_wallet]);
		}
		let pays = purse(&wallet).address();
		([first, other], [wallet, other_wallet], pays)
	}

	/// The last line that `told` has, which is a hash's digits: as
	/// thirty-two bytes.
	fn hash_said(told: &str) -> [u8; 32] {
		let digits = told.lines().last().unwrap().split(' ').next_back().unwrap();
		crate::console::hash_of(digits).unwrap_or_else(|| panic!("{}", told))
	}

	#[test]
	fn console_policies() {
		// An output under a policy of two wallets' keys: made, found,
		// and spent by a secret, and by both keys, the transaction
		// going from one prompt to the other as a file.
		let dir = crate::testing::scratch("console_policies");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let key = Secret::new(&[5; 32], PLAIN);
		let ([first, other], [wallet, other_wallet], pays) = pair(&key);
		let both = [&wallet, &other_wallet];
		// A key of each wallet's, held for the policy: another each
		// time, and never what the wallet is paid to.
		let (a, b) = (
			hash_said(&said(&first, "policy-key")),
			hash_said(&said(&other, "policy-key")),
		);
		assert_ne!(hash_said(&said(&first, "policy-key")), a);
		assert!(purse(&wallet).key_of(&a).is_some() && purse(&other_wallet).key_of(&b).is_some());
		assert_ne!(purse(&wallet).address(), a);
		// A lock, and the secret that opens it: one that is said, or
		// a new one.
		let secret = display::hex(&[9; 32]);
		let told = said(&first, &format!("policy-lock {}", secret));
		let lock = crate::policy::lock(&[9; 32]);
		assert_eq!(
			told,
			format!("secret {}\nlock   {}\n", secret, display::hex(&lock))
		);
		let told = said(&first, "policy-lock");
		let lines: Vec<&str> = told.lines().collect();
		assert!(
			lines[0].starts_with("secret ") && lines[1].starts_with("lock   "),
			"{}",
			told
		);
		assert_eq!(
			said(&first, "policy-lock x"),
			"'x' is no secret: sixty-four digits\n"
		);

		// The policy, written.
		let file = dir.join("shared.policy").display().to_string();
		let (hex_a, hex_b) = (display::hex(&a), display::hex(&b));
		let text = format!(
			"# Both: or the second with the secret: or the first, later.\n\
			signed 2 {hex_a} {hex_b}\n\
			lock {} signed 1 {hex_b}\n\
			after 100 signed 1 {hex_a}\n\
			older 1000 signed 1 {hex_a}\n",
			display::hex(&lock)
		);
		std::fs::write(&file, text).unwrap();
		let terms = crate::terms::Terms::from_text(&std::fs::read_to_string(&file).unwrap());
		let root = terms.unwrap().policy.root();
		let listed = [
			format!(
				"Policy of 4 leaves: what is paid is its root\n  {}\n",
				display::hex(&root)
			),
			String::from("  leaf 0: signed by 2 of 2 (1 key of this wallet's)\n"),
			format!(
				"  leaf 1: the lock {} opened, signed by 1 of 1\n",
				display::hex(&lock[..8])
			),
			String::from("  leaf 2: from block 100, signed by 1 of 1 (1 key of this wallet's)\n"),
			String::from(
				"  leaf 3: 1,000 blocks after the output was made, signed by 1 of 1 (1 key of this \
				wallet's)\n",
			),
			String::from("No output is under it.\n"),
		];
		assert_eq!(said(&first, &format!("policy {}", file)), listed.concat());
		// A node with no wallet reads one too.
		let told = said(&console(&key), &format!("policy {}", file));
		assert!(told.contains("  leaf 0: signed by 2 of 2\n"), "{}", told);
		// Paid: twice. The outputs are found by the root.
		let next = chained(&first.chain).chain.outputs().next();
		for sum in ["300", "200"] {
			let told = said(&first, &format!("send {} {}", sum, display::hex(&root)));
			assert!(told.starts_with(&format!("Sent {} to ", sum)), "{}", told);
		}
		mine(&first, &pays, &both);
		let told = said(&other, &format!("policy {}", file));
		let under = format!(
			"Outputs under it:\n  position {}: 300, made in block 4\n  position {}: 200, made in \
			block 4\n",
			next,
			next + 2
		);
		assert!(told.ends_with(&under), "{}", told);
		let (large, small) = (next, next + 2);

		// A leaf that does not hold yet, whoever signs: nothing is
		// signed for it.
		let spend =
			|leaf: u32, more: &str| format!("policy-spend {} {} {} {}", file, large, leaf, more);
		let told = said(&first, &spend(2, ""));
		assert_eq!(told, "that leaf holds from block 100: the next is 5\n");
		let told = said(&first, &spend(3, ""));
		let later = "that leaf holds 1,000 blocks after the output was made: from block 1,004\n";
		assert_eq!(told, later);
		// By the secret: not without it, nor with another.
		let told = said(&other, &spend(1, ""));
		assert_eq!(told, "that leaf has a lock: say 'open SECRET'\n");
		let told = said(
			&other,
			&spend(1, &format!("open {}", display::hex(&[8; 32]))),
		);
		assert_eq!(told, "that secret does not open the leaf's lock\n");
		assert!(chained(&first.chain).pool.is_empty());
		let told = said(&other, &spend(1, &format!("open {} fee 1", secret)));
		let lines: Vec<&str> = told.lines().collect();
		let spent = format!(
			"Spent the output at position {}, by leaf 1 of the policy",
			large
		);
		assert_eq!(lines[0], spent);
		let line = ": spends 1 (1 under policies), makes 1, leaves 1";
		assert!(
			lines[1].starts_with("  transaction ") && lines[1].ends_with(line),
			"{}",
			told
		);
		mine(&first, &pays, &both);
		let unspent = purse(&other_wallet).balance().unspent;
		assert_eq!(unspent, (1500 + 299) * COIN);

		// By both keys: begun at one prompt, which signs with its
		// key and writes the transaction; signed at the other, which
		// gives it to its node.
		let paid = display::hex(&[7; 32]);
		let spend =
			|leaf: u32, more: &str| format!("policy-spend {} {} {} {}", file, small, leaf, more);
		let told = said(&first, &spend(0, &format!("to {}:50 fee 0.5", paid)));
		let passed = format!("{}.spend", file);
		let begun = [
			format!(
				"Began to spend the output at position {}, by leaf 0 of the policy: signed with 1 \
				key, of 2 that are to sign\n",
				small
			),
			format!(
				"  Written to '{}': for 'policy-sign', at a wallet that has another of the keys.\n",
				passed
			),
		];
		assert_eq!(told, begun.concat());
		assert!(chained(&first.chain).pool.is_empty());
		let told = said(&first, &format!("policy-sign {}", passed));
		let no_key = "no key of this wallet's is to sign that, which wants 1 more\n";
		assert_eq!(told, no_key);
		let told = said(&other, &format!("policy-sign {}", passed));
		let lines: Vec<&str> = told.lines().collect();
		let does = "The transaction spends 1 output under a policy, and leaves 0.5. It pays:";
		assert_eq!(lines[0], does);
		assert_eq!(lines[1], format!("  50 to {}", &paid[..16]));
		assert!(lines[2].starts_with("  149.5 to "), "{}", told);
		assert_eq!(lines[3], "Signed with 1 key: given to the node");
		let line = ": spends 1 (1 under policies), makes 2, leaves 0.5";
		assert!(lines[4].ends_with(line), "{}", told);
		assert_eq!(chained(&first.chain).pool.len(), 1);
		mine(&first, &pays, &both);
		let over = |owned: (u64, &crate::wallet::Owned)| owned.1.amount == 149 * COIN + COIN / 2;
		assert!(purse(&wallet).outputs().any(over));
		// It is spent: the file is of nothing now.
		let told = said(&other, &format!("policy-sign {}", passed));
		assert_eq!(told, "it spends what is not there to be spent\n");
		assert!(said(&other, &format!("policy {}", file)).ends_with("No output is under it.\n"));

		// What is not given so.
		let told = said(&first, "policy /no/such/file");
		assert!(
			told.starts_with("cannot read '/no/such/file': "),
			"{}",
			told
		);
		let junk = dir.join("junk").display().to_string();
		std::fs::write(&junk, "sign here").unwrap();
		let told = said(&first, &format!("policy {}", junk));
		let none = format!(
			"'{}' writes no policy: line 1: 'sign' is no condition\n",
			junk
		);
		assert_eq!(told, none);
		let told = said(&first, &format!("policy-sign {}", junk));
		assert_eq!(
			told,
			format!("'{}' has no transaction in it, whole\n", junk)
		);
		let told = said(&first, &format!("policy-spend {} 0 0", file));
		assert_eq!(told, "no output under that policy is at that position\n");
		let told = said(&first, &format!("policy-spend {} x 0", file));
		assert_eq!(told, "'x' is no position\n");
		let told = said(&first, &format!("policy-spend {} 0 4", file));
		assert_eq!(
			told,
			"'4' is no leaf of that policy: its leaves are 0 to 3\n"
		);
		let told = said(&first, &format!("policy-spend {} 0 0 to", file));
		assert_eq!(told, "'to' is told nothing: see 'help'\n");
		let told = said(&first, &format!("policy-spend {} 0 0 sing x", file));
		assert_eq!(told, "'sing' is nothing that it is told: see 'help'\n");
		let told = said(&first, &format!("policy-spend {} 0 0 to x", file));
		assert_eq!(told, "'x' is no output: KEY:AMOUNT\n");
		let no_wallet = "this node has no wallet: it was started with --no-wallet\n";
		assert_eq!(said(&console(&key), "policy-key"), no_wallet);
		let _ = std::fs::remove_dir_all(&dir);
	}

	#[test]
	fn console_covenants() {
		// A leaf that names the outputs it is spent into: and a
		// channel, whose keys sign a state and its outputs.
		let dir = crate::testing::scratch("console_covenants");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let key = Secret::new(&[5; 32], PLAIN);
		let ([first, other], [wallet, other_wallet], pays) = pair(&key);
		let both = [&wallet, &other_wallet];
		let (a, b) = (
			hash_said(&said(&first, "policy-key")),
			hash_said(&said(&other, "policy-key")),
		);
		let file = dir.join("channel.policy").display().to_string();
		let (held, channel) = (display::hex(&[6; 32]), display::hex(&[4; 32]));
		let text = format!(
			"outputs {held}:100 {held}:20.5 signed 1 {}\n\
			rebind 2 {channel} {} {} state 2\n",
			display::hex(&a),
			display::hex(&a),
			display::hex(&b)
		);
		std::fs::write(&file, text).unwrap();
		let told = said(&first, &format!("policy {}", file));
		let lines: Vec<&str> = told.lines().collect();
		let root = hash_said(lines[1]);
		let leaves = [
			"  leaf 0: pays 2 outputs that it names, of 120.5, signed by 1 of 1 (1 key of this \
			wallet's)",
			"  leaf 1: its outputs signed by 2 of 2, for the channel 0404040404040404, a state \
			above 2 (1 key of this wallet's)",
		];
		assert_eq!(lines[2..4], leaves);
		let next = chained(&first.chain).chain.outputs().next();
		for _ in 0..2 {
			said(&first, &format!("send 150 {}", display::hex(&root)));
		}
		mine(&first, &pays, &both);
		let (one, two) = (next, next + 2);

		// The covenant: the transaction's first outputs are those
		// that the leaf names, and it is held to them. What is over
		// is this wallet's.
		let told = said(&first, &format!("policy-spend {} {} 0 fee 0.5", file, one));
		assert!(
			told.starts_with("Spent the output at position "),
			"{}",
			told
		);
		let pooled = chained(&first.chain).pool.chosen(64, crate::body::MOST);
		let made: Vec<(u8, u64)> = (pooled[0].outputs.iter())
			.map(|output| (output.key[0], output.amount))
			.collect();
		assert_eq!(made[..2], [(6, 100 * COIN), (6, 20 * COIN + COIN / 2)]);
		assert_eq!(
			(made.len(), made[2].1, pooled[0].covered),
			(3, 29 * COIN, 2)
		);
		mine(&first, &pays, &both);
		// More than the output has is not paid.
		let told = said(&first, &format!("policy-spend {} {} 0 fee 100", file, two));
		assert_eq!(
			told,
			"the output is of 150: less than that pays and leaves\n"
		);

		// The channel: a state above the leaf's, and outputs for
		// the keys to sign. Each signs with the one-time key of the
		// state's number.
		let spend = |more: &str| format!("policy-spend {} {} 1 {}", file, two, more);
		let told = said(&first, &spend("state 3"));
		assert_eq!(told, "that leaf's keys sign outputs: say 'to KEY:AMOUNT'\n");
		let told = said(&first, &spend(&format!("to {}:150 state 2", held)));
		assert_eq!(
			told,
			"that leaf wants a state above 2: say 'state NUMBER'\n"
		);
		let out = dir.join("state3").display().to_string();
		let told = said(
			&first,
			&spend(&format!(
				"to {}:100 to {}:50 state 3 out {}",
				held, held, out
			)),
		);
		assert!(
			told.contains("signed with 1 key, of 2 that are to sign"),
			"{}",
			told
		);
		assert!(told.contains(&format!("Written to '{}'", out)), "{}", told);
		let told = said(&other, &format!("policy-sign {}", out));
		assert!(
			told.contains("Signed with 1 key: given to the node\n"),
			"{}",
			told
		);
		let pooled = chained(&first.chain).pool.chosen(64, crate::body::MOST);
		let spend = &pooled[0].policies[0];
		let Shown::Signers(signers) = &spend.shown[0] else {
			panic!("no signers");
		};
		let leaves: Vec<u32> = (signers.iter().flatten())
			.map(|(_, signature)| signature.leaf)
			.collect();
		assert_eq!((leaves, spend.state, pooled[0].covered), (vec![3, 3], 3, 2));
		assert!(pooled[0].signed());
		mine(&first, &pays, &both);
		assert!(said(&first, &format!("policy {}", file)).ends_with("No output is under it.\n"));
		let _ = std::fs::remove_dir_all(&dir);
	}
}
