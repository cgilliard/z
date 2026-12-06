//! A policy as it is written, and a transaction that not all have
//! signed yet: the two things that those who share an output under a
//! policy pass between them.
//!
//! # A policy, as text
//!
//! Whoever is to spend an output under a policy has the whole policy
//! ([`crate::policy`]): the chain has its root and nothing else. So a
//! policy is written down, in a file that each of them keeps. A line
//! is a leaf, the first line the leaf of the number nothing: and a
//! leaf is its conditions, one after another, each a word and what it
//! is of.
//!
//! | written | condition |
//! |---|---|
//! | `signed N KEY...` | `N` of the keys of these hashes sign the transaction |
//! | `lock HASH` | a secret is shown that this is the lock of |
//! | `after HEIGHT` | the block's height is at least this |
//! | `older BLOCKS` | the output was made at least so many blocks before |
//! | `state NUMBER` | the state that the spend says is above this |
//! | `outputs KEY:AMOUNT...` | the transaction's first outputs are these |
//! | `rebind N CHANNEL KEY...` | `N` of the keys sign the channel, the outputs and the state |
//!
//! A key, a lock and a channel are sixty-four digits of base sixteen;
//! an amount is of coins. What follows a `#` is not read, nor is a
//! line with nothing else.
//!
//! ```text
//! # Two of the three: or, from block 500, the first alone.
//! signed 2 6f1c… 9a02… c44e…
//! after 500 signed 1 6f1c…
//! ```
//!
//! A covenant is written by the outputs that it holds a spend to, and
//! not by their hash: whoever spends by it is to make those outputs,
//! and has them from the policy as it is written ([`Terms::pays`]).
//!
//! # A transaction, not signed by all
//!
//! Where more wallets than one sign, the transaction goes from one to
//! the next as text ([`crate::slate::written`]): as it is in a block,
//! with the signatures that it has so far. Each wallet signs with the
//! keys of its own that the leaf lists, and the one whose signature
//! is the last that is wanted gives it to its node.

use crate::body;
use crate::console::{amount, hash_of};
use crate::hash::Digest;
use crate::payment::{MEMO, Output, Transaction};
use crate::policy::{Condition, DEPTH, Policy, Shown, cover, sound};
use crate::slate;

/// The lines that a transaction begins and ends with, as text.
pub const BEGIN: &str = "-----BEGIN TABMINER TRANSACTION-----";
pub const END: &str = "-----END TABMINER TRANSACTION-----";

/// The words that conditions begin with.
const WORDS: [&str; 7] = [
	"signed", "lock", "after", "older", "state", "outputs", "rebind",
];

/// A policy as it is written: with the outputs that each leaf's
/// covenant holds a spend to, if the leaf has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
	pub policy: Policy,
	pub pays: Vec<Vec<Output>>,
}

/// The output that `text` says: the hash of what is paid, and an
/// amount of coins, with `:` between them.
pub fn output(text: &str) -> Result<Output, String> {
	let none = || format!("'{}' is no output: KEY:AMOUNT", text);
	let (key, coins) = text.split_once(':').ok_or_else(none)?;
	let key = hash_of(key).ok_or_else(none)?;
	let amount = amount(coins).filter(|amount| *amount > 0);
	Ok(Output {
		key,
		amount: amount.ok_or_else(none)?,
		memo: [0; MEMO],
	})
}

/// The leaf that `words` are: its conditions, and the outputs that
/// its covenant holds a spend to.
fn leaf(words: &[&str]) -> Result<(Vec<Condition>, Vec<Output>), String> {
	let number = |text: &str| -> Result<u32, String> {
		let number = text.replace(',', "").parse();
		number.map_err(|_| format!("'{}' is no number", text))
	};
	let hash = |text: &&str| -> Result<Digest, String> {
		hash_of(text).ok_or_else(|| format!("'{}' is not sixty-four digits", text))
	};
	let hashes =
		|texts: &[&str]| -> Result<Vec<Digest>, String> { texts.iter().map(hash).collect() };
	let (mut conditions, mut pays) = (Vec::new(), Vec::new());
	let mut at = 0;
	while at < words.len() {
		// A condition is its word, and what follows up to the next
		// such word.
		let word = words[at];
		let more = words[at + 1..].iter().position(|word| WORDS.contains(word));
		let end = more.map_or(words.len(), |more| at + 1 + more);
		let of = &words[at + 1..end];
		at = end;
		let condition = match (word, of) {
			("signed", [by, keys @ ..]) => Condition::Signed {
				by: number(by)?,
				keys: hashes(keys)?,
			},
			("rebind", [by, channel, keys @ ..]) => Condition::Rebind {
				by: number(by)?,
				keys: hashes(keys)?,
				channel: hash(channel)?,
			},
			("lock", [lock]) => Condition::Lock(hash(lock)?),
			("after", [height]) => Condition::After(number(height)?),
			("older", [blocks]) => Condition::Older(number(blocks)?),
			("state", [above]) => Condition::State(number(above)?),
			("outputs", [_, ..]) if pays.is_empty() => {
				pays = of
					.iter()
					.map(|text| output(text))
					.collect::<Result<_, _>>()?;
				Condition::Outputs(cover(&pays))
			}
			(word, _) if WORDS.contains(&word) => {
				return Err(format!("'{}' is not given so", word));
			}
			(word, _) => return Err(format!("'{}' is no condition", word)),
		};
		if !condition.sound() {
			return Err(format!("'{}' is of numbers that it may not have", word));
		}
		conditions.push(condition);
	}
	match sound(&conditions) {
		true => Ok((conditions, pays)),
		false => Err(String::from(
			"too many conditions, or too many keys that sign",
		)),
	}
}

impl Terms {
	/// The policy that `text` writes: or why it is none, and at which
	/// line.
	pub fn from_text(text: &str) -> Result<Self, String> {
		let mut terms = Self {
			policy: Policy(Vec::new()),
			pays: Vec::new(),
		};
		for (number, line) in text.lines().enumerate() {
			let line = line.split('#').next().unwrap_or_default();
			let words: Vec<&str> = line.split_whitespace().collect();
			if words.is_empty() {
				continue;
			}
			let read = leaf(&words).map_err(|why| format!("line {}: {}", number + 1, why))?;
			terms.policy.0.push(read.0);
			terms.pays.push(read.1);
		}
		match terms.policy.0.len() {
			0 => Err(String::from("it has no leaf")),
			leaves if leaves > 1 << DEPTH => Err(format!("more than {} leaves", 1 << DEPTH)),
			_ => Ok(terms),
		}
	}
}

/// What a spend shows for each of `conditions`, before anyone has
/// signed: no signer of the keys, the secret `opens` for a lock, and
/// nothing for the others. None, if there is a lock and no secret.
pub fn unsigned(conditions: &[Condition], opens: Option<Digest>) -> Option<Vec<Shown>> {
	let shown = |condition: &Condition| match condition {
		Condition::Signed { keys, .. } | Condition::Rebind { keys, .. } => {
			Some(Shown::Signers(vec![None; keys.len()]))
		}
		Condition::Lock(_) => opens.map(Shown::Opened),
		_ => Some(Shown::Nothing),
	};
	conditions.iter().map(shown).collect()
}

/// How many more signatures `transaction` wants, over all its inputs
/// under policies: nothing, when it is signed by all that are to.
pub fn wanted(transaction: &Transaction) -> usize {
	let mut wanted = 0;
	for spend in &transaction.policies {
		for (condition, shown) in spend.conditions.iter().zip(&spend.shown) {
			let by = match condition {
				Condition::Signed { by, .. } | Condition::Rebind { by, .. } => *by as usize,
				_ => continue,
			};
			let signing = match shown {
				Shown::Signers(signers) => signers.iter().flatten().count(),
				_ => 0,
			};
			wanted += by.saturating_sub(signing);
		}
	}
	wanted
}

/// A transaction as text, with the signatures that it has.
pub fn written(transaction: &Transaction) -> String {
	slate::written(BEGIN, END, &body::encode(std::slice::from_ref(transaction)))
}

/// The transaction that `text` has: none, if there is none there,
/// whole.
pub fn read(text: &str) -> Option<Transaction> {
	let mut body = body::decode(&slate::read(BEGIN, END, text)?)?;
	match body.len() {
		1 => body.pop(),
		_ => None,
	}
}

#[cfg(test)]
mod test {
	use crate::chain::COIN;
	use crate::display;
	use crate::payment::{MEMO, Output, Transaction};
	use crate::policy::{Condition, Policy, Shown, Spend, cover};
	use crate::signature::{PLAIN, Secret};
	use crate::terms::{BEGIN, Terms, output, read, unsigned, wanted, written};

	fn hex(byte: u8) -> String {
		display::hex(&[byte; 32])
	}

	#[test]
	fn terms_text() {
		// A policy as it is written: a line a leaf, a leaf its
		// conditions.
		let (a, b, c) = (hex(1), hex(2), hex(3));
		let text = format!(
			"# Two of three: or one alone, after a time.\n\
			signed 2 {a} {b} {c}\n\
			\n\
			after 500 signed 1 {a}   # the first\n\
			lock {c} older 10 signed 1 {b}\n\
			outputs {a}:250.5 {b}:1 signed 1 {c}\n\
			rebind 2 {c} {a} {b} state 7\n"
		);
		let terms = Terms::from_text(&text).unwrap();
		let keys = |keys: &[u8]| -> Vec<[u8; 32]> { keys.iter().map(|key| [*key; 32]).collect() };
		let signed = |by: u32, of: &[u8]| Condition::Signed { by, keys: keys(of) };
		let pays = vec![
			Output {
				key: [1; 32],
				amount: 250 * COIN + COIN / 2,
				memo: [0; MEMO],
			},
			Output {
				key: [2; 32],
				amount: COIN,
				memo: [0; MEMO],
			},
		];
		let leaves = vec![
			vec![signed(2, &[1, 2, 3])],
			vec![Condition::After(500), signed(1, &[1])],
			vec![
				Condition::Lock([3; 32]),
				Condition::Older(10),
				signed(1, &[2]),
			],
			vec![Condition::Outputs(cover(&pays)), signed(1, &[3])],
			vec![
				Condition::Rebind {
					by: 2,
					keys: keys(&[1, 2]),
					channel: [3; 32],
				},
				Condition::State(7),
			],
		];
		assert_eq!(terms.policy, Policy(leaves));
		assert!(terms.policy.sound());
		let none: Vec<Output> = Vec::new();
		assert_eq!(terms.pays[3], pays);
		assert!(terms.pays[0] == none && terms.pays[4] == none && terms.pays.len() == 5);
		// What is none: and at which line.
		let refused = |text: &str| Terms::from_text(text).err().unwrap();
		assert_eq!(refused(""), "it has no leaf");
		assert_eq!(refused("# nothing\n\n"), "it has no leaf");
		assert_eq!(refused("sign 1 x"), "line 1: 'sign' is no condition");
		assert_eq!(
			refused(&format!("\n{a}")),
			format!("line 2: '{a}' is no condition")
		);
		assert_eq!(refused("signed"), "line 1: 'signed' is not given so");
		assert_eq!(refused("after"), "line 1: 'after' is not given so");
		assert_eq!(refused("after 1 2"), "line 1: 'after' is not given so");
		assert_eq!(refused("after x"), "line 1: 'x' is no number");
		assert_eq!(refused("lock 12"), "line 1: '12' is not sixty-four digits");
		assert_eq!(refused("outputs"), "line 1: 'outputs' is not given so");
		let twice = format!("outputs {a}:1 outputs {a}:1");
		assert_eq!(refused(&twice), "line 1: 'outputs' is not given so");
		let nothing = format!("outputs {a}:0");
		assert_eq!(
			refused(&nothing),
			format!("line 1: '{a}:0' is no output: KEY:AMOUNT")
		);
		let numbers = "line 1: 'signed' is of numbers that it may not have";
		assert_eq!(refused(&format!("signed 2 {a}")), numbers);
		assert_eq!(refused(&format!("signed 0 {a}")), numbers);
		assert_eq!(
			refused("after 4294967295"),
			"line 1: 'after' is of numbers that it may not have"
		);
		let many = "after 1 after 2 after 3 after 4 after 5";
		assert_eq!(
			refused(many),
			"line 1: too many conditions, or too many keys that sign"
		);
		let leaves = "after 1\n".repeat(17);
		assert_eq!(refused(&leaves), "more than 16 leaves");
		assert!(Terms::from_text(&"after 1\n".repeat(16)).is_ok());
		// An output, as it is written.
		assert_eq!(output(&format!("{a}:1")).unwrap().amount, COIN);
		assert!(output(&a).is_err() && output("x:1").is_err());
	}

	#[test]
	fn terms_transaction() {
		// A transaction that is not signed by all, as text: read back
		// as it was, with the signatures that it had.
		let keys: Vec<Secret> = (1..=3).map(|of| Secret::new(&[of; 32], PLAIN)).collect();
		let hashes: Vec<[u8; 32]> = keys.iter().map(|key| key.public().hash()).collect();
		let leaf = vec![
			Condition::Signed {
				by: 2,
				keys: hashes.clone(),
			},
			Condition::Lock(crate::policy::lock(&[9; 32])),
			Condition::After(5),
		];
		let policy = Policy(vec![leaf.clone()]);
		let mut spend = Spend::of(&policy, 0, 1000, 7).unwrap();
		assert_eq!(unsigned(&leaf, None), None);
		spend.shown = unsigned(&leaf, Some([9; 32])).unwrap();
		let none = Shown::Signers(vec![None, None, None]);
		assert_eq!(spend.shown, [none, Shown::Opened([9; 32]), Shown::Nothing]);
		let mut transaction = Transaction {
			policies: vec![spend],
			outputs: vec![Output {
				key: [4; 32],
				amount: 990,
				memo: [0; MEMO],
			}],
			..Transaction::default()
		};
		assert_eq!(wanted(&transaction), 2);
		let text = written(&transaction);
		assert!(text.starts_with(BEGIN));
		assert_eq!(read(&text), Some(transaction.clone()));
		// With one signature, and with both.
		let id = transaction.id();
		for (signer, left) in [(2, 1), (0, 0)] {
			let signature = keys[signer].sign(0, &id);
			let Shown::Signers(signers) = &mut transaction.policies[0].shown[0] else {
				panic!("no signers");
			};
			signers[signer] = Some((keys[signer].public(), signature));
			assert_eq!(wanted(&transaction), left);
			assert_eq!(read(&written(&transaction)), Some(transaction.clone()));
		}
		assert!(transaction.signed());
		assert!(
			transaction.policies[0]
				.holds(5, 1, &transaction.cover())
				.is_ok()
		);
		// What is no transaction.
		assert_eq!(read(""), None);
		assert_eq!(read(&text.replacen("0", "1", 1)), None);
		let slate = text.replace("TRANSACTION", "SLATE");
		assert_eq!(read(&slate), None);
	}
}
