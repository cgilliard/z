//! The configuration of the node: what the command line and the files
//! of configuration say it is to run by, and the help message that tells
//! of each option.
//!
//! An option is a flag, and for most a value after it. Each is told of
//! in three places, which are to be kept together: where it is taken
//! (`NodeConfig::apply`), in the help message (`help`), and in what the
//! node logs of its configuration when it starts, which is in `server`.
//! What is wrong with a command line is told in the words of whoever
//! wrote it (`Usage`), and is no error of the node.

use crate::display;
use crate::genesis;
use crate::platform;
use crate::relay;
use std::ffi::OsString;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};

/// How long a log is written to before it is rotated, when the command
/// line does not say: an hour, in milliseconds.
pub const DEFAULT_LOG_MAX_AGE: u64 = 60 * 60 * 1000;
/// How large a log grows before it is rotated, when the command line does
/// not say: a mebibyte, in bytes.
pub const DEFAULT_LOG_MAX_SIZE: u64 = 1024 * 1024;
/// How many requests may wait to be written to the request log, by default.
pub const DEFAULT_REQUEST_LOG_QUEUE: usize = 8192;
/// How long it is since a peer was seen when it is forgotten, by default:
/// a day, in milliseconds.
pub const DEFAULT_PEER_MAX_AGE: u64 = 24 * 60 * 60 * 1000;
/// How often, at the most, the peers are written to the store, by
/// default: a minute, in milliseconds.
pub const DEFAULT_PEER_STORE_INTERVAL: u64 = 60 * 1000;
/// The most peers that there are at once, by default.
pub const DEFAULT_MAX_LIVE_PEERS: usize = 256;
/// The most peers that the node seeks itself, by default.
pub const DEFAULT_MAX_OUTBOUND_PEERS: usize = 16;
/// The most peers that the store has at once, by default.
pub const DEFAULT_MAX_STORED_PEERS: usize = 4096;
/// The most addresses that are tried at once on the word of a peer alone,
/// by default.
pub const DEFAULT_MAX_UNCONFIRMED_PEERS: usize = 1024;
/// The most peers that there are at once at one address, by default.
pub const DEFAULT_MAX_PEERS_PER_HOST: usize = 2;
/// The most peers that there are at once in one network, by default.
pub const DEFAULT_MAX_PEERS_PER_NETWORK: usize = 8;
/// What the file of the miner's table of the work is called, in the
/// directory of the data, unless another is given.
pub const POW_TABLE_FILE: &str = "pow.table";
/// How many blocks under the best header a node begins from, when it
/// takes the chain by its proof: a day of them.
pub const DEFAULT_SYNC_POINT: usize = 144;
/// How many blocks behind a node is to be, to take the chain so: two
/// days of them. No fewer than twice [`DEFAULT_SYNC_POINT`], so that a
/// node that has just taken it, which is that far under the best header,
/// is not at once so far behind as to take it again.
pub const DEFAULT_SYNC_BEHIND: usize = 2 * DEFAULT_SYNC_POINT;
/// How many peers a sync takes the chain from at once, at the most: the
/// eight that a Bitcoin node downloads from, of its outbound peers. And
/// eight serving peers, each at the pace that a node serves at unless
/// told otherwise, already offer more than most ways to a node carry.
pub const DEFAULT_SYNC_PEERS: usize = 8;
/// How many blocks can be taken back: a week of them.
pub const DEFAULT_MAX_UNDO_BLOCKS: usize = 1008;
/// How many blocks under the last one a node keeps, unless told
/// otherwise: those that it can take back, and somewhat more, which are
/// the blocks whose headers it has in mind ([`crate::chain::LIVE`]).
/// The blocks under them are taken out of its store: a node begins
/// from the proof of a block, and asks no other for the blocks before
/// it.
pub const DEFAULT_KEEP_BLOCKS: usize = 1040;
/// How many leaves the proof of a block that is mined here is made of,
/// at the most, unless the node is told otherwise.
pub const DEFAULT_MAX_BLOCK_LEAVES: usize = 4;
/// How many bytes a transaction that a peer gives this node is, at the
/// most, unless the node is told otherwise: and how many it may be told,
/// How many MiB of transactions the pool holds, unless the node is told
/// otherwise: some 440 blocks of a miner as it is by default, and two of
/// as large a block as the chain takes. A node that mines large blocks is
/// told more; one with little to spare, as a seed, may be told less: but
/// no less than holds the oldest that a full pool keeps and the largest
/// transaction ([`crate::pool::Policy::sized`]).
pub const DEFAULT_POOL_SIZE: usize = 64;
pub const LEAST_POOL_SIZE: usize = 8;
pub const MOST_POOL_SIZE: usize = 65_536;

/// which are as many as a thing that is asked for in parts may be.
pub const DEFAULT_MAX_TX_SIZE: usize = 256 << 10;
pub const MAX_TX_SIZE: usize = crate::message::PART_LEN << 16;
/// The most that a count may be set to: of peers, or of requests that
/// wait. More would be more than a machine has the memory for.
pub const MAX_COUNT: usize = 1 << 20;

/// In how many blocks what the wallet spends is to be, unless it is told
/// otherwise: as deep as a block is not likely to be taken back from.
pub const DEFAULT_MIN_CONFIRMATIONS: u32 = 6;
/// The most threads that the node may be set to listen with.
pub const MAX_THREADS: usize = 1024;
/// The UDP address the node listens on, when the command line does not
/// say: port 3737, at every IPv4 address of this machine.
pub const DEFAULT_LISTENER: SocketAddr =
	SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3737));

/// Why the command line, or a file of configuration, gave no
/// configuration to run by. It is told to whoever started the node, in
/// their words: so it has what they wrote in it, which an error of the
/// node itself has not.
#[derive(Debug)]
pub enum Usage {
	/// Not a failure: the help message is asked for.
	Help,
	/// Not a failure: the version of the program is asked for.
	Version,
	/// An argument that is not known.
	UnknownArg(String),
	/// A flag that came without its value.
	MissingValue(&'static str),
	/// A flag, and the value it could not take.
	InvalidValue(&'static str, String),
	/// A flag, and the directory it needs that is not there.
	NoDirectory(&'static str, PathBuf),
	/// The home directory of the user is not known: the environment does
	/// not say, and no directory was given in its place.
	NoHome,
	/// Two flags, with the values they have, that cannot both be so:
	/// the first is more than the second, and may not be.
	TooMany(&'static str, usize, &'static str, usize),
	/// The same: the first is not less than the second, and is to be.
	NotUnder(&'static str, usize, &'static str, usize),
	/// The same: the first is less than twice the second, and may not
	/// be.
	NotTwice(&'static str, usize, &'static str, usize),
	/// Two flags that cannot both be given.
	Clash(&'static str, &'static str),
	/// Two files of the node's that are given one name, by what gives
	/// each its name: each would write over, or put aside, the other.
	SameFile(&'static str, &'static str, PathBuf),
	/// A flag that is not to be given without what the second says.
	Needs(&'static str, &'static str),
	/// A file of configuration that could not be read, and why.
	ConfigFile(PathBuf, std::io::Error),
	/// A file of configuration, the number of a line of it, and what is
	/// wrong with the option on that line.
	ConfigLine(PathBuf, usize, Box<Usage>),
}

impl Usage {
	/// Whether it is an argument that is not known, on the command line
	/// or on a line of a file of configuration.
	pub fn is_unknown_arg(&self) -> bool {
		match self {
			Usage::UnknownArg(_) => true,
			Usage::ConfigLine(_, _, usage) => usage.is_unknown_arg(),
			_ => false,
		}
	}
}

impl fmt::Display for Usage {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Usage::Help => write!(f, "help is asked for"),
			Usage::Version => write!(f, "the version is asked for"),
			Usage::UnknownArg(arg) => write!(f, "unknown argument '{}'", arg),
			Usage::MissingValue(flag) => write!(f, "{} needs a value", flag),
			Usage::InvalidValue(flag, value) => {
				write!(f, "invalid value '{}' for {}", value, flag)?;
				match expected(flag) {
					Some(expected) => write!(f, ": it takes {}", expected),
					None => Ok(()),
				}
			}
			Usage::Clash(one, other) => write!(f, "{} and {} cannot both be given", one, other),
			Usage::SameFile(one, other, file) => write!(
				f,
				"{} and {} are both the file '{}': each is to be a file of its own",
				one,
				other,
				file.display()
			),
			Usage::Needs(flag, needed) => write!(f, "{} needs {}", flag, needed),
			Usage::TooMany(flag, value, most_flag, most) => write!(
				f,
				"{} is {}, which is more than {}, which is {}",
				flag,
				display::commas(*value as u64),
				most_flag,
				display::commas(*most as u64)
			),
			Usage::NotUnder(flag, value, over_flag, over) => write!(
				f,
				"{} is {}, which is not less than {}, which is {}",
				flag,
				display::commas(*value as u64),
				over_flag,
				display::commas(*over as u64)
			),
			Usage::NotTwice(flag, value, half_flag, half) => write!(
				f,
				"{} is {}, which is less than twice {}, which is {}",
				flag,
				display::commas(*value as u64),
				half_flag,
				display::commas(*half as u64)
			),
			Usage::NoDirectory(flag, dir) => {
				write!(f, "{}: no such directory '{}'", flag, dir.display())
			}
			Usage::NoHome => write!(
				f,
				"the home directory is not known; give the directories with --logs-path and --data-path"
			),
			Usage::ConfigFile(path, err) => {
				write!(f, "cannot read config file '{}': {}", path.display(), err)
			}
			// What is wrong with the line, after where the line is.
			Usage::ConfigLine(path, line, usage) => {
				write!(f, "{}:{}: {}", path.display(), line, usage)
			}
		}
	}
}

/// What the flag `flag` takes for its value, as it is told to one who
/// gave it another: nothing for a flag that is not known here.
fn expected(flag: &str) -> Option<&'static str> {
	Some(match flag {
		"--listener" => "an IPv4 address and a port, as 0.0.0.0:3737",
		"--peer" => "the IPv4 address and the port of a node, as 10.0.0.7:3737",
		"--seed" => "the name of a node and a port, as seed.example.org:3737",
		"--threads" | "--mine-threads" => "a whole number from 1 to 1,024",
		"--request-log-queue"
		| "--max-live-peers"
		| "--max-peers-per-host"
		| "--max-peers-per-network"
		| "--max-undo-blocks"
		| "--keep-blocks"
		| "--max-block-leaves"
		| "--max-sessions"
		| "--max-sessions-per-host"
		| "--max-sessions-per-way"
		| "--max-held"
		| "--max-held-per-giver"
		| "--max-held-per-recipient"
		| "--max-routes"
		| "--max-routes-per-wallet"
		| "--max-asked"
		| "--max-asked-per-host"
		| "--max-ways"
		| "--max-ways-per-host"
		| "--way-opens-per-second"
		| "--max-names"
		| "--max-unpaid"
		| "--max-slates-per-minute"
		| "--ban-strikes"
		| "--serve-chunks-per-second"
		| "--serve-queue"
		| "--serve-queue-per-peer"
		| "--serve-peers-at-once" => "a whole number from 1 to 1,048,576",
		"--min-confirmations" => "a whole number from 1 to 1,008",
		"--max-outbound-peers" | "--max-stored-peers" | "--max-unconfirmed-peers" => {
			"a whole number, 1,048,576 at the most"
		}
		"--sync-point" | "--sync-behind" => "a whole number from 1 to 1,048,576",
		"--max-tx-size" => "a size from 1 byte to 72m, as 262144, 256k or 1m",
		"--way-rate" => "a size of a byte at the least, as 65536, 64k or 1m",
		"--way-burst" => "a size of 272k at the least, as 524288, 512k or 1m",
		"--pool-size" => "a size from 8m to 64g, as 64m or 1g",
		"--min-fee" => "a whole number from 1 to 1,048,576",
		"--weight-input" | "--weight-output" | "--weight-commit" | "--weight-reveal"
		| "--weight-update" => "a whole number from 1 to 1,000",
		"--reserve" => "a whole number from 0 to 100",
		"--block-fetches" | "--sync-peers" => "a whole number from 1 to 64",
		"--sync-budget-first" => "a whole number from 16 to 4,096",
		"--ban-seconds"
		| "--fee-half-life"
		| "--pool-expiry"
		| "--invoice-expiry"
		| "--ping-after"
		| "--peer-drop"
		| "--pass-over"
		| "--way-idle"
		| "--sync-headers-wait" => "a time of a second at the least, as 90, 90s, 60m, 12h or 14d",
		flag if flag.ends_with("-max-age") || flag.ends_with("-interval") => {
			"a time, as 0, 90, 90s, 60m, 12h or 14d"
		}
		flag if flag.ends_with("-max-size") => "a size, as 0, 1048576, 1024k or 1m",
		#[cfg(any(test, feature = "dev"))]
		"--network" => "dev or dev-main-work",
		#[cfg(any(test, feature = "dev"))]
		"--debug-fill-outputs" | "--debug-genesis-outputs" => {
			"a count of outputs and their spacing, as 2000000,5, or the count alone for a spacing of 5"
		}
		#[cfg(any(test, feature = "dev"))]
		"--debug-fill" => "a count of outputs and one of spends, as 100000,100000, or one count for both",
		#[cfg(any(test, feature = "dev"))]
		"--debug-blocks" | "--blocks" => "a height from 1 to 2,147,483,647",
		#[cfg(any(test, feature = "dev"))]
		"--debug-load" => "a whole number of transactions a second, from 1 to 10,000",
		#[cfg(any(test, feature = "dev"))]
		"--debug-block-every" | "--debug-blocks-after" => "a time, as 0, 90, 90s, 60m, 12h or 14d",
		_ => return None,
	})
}

/// The threads the node listens with, when the command line does not say:
/// one to each processor that the system lets the process run on, the two
/// hardware threads of a core each counted. (Most of what a thread that
/// listens does is the work of headers, which waits mostly on memory: and
/// a core's second hardware thread works while its first waits.)
pub fn default_threads() -> usize {
	std::thread::available_parallelism().map_or(1, usize::from)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeConfig {
	/// The directory the logs go in; `None` when the command line does not say.
	pub logs_path: Option<PathBuf>,
	/// Where each log is written; `None` when the command line does not say.
	pub main_log: Option<PathBuf>,
	pub stat_log: Option<PathBuf>,
	pub request_log: Option<PathBuf>,
	/// Whether there is a log of requests at all: there is none unless
	/// it is asked for. It is a line to each request, which is for
	/// finding faults, and grows for as long as the node runs. Where it
	/// is written is as of the other logs: where `request_log` says, or
	/// in the directory of the logs.
	pub request_logs_enabled: bool,
	/// Milliseconds a log may be written to before it is rotated; 0 is never.
	pub main_log_max_age: u64,
	pub stat_log_max_age: u64,
	pub request_log_max_age: u64,
	/// Bytes a log may grow to before it is rotated; 0 is without limit.
	pub main_log_max_size: u64,
	pub stat_log_max_size: u64,
	pub request_log_max_size: u64,
	/// How many requests may wait to be written to the request log. One
	/// that comes when as many are waiting is not logged; 1 at the least.
	pub request_log_queue: usize,
	/// Whether the request log has the bytes of each datagram that came
	/// in as well as what it was: and a line for each datagram that was
	/// not heard, which are otherwise counted and not logged
	/// ([`crate::request`]).
	pub verbose_request_log: bool,
	/// The UDP address the node listens on: which of the addresses of this
	/// machine, and the port.
	pub listener: SocketAddr,
	/// The threads that listen, all on the one socket; 1 at the least.
	pub threads: usize,
	/// How many threads the long work of the miner is divided among:
	/// the making of the proof of a block, and of the table of the
	/// work. None is as many as the processor has. (The search for a
	/// nonce is on one thread, whatever this is.) It is for a node
	/// that mines beside other work, and leaves that some of the
	/// processor: and it is the one number for the process, so that
	/// what else is divided so, as the checking of a proof is, is
	/// divided among as many.
	pub mine_threads: Option<usize>,
	/// The UDP addresses of nodes that this one makes itself known to when
	/// it starts, and learns of other nodes from.
	pub peers: Vec<SocketAddr>,
	/// The names of nodes, each with a port, that are looked up when
	/// the node starts and made known to as `peers` are: besides the
	/// seeds that are built in ([`crate::genesis::SEEDS`]), unless
	/// `no_seeds` is set.
	pub seeds: Vec<String>,
	pub no_seeds: bool,
	/// Milliseconds since a peer was last seen after which it is forgotten:
	/// tried no more, and taken out of the store; 0 is never.
	pub peer_max_age: u64,
	/// Milliseconds from when the peers are written to the store until
	/// they are written again, at the least: what is to be written waits
	/// until then, and is written together. With 0 nothing waits. What
	/// waits when the node is stopped is not written, which is no great
	/// loss: the store has the peers so that they are known of when the
	/// node next starts.
	pub peer_store_interval: u64,
	/// The most peers that there are at once: nodes that answer, and are
	/// asked now and then whether they are still there; 1 at the least.
	pub max_live_peers: usize,
	/// The most peers that the node seeks itself, of those: when it has
	/// as many, it tries no more addresses but those of `peers`. The rest
	/// of `max_live_peers` are for nodes that come to it.
	pub max_outbound_peers: usize,
	/// The most peers that the store has at once. When there are as many
	/// and a new one comes, the one that it is longest since it was seen,
	/// of those that do not answer, is forgotten.
	pub max_stored_peers: usize,
	/// The most addresses that are tried at once on the word of a peer
	/// alone: those it told of that have not answered yet. With as many,
	/// no more that a peer tells of are tried.
	pub max_unconfirmed_peers: usize,
	/// The most peers that there are at once at one address, each at a
	/// port of its own; 1 at the least.
	pub max_peers_per_host: usize,
	/// The most peers that there are at once in one network, which is
	/// the 16 bits that an address begins with; 1 at the least.
	pub max_peers_per_network: usize,
	/// How many strikes, a wrong answer or a block that is none each, ban
	/// a peer's host, and for how many seconds ([`crate::peers::Peers::strike`]).
	pub ban_strikes: u32,
	pub ban_seconds: u64,
	/// How many parts of what peers ask for are sent a second, and how
	/// many wait to be sent at the most, in all and for one host; and to
	/// how many hosts at once ([`crate::serve`]).
	pub serve_chunks_per_second: usize,
	pub serve_queue: usize,
	pub serve_queue_per_peer: usize,
	pub serve_peers_at_once: usize,
	/// The directory that what the node keeps goes in; `None` when the
	/// command line does not say.
	pub data_path: Option<PathBuf>,
	/// Whether the node runs without mining.
	pub no_mine: bool,
	/// What the blocks that the node mines pay, in a test: the hash of
	/// a key whose secret the test holds. A node mines to its wallet, a
	/// key for each block ([`crate::wallet::Wallet::mined_to`]), or with
	/// none, to what nobody has the key of.
	#[cfg(test)]
	pub mine_to: Option<[u8; 32]>,
	/// The file that the miner's table of the work is kept in: with
	/// none, it is `pow.table` in the directory of the data.
	pub pow_table: Option<PathBuf>,
	/// Whether blocks are taken without their proofs, and mined
	/// without one being made: which is for trying the node out, and
	/// is no chain that another node need take.
	pub no_proofs: bool,
	/// How many blocks under the best header the block is that a node
	/// begins from, when it takes the chain by its proof and the
	/// outputs, and applies no block before: nothing, if it never
	/// does.
	pub sync_point: usize,
	/// How many blocks the node is to be under the best header, at
	/// the least, to take the chain so though it could apply the
	/// blocks: nothing, if it does so only when it cannot go over to
	/// the best chain by taking blocks back.
	pub sync_behind: usize,
	/// How many blocks can be taken back: what each did is kept for
	/// so many, and the outputs as they were after each of those are
	/// given to a node that begins from one.
	pub max_undo_blocks: usize,
	/// How many blocks under the last one are kept at the least: those
	/// further under it are taken out of the store, with the headers of
	/// other chains at their heights ([`crate::chain::prune`]). With
	/// none, every block is kept.
	pub keep_blocks: usize,
	/// How many leaves the proof of a block that this node mines is
	/// made of, at the most: so many runs of the block's items, each
	/// proven and taken into the chain's proof one after another
	/// ([`crate::leaf`]). It is the miner's own choice of how much to
	/// put in a block, and so of how long its proof takes: no rule of
	/// what a block may be.
	pub max_block_leaves: usize,
	/// How many bytes a transaction is, at the most, as it is written
	/// whole ([`crate::body::encode`]), that the node asks of a peer
	/// that tells of it: one of more is not asked for, and so is not
	/// in the node's pool, nor passed on. Its own are not held to it;
	/// nor is a block, which has no transactions in it. No rule of
	/// what a transaction may be.
	pub max_tx_size: usize,
	/// How many MiB of transactions the pool holds at the most
	/// ([`crate::pool::Policy::sized`]).
	pub pool_size: usize,
	/// What the pool asks of a transaction: base units a unit of its
	/// weight at the least, and what each thing weighs; how long what a
	/// full pool asks above that takes to fall halfway back, and how long
	/// a transaction waits at the most, in seconds; and the share of a
	/// block mined here, of a hundred, for those that waited longest
	/// ([`crate::pool::Policy`]).
	pub min_fee: u64,
	pub weights: crate::pool::Weights,
	pub fee_half_life: u64,
	pub pool_expiry: u64,
	pub reserve: usize,
	/// How long a peer is quiet before it is sent PING, and before it is
	/// dropped, in milliseconds ([`crate::peers::Limits`]).
	pub ping_after: u64,
	pub peer_drop: u64,
	/// How many blocks are asked for at once, and how long one that did
	/// not hold or never came is passed over, in milliseconds
	/// ([`crate::sync::Sync`]).
	pub block_fetches: usize,
	pub pass_over: u64,
	/// How many peers a sync takes from at once, at the most: as many
	/// as there are, up to so many ([`crate::sync::Sync::sync_peers`]).
	pub sync_peers: usize,
	/// How many parts of blocks, of pieces of the state and of runs of
	/// headers all the peers together are asked for at once, before
	/// anything is known of what comes ([`crate::sync::FLOW_FIRST`]):
	/// from then on, as many as the way to them is seen to bear.
	pub sync_budget_first: u16,
	/// How long headers are waited for, after some that were not known
	/// came, before a node that is far behind begins from a proof under
	/// those that it has ([`crate::sync::COMING`]): in milliseconds.
	/// Time in which nothing at all comes of any peer is not counted.
	pub sync_headers_wait: u64,
	/// Whether the node stands between wallets ([`crate::relay`]): holds
	/// sessions for those that are reached at it, and passes on what is
	/// sealed to them; and for how many wallets it holds one, at the
	/// most.
	pub relay: bool,
	pub max_sessions: usize,
	/// How much else a relay holds for others at the most, of each thing
	/// that it holds ([`relay::Limits`]): but the sessions in all, which
	/// is `max_sessions`.
	pub relay_limits: relay::Limits,
	/// How many ways of others the node holds through it, how many of
	/// one host, how long one that is not used is held, and how many a
	/// host opens in a second ([`crate::way::Limits`]).
	pub way_limits: crate::way::Limits,
	/// How many names under names the wallet is reached by, at the most
	/// ([`crate::subname`]).
	pub max_names: usize,
	/// How many payments to the wallet that it answered and was never
	/// paid it keeps, at the most ([`crate::wallet::DEFAULT_UNPAID_MOST`]).
	pub max_unpaid: usize,
	/// How many payments asked of the wallet it answers in a minute, at
	/// the most: each answer is signed, which is long to do.
	pub max_slates_per_minute: usize,
	/// Whether the wallet answers only the payments asked of it that are
	/// of its invoices: none that any other who knows its address asks.
	pub no_auto_receive: bool,
	/// How long an invoice that the wallet makes is open, in milliseconds
	/// ([`crate::wallet::DEFAULT_INVOICE_FOR`]).
	pub invoice_expiry: u64,
	/// Whether the wallet is to be made again from its phrase, which is
	/// asked for at the terminal ([`crate::phrase`]): there being none.
	pub restore: bool,
	/// A file whose first line is the wallet's password: for a node that
	/// is not started at a terminal, where it would be asked for. A new
	/// wallet is locked under it.
	pub password_file: Option<PathBuf>,
	/// Whether the wallet is made with no password, and none is asked
	/// for: for a node that is started by no one at a terminal, or whose
	/// wallet holds nothing (a relay's).
	pub no_password: bool,
	/// In how many blocks, the one that made it counted, what the wallet
	/// spends is to be before it is spent; and a commitment to a name
	/// before the name is revealed ([`crate::wallet::Wallet::min_confirmations`]).
	pub min_confirmations: u32,
	/// Whether the node has no prompt, though it is started at a
	/// terminal: it has none anyway where it is not.
	pub no_prompt: bool,
	/// Whether the node has no wallet: it makes no key, keeps no seed,
	/// and what it mines pays nobody.
	pub no_wallet: bool,
	/// Whether each datagram that is received or sent is logged, with the
	/// thread that takes it, in the main log and on the standard error.
	pub debug: bool,
	/// The dev network that the node is of, if it is of one, and what it
	/// is told to do there and nowhere else ([`crate::dev`]): only in a
	/// build with the `dev` feature.
	#[cfg(any(test, feature = "dev"))]
	pub dev: crate::dev::Settings,
}

impl Default for NodeConfig {
	fn default() -> Self {
		Self {
			logs_path: None,
			main_log: None,
			stat_log: None,
			request_log: None,
			request_logs_enabled: false,
			mine_threads: None,
			main_log_max_age: DEFAULT_LOG_MAX_AGE,
			stat_log_max_age: DEFAULT_LOG_MAX_AGE,
			request_log_max_age: DEFAULT_LOG_MAX_AGE,
			main_log_max_size: DEFAULT_LOG_MAX_SIZE,
			stat_log_max_size: DEFAULT_LOG_MAX_SIZE,
			request_log_max_size: DEFAULT_LOG_MAX_SIZE,
			request_log_queue: DEFAULT_REQUEST_LOG_QUEUE,
			verbose_request_log: false,
			listener: DEFAULT_LISTENER,
			threads: default_threads(),
			peers: Vec::new(),
			seeds: Vec::new(),
			no_seeds: false,
			peer_max_age: DEFAULT_PEER_MAX_AGE,
			peer_store_interval: DEFAULT_PEER_STORE_INTERVAL,
			max_live_peers: DEFAULT_MAX_LIVE_PEERS,
			max_outbound_peers: DEFAULT_MAX_OUTBOUND_PEERS,
			max_stored_peers: DEFAULT_MAX_STORED_PEERS,
			max_unconfirmed_peers: DEFAULT_MAX_UNCONFIRMED_PEERS,
			max_peers_per_host: DEFAULT_MAX_PEERS_PER_HOST,
			max_peers_per_network: DEFAULT_MAX_PEERS_PER_NETWORK,
			ban_strikes: crate::peers::BAN_STRIKES,
			ban_seconds: crate::peers::BAN_FOR / 1000,
			serve_chunks_per_second: crate::serve::DEFAULT_RATE,
			serve_queue: crate::serve::DEFAULT_QUEUE,
			serve_queue_per_peer: crate::serve::DEFAULT_QUEUE_EACH,
			serve_peers_at_once: crate::serve::DEFAULT_AT_ONCE,
			data_path: None,
			no_mine: false,
			#[cfg(test)]
			mine_to: None,
			pow_table: None,
			no_proofs: false,
			sync_point: DEFAULT_SYNC_POINT,
			sync_behind: DEFAULT_SYNC_BEHIND,
			max_undo_blocks: DEFAULT_MAX_UNDO_BLOCKS,
			keep_blocks: DEFAULT_KEEP_BLOCKS,
			max_block_leaves: DEFAULT_MAX_BLOCK_LEAVES,
			max_tx_size: DEFAULT_MAX_TX_SIZE,
			pool_size: DEFAULT_POOL_SIZE,
			min_fee: crate::pool::MIN_FEE_PER_UNIT,
			weights: crate::pool::Weights::DEFAULT,
			fee_half_life: crate::pool::HALF_LIFE_SECS,
			pool_expiry: crate::pool::EXPIRY_SECS,
			reserve: crate::pool::RESERVE_PERCENT,
			ping_after: crate::peers::PING_AFTER,
			peer_drop: crate::peers::PING_AFTER
				+ crate::peers::PINGS as u64 * crate::peers::PING_AGAIN,
			block_fetches: crate::sync::FETCHES,
			pass_over: crate::sync::SPURN_FOR,
			sync_peers: DEFAULT_SYNC_PEERS,
			sync_budget_first: crate::sync::FLOW_FIRST as u16,
			sync_headers_wait: crate::sync::COMING,
			relay: false,
			max_sessions: relay::DEFAULT_MOST,
			relay_limits: relay::Limits::default(),
			way_limits: crate::way::Limits::default(),
			max_names: crate::subname::DEFAULT_MAX_NAMES,
			max_unpaid: crate::wallet::DEFAULT_UNPAID_MOST,
			max_slates_per_minute: crate::server::ASKED_A_MINUTE,
			no_auto_receive: false,
			invoice_expiry: crate::wallet::DEFAULT_INVOICE_FOR * 1000,
			restore: false,
			password_file: None,
			no_password: false,
			min_confirmations: DEFAULT_MIN_CONFIRMATIONS,
			no_prompt: false,
			no_wallet: false,
			debug: false,
			#[cfg(any(test, feature = "dev"))]
			dev: crate::dev::Settings::default(),
		}
	}
}

/// The value that follows the flag `name`.
fn value(args: &mut impl Iterator<Item = OsString>, name: &'static str) -> Result<OsString, Usage> {
	args.next().ok_or(Usage::MissingValue(name))
}

/// The seed that follows the flag `name`: a name, or an address, and
/// a port, which is looked up when the node starts.
fn seed(args: &mut impl Iterator<Item = OsString>, name: &'static str) -> Result<String, Usage> {
	let v = value(args, name)?;
	let host = |host: &str| {
		let named = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-';
		!host.is_empty() && host.len() <= 253 && host.bytes().all(named)
	};
	let parts = v.to_str().and_then(|s| s.rsplit_once(':'));
	let port = |port: &str| port.parse::<u16>().is_ok_and(|port| port != 0);
	match parts.filter(|(name, number)| host(name) && port(number)) {
		Some(_) => Ok(v.to_string_lossy().into_owned()),
		None => Err(invalid(name, &v)),
	}
}

/// The path that follows the flag `name`.
fn path(args: &mut impl Iterator<Item = OsString>, name: &'static str) -> Result<PathBuf, Usage> {
	value(args, name).map(PathBuf::from)
}

/// The whole number that `v` is, if it is one. It may have commas in it,
/// as the numbers that the node writes have.
fn whole(v: &OsString) -> Option<u64> {
	v.to_str()?.replace(',', "").parse().ok()
}

/// What is told of the value `v`, which the flag `name` cannot take.
fn invalid(name: &'static str, v: &OsString) -> Usage {
	Usage::InvalidValue(name, v.to_string_lossy().into_owned())
}

/// The address and port that follow the flag `name`: `0.0.0.0:3737`. The
/// address is an IPv4 one, the one kind that nodes are at.
fn addr(
	args: &mut impl Iterator<Item = OsString>,
	name: &'static str,
) -> Result<SocketAddr, Usage> {
	let v = value(args, name)?;
	match v.to_str().and_then(|s| s.parse::<SocketAddrV4>().ok()) {
		Some(n) => Ok(SocketAddr::V4(n)),
		None => Err(invalid(name, &v)),
	}
}

/// The address and port of a node, that follow the flag `name`: an
/// address that a node can be at, which has a port and is the address of
/// one machine.
fn node_addr(
	args: &mut impl Iterator<Item = OsString>,
	name: &'static str,
) -> Result<SocketAddr, Usage> {
	let v = value(args, name)?;
	let addr = v.to_str().and_then(|s| s.parse::<SocketAddrV4>().ok());
	let at = |addr: &SocketAddrV4| {
		let ip = addr.ip();
		addr.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
	};
	match addr.filter(at) {
		Some(addr) => Ok(SocketAddr::V4(addr)),
		None => Err(invalid(name, &v)),
	}
}

/// The units that a time may be said in: and how many milliseconds each
/// is.
const UNITS: [(&str, u64); 5] = [
	("ms", 1),
	("s", 1000),
	("m", 60_000),
	("h", 3_600_000),
	("d", 86_400_000),
];

/// What `text` comes to, a whole number (with commas or not) and one of
/// `units` after it, or none: of `bare` each, with none.
fn with_unit(text: &str, units: &[(&str, u64)], bare: u64) -> Option<u64> {
	let text = text.replace(',', "").to_ascii_lowercase();
	let digits = text.bytes().take_while(u8::is_ascii_digit).count();
	let (number, unit) = text.split_at(digits);
	let number: u64 = number.parse().ok()?;
	let each = match unit {
		"" => bare,
		unit => units.iter().find(|(name, _)| *name == unit)?.1,
	};
	number.checked_mul(each)
}

/// The time that follows the flag `name`, in milliseconds: a whole number
/// of seconds, or one and `ms`, `s`, `m`, `h` or `d` (as 500ms, 90s, 60m,
/// 12h, 14d). `least` milliseconds at the least.
fn time(
	args: &mut impl Iterator<Item = OsString>,
	name: &'static str,
	least: u64,
) -> Result<u64, Usage> {
	let v = value(args, name)?;
	let ms = v.to_str().and_then(|text| with_unit(text, &UNITS, 1000));
	ms.filter(|ms| *ms >= least)
		.ok_or_else(|| invalid(name, &v))
}

/// The size that follows the flag `name`, in bytes: a whole number of
/// bytes, or one and `k`, `m` or `g` (as 256k, 64m, 1g: KiB, MiB, GiB).
/// `least` at the least and `most` at the most.
fn sized(
	args: &mut impl Iterator<Item = OsString>,
	name: &'static str,
	least: u64,
	most: u64,
) -> Result<u64, Usage> {
	const UNITS: [(&str, u64); 6] = [
		("k", 1 << 10),
		("kib", 1 << 10),
		("m", 1 << 20),
		("mib", 1 << 20),
		("g", 1 << 30),
		("gib", 1 << 30),
	];
	let v = value(args, name)?;
	let bytes = v.to_str().and_then(|text| with_unit(text, &UNITS, 1));
	let sound = |bytes: &u64| *bytes >= least && *bytes <= most;
	bytes.filter(sound).ok_or_else(|| invalid(name, &v))
}

/// A size with no bounds but its own: of a log, 0 for never.
fn size(
	args: &mut impl Iterator<Item = OsString>,
	name: &'static str,
	least: u64,
) -> Result<u64, Usage> {
	sized(args, name, least, u64::MAX)
}

/// What a thing weighs, in a fee, that follows the flag `name`.
fn weight(args: &mut impl Iterator<Item = OsString>, name: &'static str) -> Result<u64, Usage> {
	count(args, name, 1, 1000).map(|weight| weight as u64)
}

/// What follows the flag `flag`, of those that only a node of a dev
/// network is given ([`crate::dev::FLAGS`]), taken into `dev`.
#[cfg(any(test, feature = "dev"))]
fn dev_flag(
	dev: &mut crate::dev::Settings,
	flag: &str,
	args: &mut impl Iterator<Item = OsString>,
) -> Result<(), Usage> {
	use crate::dev::{self, Dev, FLAGS};
	use crate::fill::Fill;
	let name = FLAGS.into_iter().find(|named| *named == flag);
	let name = name.unwrap_or(FLAGS[0]);
	let v = value(args, name)?;
	let text = v.to_str().unwrap_or("");
	let bad = || invalid(name, &v);
	// A number, and a second after a comma, or `or` where there is none.
	let pair = |or: Option<u64>| -> Option<(u64, u64)> {
		let (first, second) = match text.split_once(',') {
			Some((first, second)) => (first, Some(second)),
			None => (text, None),
		};
		let second = match second {
			Some(second) => second.parse().ok()?,
			None => or?,
		};
		Some((first.parse().ok()?, second))
	};
	// The outputs, one each so many positions (five, if that is not
	// said), and as many to be spent after them as are said (none, if
	// that is not).
	let fill = || {
		let mut numbers = text.split(',');
		let n = numbers.next()?.parse().ok()?;
		let spacing = numbers.next().map_or(Some(5), |said| said.parse().ok())?;
		let load = numbers.next().map_or(Some(0), |said| said.parse().ok())?;
		if numbers.next().is_some() {
			return None;
		}
		Some(Fill { n, spacing, load }).filter(dev::sound)
	};
	let height = || {
		text.parse()
			.ok()
			.filter(|h| (1..=crate::chain::HIGHEST).contains(h))
	};
	match name {
		"--debug-fill-outputs" => dev.fill_outputs = Some(fill().ok_or_else(bad)?),
		"--debug-genesis-outputs" => dev.genesis_outputs = Some(fill().ok_or_else(bad)?),
		"--debug-fill" => {
			let both = text.parse().ok().map(|n| (n, n));
			let fill = pair(None)
				.or(both)
				.filter(|(outputs, spends)| outputs + spends > 0);
			dev.fill = Some(fill.ok_or_else(bad)?)
		}
		"--debug-blocks" => dev.debug_blocks = Some(height().ok_or_else(bad)?),
		"--blocks" => dev.blocks = Some(height().ok_or_else(bad)?),
		"--debug-load" => {
			let rate = text.replace(',', "").parse().ok();
			dev.load = Some(
				rate.filter(|rate| (1..=10_000).contains(rate))
					.ok_or_else(bad)?,
			)
		}
		"--debug-block-every" | "--debug-blocks-after" => {
			let ms = with_unit(text, &UNITS, 1000).ok_or_else(bad)?;
			match name {
				"--debug-block-every" => dev.block_every = Some(ms),
				_ => dev.blocks_after = Some(ms),
			}
		}
		_ => dev.network = Some(Dev::named(text).ok_or_else(bad)?),
	}
	Ok(())
}

/// The count that follows the flag `name`: a whole number, `least` at
/// the least and `most` at the most.
fn count(
	args: &mut impl Iterator<Item = OsString>,
	name: &'static str,
	least: usize,
	most: usize,
) -> Result<usize, Usage> {
	let v = value(args, name)?;
	match whole(&v) {
		Some(n) if n >= least as u64 && n <= most as u64 => Ok(n as usize),
		_ => Err(invalid(name, &v)),
	}
}

impl NodeConfig {
	/// What the blocks that the node mines pay, if it is told: only a
	/// test tells it ([`NodeConfig::mine_to`]).
	pub fn mine_to(&self) -> Option<[u8; 32]> {
		#[cfg(test)]
		return self.mine_to;
		#[cfg(not(test))]
		None
	}

	/// The configuration given on the command line of this process.
	pub fn from_env() -> Result<Self, Usage> {
		Self::parse(std::env::args_os().skip(1))
	}

	/// The configuration given by `args`, which are the arguments alone,
	/// without the name of the program. What is not given keeps its default.
	/// Where `--help` or `--version` is met, there is no configuration, but
	/// `Usage::Help` or `Usage::Version`.
	///
	/// An argument `@<path>` names a file of configuration. The options of
	/// the files are taken first, file by file in the order they are named,
	/// and those of the command line after them, wherever among them the
	/// files are named: what the command line says overrides the files.
	pub fn parse(args: impl Iterator<Item = OsString>) -> Result<Self, Usage> {
		let args: Vec<OsString> = args.collect();
		// The command line is gone over once for the files it names, and so
		// that what is wrong with it is told before a file is read.
		let files = Self::default().apply(args.iter().cloned(), true)?;
		let mut config = Self::default();
		for file in &files {
			config.apply_file(file)?;
		}
		config.apply(args.into_iter(), true)?;
		Ok(config)
	}

	/// Takes the options of the file of configuration at `path`: one to a
	/// line, a flag and then its value where it has one, as on the command
	/// line. The value is the rest of the line, and may have spaces in it.
	/// A line that is empty is passed over, and so is what follows a `#`
	/// that begins a line or comes after a space.
	fn apply_file(&mut self, path: &Path) -> Result<(), Usage> {
		let text = std::fs::read_to_string(path)
			.map_err(|err| Usage::ConfigFile(path.to_path_buf(), err))?;
		// Some programs begin a file with a mark of how it is written,
		// which is not seen and is no part of the first line.
		let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
		for (number, line) in text.lines().enumerate() {
			let line = uncommented(line).trim();
			if line.is_empty() {
				continue;
			}
			let option = match line.split_once(char::is_whitespace) {
				Some((flag, value)) => vec![OsString::from(flag), OsString::from(value.trim())],
				None => vec![OsString::from(line)],
			};
			// A file names no other file, and it is not asked for the help
			// message or the version.
			let applied = match self.apply(option.into_iter(), false) {
				Err(Usage::Help | Usage::Version) => {
					let flag = line.split_whitespace().next().unwrap_or(line);
					Err(Usage::UnknownArg(String::from(flag)))
				}
				applied => applied,
			};
			if let Err(err) = applied {
				return Err(Usage::ConfigLine(
					path.to_path_buf(),
					number + 1,
					Box::new(err),
				));
			}
		}
		Ok(())
	}

	/// Takes the options in `args`, each over what the configuration has,
	/// and returns the files of configuration named among them, which are
	/// not read here. They may be named only where `files` is set.
	fn apply(
		&mut self,
		mut args: impl Iterator<Item = OsString>,
		files: bool,
	) -> Result<Vec<PathBuf>, Usage> {
		let config = self;
		let mut named = Vec::new();
		while let Some(arg) = args.next() {
			// A file of configuration is named by an argument that
			// begins with `@`: the rest is the path of the file.
			if let (true, Some(path)) = (files, platform::strip_prefix(&arg, b'@')) {
				named.push(PathBuf::from(path));
				continue;
			}
			let a = &mut args;
			match arg.to_str() {
				Some("--logs-path") => config.logs_path = Some(path(a, "--logs-path")?),
				Some("--main-log") => config.main_log = Some(path(a, "--main-log")?),
				Some("--stat-log") => config.stat_log = Some(path(a, "--stat-log")?),
				Some("--request-log") => config.request_log = Some(path(a, "--request-log")?),
				Some("--main-log-max-age") => {
					config.main_log_max_age = time(a, "--main-log-max-age", 0)?
				}
				Some("--stat-log-max-age") => {
					config.stat_log_max_age = time(a, "--stat-log-max-age", 0)?
				}
				Some("--request-log-max-age") => {
					config.request_log_max_age = time(a, "--request-log-max-age", 0)?
				}
				Some("--main-log-max-size") => {
					config.main_log_max_size = size(a, "--main-log-max-size", 0)?
				}
				Some("--stat-log-max-size") => {
					config.stat_log_max_size = size(a, "--stat-log-max-size", 0)?
				}
				Some("--request-log-max-size") => {
					config.request_log_max_size = size(a, "--request-log-max-size", 0)?
				}
				Some("--request-log-queue") => {
					config.request_log_queue = count(a, "--request-log-queue", 1, MAX_COUNT)?
				}
				Some("--listener") => config.listener = addr(a, "--listener")?,
				Some("--threads") => config.threads = count(a, "--threads", 1, MAX_THREADS)?,
				Some("--mine-threads") => {
					config.mine_threads = Some(count(a, "--mine-threads", 1, MAX_THREADS)?)
				}
				// Each one that is given is one more.
				Some("--peer") => config.peers.push(node_addr(a, "--peer")?),
				Some("--seed") => config.seeds.push(seed(a, "--seed")?),
				Some("--no-seeds") => config.no_seeds = true,
				Some("--peer-max-age") => config.peer_max_age = time(a, "--peer-max-age", 0)?,
				Some("--peer-store-interval") => {
					config.peer_store_interval = time(a, "--peer-store-interval", 0)?
				}
				Some("--max-live-peers") => {
					config.max_live_peers = count(a, "--max-live-peers", 1, MAX_COUNT)?
				}
				Some("--max-outbound-peers") => {
					config.max_outbound_peers = count(a, "--max-outbound-peers", 0, MAX_COUNT)?
				}
				Some("--max-stored-peers") => {
					config.max_stored_peers = count(a, "--max-stored-peers", 0, MAX_COUNT)?
				}
				Some("--max-unconfirmed-peers") => {
					config.max_unconfirmed_peers =
						count(a, "--max-unconfirmed-peers", 0, MAX_COUNT)?
				}
				Some("--max-peers-per-host") => {
					config.max_peers_per_host = count(a, "--max-peers-per-host", 1, MAX_COUNT)?
				}
				Some("--ban-strikes") => {
					config.ban_strikes = count(a, "--ban-strikes", 1, MAX_COUNT)? as u32
				}
				Some("--serve-chunks-per-second") => {
					config.serve_chunks_per_second =
						count(a, "--serve-chunks-per-second", 1, MAX_COUNT)?
				}
				Some("--serve-queue") => {
					config.serve_queue = count(a, "--serve-queue", 1, MAX_COUNT)?
				}
				Some("--serve-queue-per-peer") => {
					config.serve_queue_per_peer = count(a, "--serve-queue-per-peer", 1, MAX_COUNT)?
				}
				Some("--serve-peers-at-once") => {
					config.serve_peers_at_once = count(a, "--serve-peers-at-once", 1, MAX_COUNT)?
				}
				Some("--ban-seconds") => {
					config.ban_seconds = time(a, "--ban-seconds", 1000)? / 1000
				}
				Some("--max-peers-per-network") => {
					config.max_peers_per_network =
						count(a, "--max-peers-per-network", 1, MAX_COUNT)?
				}
				Some("--data-path") => config.data_path = Some(path(a, "--data-path")?),
				Some("--verbose-request-log") => config.verbose_request_log = true,
				Some("--request-logs-enabled") => config.request_logs_enabled = true,
				Some("--no-mine") => config.no_mine = true,
				Some("--pow-table") => config.pow_table = Some(path(a, "--pow-table")?),
				Some("--no-proofs") => config.no_proofs = true,
				Some("--no-prompt") => config.no_prompt = true,
				Some("--no-wallet") => config.no_wallet = true,
				// (Not none of either: a node takes the chain by its proof,
				// as no peer need have the blocks from the first on.)
				Some("--sync-point") => config.sync_point = count(a, "--sync-point", 1, MAX_COUNT)?,
				Some("--sync-behind") => {
					config.sync_behind = count(a, "--sync-behind", 1, MAX_COUNT)?
				}
				// No more than the state's window holds.
				Some("--max-undo-blocks") => {
					let most = crate::pagewindow::MOST;
					config.max_undo_blocks = count(a, "--max-undo-blocks", 1, most)?
				}
				Some("--keep-blocks") => {
					config.keep_blocks = count(a, "--keep-blocks", 0, MAX_COUNT)?
				}
				Some("--max-block-leaves") => {
					config.max_block_leaves = count(a, "--max-block-leaves", 1, MAX_COUNT)?
				}
				Some("--min-fee") => config.min_fee = count(a, "--min-fee", 1, MAX_COUNT)? as u64,
				Some("--weight-input") => config.weights.input = weight(a, "--weight-input")?,
				Some("--weight-output") => config.weights.output = weight(a, "--weight-output")?,
				Some("--weight-commit") => config.weights.commit = weight(a, "--weight-commit")?,
				Some("--weight-reveal") => config.weights.reveal = weight(a, "--weight-reveal")?,
				Some("--weight-update") => config.weights.update = weight(a, "--weight-update")?,
				Some("--fee-half-life") => {
					config.fee_half_life = time(a, "--fee-half-life", 1000)? / 1000
				}
				Some("--pool-expiry") => {
					config.pool_expiry = time(a, "--pool-expiry", 1000)? / 1000
				}
				Some("--reserve") => config.reserve = count(a, "--reserve", 0, 100)?,
				Some("--ping-after") => config.ping_after = time(a, "--ping-after", 1000)?,
				Some("--peer-drop") => config.peer_drop = time(a, "--peer-drop", 1000)?,
				Some("--block-fetches") => {
					config.block_fetches = count(a, "--block-fetches", 1, 64)?
				}
				Some("--sync-peers") => config.sync_peers = count(a, "--sync-peers", 1, 64)?,
				Some("--sync-budget-first") => {
					let least = crate::sync::FLOW_LEAST as usize;
					let flag = "--sync-budget-first";
					config.sync_budget_first = count(a, flag, least, 4096)? as u16
				}
				Some("--pass-over") => config.pass_over = time(a, "--pass-over", 1000)?,
				Some("--sync-headers-wait") => {
					config.sync_headers_wait = time(a, "--sync-headers-wait", 1000)?
				}
				Some("--pool-size") => {
					let (least, most) = (
						(LEAST_POOL_SIZE as u64) << 20,
						(MOST_POOL_SIZE as u64) << 20,
					);
					config.pool_size = (sized(a, "--pool-size", least, most)? >> 20) as usize
				}
				Some("--max-tx-size") => {
					config.max_tx_size = sized(a, "--max-tx-size", 1, MAX_TX_SIZE as u64)? as usize
				}
				Some("--relay") => config.relay = true,
				Some("--restore") => config.restore = true,
				Some("--password-file") => config.password_file = Some(path(a, "--password-file")?),
				Some("--no-password") => config.no_password = true,
				Some("--min-confirmations") => {
					let most = crate::chain::UNDO;
					config.min_confirmations = count(a, "--min-confirmations", 1, most)? as u32
				}
				Some("--max-sessions") => {
					config.max_sessions = count(a, "--max-sessions", 1, MAX_COUNT)?
				}
				Some("--max-names") => config.max_names = count(a, "--max-names", 1, MAX_COUNT)?,
				Some("--max-unpaid") => config.max_unpaid = count(a, "--max-unpaid", 1, MAX_COUNT)?,
				Some("--no-auto-receive") => config.no_auto_receive = true,
				Some("--invoice-expiry") => {
					config.invoice_expiry = time(a, "--invoice-expiry", 1000)?
				}
				Some("--max-slates-per-minute") => {
					config.max_slates_per_minute =
						count(a, "--max-slates-per-minute", 1, MAX_COUNT)?
				}
				Some("--max-sessions-per-host") => {
					config.relay_limits.sessions_each_host =
						count(a, "--max-sessions-per-host", 1, MAX_COUNT)?
				}
				Some("--max-sessions-per-way") => {
					config.relay_limits.sessions_each_way =
						count(a, "--max-sessions-per-way", 1, MAX_COUNT)?
				}
				Some("--max-held") => {
					config.relay_limits.held = count(a, "--max-held", 1, MAX_COUNT)?
				}
				Some("--max-held-per-giver") => {
					config.relay_limits.held_each_giver =
						count(a, "--max-held-per-giver", 1, MAX_COUNT)?
				}
				Some("--max-held-per-recipient") => {
					config.relay_limits.held_each_for =
						count(a, "--max-held-per-recipient", 1, MAX_COUNT)?
				}
				Some("--max-routes") => {
					config.relay_limits.routes = count(a, "--max-routes", 1, MAX_COUNT)?
				}
				Some("--max-routes-per-wallet") => {
					config.relay_limits.routes_each =
						count(a, "--max-routes-per-wallet", 1, MAX_COUNT)?
				}
				Some("--max-asked") => {
					config.relay_limits.asked = count(a, "--max-asked", 1, MAX_COUNT)?
				}
				Some("--max-asked-per-host") => {
					config.relay_limits.asked_each = count(a, "--max-asked-per-host", 1, MAX_COUNT)?
				}
				Some("--max-ways") => {
					config.way_limits.most = count(a, "--max-ways", 1, MAX_COUNT)?
				}
				Some("--max-ways-per-host") => {
					config.way_limits.each_host = count(a, "--max-ways-per-host", 1, MAX_COUNT)?
				}
				Some("--way-opens-per-second") => {
					config.way_limits.opens = count(a, "--way-opens-per-second", 1, MAX_COUNT)?
				}
				Some("--way-idle") => config.way_limits.idle = time(a, "--way-idle", 1000)?,
				Some("--way-rate") => config.way_limits.rate = size(a, "--way-rate", 1)?,
				Some("--way-burst") => {
					// (No less than the longest thing that goes along a
					// way, or that would never pass.)
					let least = (crate::way::MAX_STEP as u64).div_ceil(16 << 10) * (16 << 10);
					config.way_limits.burst = size(a, "--way-burst", least)?
				}
				Some("--debug") => config.debug = true,
				#[cfg(any(test, feature = "dev"))]
				Some(flag) if crate::dev::FLAGS.contains(&flag) => dev_flag(&mut config.dev, flag, a)?,
				Some("--help" | "-h") => return Err(Usage::Help),
				Some("--version" | "-V") => return Err(Usage::Version),
				_ => return Err(Usage::UnknownArg(arg.to_string_lossy().into_owned())),
			}
		}
		Ok(named)
	}

	/// The seeds that the node makes itself known to, by name: those
	/// that are built in, unless it is told not to, and those it was
	/// given.
	pub fn all_seeds(&self) -> Vec<String> {
		// (None of the network's own, for a node of a dev network.)
		#[cfg(any(test, feature = "dev"))]
		let no_seeds = self.no_seeds || self.dev.network.is_some();
		#[cfg(not(any(test, feature = "dev")))]
		let no_seeds = self.no_seeds;
		let built_in = genesis::seeds().iter().filter(|_| !no_seeds);
		built_in
			.map(|seed| seed.to_string())
			.chain(self.seeds.iter().cloned())
			.collect()
	}

	/// Where the main log is written: where the command line says, or else
	/// `main.log` in `logs_path`, the directory of the logs.
	pub fn main_log_path(&self, logs_path: &Path) -> PathBuf {
		log_path(&self.main_log, logs_path, "main.log")
	}

	/// Where the log of statistics is written; see `main_log_path`.
	pub fn stat_log_path(&self, logs_path: &Path) -> PathBuf {
		log_path(&self.stat_log, logs_path, "stat.log")
	}

	/// The file of the miner's table of the work: in `dir`, which is
	/// the directory of the data, unless a file was given.
	pub fn pow_table_path(&self, dir: &Path) -> PathBuf {
		let named = || dir.join(POW_TABLE_FILE);
		self.pow_table.clone().unwrap_or_else(named)
	}

	/// Where the log of requests is written; see `main_log_path`.
	pub fn request_log_path(&self, logs_path: &Path) -> PathBuf {
		log_path(&self.request_log, logs_path, "request.log")
	}

	/// Whether there is a log of requests at all: which is whether one
	/// is asked for (`--request-logs-enabled`), and goes by nothing
	/// else that is said of it.
	pub fn logs_requests(&self) -> bool {
		self.request_logs_enabled
	}
}

/// `line` of a file of configuration, without its comment: what follows a
/// `#` that begins the line or comes after a space.
fn uncommented(line: &str) -> &str {
	let mut after_space = true;
	for (at, c) in line.char_indices() {
		if c == '#' && after_space {
			return &line[..at];
		}
		after_space = c.is_whitespace();
	}
	line
}

/// The path `given` for a log, or else `name` in `logs_path`.
fn log_path(given: &Option<PathBuf>, logs_path: &Path, name: &str) -> PathBuf {
	match given {
		Some(path) => path.clone(),
		None => logs_path.join(name),
	}
}

/// The directory the logs go in when the command line names none:
/// `.tabminer` in the home directory of the user.
pub fn default_logs_path() -> Result<PathBuf, Usage> {
	match platform::home_dir() {
		Some(home) => Ok(home.join(".tabminer")),
		None => Err(Usage::NoHome),
	}
}

/// The directory that what the node keeps goes in when the command line
/// names none: the same `.tabminer` as the logs.
pub fn default_data_path() -> Result<PathBuf, Usage> {
	default_logs_path()
}

/// That `dir`, given by the flag `name`, is a directory that exists.
fn check_dir(name: &'static str, dir: &Path) -> Result<(), Usage> {
	if dir.is_dir() {
		Ok(())
	} else {
		Err(Usage::NoDirectory(name, dir.to_path_buf()))
	}
}

/// That the directory holding `log`, given by the flag `name`, exists.
/// The log itself need not: it is made when first written to.
fn check_log(name: &'static str, log: &Option<PathBuf>) -> Result<(), Usage> {
	let Some(log) = log else {
		return Ok(());
	};
	match log.parent() {
		// A bare file name is in the current directory.
		Some(dir) if dir.as_os_str().is_empty() => check_dir(name, Path::new(".")),
		Some(dir) => check_dir(name, dir),
		// No parent: the path is empty or a root, and so names no file.
		None => Err(Usage::NoDirectory(name, log.clone())),
	}
}

/// Whether the files that the node writes are each a file of its own:
/// the logs, the miner's table of the work, and the files of the data
/// (the wallet, the store and the state). A log is written at the end of
/// whatever has its name, and put aside under another; the table is
/// written over from its beginning: so two of them that are given one
/// name, as by one who would have all the logs in one file or by a name
/// that is typed wrong, write into each other, or put each other aside.
fn check_files(config: &NodeConfig) -> Result<(), Usage> {
	let logs = config
		.logs_path
		.clone()
		.or_else(|| default_logs_path().ok());
	let data = config
		.data_path
		.clone()
		.or_else(|| default_data_path().ok());
	let mut files: Vec<(&'static str, PathBuf)> = Vec::new();
	if let Some(logs) = &logs {
		files.push(("--main-log", config.main_log_path(logs)));
		files.push(("--stat-log", config.stat_log_path(logs)));
		if config.logs_requests() {
			files.push(("--request-log", config.request_log_path(logs)));
		}
	}
	if let Some(data) = &data {
		if !config.no_mine {
			files.push(("--pow-table", config.pow_table_path(data)));
		}
		for file in [
			crate::server::WALLET_FILE,
			crate::server::STORE_FILE,
			crate::kept::STATE_FILE,
			crate::kept::COMING_FILE,
		] {
			files.push(("--data-path", data.join(file)));
		}
	}
	let whole = |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
	for (at, (one, path)) in files.iter().enumerate() {
		let path = whole(path);
		if let Some((other, _)) = files[at + 1..]
			.iter()
			.find(|(_, other)| whole(other) == path)
		{
			return Err(Usage::SameFile(one, other, path));
		}
	}
	Ok(())
}

/// Whether `config` is one the node can run with.
pub fn check_config(config: &NodeConfig) -> Result<(), Usage> {
	if let Some(dir) = &config.logs_path {
		check_dir("--logs-path", dir)?;
	}
	check_log("--main-log", &config.main_log)?;
	check_log("--stat-log", &config.stat_log)?;
	check_log("--request-log", &config.request_log)?;
	check_files(config)?;
	// What the log of requests is to have in it is said of a log that
	// there is.
	if config.verbose_request_log && !config.request_logs_enabled {
		return Err(Usage::Needs(
			"--verbose-request-log",
			"--request-logs-enabled",
		));
	}
	// The table of the work is made if it is not there, as a log is:
	// in a directory that is.
	check_log("--pow-table", &config.pow_table)?;
	if config.restore && config.no_wallet {
		return Err(Usage::Clash("--restore", "--no-wallet"));
	}
	if config.no_password && config.no_wallet {
		return Err(Usage::Clash("--no-password", "--no-wallet"));
	}
	// A relay is known by its wallet's key, and signs with it: with no
	// wallet it is no relay of ways.
	if config.relay && config.no_wallet {
		return Err(Usage::Clash("--relay", "--no-wallet"));
	}
	if config.no_password && config.password_file.is_some() {
		return Err(Usage::Clash("--no-password", "--password-file"));
	}
	// The peers that the node seeks are among those it has at once: with
	// as many of the one as of the other, none that come are taken.
	if config.max_outbound_peers > config.max_live_peers {
		return Err(Usage::TooMany(
			"--max-outbound-peers",
			config.max_outbound_peers,
			"--max-live-peers",
			config.max_live_peers,
		));
	}
	// A node that begins from a block gives the outputs after it to
	// the next that does, and applies the blocks after it: so that
	// block is one that can still be gone back to, and a node that is
	// just past it is not at once so far behind as to begin again.
	let (point, behind, undo) = (
		config.sync_point,
		config.sync_behind,
		config.max_undo_blocks,
	);
	if point >= undo {
		return Err(Usage::NotUnder(
			"--sync-point",
			point,
			"--max-undo-blocks",
			undo,
		));
	}
	// A peer is pinged before it is dropped.
	if config.peer_drop <= config.ping_after {
		return Err(Usage::NotUnder(
			"--ping-after",
			(config.ping_after / 1000) as usize,
			"--peer-drop",
			(config.peer_drop / 1000) as usize,
		));
	}
	if point > 0 && behind > 0 && behind < 2 * point {
		return Err(Usage::NotTwice(
			"--sync-behind",
			behind,
			"--sync-point",
			point,
		));
	}
	#[cfg(any(test, feature = "dev"))]
	check_dev(config)?;
	Ok(())
}

/// Whether what `config` tells a node of a dev network to do can be done:
/// and that no node is told it that is not of one.
#[cfg(any(test, feature = "dev"))]
fn check_dev(config: &NodeConfig) -> Result<(), Usage> {
	let dev = &config.dev;
	if let (None, Some(flag)) = (dev.network, dev.given().first()) {
		return Err(Usage::Needs(flag, "--network dev or dev-main-work"));
	}
	// A node has the state that the chain begins with, or only its root.
	if dev.fill_outputs.is_some() && dev.genesis_outputs.is_some() {
		return Err(Usage::Clash(
			"--debug-fill-outputs",
			"--debug-genesis-outputs",
		));
	}
	// Full blocks are of spends of that state, which the node is to have,
	// and are mined.
	if dev.fill.is_some() && dev.fill_outputs.is_none() {
		return Err(Usage::Needs("--debug-fill", "--debug-fill-outputs"));
	}
	if dev.fill.is_some() && config.no_mine {
		return Err(Usage::Clash("--debug-fill", "--no-mine"));
	}
	// A node that has only the root of the state takes the state by the
	// chain's proof, which is a stand-in where blocks have proofs at all.
	if dev.genesis_outputs.is_some() && config.no_proofs {
		return Err(Usage::Clash("--debug-genesis-outputs", "--no-proofs"));
	}
	// Blocks are made on the state that the chain begins with.
	if dev.debug_blocks.is_some() && dev.genesis_outputs.is_some() {
		return Err(Usage::Clash("--debug-blocks", "--debug-genesis-outputs"));
	}
	Ok(())
}

/// The help message: how the program is run, and each flag under the
/// heading of its section. A flag added to `NodeConfig::parse` is added
/// here as well.
pub fn help() -> String {
	let age = display::age(DEFAULT_LOG_MAX_AGE);
	let size = display::size(DEFAULT_LOG_MAX_SIZE);
	let queue = display::commas(DEFAULT_REQUEST_LOG_QUEUE as u64);
	let peer_age = display::age(DEFAULT_PEER_MAX_AGE);
	let store_interval = display::age(DEFAULT_PEER_STORE_INTERVAL);
	let point = display::commas(DEFAULT_SYNC_POINT as u64);
	let behind = display::commas(DEFAULT_SYNC_BEHIND as u64);
	let sync_peers = DEFAULT_SYNC_PEERS;
	let budget_first = crate::sync::FLOW_FIRST;
	let headers_wait = display::age(crate::sync::COMING);
	let undo = display::commas(DEFAULT_MAX_UNDO_BLOCKS as u64);
	let keep = display::commas(DEFAULT_KEEP_BLOCKS as u64);
	let leaves = display::commas(DEFAULT_MAX_BLOCK_LEAVES as u64);
	let tx_size = display::size(DEFAULT_MAX_TX_SIZE as u64);
	let pool_size = display::size((DEFAULT_POOL_SIZE as u64) << 20);
	let min_fee = display::commas(crate::pool::MIN_FEE_PER_UNIT);
	let weights = crate::pool::Weights::DEFAULT;
	let (w_input, w_output, w_commit) = (weights.input, weights.output, weights.commit);
	let (w_reveal, w_update) = (weights.reveal, weights.update);
	let half = display::age(crate::pool::HALF_LIFE_SECS * 1000);
	let expiry = display::age(crate::pool::EXPIRY_SECS * 1000);
	let reserve = crate::pool::RESERVE_PERCENT;
	let ping = display::age(crate::peers::PING_AFTER);
	let drop = display::age(
		crate::peers::PING_AFTER + crate::peers::PINGS as u64 * crate::peers::PING_AGAIN,
	);
	let fetches = crate::sync::FETCHES;
	let pass = display::age(crate::sync::SPURN_FOR);
	let sessions = display::commas(relay::DEFAULT_MOST as u64);
	let names = crate::subname::DEFAULT_MAX_NAMES;
	let unpaid = display::commas(crate::wallet::DEFAULT_UNPAID_MOST as u64);
	let slates = crate::server::ASKED_A_MINUTE;
	let invoices = format!("{}d", crate::wallet::DEFAULT_INVOICE_FOR / 86_400);
	let l0 = display::commas(relay::EACH_HOST as u64);
	let l1 = display::commas(relay::EACH_WAY as u64);
	let l2 = display::commas(relay::MOST_HELD as u64);
	let l3 = display::commas(relay::EACH_GIVER as u64);
	let l4 = display::commas(relay::EACH_FOR as u64);
	let l5 = display::commas(relay::MOST_ROUTES as u64);
	let l6 = display::commas(relay::ROUTES_EACH as u64);
	let l7 = display::commas(relay::MOST_ASKED as u64);
	let l8 = display::commas(relay::ASKED_EACH as u64);
	let l9 = display::commas(crate::way::DEFAULT_MOST as u64);
	let l10 = display::commas(crate::way::DEFAULT_EACH_HOST as u64);
	let l11 = display::commas(crate::way::DEFAULT_OPENS as u64);
	let lidle = display::age(crate::way::DEFAULT_IDLE);
	let lrate = display::size(crate::way::DEFAULT_RATE);
	let lburst = display::size(crate::way::DEFAULT_BURST);
	let strikes = crate::peers::BAN_STRIKES;
	let ban = display::age(crate::peers::BAN_FOR);
	let serve_rate = display::commas(crate::serve::DEFAULT_RATE as u64);
	let serve_queue = display::commas(crate::serve::DEFAULT_QUEUE as u64);
	let serve_each = display::commas(crate::serve::DEFAULT_QUEUE_EACH as u64);
	let serve_once = display::commas(crate::serve::DEFAULT_AT_ONCE as u64);
	let confirms = DEFAULT_MIN_CONFIRMATIONS;
	let live = display::commas(DEFAULT_MAX_LIVE_PEERS as u64);
	let outbound = display::commas(DEFAULT_MAX_OUTBOUND_PEERS as u64);
	let stored = display::commas(DEFAULT_MAX_STORED_PEERS as u64);
	let unconfirmed = display::commas(DEFAULT_MAX_UNCONFIRMED_PEERS as u64);
	let per_host = DEFAULT_MAX_PEERS_PER_HOST;
	let per_network = DEFAULT_MAX_PEERS_PER_NETWORK;
	let listener = DEFAULT_LISTENER;
	let threads = default_threads();
	let dev = dev_help();
	format!(
		"\
Usage: tabminer [@<file>]... [OPTIONS]

Options are also read from each @<file>: one to a line, a flag and then its value
where it has one, as they are written here. A '#' begins a comment. What is given
here overrides what a file gives, and a later file overrides an earlier one.
A path that is not absolute is from the directory that the node is started in.
A <time> is a number of seconds, or one and ms, s, m, h or d (as 90s, 60m, 12h, 14d);
a <size> is a number of bytes, or one and k, m or g (as 256k, 64m, 1g).

Logging options:
  --logs-path <dir>               Directory for the logs; must exist [default: the data directory]
  --main-log <file>               Main log file [default: main.log in the logs directory]
  --main-log-max-age <time>       Rotate it at this age; 0 for never [default: {age}]
  --main-log-max-size <size>      Rotate it at this size; 0 for never [default: {size}]
  --stat-log <file>               Statistics log file [default: stat.log in the logs directory]
  --stat-log-max-age <time>       Rotate it at this age; 0 for never [default: {age}]
  --stat-log-max-size <size>      Rotate it at this size; 0 for never [default: {size}]
  --request-logs-enabled          Write a request log: a line to each request [default: none]
  --request-log <file>            Request log file [default: request.log in the logs directory]
  --request-log-max-age <time>    Rotate it at this age; 0 for never [default: {age}]
  --request-log-max-size <size>   Rotate it at this size; 0 for never [default: {size}]
  --request-log-queue <n>         Requests that may wait to be logged [default: {queue}]

Networking options:
  --listener <addr:port>          UDP address to listen on, an IPv4 one [default: {listener}]
  --threads <n>                   Threads that listen [default: one per processor, {threads} here]
  --peer <addr:port>              Node to make this one known to; may be given many times
  --seed <host:port>              Name of a node to make this one known to; may be given many times
  --no-seeds                      Make this node known to none of the seeds built in
  --peer-max-age <time>           Forget a peer not seen for this long; 0 for never [default: {peer_age}]
  --peer-store-interval <time>    Write peers to the store this often at the most [default: {store_interval}]
  --max-live-peers <n>            Most peers at once [default: {live}]
  --max-outbound-peers <n>        Most of those that this node seeks out itself [default: {outbound}]
  --max-stored-peers <n>          Most peers remembered in the store [default: {stored}]
  --max-unconfirmed-peers <n>     Most addresses on trial that peers told of [default: {unconfirmed}]
  --max-peers-per-host <n>        Most peers at once at one IP address [default: {per_host}]
  --max-peers-per-network <n>     Most peers at once in one /16 network [default: {per_network}]
  --ban-strikes <n>               Wrong answers in ten minutes that ban a peer's host [default: {strikes}]
  --ban-seconds <time>            How long a host is banned for [default: {ban}]
  --ping-after <time>             Ping a peer that has been quiet this long [default: {ping}]
  --peer-drop <time>              Drop a peer that has been quiet this long [default: {drop}]
  --serve-chunks-per-second <n>   Parts of what peers ask for sent a second [default: {serve_rate}]
  --serve-queue <n>               Most askings waiting to be served [default: {serve_queue}]
  --serve-queue-per-peer <n>      Most of those of one host [default: {serve_each}]
  --serve-peers-at-once <n>       Peers served at once; the others wait [default: {serve_once}]

Pool and fee options:
  --pool-size <size>              Transactions held for blocks; 8m at the least [default: {pool_size}]
  --max-tx-size <size>            Largest transaction taken from a peer [default: {tx_size}]
  --min-fee <n>                   Least fee: base units a unit of weight [default: {min_fee}]
  --weight-input <n>              What an input weighs, in a fee [default: {w_input}]
  --weight-output <n>             What an output weighs [default: {w_output}]
  --weight-commit <n>             What a commitment to a name weighs [default: {w_commit}]
  --weight-reveal <n>             What a reveal of a name weighs [default: {w_reveal}]
  --weight-update <n>             What an update of a name weighs [default: {w_update}]
  --fee-half-life <time>          A full pool's fee falls halfway back in this [default: {half}]
  --pool-expiry <time>            Let go of what has waited this long [default: {expiry}]
  --reserve <n>                   Of a block mined here, in a hundred, the oldest's [default: {reserve}]

Debugging options:
  --debug                         Log each datagram to the main log and to stderr
  --verbose-request-log           Log every datagram in the request log, with its bytes
{dev}
General node configuration options:
  --data-path <dir>               Directory for the store; made if missing [default: ~/.tabminer]
  --no-mine                       Run the node without mining
  --mine-threads <n>              Threads the miner proves with [default: one per processor]
  --pow-table <file>              The miner's table of the work [default: <data-path>/pow.table]
  --no-proofs                     Take blocks without their proofs, and mine without proving
  --sync-point <n>                Blocks under the best header to begin from [default: {point}]
  --sync-behind <n>               Blocks behind at which a node begins so [default: {behind}]
  --sync-peers <n>                Peers that a sync takes from at once, up to n [default: {sync_peers}]
  --sync-budget-first <n>         Parts asked of all peers at once, at first [default: {budget_first}]
  --sync-headers-wait <time>      Wait for headers that have stopped, to sync [default: {headers_wait}]
  --max-undo-blocks <n>           Blocks that can be undone, with states served [default: {undo}]
  --keep-blocks <n>               Blocks under the last that are kept; 0: all [default: {keep}]
  --max-block-leaves <n>          Most leaves to the proof of a block mined here [default: {leaves}]
  --block-fetches <n>             Blocks asked for at once [default: {fetches}]
  --pass-over <time>              Pass over a block that failed this long [default: {pass}]
  --no-prompt                     Run the node with no prompt, though it is started at a terminal
  --no-wallet                     Run the node with no wallet: it keeps no seed, and makes no key
  --restore                       Make the wallet again from its 12 words, asked for at the terminal
  --password-file <file>          The wallet's password: the first line of this file
  --no-password                   Make the wallet with no password, and ask for none
  --min-confirmations <n>         Blocks that what the wallet spends is to be in [default: {confirms}]
  --max-unpaid <n>                Most unpaid payments asked of the wallet kept [default: {unpaid}]
  --max-slates-per-minute <n>     Most payments asked of the wallet answered a minute [default: {slates}]
  --no-auto-receive               Answer only payments of the wallet's invoices, and no others
  --invoice-expiry <time>         How long an invoice is open to be paid [default: {invoices}]
  --relay                         Stand between wallets: hold their sessions, pass on what they seal
  --max-sessions <n>              With --relay: most wallets held a session for [default: {sessions}]
  --max-names <n>                 Most names under names the wallet is reached by [default: {names}]
  --max-sessions-per-host <n>     With --relay: most sessions held of one host [default: {l0}]
  --max-sessions-per-way <n>      With --relay: most sessions held at the end of a way [default: {l1}]
  --max-held <n>                  With --relay: most sealed messages kept to pass [default: {l2}]
  --max-held-per-giver <n>        With --relay: most of them kept of one giver [default: {l3}]
  --max-held-per-recipient <n>    With --relay: most of them kept for one wallet [default: {l4}]
  --max-routes <n>                With --relay: most messages kept track of [default: {l5}]
  --max-routes-per-wallet <n>     With --relay: most of those for one wallet [default: {l6}]
  --max-asked <n>                 With --relay: most announcements asked for [default: {l7}]
  --max-asked-per-host <n>        With --relay: most of them asked for of one host [default: {l8}]
  --max-ways <n>                  Most ways of others held through this node [default: {l9}]
  --max-ways-per-host <n>         Most of them held of one host that is no relay [default: {l10}]
  --way-opens-per-second <n>      Most ways such a host opens here in a second [default: {l11}]
  --way-idle <time>               Let go of a way idle for this long [default: {lidle}]
  --way-rate <size>               Most bytes a second passed along a way, each way [default: {lrate}]
  --way-burst <size>              Most of them at once, after a pause [default: {lburst}]
  --help, -h                      Print this message and exit
  --version, -V                   Print the version and exit
"
	)
}

/// The help message's section of the options that only a node of a dev
/// network is given ([`crate::dev`]): none, in a build without them.
#[cfg(any(test, feature = "dev"))]
fn dev_help() -> &'static str {
	"
Development options (a build with the dev feature; for no network anybody uses):
  --network <name>                A dev network: dev, or dev-main-work, of the main network's work
  --debug-fill-outputs <n[,k[,l]]>
                                  Begin the chain with n outputs, one each k positions [k: 5],
                                  and l after them to be spent, of keys that sign [l: 0]
  --debug-genesis-outputs <n[,k[,l]]>
                                  The same chain without its outputs, to take them from a peer
  --debug-fill <n[,s]>            Mine full blocks: n outputs, s spends of the state's, as fit
  --debug-blocks <n>              First make the chain n empty blocks long, ten minutes apart
  --blocks <n>                    Mine no block above the height n
  --debug-load <n>                Make n transactions a second, each spending one of the l outputs
  --debug-block-every <time>      Mine a block no sooner than this after the last
  --debug-blocks-after <time>     Mine no block until this long after the pool first holds one
"
}

#[cfg(not(any(test, feature = "dev")))]
fn dev_help() -> &'static str {
	""
}

/// The version of the program, which is that of its package in `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The line `--version` prints: the name of the program and its version.
pub fn version() -> String {
	format!("tabminer {}\n", VERSION)
}

#[cfg(test)]
mod test {
	use crate::config::Usage;
	use crate::config::{NodeConfig, VERSION, check_config, default_threads, help, version};
	use std::ffi::OsString;
	use std::fs;
	use std::net::SocketAddr;
	use std::path::{Path, PathBuf};

	fn parse(args: &[&str]) -> Result<NodeConfig, Usage> {
		NodeConfig::parse(args.iter().map(OsString::from))
	}

	#[test]
	fn config_defaults() {
		let c = parse(&[]).unwrap();
		assert_eq!(c, NodeConfig::default());
		assert_eq!(c.main_log, None);
		assert_eq!(c.stat_log, None);
		assert_eq!(c.request_log, None);
		assert!(!c.no_mine);
	}

	#[test]
	fn config_all() {
		let c = parse(&[
			"--main-log",
			"/tmp/m.log",
			"--no-mine",
			"--stat-log",
			"/tmp/s.log",
			"--request-log",
			"/tmp/r.log",
		])
		.unwrap();
		assert_eq!(c.main_log, Some(PathBuf::from("/tmp/m.log")));
		assert_eq!(c.stat_log, Some(PathBuf::from("/tmp/s.log")));
		assert_eq!(c.request_log, Some(PathBuf::from("/tmp/r.log")));
		assert!(c.no_mine);
	}

	#[test]
	fn config_partial() {
		let c = parse(&["--stat-log", "s.log"]).unwrap();
		assert_eq!(c.stat_log, Some(PathBuf::from("s.log")));
		assert_eq!(c.main_log, None);
		assert_eq!(c.request_log, None);
	}

	#[test]
	fn config_missing_value() {
		let r = parse(&["--main-log"]);
		assert!(matches!(r, Err(Usage::MissingValue("--main-log"))));
		// So it is with every flag that takes a value.
		let flags = [
			"--stat-log",
			"--request-log",
			"--data-path",
			"--logs-path",
			"--stat-log-max-age",
			"--main-log-max-size",
			"--request-log-max-size",
			"--threads",
			"--listener",
			"--peer",
		];
		for flag in flags {
			let r = parse(&[flag]);
			assert!(
				matches!(r, Err(Usage::MissingValue(f)) if f == flag),
				"{}",
				flag
			);
		}
	}

	#[test]
	fn config_logs_path() {
		let c = parse(&[]).unwrap();
		assert_eq!(c.logs_path, None);
		let c = parse(&["--logs-path", "/var/log/tabminer"]).unwrap();
		assert_eq!(c.logs_path, Some(PathBuf::from("/var/log/tabminer")));
		assert_eq!(c.main_log, None);
		let r = parse(&["--logs-path"]);
		assert!(matches!(r, Err(Usage::MissingValue("--logs-path"))));
	}

	#[test]
	fn config_log_paths() {
		// With no log given, each goes by its own name in the directory.
		let dir = Path::new("/opt/mylogs");
		let mut c = NodeConfig::default();
		assert_eq!(c.main_log_path(dir), PathBuf::from("/opt/mylogs/main.log"));
		assert_eq!(c.stat_log_path(dir), PathBuf::from("/opt/mylogs/stat.log"));
		assert_eq!(
			c.request_log_path(dir),
			PathBuf::from("/opt/mylogs/request.log")
		);

		// A log that is given goes where it is given, and the others stay.
		c.request_log = Some(PathBuf::from("/home/chris/logs/request.log"));
		assert_eq!(
			c.request_log_path(dir),
			PathBuf::from("/home/chris/logs/request.log")
		);
		assert_eq!(c.main_log_path(dir), PathBuf::from("/opt/mylogs/main.log"));
		assert_eq!(c.stat_log_path(dir), PathBuf::from("/opt/mylogs/stat.log"));
	}

	#[test]
	fn check_nothing_given() {
		assert!(check_config(&NodeConfig::default()).is_ok());
	}

	#[test]
	fn check_logs_path() {
		let dir = crate::testing::scratch("check_logs_path");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		let mut c = NodeConfig {
			logs_path: Some(dir.clone()),
			..NodeConfig::default()
		};
		assert!(check_config(&c).is_ok());

		let missing = dir.join("missing");
		c.logs_path = Some(missing.clone());
		let r = check_config(&c);
		assert!(matches!(r, Err(Usage::NoDirectory("--logs-path", p)) if p == missing));

		// A file is not a directory.
		let file = dir.join("file");
		fs::write(&file, "").unwrap();
		c.logs_path = Some(file);
		assert!(matches!(
			check_config(&c),
			Err(Usage::NoDirectory("--logs-path", _))
		));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn check_logs() {
		let dir = crate::testing::scratch("check_logs");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		// The logs need not exist, only the directory they go in.
		let mut c = NodeConfig {
			main_log: Some(dir.join("main.log")),
			stat_log: Some(dir.join("stat.log")),
			request_log: Some(dir.join("request.log")),
			..NodeConfig::default()
		};
		assert!(check_config(&c).is_ok());

		// A bare name is in the current directory.
		c.main_log = Some(PathBuf::from("main.log"));
		assert!(check_config(&c).is_ok());

		let missing = dir.join("missing");
		c.main_log = Some(missing.join("main.log"));
		let r = check_config(&c);
		assert!(matches!(r, Err(Usage::NoDirectory("--main-log", p)) if p == missing));
		c.main_log = None;

		c.stat_log = Some(missing.join("stat.log"));
		let r = check_config(&c);
		assert!(matches!(r, Err(Usage::NoDirectory("--stat-log", _))));
		c.stat_log = None;

		c.request_log = Some(missing.join("request.log"));
		let r = check_config(&c);
		assert!(matches!(r, Err(Usage::NoDirectory("--request-log", _))));

		// A path that is empty names no file, and is in no directory.
		c.request_log = Some(PathBuf::new());
		let r = check_config(&c);
		assert!(matches!(r, Err(Usage::NoDirectory("--request-log", _))));
		let _ = fs::remove_dir_all(&dir);
	}

	/// A configuration with `dir` for the logs and for the data, which
	/// is there, with nothing in it.
	fn in_dir(name: &str) -> (PathBuf, NodeConfig) {
		let dir = crate::testing::scratch(name);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let config = NodeConfig {
			logs_path: Some(dir.clone()),
			data_path: Some(dir.clone()),
			// (A log of requests is written only where it is asked for.)
			request_logs_enabled: true,
			..NodeConfig::default()
		};
		(dir, config)
	}

	#[test]
	fn check_logs_not_one_file() {
		// Each log has what writes it, which goes by the name alone,
		// and by its own count of what it wrote. So two logs that are
		// given the one name, as by one who would have all in one file,
		// are each put aside by the other: what the one writes goes on
		// into the file that the other gave another name, and that is
		// put aside under it, when it is not yet as old or as large as
		// is set. Nothing of that is known to what writes a log: it is
		// here, where the names are all known, that it is seen.
		let (dir, config) = in_dir("check_logs_not_one_file");
		assert!(check_config(&config).is_ok());
		let one = dir.join("node.log");
		let given = |main: bool, stat: bool, request: bool| {
			let (_, mut c) = in_dir("check_logs_not_one_file");
			let log = |is: bool| is.then(|| one.clone());
			(c.main_log, c.stat_log, c.request_log) = (log(main), log(stat), log(request));
			check_config(&c).is_err()
		};
		let refused = [
			given(true, true, false),
			given(true, false, true),
			given(false, true, true),
		];
		// And a log that is given the name which another has where
		// none is given it.
		let (_, mut c) = in_dir("check_logs_not_one_file");
		c.stat_log = Some(dir.join("main.log"));
		let default = check_config(&c).is_err();
		let _ = fs::remove_dir_all(&dir);
		assert_eq!(
			refused, [true; 3],
			"two logs are given the one file: main and stat, main and request, stat and request"
		);
		assert!(
			default,
			"the log of statistics is given the file that the main log has"
		);
	}

	#[test]
	fn check_log_not_a_file_of_the_data() {
		// A log is written at the end of whatever has its name, which
		// is then given another name when the log is put aside: so a
		// log that is given the name of the wallet's file, or of the
		// store's, as by a name that is typed wrong, has its lines
		// written into the wallet, and the wallet put aside as an old
		// log is, with a file of lines where it was.
		let (dir, _) = in_dir("check_log_not_a_file_of_the_data");
		let mut taken = Vec::new();
		for file in [crate::server::WALLET_FILE, "store"] {
			for flag in ["--main-log", "--stat-log", "--request-log"] {
				let (_, mut c) = in_dir("check_log_not_a_file_of_the_data");
				let log = Some(dir.join(file));
				match flag {
					"--main-log" => c.main_log = log,
					"--stat-log" => c.stat_log = log,
					_ => c.request_log = log,
				}
				if check_config(&c).is_ok() {
					taken.push(format!("{} {}", flag, file));
				}
			}
		}
		let _ = fs::remove_dir_all(&dir);
		assert!(
			taken.is_empty(),
			"a log is given a file that the node keeps: {:?}",
			taken
		);
	}

	#[test]
	fn check_pow_table_not_another_file() {
		// The file of the miner's table is looked to as a log's is: for
		// the directory that it is in, and no more. And a file with its
		// name that is no table is written over from its beginning,
		// with nothing said of what it was: so one that is given the
		// name of the wallet's file, or the store's, or a log's, has
		// that file cut to nothing and a table written in its place,
		// while the node has it open.
		let (dir, _) = in_dir("check_pow_table_not_another_file");
		let mut taken = Vec::new();
		for file in [crate::server::WALLET_FILE, "store", "main.log"] {
			let (_, mut c) = in_dir("check_pow_table_not_another_file");
			(c.no_mine, c.pow_table) = (false, Some(dir.join(file)));
			if check_config(&c).is_ok() {
				taken.push(String::from(file));
			}
		}
		// And the name that a log is given.
		let (_, mut c) = in_dir("check_pow_table_not_another_file");
		let named = dir.join("node.log");
		(c.no_mine, c.pow_table) = (false, Some(named.clone()));
		c.stat_log = Some(named);
		if check_config(&c).is_ok() {
			taken.push(String::from("--stat-log node.log"));
		}
		let _ = fs::remove_dir_all(&dir);
		assert!(
			taken.is_empty(),
			"the table of the work is given a file that is another's: {:?}",
			taken
		);
	}

	#[test]
	fn config_rotation() {
		let c = parse(&[
			"--main-log-max-age",
			"1",
			"--stat-log-max-age",
			"2",
			"--request-log-max-age",
			"3",
			"--main-log-max-size",
			"4",
			"--stat-log-max-size",
			"5",
			"--request-log-max-size",
			"6",
		])
		.unwrap();
		// (A time alone is of seconds.)
		assert_eq!(c.main_log_max_age, 1000);
		assert_eq!(c.stat_log_max_age, 2000);
		assert_eq!(c.request_log_max_age, 3000);
		assert_eq!(c.main_log_max_size, 4);
		assert_eq!(c.stat_log_max_size, 5);
		assert_eq!(c.request_log_max_size, 6);
	}

	#[test]
	fn config_rotation_defaults() {
		// An hour and a mebibyte.
		let c = parse(&[]).unwrap();
		assert_eq!(c.main_log_max_age, 3_600_000);
		assert_eq!(c.stat_log_max_age, 3_600_000);
		assert_eq!(c.request_log_max_age, 3_600_000);
		assert_eq!(c.main_log_max_size, 1_048_576);
		assert_eq!(c.stat_log_max_size, 1_048_576);
		assert_eq!(c.request_log_max_size, 1_048_576);

		// A limit can still be taken off, and one given leaves the others.
		let c = parse(&["--main-log-max-age", "0", "--stat-log-max-size", "0"]).unwrap();
		assert_eq!(c.main_log_max_age, 0);
		assert_eq!(c.stat_log_max_size, 0);
		assert_eq!(c.main_log_max_size, 1_048_576);
		assert_eq!(c.stat_log_max_age, 3_600_000);
	}

	#[test]
	fn config_invalid_value() {
		let r = parse(&["--stat-log-max-size", "big"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--stat-log-max-size", v)) if v == "big"));
		let r = parse(&["--main-log-max-age", "-1"]);
		assert!(matches!(
			r,
			Err(Usage::InvalidValue("--main-log-max-age", _))
		));
		let r = parse(&["--request-log-max-age"]);
		assert!(matches!(
			r,
			Err(Usage::MissingValue("--request-log-max-age"))
		));
	}

	#[test]
	fn config_listener() {
		let listener = |s: &str| s.parse::<SocketAddr>().unwrap();
		assert_eq!(parse(&[]).unwrap().listener, listener("0.0.0.0:3737"));
		let c = parse(&["--listener", "127.0.0.1:4000"]).unwrap();
		assert_eq!(c.listener, listener("127.0.0.1:4000"));
		assert!(c.listener.ip().is_loopback());
		assert_eq!(c.listener.port(), 4000);
		// It is an IPv4 address, the one kind that nodes are at.
		let r = parse(&["--listener", "[::1]:3737"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--listener", v)) if v == "[::1]:3737"));

		// It is an address and a port, and neither alone.
		let bad = [
			"3737",
			"127.0.0.1",
			"127.0.0.1:",
			":3737",
			"localhost:3737",
			"1.2.3.4:65536",
			"",
		];
		for bad in bad {
			let r = parse(&["--listener", bad]);
			assert!(matches!(r, Err(Usage::InvalidValue("--listener", v)) if v == bad));
		}
		assert!(matches!(
			parse(&["--listener"]),
			Err(Usage::MissingValue("--listener"))
		));
		// The flag it takes the place of is gone.
		assert!(matches!(parse(&["--port", "1"]), Err(Usage::UnknownArg(_))));
	}

	/// A file of configuration in a directory of its own, named for the
	/// test, with `text` in it; and the argument that names the file.
	fn config_file(test: &str, name: &str, text: &str) -> (PathBuf, String) {
		let dir = crate::testing::scratch(test);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join(name);
		fs::write(&path, text).unwrap();
		let arg = format!("@{}", path.display());
		(path, arg)
	}

	#[test]
	fn config_file_marked() {
		// A file that begins with the mark that some programs put there,
		// of how it is written, is read as one without it; and so is one
		// whose lines end as they do on Windows.
		let test = "config_file_marked";
		let _ = fs::remove_dir_all(crate::testing::scratch(test));
		let text = "\u{feff}--listener 127.0.0.1:4000\r\n--debug\r\n";
		let (_, arg) = config_file(test, "node.conf", text);
		let c = parse(&[&arg]).unwrap();
		assert_eq!(c.listener, "127.0.0.1:4000".parse().unwrap());
		assert!(c.debug);
		let _ = fs::remove_dir_all(crate::testing::scratch(test));
	}

	#[test]
	fn config_file_options() {
		let test = "config_file_options";
		let _ = fs::remove_dir_all(crate::testing::scratch(test));
		let text = "\
# The logs.
--main-log /tmp/main.log
--main-log-max-size 4096   # four kibibytes

   --request-log   /tmp/my logs/request#1.log
--listener 127.0.0.1:4000
\t--debug\t
#--no-mine
";
		let (_, arg) = config_file(test, "node.conf", text);
		let c = parse(&[&arg]).unwrap();
		assert_eq!(c.main_log, Some(PathBuf::from("/tmp/main.log")));
		assert_eq!(c.main_log_max_size, 4096);
		// The value is the rest of the line: it may have spaces in it, and
		// a `#` that no space comes before.
		assert_eq!(
			c.request_log,
			Some(PathBuf::from("/tmp/my logs/request#1.log"))
		);
		assert_eq!(c.listener, "127.0.0.1:4000".parse().unwrap());
		assert!(c.debug);
		assert!(!c.no_mine);
		// What the file does not give keeps its default.
		assert_eq!(c.stat_log, None);
		assert_eq!(c.main_log_max_age, 3_600_000);

		// A file that is empty, or all comments, gives nothing.
		let (_, arg) = config_file(test, "empty.conf", "");
		assert_eq!(parse(&[&arg]).unwrap(), NodeConfig::default());
		let (_, arg) = config_file(test, "comments.conf", "# one\n\n  # two\n");
		assert_eq!(parse(&[&arg]).unwrap(), NodeConfig::default());
		let _ = fs::remove_dir_all(crate::testing::scratch(test));
	}

	#[test]
	fn config_file_overridden() {
		let test = "config_file_overridden";
		let _ = fs::remove_dir_all(crate::testing::scratch(test));
		let (_, first) = config_file(
			test,
			"first.conf",
			"--threads 2\n--main-log /first/main.log\n--stat-log /first/stat.log\n",
		);
		let (_, second) = config_file(
			test,
			"second.conf",
			"--threads 3\n--main-log /second/main.log\n--no-mine\n",
		);

		// A later file overrides an earlier one.
		let c = parse(&[&first, &second]).unwrap();
		assert_eq!(c.threads, 3);
		assert_eq!(c.main_log, Some(PathBuf::from("/second/main.log")));
		assert_eq!(c.stat_log, Some(PathBuf::from("/first/stat.log")));
		assert!(c.no_mine);
		let c = parse(&[&second, &first]).unwrap();
		assert_eq!(c.threads, 2);
		assert_eq!(c.main_log, Some(PathBuf::from("/first/main.log")));

		// The command line overrides the files, wherever they are named.
		for args in [
			[&first, &second, "--threads", "9"],
			["--threads", "9", &first, &second],
			[&first, "--threads", "9", &second],
		] {
			let c = parse(&args).unwrap();
			assert_eq!(c.threads, 9);
			assert_eq!(c.main_log, Some(PathBuf::from("/second/main.log")));
			assert!(c.no_mine);
		}

		// After a flag that takes a value, `@` begins the value, not a file.
		let c = parse(&["--main-log", "@home.log", &first]).unwrap();
		assert_eq!(c.main_log, Some(PathBuf::from("@home.log")));
		assert_eq!(c.threads, 2);
		let _ = fs::remove_dir_all(crate::testing::scratch(test));
	}

	#[test]
	fn config_file_errors() {
		let test = "config_file_errors";
		let _ = fs::remove_dir_all(crate::testing::scratch(test));

		// A file that is not there.
		let missing = crate::testing::scratch(test).join("missing.conf");
		let r = parse(&[&format!("@{}", missing.display())]);
		assert!(matches!(r, Err(Usage::ConfigFile(p, _)) if p == missing));
		assert!(matches!(parse(&["@"]), Err(Usage::ConfigFile(..))));

		// What is wrong with a line is told with the file and the line.
		let wrong = |text: &str| {
			let (path, arg) = config_file(test, "wrong.conf", text);
			match parse(&[&arg]) {
				Err(Usage::ConfigLine(p, line, err)) if p == path => (line, *err),
				r => panic!("{:?}", r),
			}
		};
		let (line, err) = wrong("--debug\n\n# three\n--bogus\n");
		assert_eq!(line, 4);
		assert!(matches!(err, Usage::UnknownArg(a) if a == "--bogus"));
		let (line, err) = wrong("--threads\n");
		assert_eq!(line, 1);
		assert!(matches!(err, Usage::MissingValue("--threads")));
		let (line, err) = wrong("--debug\n--threads many\n");
		assert_eq!(line, 2);
		assert!(matches!(err, Usage::InvalidValue("--threads", v) if v == "many"));
		// A flag that takes no value is given none.
		let (_, err) = wrong("--debug yes\n");
		assert!(matches!(err, Usage::UnknownArg(a) if a == "yes"));
		// There is one option to a line, and it begins with its flag.
		let (_, err) = wrong("--threads 2 --debug\n");
		assert!(matches!(err, Usage::InvalidValue("--threads", v) if v == "2 --debug"));
		let (_, err) = wrong("debug\n");
		assert!(matches!(err, Usage::UnknownArg(a) if a == "debug"));
		// A file names no other file, nor asks for help or the version.
		let (_, err) = wrong("@other.conf\n");
		assert!(matches!(err, Usage::UnknownArg(a) if a == "@other.conf"));
		let (_, err) = wrong("--help\n");
		assert!(matches!(err, Usage::UnknownArg(a) if a == "--help"));
		let (_, err) = wrong("-v\n");
		assert!(matches!(err, Usage::UnknownArg(a) if a == "-v"));

		// What is wrong with the command line is told first, and it may
		// ask for help whatever is in the files.
		let (_, arg) = config_file(test, "wrong.conf", "--bogus\n");
		assert!(matches!(parse(&[&arg, "--help"]), Err(Usage::Help)));
		assert!(matches!(parse(&[&arg, "--nope"]), Err(Usage::UnknownArg(a)) if a == "--nope"));
		let _ = fs::remove_dir_all(crate::testing::scratch(test));
	}

	#[test]
	fn config_threads() {
		// By default, one to each processor the system counts.
		let processors = std::thread::available_parallelism().unwrap().get();
		let threads = default_threads();
		assert_eq!(threads, processors);
		assert_eq!(parse(&[]).unwrap().threads, threads);

		assert_eq!(parse(&["--threads", "1"]).unwrap().threads, 1);
		assert_eq!(parse(&["--threads", "64"]).unwrap().threads, 64);
		// There is no listening with no thread.
		for bad in ["0", "-1", "1.5", "many", ""] {
			let r = parse(&["--threads", bad]);
			assert!(matches!(r, Err(Usage::InvalidValue("--threads", v)) if v == bad));
		}
		assert!(matches!(
			parse(&["--threads"]),
			Err(Usage::MissingValue("--threads"))
		));
	}

	#[test]
	fn config_mine_threads() {
		// The miner's long work is divided among as many threads as the
		// processor has, unless it is said among how many: one, or more.
		assert_eq!(parse(&[]).unwrap().mine_threads, None);
		assert_eq!(
			parse(&["--mine-threads", "1"]).unwrap().mine_threads,
			Some(1)
		);
		assert_eq!(
			parse(&["--mine-threads", "64"]).unwrap().mine_threads,
			Some(64)
		);
		// And of the threads that listen it says nothing.
		let both = parse(&["--mine-threads", "1", "--threads", "3"]).unwrap();
		assert_eq!((both.mine_threads, both.threads), (Some(1), 3));
		for bad in ["0", "-1", "many", "1025"] {
			let r = parse(&["--mine-threads", bad]);
			assert!(matches!(r, Err(Usage::InvalidValue("--mine-threads", v)) if v == bad));
		}
		assert!(matches!(
			parse(&["--mine-threads"]),
			Err(Usage::MissingValue("--mine-threads"))
		));
	}

	#[test]
	fn config_debug() {
		assert!(!parse(&[]).unwrap().debug);
		let c = parse(&["--debug"]).unwrap();
		assert!(c.debug);
		assert!(!c.no_mine);
	}

	#[test]
	fn config_help() {
		assert!(matches!(parse(&["--help"]), Err(Usage::Help)));
		assert!(matches!(parse(&["--no-mine", "--help"]), Err(Usage::Help)));
		// What comes before it is still read.
		assert!(matches!(
			parse(&["--bogus", "--help"]),
			Err(Usage::UnknownArg(_))
		));
	}

	#[test]
	fn config_version() {
		assert!(matches!(parse(&["--version"]), Err(Usage::Version)));
		assert!(matches!(parse(&["-V"]), Err(Usage::Version)));
		assert!(matches!(parse(&["-h"]), Err(Usage::Help)));
		assert!(matches!(parse(&["--no-mine", "-h"]), Err(Usage::Help)));
		// No other short flag is known, nor these two in the other case.
		assert!(matches!(parse(&["-v"]), Err(Usage::UnknownArg(_))));
		assert!(matches!(parse(&["-H"]), Err(Usage::UnknownArg(_))));
		assert!(matches!(parse(&["-x"]), Err(Usage::UnknownArg(_))));
		assert!(matches!(
			parse(&["--no-mine", "--version"]),
			Err(Usage::Version)
		));
		// The first of the two that is met is the one that is answered.
		assert!(matches!(
			parse(&["--version", "--help"]),
			Err(Usage::Version)
		));
		assert!(matches!(parse(&["--help", "--version"]), Err(Usage::Help)));

		// The version is the one in `Cargo.toml`.
		let manifest = include_str!("../Cargo.toml");
		assert!(manifest.contains(&format!("\nversion = \"{}\"\n", VERSION)));
		assert_eq!(version(), format!("tabminer {}\n", VERSION));
	}

	#[test]
	fn usage_told() {
		// Each thing that can be wrong with a command line, as it is
		// told to whoever gave it.
		let told = |usage: Usage| usage.to_string();
		assert_eq!(told(Usage::Help), "help is asked for");
		assert_eq!(told(Usage::Version), "the version is asked for");
		let unknown = || Usage::UnknownArg(String::from("--nope"));
		assert_eq!(told(unknown()), "unknown argument '--nope'");
		assert_eq!(
			told(Usage::MissingValue("--threads")),
			"--threads needs a value"
		);
		assert_eq!(
			told(Usage::InvalidValue("--threads", String::from("0"))),
			"invalid value '0' for --threads: it takes a whole number from 1 to 1,024"
		);
		// A flag that nothing is said of here is told of without it.
		assert_eq!(super::expected("--nope"), None);
		assert_eq!(
			told(Usage::InvalidValue("--nope", String::from("x"))),
			"invalid value 'x' for --nope"
		);
		assert_eq!(
			told(Usage::TooMany("--a", 2000, "--b", 1000)),
			"--a is 2,000, which is more than --b, which is 1,000"
		);
		assert_eq!(
			told(Usage::NoDirectory("--logs-path", PathBuf::from("gone"))),
			"--logs-path: no such directory 'gone'"
		);
		assert!(told(Usage::NoHome).starts_with("the home directory is not known; "));
		let err = std::io::Error::from(std::io::ErrorKind::NotFound);
		let file = Usage::ConfigFile(PathBuf::from("node.conf"), err);
		assert!(told(file).starts_with("cannot read config file 'node.conf': "));
		let line = |usage: Usage| Usage::ConfigLine(PathBuf::from("node.conf"), 3, Box::new(usage));
		assert_eq!(
			told(line(unknown())),
			"node.conf:3: unknown argument '--nope'"
		);

		// Only an argument that is not known is answered with where the
		// arguments are told of: on the command line, or in a file.
		assert!(unknown().is_unknown_arg());
		assert!(line(unknown()).is_unknown_arg());
		assert!(!Usage::NoHome.is_unknown_arg());
		assert!(!line(Usage::MissingValue("--threads")).is_unknown_arg());
	}

	#[test]
	fn config_seeds() {
		// A seed is a name, or an address, and a port: there may be
		// many, besides those that are built in, which are none in the
		// tests.
		let given = parse(&["--seed", "seed.example.org:3737", "--seed", "10.0.0.1:1"]).unwrap();
		let seeds = [
			String::from("seed.example.org:3737"),
			String::from("10.0.0.1:1"),
		];
		assert_eq!((given.all_seeds(), given.no_seeds), (seeds.to_vec(), false));
		let none = parse(&["--seed", "seed.example.org:3737", "--no-seeds"]).unwrap();
		assert_eq!(
			(none.all_seeds(), none.no_seeds),
			(seeds[..1].to_vec(), true)
		);
		for wrong in [
			"seed.example.org",
			":3737",
			"seed.example.org:0",
			"[::1]:3737",
			"a b:1",
			"a:x",
		] {
			let r = parse(&["--seed", wrong]);
			assert!(
				matches!(r, Err(Usage::InvalidValue("--seed", ref v)) if v == wrong),
				"{}",
				wrong
			);
		}
		assert_eq!(NodeConfig::default().all_seeds(), Vec::<String>::new());
		let built_in = ["tabernacle1.root.sx:3737", "tabernacle2.root.sx:3737"];
		assert_eq!(crate::genesis::SEEDS, built_in);
	}

	#[test]
	fn help_message() {
		let s = help();
		let lines: Vec<&str> = s.lines().collect();
		// Each line is somewhere in it, in its section.
		let has = |line: &str| lines.contains(&line);
		assert!(
			has("Usage: tabminer [@<file>]... [OPTIONS]"),
			"{}",
			"Usage: tabminer [@<file>]... [OPTIONS]"
		);
		assert!(
			lines
				.iter()
				.any(|line| line.starts_with("Options are also read from each @<file>")),
			"{}",
			"Options are also read from each @<file>"
		);
		assert!(has("Logging options:"), "{}", "Logging options:");
		assert!(
			has(
				"  --request-log-queue <n>         Requests that may wait to be logged [default: 8,192]"
			),
			"{}",
			"  --request-log-queue <n>         Requests that may wait to be logged [default: 8,192]"
		);
		assert!(has("Networking options:"), "{}", "Networking options:");
		assert!(
			lines.iter().any(|line| line.starts_with(
				"  --peer <addr:port>              Node to make this one known to; may be given many times"
			)),
			"{}",
			"  --peer <addr:port>              Node to make this one known to; may be given many times"
		);
		assert!(
			lines
				.iter()
				.any(|line| line.starts_with("  --seed <host:port>              Name of a node to make this one known to; may be given many times")),
			"{}",
			"  --seed <host:port>              Name of a node to make this one known to; may be given many times"
		);
		assert!(
			lines.iter().any(|line| line.starts_with(
				"  --no-seeds                      Make this node known to none of the seeds built in"
			)),
			"{}",
			"  --no-seeds                      Make this node known to none of the seeds built in"
		);
		assert!(
			has(
				"  --peer-max-age <time>           Forget a peer not seen for this long; 0 for never [default: 24 hr]"
			),
			"{}",
			"  --peer-max-age <time>           Forget a peer not seen for this long; 0 for never [default: 24 hr]"
		);
		assert!(
			has("  --max-live-peers <n>            Most peers at once [default: 256]"),
			"{}",
			"  --max-live-peers <n>            Most peers at once [default: 256]"
		);
		assert!(
			has(
				"  --max-outbound-peers <n>        Most of those that this node seeks out itself [default: 16]"
			),
			"{}",
			"  --max-outbound-peers <n>        Most of those that this node seeks out itself [default: 16]"
		);
		assert!(
			has(
				"  --max-stored-peers <n>          Most peers remembered in the store [default: 4,096]"
			),
			"{}",
			"  --max-stored-peers <n>          Most peers remembered in the store [default: 4,096]"
		);
		assert!(
			has(
				"  --max-unconfirmed-peers <n>     Most addresses on trial that peers told of [default: 1,024]"
			),
			"{}",
			"  --max-unconfirmed-peers <n>     Most addresses on trial that peers told of [default: 1,024]"
		);
		assert!(
			has(
				"  --max-peers-per-host <n>        Most peers at once at one IP address [default: 2]"
			),
			"{}",
			"  --max-peers-per-host <n>        Most peers at once at one IP address [default: 2]"
		);
		assert!(
			has(
				"  --max-peers-per-network <n>     Most peers at once in one /16 network [default: 8]"
			),
			"{}",
			"  --max-peers-per-network <n>     Most peers at once in one /16 network [default: 8]"
		);
		assert!(
			has(
				"  --ban-strikes <n>               Wrong answers in ten minutes that ban a peer's host [default: 5]"
			),
			"{}",
			"  --ban-strikes <n>               Wrong answers in ten minutes that ban a peer's host [default: 5]"
		);
		assert!(
			has("  --ban-seconds <time>            How long a host is banned for [default: 1 hr]"),
			"{}",
			"  --ban-seconds <time>            How long a host is banned for [default: 1 hr]"
		);
		assert!(
			has(
				"  --serve-chunks-per-second <n>   Parts of what peers ask for sent a second [default: 8,192]"
			),
			"{}",
			"  --serve-chunks-per-second <n>   Parts of what peers ask for sent a second [default: 8,192]"
		);
		assert!(
			has(
				"  --serve-queue <n>               Most askings waiting to be served [default: 256]"
			),
			"{}",
			"  --serve-queue <n>               Most askings waiting to be served [default: 256]"
		);
		assert!(
			has("  --serve-queue-per-peer <n>      Most of those of one host [default: 32]"),
			"{}",
			"  --serve-queue-per-peer <n>      Most of those of one host [default: 32]"
		);
		assert!(
			has(
				"  --serve-peers-at-once <n>       Peers served at once; the others wait [default: 8]"
			),
			"{}",
			"  --serve-peers-at-once <n>       Peers served at once; the others wait [default: 8]"
		);
		assert!(has(""), "{}", "");
		assert!(has("Debugging options:"), "{}", "Debugging options:");
		assert!(
			has(
				"  --debug                         Log each datagram to the main log and to stderr"
			),
			"{}",
			"  --debug                         Log each datagram to the main log and to stderr"
		);
		assert!(
			has(
				"  --verbose-request-log           Log every datagram in the request log, with its bytes"
			),
			"{}",
			"  --verbose-request-log           Log every datagram in the request log, with its bytes"
		);
		assert!(has(""), "{}", "");
		assert!(
			has("General node configuration options:"),
			"{}",
			"General node configuration options:"
		);
		assert!(
			lines
				.iter()
				.any(|line| line.starts_with("  --data-path <dir>               Directory for the store; made if missing [default: ~/.tabminer]")),
			"{}",
			"  --data-path <dir>               Directory for the store; made if missing [default: ~/.tabminer]"
		);
		assert!(
			lines.iter().any(|line| line
				.starts_with("  --no-mine                       Run the node without mining")),
			"{}",
			"  --no-mine                       Run the node without mining"
		);
		assert!(
			has(
				"  --pow-table <file>              The miner's table of the work [default: <data-path>/pow.table]"
			),
			"{}",
			"  --pow-table <file>              The miner's table of the work [default: <data-path>/pow.table]"
		);
		assert!(
			has(
				"  --no-proofs                     Take blocks without their proofs, and mine without proving"
			),
			"{}",
			"  --no-proofs                     Take blocks without their proofs, and mine without proving"
		);
		assert!(
			has(
				"  --sync-point <n>                Blocks under the best header to begin from [default: 144]"
			),
			"{}",
			"  --sync-point <n>                Blocks under the best header to begin from [default: 144]"
		);
		assert!(
			has(
				"  --sync-behind <n>               Blocks behind at which a node begins so [default: 288]"
			),
			"{}",
			"  --sync-behind <n>               Blocks behind at which a node begins so [default: 288]"
		);
		assert!(
			has(
				"  --sync-peers <n>                Peers that a sync takes from at once, up to n [default: 8]"
			),
			"{}",
			"  --sync-peers <n>                Peers that a sync takes from at once, up to n [default: 8]"
		);
		assert!(
			has(
				"  --max-undo-blocks <n>           Blocks that can be undone, with states served [default: 1,008]"
			),
			"{}",
			"  --max-undo-blocks <n>           Blocks that can be undone, with states served [default: 1,008]"
		);
		assert!(
			has(
				"  --keep-blocks <n>               Blocks under the last that are kept; 0: all [default: 1,040]"
			),
			"{}",
			"  --keep-blocks <n>               Blocks under the last that are kept; 0: all [default: 1,040]"
		);
		assert!(
			has(
				"  --max-block-leaves <n>          Most leaves to the proof of a block mined here [default: 4]"
			),
			"{}",
			"  --max-block-leaves <n>          Most leaves to the proof of a block mined here [default: 4]"
		);
		assert!(
			has(
				"  --max-tx-size <size>            Largest transaction taken from a peer [default: 256 KiB]"
			),
			"{}",
			"  --max-tx-size <size>            Largest transaction taken from a peer [default: 256 KiB]"
		);
		assert!(
			has(
				"  --pool-size <size>              Transactions held for blocks; 8m at the least [default: 64 MiB]"
			),
			"{}",
			"  --pool-size <size>              Transactions held for blocks; 8m at the least [default: 64 MiB]"
		);
		assert!(
			has(
				"  --no-prompt                     Run the node with no prompt, though it is started at a terminal"
			),
			"{}",
			"  --no-prompt                     Run the node with no prompt, though it is started at a terminal"
		);
		assert!(
			has(
				"  --no-wallet                     Run the node with no wallet: it keeps no seed, and makes no key"
			),
			"{}",
			"  --no-wallet                     Run the node with no wallet: it keeps no seed, and makes no key"
		);
		assert!(
			has(
				"  --restore                       Make the wallet again from its 12 words, asked for at the terminal"
			),
			"{}",
			"  --restore                       Make the wallet again from its 12 words, asked for at the terminal"
		);
		assert!(
			has(
				"  --password-file <file>          The wallet's password: the first line of this file"
			),
			"{}",
			"  --password-file <file>          The wallet's password: the first line of this file"
		);
		assert!(
			has(
				"  --no-password                   Make the wallet with no password, and ask for none"
			),
			"{}",
			"  --no-password                   Make the wallet with no password, and ask for none"
		);
		assert!(
			has(
				"  --min-confirmations <n>         Blocks that what the wallet spends is to be in [default: 6]"
			),
			"{}",
			"  --min-confirmations <n>         Blocks that what the wallet spends is to be in [default: 6]"
		);
		assert!(
			has(
				"  --relay                         Stand between wallets: hold their sessions, pass on what they seal"
			),
			"{}",
			"  --relay                         Stand between wallets: hold their sessions, pass on what they seal"
		);
		assert!(
			has(
				"  --max-sessions <n>              With --relay: most wallets held a session for [default: 10,000]"
			),
			"{}",
			"  --max-sessions <n>              With --relay: most wallets held a session for [default: 10,000]"
		);
		assert!(
			has(
				"  --max-names <n>                 Most names under names the wallet is reached by [default: 5]"
			),
			"{}",
			"  --max-names <n>                 Most names under names the wallet is reached by [default: 5]"
		);
		assert!(
			lines.iter().any(|line| line
				.starts_with("  --help, -h                      Print this message and exit")),
			"{}",
			"  --help, -h                      Print this message and exit"
		);
		// (And the section of the options of a dev network, in a build that
		// has them.)
		assert_eq!(lines.len(), 109 + super::dev_help().lines().count());
		assert!(
			has(
				"  --peer-store-interval <time>    Write peers to the store this often at the most [default: 1 min]"
			),
			"{}",
			"  --peer-store-interval <time>    Write peers to the store this often at the most [default: 1 min]"
		);
		assert!(has(&format!(
			"  --threads <n>                   Threads that listen [default: one per processor, {} here]",
			default_threads()
		)));
		assert!(
			has(
				"  --listener <addr:port>          UDP address to listen on, an IPv4 one [default: 0.0.0.0:3737]"
			),
			"{}",
			"  --listener <addr:port>          UDP address to listen on, an IPv4 one [default: 0.0.0.0:3737]"
		);
		assert!(s.ends_with("Print the version and exit\n"));
		// The defaults are the ones the configuration has.
		assert!(
			lines.iter().any(|line| line.ends_with("[default: 1 hr]")),
			"{}",
			"[default: 1 hr]"
		);
		assert!(
			lines.iter().any(|line| line.ends_with("[default: 1 MiB]")),
			"{}",
			"[default: 1 MiB]"
		);
		assert!(lines.iter().all(|line| line.len() <= 100));
	}

	#[test]
	fn config_dev() {
		// What only a node of a dev network is told is taken, and held to
		// what it can be.
		use crate::dev::Dev;
		use crate::fill::Fill;
		let c = parse(&[
			"--network",
			"dev",
			"--debug-fill-outputs",
			"2000000,7",
			"--debug-fill",
			"100000,50",
			"--blocks",
			"12",
		])
		.unwrap();
		assert_eq!(c.dev.network, Some(Dev::Quick));
		let fill = Fill {
			n: 2_000_000,
			spacing: 7,
			load: 0,
		};
		assert_eq!(c.dev.fill_outputs, Some(fill));
		assert_eq!((c.dev.fill, c.dev.blocks), (Some((100_000, 50)), Some(12)));
		assert!(check_config(&c).is_ok());
		// A spacing of five, and as many spends as outputs, where only the
		// one number is given.
		let c = parse(&["--network", "dev-main-work", "--debug-genesis-outputs", "9"]).unwrap();
		assert_eq!(c.dev.network, Some(Dev::MainWork));
		assert_eq!(
			c.dev.genesis_outputs,
			Some(Fill {
				n: 9,
				spacing: 5,
				load: 0
			})
		);
		let c = parse(&["--debug-fill", "30"]).unwrap();
		assert_eq!(c.dev.fill, Some((30, 30)));
		for (flag, value) in [
			("--network", "main"),
			("--debug-fill-outputs", "0"),
			("--debug-fill-outputs", "5,0"),
			("--debug-fill-outputs", "1099511627776,4"),
			("--debug-genesis-outputs", "a,b"),
			("--debug-fill", "0,0"),
			("--debug-blocks", "0"),
			("--blocks", "2147483648"),
		] {
			let r = parse(&[flag, value]);
			assert!(
				matches!(&r, Err(Usage::InvalidValue(f, v)) if *f == flag && v == value),
				"{} {}",
				flag,
				value
			);
		}
		// None of them is for a node of any other network.
		for (flag, value) in [
			("--debug-fill-outputs", "10"),
			("--debug-genesis-outputs", "10"),
			("--debug-blocks", "10"),
			("--blocks", "10"),
		] {
			let told = check_config(&parse(&[flag, value]).unwrap()).unwrap_err();
			assert_eq!(
				told.to_string(),
				format!("{} needs --network dev or dev-main-work", flag)
			);
		}
		// And what cannot be done together is not.
		let refused = |args: &[&str]| {
			let args: Vec<&str> = ["--network", "dev"].iter().chain(args).copied().collect();
			check_config(&parse(&args).unwrap())
				.unwrap_err()
				.to_string()
		};
		assert_eq!(
			refused(&["--debug-fill-outputs", "9", "--debug-genesis-outputs", "9"]),
			"--debug-fill-outputs and --debug-genesis-outputs cannot both be given"
		);
		assert_eq!(
			refused(&["--debug-fill", "9"]),
			"--debug-fill needs --debug-fill-outputs"
		);
		assert_eq!(
			refused(&[
				"--debug-fill-outputs",
				"9",
				"--debug-fill",
				"9",
				"--no-mine"
			]),
			"--debug-fill and --no-mine cannot both be given"
		);
		assert_eq!(
			refused(&["--debug-genesis-outputs", "9", "--no-proofs"]),
			"--debug-genesis-outputs and --no-proofs cannot both be given"
		);
		assert_eq!(
			refused(&["--debug-genesis-outputs", "9", "--debug-blocks", "9"]),
			"--debug-blocks and --debug-genesis-outputs cannot both be given"
		);
		// And a node of a dev network makes itself known to none of the
		// main network's seeds.
		let c = parse(&["--network", "dev", "--seed", "a.example.org:1"]).unwrap();
		assert_eq!(c.all_seeds(), vec![String::from("a.example.org:1")]);
	}

	#[test]
	fn help_flags_parse() {
		// Every flag the help message tells of is one the parser takes.
		let s = help();
		let flags: Vec<Vec<&str>> = s
			.lines()
			.filter(|line| line.starts_with("  --"))
			.map(|line| line.split_whitespace().take(2).collect())
			.collect();
		assert_eq!(flags.len(), 91 + crate::dev::FLAGS.len());
		for flag in flags {
			// A long flag with a short one has a comma after it.
			let name = flag[0].trim_end_matches(',');
			let r = match flag[1] {
				"<addr:port>" => parse(&[name, "127.0.0.1:1"]),
				"<host:port>" => parse(&[name, "seed.example.org:3737"]),
				"<hex>" => parse(&[name, &"0".repeat(64)]),
				"<name>" => parse(&[name, "dev"]),
				"<size>" if name == "--pool-size" => parse(&[name, "8m"]),
				"<size>" if name == "--way-burst" => parse(&[name, "1m"]),
				"<n>" if name == "--sync-budget-first" => parse(&[name, "64"]),
				value if value.starts_with('<') => parse(&[name, "1"]),
				_ => parse(&[name]),
			};
			match name {
				"--help" => {
					assert!(matches!(r, Err(Usage::Help)));
					assert_eq!(flag[1], "-h");
				}
				"--version" => {
					assert!(matches!(r, Err(Usage::Version)));
					assert_eq!(flag[1], "-V");
				}
				name => assert!(r.is_ok(), "{} is not parsed", name),
			}
		}
	}

	#[test]
	fn config_counts() {
		// A count is no more than a machine has the memory for, and
		// what it takes is told to one who gave it another.
		let most = "1048576";
		for flag in [
			"--request-log-queue",
			"--max-live-peers",
			"--max-outbound-peers",
			"--max-stored-peers",
			"--max-unconfirmed-peers",
			"--max-peers-per-host",
			"--max-peers-per-network",
		] {
			assert!(parse(&[flag, most]).is_ok(), "{}", flag);
			for value in ["1048577", "18446744073709551615", "-1", "many"] {
				let r = parse(&[flag, value]);
				assert!(
					matches!(&r, Err(Usage::InvalidValue(f, v)) if *f == flag && v == value),
					"{} {}",
					flag,
					value
				);
				let told = r.unwrap_err().to_string();
				assert!(told.contains(": it takes a whole number"), "{}", told);
				assert!(told.contains("1,048,576"), "{}", told);
			}
		}
		assert_eq!(parse(&["--threads", "1024"]).unwrap().threads, 1024);
		let told = parse(&["--threads", "1025"]).unwrap_err().to_string();
		assert_eq!(
			told,
			"invalid value '1025' for --threads: it takes a whole number from 1 to 1,024"
		);
		let told = parse(&["--listener", "here"]).unwrap_err().to_string();
		assert_eq!(
			told,
			"invalid value 'here' for --listener: it takes an IPv4 address and a port, as 0.0.0.0:3737"
		);
		let told = parse(&["--main-log-max-age", "1w"])
			.unwrap_err()
			.to_string();
		assert_eq!(
			told,
			"invalid value '1w' for --main-log-max-age: it takes a time, as 0, 90, 90s, 60m, 12h or 14d"
		);
		let told = parse(&["--stat-log-max-size", "1t"])
			.unwrap_err()
			.to_string();
		assert!(
			told.ends_with(": it takes a size, as 0, 1048576, 1024k or 1m"),
			"{}",
			told
		);
		// With units: of times, and of sizes, in either case.
		let c = parse(&[
			"--main-log-max-age",
			"1h",
			"--stat-log-max-age",
			"90m",
			"--request-log-max-age",
			"500ms",
			"--peer-max-age",
			"2d",
			"--main-log-max-size",
			"1M",
			"--stat-log-max-size",
			"256k",
			"--request-log-max-size",
			"1GiB",
		])
		.unwrap();
		let ages = (
			c.main_log_max_age,
			c.stat_log_max_age,
			c.request_log_max_age,
		);
		assert_eq!(ages, (3_600_000, 5_400_000, 500));
		assert_eq!(c.peer_max_age, 172_800_000);
		let sizes = (
			c.main_log_max_size,
			c.stat_log_max_size,
			c.request_log_max_size,
		);
		assert_eq!(sizes, (1 << 20, 256 << 10, 1 << 30));

		// A number may have commas in it, as those that the node writes
		// have.
		let c = parse(&["--max-stored-peers", "4,096", "--peer-max-age", "86,400"]).unwrap();
		assert_eq!((c.max_stored_peers, c.peer_max_age), (4096, 86_400_000));

		// No more peers are sought than there are at once.
		let c = parse(&["--max-live-peers", "8"]).unwrap();
		let told = check_config(&c).unwrap_err().to_string();
		assert_eq!(
			told,
			"--max-outbound-peers is 16, which is more than --max-live-peers, which is 8"
		);
		let c = parse(&["--max-live-peers", "8", "--max-outbound-peers", "8"]).unwrap();
		assert!(check_config(&c).is_ok());
		assert!(check_config(&parse(&[]).unwrap()).is_ok());
	}

	#[test]
	fn config_unknown_arg() {
		let r = parse(&["--bogus"]);
		assert!(matches!(r, Err(Usage::UnknownArg(a)) if a == "--bogus"));
	}

	#[test]
	fn config_peers() {
		assert!(parse(&[]).unwrap().peers.is_empty());
		// Each one that is given is one more, in the order given.
		let c = parse(&["--peer", "10.0.0.1:3737", "--peer", "10.0.0.2:80"]).unwrap();
		assert_eq!(
			c.peers,
			[
				"10.0.0.1:3737".parse().unwrap(),
				"10.0.0.2:80".parse().unwrap()
			]
		);
		let r = parse(&["--peer", "[::1]:80"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--peer", v)) if v == "[::1]:80"));
		// Nor is it an address that no node can be at: one with no port,
		// or that is of no machine, or of many.
		for bad in [
			"10.0.0.1:0",
			"0.0.0.0:3737",
			"224.0.0.1:3737",
			"255.255.255.255:3737",
		] {
			let r = parse(&["--peer", bad]);
			assert!(matches!(r, Err(Usage::InvalidValue("--peer", v)) if v == bad));
		}
		let r = parse(&["--peer", "10.0.0.1"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--peer", v)) if v == "10.0.0.1"));
		assert!(matches!(
			parse(&["--peer"]),
			Err(Usage::MissingValue("--peer"))
		));

		// Those of a file, and then those of the command line.
		let dir = crate::testing::scratch("config_peers");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let file = dir.join("node.conf");
		fs::write(&file, "--peer 10.0.0.2:1\n--peer 10.0.0.3:1 # another\n").unwrap();
		let at = format!("@{}", file.display());
		let c = parse(&["--peer", "10.0.0.1:1", &at]).unwrap();
		let ports: Vec<String> = c.peers.iter().map(|peer| peer.ip().to_string()).collect();
		assert_eq!(ports, ["10.0.0.2", "10.0.0.3", "10.0.0.1"]);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn config_data_path() {
		assert_eq!(parse(&[]).unwrap().data_path, None);
		let c = parse(&["--data-path", "/data"]).unwrap();
		assert_eq!(c.data_path, Some(PathBuf::from("/data")));

		// One that is given need not be there: it is made.
		let dir = crate::testing::scratch("config_data_path");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let mut c = NodeConfig {
			data_path: Some(dir.clone()),
			..NodeConfig::default()
		};
		assert!(check_config(&c).is_ok());
		c.data_path = Some(dir.join("missing"));
		assert!(check_config(&c).is_ok());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn config_verbose_request_log() {
		assert!(!parse(&[]).unwrap().verbose_request_log);
		let c = parse(&["--verbose-request-log"]).unwrap();
		assert!(c.verbose_request_log);
		assert!(!c.debug);
		// It is of a log of requests that there is: which there is where
		// one is asked for, and not for this, nor for being told where
		// it is to be written.
		assert!(!c.logs_requests());
		let needs = check_config(&c).unwrap_err();
		assert_eq!(
			needs.to_string(),
			"--verbose-request-log needs --request-logs-enabled"
		);
		// (In a directory that there is, wherever the tests are run: a
		// log is to be in one.)
		let file = std::env::temp_dir().join("r.log");
		let c = parse(&["--request-log", file.to_str().unwrap()]).unwrap();
		assert!(!c.logs_requests() && check_config(&c).is_ok());
		let c = parse(&["--request-logs-enabled"]).unwrap();
		assert!(c.logs_requests() && c.request_log.is_none() && check_config(&c).is_ok());
		let logs = std::path::Path::new("/var/log/tab");
		assert_eq!(c.request_log_path(logs), logs.join("request.log"));
		assert_eq!(c.stat_log_path(logs), logs.join("stat.log"));
		let c = parse(&["--request-logs-enabled", "--verbose-request-log"]).unwrap();
		assert!(c.logs_requests() && c.verbose_request_log && check_config(&c).is_ok());
	}

	#[test]
	fn config_request_log_queue() {
		assert_eq!(parse(&[]).unwrap().request_log_queue, 8192);
		let c = parse(&["--request-log-queue", "100"]).unwrap();
		assert_eq!(c.request_log_queue, 100);
		// There is room for one at the least.
		let r = parse(&["--request-log-queue", "0"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--request-log-queue", v)) if v == "0"));
	}

	#[test]
	fn config_peer_max_age() {
		// A day, unless it is given; and 0 for never.
		assert_eq!(parse(&[]).unwrap().peer_max_age, 86_400_000);
		assert_eq!(
			parse(&["--peer-max-age", "60"]).unwrap().peer_max_age,
			60_000
		);
		assert_eq!(parse(&["--peer-max-age", "0"]).unwrap().peer_max_age, 0);
		let r = parse(&["--peer-max-age", "soon"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--peer-max-age", v)) if v == "soon"));
	}

	#[test]
	fn config_prompt() {
		// A node has a prompt, unless told not to: and a wallet.
		assert!(!parse(&[]).unwrap().no_prompt);
		assert!(parse(&["--no-prompt"]).unwrap().no_prompt);
		assert!(!parse(&[]).unwrap().no_wallet);
		assert!(parse(&["--no-wallet"]).unwrap().no_wallet);
		let c = parse(&[]).unwrap();
		assert_eq!((c.relay, c.max_sessions), (false, 10_000));
		let c = parse(&["--relay", "--max-sessions", "5"]).unwrap();
		assert_eq!((c.relay, c.max_sessions), (true, 5));
		let c = parse(&[]).unwrap();
		assert_eq!((c.restore, c.password_file), (false, None));
		let c = parse(&["--restore", "--password-file", "/etc/pass"]).unwrap();
		let given = (c.restore, c.password_file.clone());
		assert_eq!(given, (true, Some(PathBuf::from("/etc/pass"))));
		assert!(check_config(&c).is_ok());
		let both = parse(&["--restore", "--no-wallet"]).unwrap();
		let told = check_config(&both).unwrap_err().to_string();
		assert_eq!(told, "--restore and --no-wallet cannot both be given");
		// With no password, and none asked for: of a wallet, and not with
		// a file that has one.
		assert!(!parse(&[]).unwrap().no_password);
		let bare = parse(&["--no-password", "--relay"]).unwrap();
		assert!(bare.no_password && check_config(&bare).is_ok());
		for (other, said) in [
			(&["--no-wallet"][..], "--no-password and --no-wallet"),
			(
				&["--password-file", "/etc/pass"][..],
				"--no-password and --password-file",
			),
		] {
			let both = parse(&[&["--no-password"][..], other].concat()).unwrap();
			let told = check_config(&both).unwrap_err().to_string();
			assert_eq!(told, format!("{} cannot both be given", said));
		}
		// A relay has a wallet: its key is what the relay is known by.
		let both = parse(&["--relay", "--no-wallet"]).unwrap();
		let told = check_config(&both).unwrap_err().to_string();
		assert_eq!(told, "--relay and --no-wallet cannot both be given");
		assert!(parse(&["--max-sessions", "0"]).is_err());
		// What a relay holds for others, and passes along a way, is
		// set: and no less may pass at once than the longest thing that
		// goes along one.
		let c = parse(&["--max-ways", "7", "--max-held", "8", "--way-rate", "1k"]).unwrap();
		assert_eq!((c.way_limits.most, c.relay_limits.held), (7, 8));
		assert_eq!(c.way_limits.rate, 1024);
		assert_eq!(
			parse(&["--way-burst", "1m"]).unwrap().way_limits.burst,
			1 << 20
		);
		assert!(parse(&["--way-burst", "256k"]).is_err());
		assert!(parse(&["--way-rate", "0"]).is_err() && parse(&["--max-ways", "0"]).is_err());
	}

	#[test]
	fn config_block_leaves() {
		// How many leaves the proof of a block mined here has at the
		// most: four unless told, and one at the least.
		assert_eq!(parse(&[]).unwrap().max_block_leaves, 4);
		let c = parse(&["--max-block-leaves", "1"]).unwrap();
		assert_eq!(c.max_block_leaves, 1);
		let c = parse(&["--max-block-leaves", "64"]).unwrap();
		assert_eq!(c.max_block_leaves, 64);
		let told = parse(&["--max-block-leaves", "0"]).unwrap_err().to_string();
		assert_eq!(
			told,
			"invalid value '0' for --max-block-leaves: it takes a whole number from 1 to 1,048,576"
		);
		assert!(parse(&["--max-block-leaves", "few"]).is_err());
		assert!(matches!(
			parse(&["--max-block-leaves"]),
			Err(Usage::MissingValue("--max-block-leaves"))
		));
	}

	#[test]
	fn config_pow_table() {
		// Where the miner's table of the work is kept: in the
		// directory of the data, unless a file is given.
		let c = parse(&[]).unwrap();
		assert_eq!(c.pow_table, None);
		assert_eq!(
			c.pow_table_path(Path::new("/data")),
			PathBuf::from("/data/pow.table")
		);
		let c = parse(&["--pow-table", "/fast/the.table"]).unwrap();
		assert_eq!(c.pow_table, Some(PathBuf::from("/fast/the.table")));
		assert_eq!(
			c.pow_table_path(Path::new("/data")),
			PathBuf::from("/fast/the.table")
		);
		let r = parse(&["--pow-table"]);
		assert!(matches!(r, Err(Usage::MissingValue("--pow-table"))));
		// The file need not be there, only the directory that it is
		// to be in.
		let dir = crate::testing::scratch("config_pow_table");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let given = |path: PathBuf| NodeConfig {
			pow_table: Some(path),
			..NodeConfig::default()
		};
		assert!(check_config(&given(dir.join("pow.table"))).is_ok());
		assert!(check_config(&given(PathBuf::from("pow.table"))).is_ok());
		let missing = dir.join("missing");
		let r = check_config(&given(missing.join("pow.table")));
		assert!(matches!(r, Err(Usage::NoDirectory("--pow-table", p)) if p == missing));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn config_pool_and_timing() {
		// What the pool asks, how long peers are waited on, and how blocks
		// are asked for: as given, of the units given.
		let c = parse(&[
			"--min-fee",
			"50000",
			"--weight-input",
			"2",
			"--weight-output",
			"4",
			"--weight-commit",
			"5",
			"--weight-reveal",
			"6",
			"--weight-update",
			"7",
			"--fee-half-life",
			"6h",
			"--pool-expiry",
			"7d",
			"--reserve",
			"0",
			"--ping-after",
			"10",
			"--peer-drop",
			"2m",
			"--block-fetches",
			"8",
			"--pass-over",
			"30m",
			"--sync-peers",
			"3",
		])
		.unwrap();
		assert_eq!(c.min_fee, 50_000);
		let weights = (c.weights.input, c.weights.output, c.weights.commit);
		assert_eq!(weights, (2, 4, 5));
		assert_eq!((c.weights.reveal, c.weights.update), (6, 7));
		assert_eq!(
			(c.fee_half_life, c.pool_expiry, c.reserve),
			(21_600, 604_800, 0)
		);
		assert_eq!((c.ping_after, c.peer_drop), (10_000, 120_000));
		assert_eq!((c.block_fetches, c.pass_over), (8, 1_800_000));
		assert_eq!((c.sync_peers, parse(&[]).unwrap().sync_peers), (3, 8));
		assert_eq!(parse(&["--sync-peers", "64"]).unwrap().sync_peers, 64);
		// How much is asked of a peer at first: sixty-four parts, unless
		// said, and no more than a peer is ever asked for at once.
		assert_eq!(parse(&[]).unwrap().sync_budget_first, 64);
		// And how long headers that have stopped coming are waited for:
		// six seconds, unless said, and a second at the least.
		assert_eq!(parse(&[]).unwrap().sync_headers_wait, 6_000);
		let wait = |said: &str| parse(&["--sync-headers-wait", said]).map(|c| c.sync_headers_wait);
		assert_eq!(
			(wait("30").unwrap(), wait("2m").unwrap()),
			(30_000, 120_000)
		);
		assert!(wait("0").is_err() && wait("500ms").is_err());
		let first = |said: &str| parse(&["--sync-budget-first", said]).map(|c| c.sync_budget_first);
		assert_eq!((first("16").unwrap(), first("4096").unwrap()), (16, 4096));
		assert!(first("15").is_err() && first("4097").is_err() && first("many").is_err());
		assert!(check_config(&c).is_ok());
		// As they are, unless given.
		let d = parse(&[]).unwrap();
		assert_eq!(d.weights, crate::pool::Weights::DEFAULT);
		assert_eq!((d.ping_after, d.peer_drop), (30_000, 90_000));
		// A peer is pinged before it is dropped; and what is not in range
		// is none.
		let early = parse(&["--ping-after", "2m", "--peer-drop", "1m"]).unwrap();
		assert!(check_config(&early).is_err());
		for (flag, wrong) in [
			("--reserve", "101"),
			("--weight-input", "0"),
			("--block-fetches", "65"),
			("--sync-peers", "0"),
			("--sync-peers", "65"),
			("--ping-after", "500ms"),
			("--min-fee", "0"),
		] {
			assert!(parse(&[flag, wrong]).is_err(), "{} {}", flag, wrong);
		}
	}

	#[test]
	fn config_pool_size() {
		// A size, eight MiB at the least: as so many MiB.
		assert_eq!(parse(&[]).unwrap().pool_size, 64);
		assert_eq!(parse(&["--pool-size", "16m"]).unwrap().pool_size, 16);
		assert_eq!(parse(&["--pool-size", "8m"]).unwrap().pool_size, 8);
		assert_eq!(parse(&["--pool-size", "1g"]).unwrap().pool_size, 1024);
		assert_eq!(parse(&["--pool-size", "8388608"]).unwrap().pool_size, 8);
		for wrong in ["7m", "16", "0", "65g", "many"] {
			let told = parse(&["--pool-size", wrong]).unwrap_err().to_string();
			assert!(told.contains("a size from 8m to 64g"), "{}", told);
		}
	}

	#[test]
	fn config_sync() {
		// Where a node begins from, when it takes the chain by its
		// proof; how far behind it is to be for that; and how many
		// blocks it can take back.
		let c = parse(&[]).unwrap();
		assert_eq!(
			(c.sync_point, c.sync_behind, c.max_undo_blocks),
			(144, 288, 1008)
		);
		assert!(check_config(&c).is_ok());
		let given = |args: &[&str]| {
			let c = parse(args).unwrap();
			let told = check_config(&c).err().map(|usage| usage.to_string());
			((c.sync_point, c.sync_behind, c.max_undo_blocks), told)
		};
		let args = [
			"--sync-point",
			"10",
			"--sync-behind",
			"20",
			"--max-undo-blocks",
			"11",
		];
		assert_eq!(given(&args), ((10, 20, 11), None));
		// Neither is none: a node takes the chain by its proof.
		for flag in ["--sync-point", "--sync-behind"] {
			let told = parse(&[flag, "0"]).unwrap_err().to_string();
			let expected = format!(
				"invalid value '0' for {}: it takes a whole number from 1 to 1,048,576",
				flag
			);
			assert_eq!(told, expected);
		}
		// The block that is begun from is one that can be gone back
		// to.
		let told = "--sync-point is 144, which is not less than --max-undo-blocks, which is 144";
		assert_eq!(
			given(&["--max-undo-blocks", "144"]).1.as_deref(),
			Some(told)
		);
		let told =
			"--sync-point is 2,000, which is not less than --max-undo-blocks, which is 1,008";
		let args = ["--sync-point", "2000", "--sync-behind", "4000"];
		assert_eq!(given(&args).1.as_deref(), Some(told));
		assert_eq!(given(&["--max-undo-blocks", "145"]).1, None);
		// And a node that has just begun is not so far behind as to
		// begin again.
		let told = "--sync-behind is 200, which is less than twice --sync-point, which is 144";
		assert_eq!(given(&["--sync-behind", "200"]).1.as_deref(), Some(told));
		let told = "--sync-behind is 288, which is less than twice --sync-point, which is 600";
		assert_eq!(given(&["--sync-point", "600"]).1.as_deref(), Some(told));
		assert_eq!(given(&["--sync-behind", "288"]).1, None);
		// What each takes.
		for flag in ["--sync-point", "--sync-behind"] {
			let told = parse(&[flag, "many"]).unwrap_err().to_string();
			let expected = format!(
				"invalid value 'many' for {}: it takes a whole number from 1 to 1,048,576",
				flag
			);
			assert_eq!(told, expected);
			assert!(parse(&[flag, "1048577"]).is_err() && parse(&[flag, "1048576"]).is_ok());
		}
		let told = parse(&["--max-undo-blocks", "0"]).unwrap_err().to_string();
		assert_eq!(
			told,
			"invalid value '0' for --max-undo-blocks: it takes a whole number from 1 to 1,048,576"
		);
		assert_eq!(
			parse(&["--max-undo-blocks", "1"]).unwrap().max_undo_blocks,
			1
		);
	}

	#[test]
	fn config_chain() {
		// What the node mines to is its wallet's, and no option: nor is
		// the network that it is of, which is the network's
		// (`crate::genesis`).
		let c = parse(&[]).unwrap();
		// Blocks have proofs, unless the node is told that they do not.
		assert!(!c.no_proofs);
		assert!(parse(&["--no-proofs"]).unwrap().no_proofs);
		assert_eq!(c.mine_to(), None);
		for gone in ["--began", "--work-zeros", "--mine-to"] {
			assert!(
				matches!(parse(&[gone, "6"]), Err(Usage::UnknownArg(_))),
				"{}",
				gone
			);
		}
	}

	#[test]
	fn config_peer_store_interval() {
		assert_eq!(parse(&[]).unwrap().peer_store_interval, 60_000);
		let c = parse(&["--peer-store-interval", "0"]).unwrap();
		assert_eq!(c.peer_store_interval, 0);
		let c = parse(&["--peer-store-interval", "5,000ms"]).unwrap();
		assert_eq!(c.peer_store_interval, 5000);
		let told = parse(&["--peer-store-interval", "soon"]).unwrap_err();
		assert_eq!(
			told.to_string(),
			"invalid value 'soon' for --peer-store-interval: it takes a time, as 0, 90, 90s, 60m, 12h or 14d"
		);
	}

	#[test]
	fn config_max_peers() {
		let c = parse(&[]).unwrap();
		assert_eq!((c.max_live_peers, c.max_stored_peers), (256, 4096));
		assert_eq!(c.max_unconfirmed_peers, 1024);
		assert_eq!(c.max_peers_per_host, 2);
		assert_eq!(c.max_outbound_peers, 16);
		let c = parse(&["--max-outbound-peers", "0"]).unwrap();
		assert_eq!(c.max_outbound_peers, 0);
		let c = parse(&["--max-peers-per-host", "8"]).unwrap();
		assert_eq!(c.max_peers_per_host, 8);
		let r = parse(&["--max-peers-per-host", "0"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--max-peers-per-host", v)) if v == "0"));
		assert_eq!(parse(&[]).unwrap().max_peers_per_network, 8);
		let c = parse(&["--max-peers-per-network", "3"]).unwrap();
		assert_eq!(c.max_peers_per_network, 3);
		let r = parse(&["--max-peers-per-network", "0"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--max-peers-per-network", v)) if v == "0"));
		let c = parse(&["--max-unconfirmed-peers", "0"]).unwrap();
		assert_eq!(c.max_unconfirmed_peers, 0);
		let r = parse(&["--max-unconfirmed-peers", "-1"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--max-unconfirmed-peers", v)) if v == "-1"));
		let c = parse(&["--max-live-peers", "8", "--max-stored-peers", "100"]).unwrap();
		assert_eq!((c.max_live_peers, c.max_stored_peers), (8, 100));
		// There is room for one peer at the least; the store may have
		// room for none.
		let r = parse(&["--max-live-peers", "0"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--max-live-peers", v)) if v == "0"));
		assert_eq!(
			parse(&["--max-stored-peers", "0"])
				.unwrap()
				.max_stored_peers,
			0
		);
		let r = parse(&["--max-stored-peers", "many"]);
		assert!(matches!(r, Err(Usage::InvalidValue("--max-stored-peers", v)) if v == "many"));
	}
}
