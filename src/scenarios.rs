//! (A module of the server's tests, [`crate::server`]: kept in a file of
//! its own.)
//!
//! Long scenarios of nodes as they are run: a node that was away and
//! comes back, by the blocks or by the chain's proof; and chains that
//! part and come together, as a user's wallet sees them. Each is slow,
//! and is run apart from the quick tests (`--ignored`): what is held to
//! is what the prompt says, and that the node is not idle while it is
//! behind.

use super::test::{LEFT, Running, Written, block_at, height, local, mining};
use super::{chained, purse};
use crate::body::{self, Body};
use crate::chain::test::Stamped;
use crate::chain::{COIN, Network};
use crate::config::NodeConfig;
use crate::console::{self, Reply};
use crate::hash::Digest;
use crate::payment::{Input, MEMO, Output, Transaction, commitment};
use crate::pool::{self, DUST, MIN_FEE_PER_UNIT, Unwanted, Weights};
use crate::server::Server;
use crate::signature::Secret;
use crate::wallet::{Fee, Stage};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

/// How long a scenario waits for what is to come, at the most: long, as
/// hundreds of blocks are made and taken.
const LONG: Duration = Duration::from_secs(600);

/// A directory of its own for the scenario `name`, emptied.
fn fresh(name: &str) -> PathBuf {
	let dir = crate::testing::scratch(name);
	let _ = fs::remove_dir_all(&dir);
	fs::create_dir_all(&dir).unwrap();
	dir
}

/// A network whose blocks may be made as fast as a node can make them,
/// for so many as `blocks`: it began that many blocks' time ago.
fn network(blocks: u64) -> Network {
	super::test::network(crate::time::now() / 1000 - blocks * 600)
}

/// A node of `network`, with a wallet, that runs in `dir`, makes itself
/// known to `seeds`, and mines if `mine` is set: with proofs stood in
/// for, and the sync point and how far behind a node is to begin from it
/// as they are by default.
fn start(
	dir: &Path,
	seeds: &[SocketAddr],
	network: Network,
	mine: bool,
) -> (Server, Running, SocketAddr) {
	started(dir, seeds, network, (mine, false))
}

/// The same, a relay if `relay` is set ([`crate::relay`]).
fn started(
	dir: &Path,
	seeds: &[SocketAddr],
	network: Network,
	(mine, relay): (bool, bool),
) -> (Server, Running, SocketAddr) {
	started_at(dir, seeds, network, (mine, relay), None)
}

/// The same, listening at `at` if it is given.
fn started_at(
	dir: &Path,
	seeds: &[SocketAddr],
	network: Network,
	(mine, relay): (bool, bool),
	at: Option<SocketAddr>,
) -> (Server, Running, SocketAddr) {
	let told = |config: &mut NodeConfig| config.listener = at.unwrap_or(config.listener);
	let (server, running, addr, _) = configured(dir, seeds, network, (mine, relay), told);
	(server, running, addr)
}

/// The same, with its configuration as `told` makes it after: and the
/// stand-ins for its proofs, which count the proofs that it checks.
fn configured(
	dir: &Path,
	seeds: &[SocketAddr],
	network: Network,
	(mine, relay): (bool, bool),
	told: impl FnOnce(&mut NodeConfig),
) -> (Server, Running, SocketAddr, Arc<Stamped>) {
	fs::create_dir_all(dir).unwrap();
	let mut config = local();
	config.peers = seeds.to_vec();
	(config.no_mine, config.no_wallet, config.relay) = (!mine, false, relay);
	config.sync_point = crate::config::DEFAULT_SYNC_POINT;
	config.sync_behind = crate::config::DEFAULT_SYNC_BEHIND;
	// (With SCENARIO_DEBUG set, each node logs what it sends and takes.)
	config.debug = std::env::var("SCENARIO_DEBUG").is_ok();
	told(&mut config);
	let mut server = Server::new(config, dir.to_path_buf(), dir.to_path_buf());
	server.network = Some(network);
	let proofs = Stamped::new(true);
	server.proofs = Some(Arc::clone(&proofs) as Arc<dyn crate::chain::Proofs>);
	// (What a node that was stopped let go of may be let go of a moment
	// after: its store is waited for.)
	let begun = Instant::now();
	let opened = loop {
		match server.open() {
			Ok(opened) => break opened,
			Err(err) if begun.elapsed() < LONG => {
				let _ = err;
				sleep(Duration::from_millis(100));
			}
			Err(err) => panic!("{:?}", err),
		}
	};
	let addr = opened.listener.local_addr().unwrap();
	let (stopped, peers) = server.run(opened).unwrap();
	(server, Running { stopped, peers }, addr, proofs)
}

/// Has the node `server` stop, as its prompt is told to: and waits until
/// it has, and its threads have ended, letting go of its store and its
/// wallet, so that a node may start again with them.
fn stop(server: Server, running: Running) {
	server
		.prompt(
			|console, output| console::prompt(console, io::Cursor::new("quit\n"), output, false),
			Written::default(),
		)
		.unwrap();
	let ended = running.stopped.recv_timeout(LONG);
	assert!(matches!(ended, Ok(Ok(()))), "the node did not stop");
	// Its threads end when each next looks, and until the last has, the
	// chain is held, and with it the store as the chain reads it. That
	// is waited for, and not a time that it is likely to be done by:
	// which a machine that is slow, or a build that counts what runs,
	// is not done by.
	let chain = server.chain().map(|shared| Arc::downgrade(&shared));
	drop(server);
	let begun = Instant::now();
	while chain.as_ref().is_some_and(|chain| chain.strong_count() > 0) {
		assert!(
			begun.elapsed() < LONG,
			"the threads of the node did not end"
		);
		sleep(Duration::from_millis(20));
	}
}

/// What the prompt of `server` says to `line`.
fn said(server: &Server, line: &str) -> String {
	match server.console().unwrap().run(line) {
		Reply::Said(said) => said,
		other => panic!("{:?}", other),
	}
}

/// Waits until `done` is true, for no longer than [`LONG`].
fn until(done: impl Fn() -> bool) -> bool {
	let deadline = Instant::now() + LONG;
	while !done() && Instant::now() < deadline {
		sleep(Duration::from_millis(10));
	}
	done()
}

/// Has `server` mine until its chain is at `to`, and stop.
fn mine_to(server: &Server, to: u32) {
	mining(server, true);
	assert!(
		until(|| height(server) >= to),
		"{} of {}",
		height(server),
		to
	);
	mining(server, false);
}

/// Waits for `server` to come to the block that `other` is at: how long
/// it took, and the longest that its chain stood still meanwhile (which
/// is told of, with the height it stood at and when, from the start).
fn caught_up(server: &Server, other: &Server) -> (Duration, Duration) {
	let (to, block) = (height(other), block_at(other, height(other)));
	let begun = Instant::now();
	let (mut moved, mut was) = (Instant::now(), height(server));
	let mut stood = (Duration::ZERO, was, Duration::ZERO);
	while block_at(server, to) != block || height(server) < to {
		assert!(begun.elapsed() < LONG, "at {} of {}", height(server), to);
		sleep(Duration::from_millis(5));
		let now = height(server);
		if now != was {
			if moved.elapsed() > stood.0 {
				stood = (moved.elapsed(), was, moved - begun);
			}
			(moved, was) = (Instant::now(), now);
		}
	}
	if moved.elapsed() > stood.0 {
		stood = (moved.elapsed(), was, moved - begun);
	}
	println!(
		"to {}: stood still {:?} at the most, at {}, {:?} from the start",
		to, stood.0, stood.1, stood.2
	);
	(begun.elapsed(), stood.0)
}

/// The wallet of `server`.
fn wallet(server: &Server) -> crate::server::Purse {
	server.console().unwrap().wallet.unwrap()
}

/// A payment of `amount` by the wallet of `from` to that of `to`, by a
/// slate passed between them: signed, not yet given to a node.
fn paid(from: &Server, to: &Server, amount: u64) -> crate::payment::Transaction {
	let (payer, payee) = (wallet(from), wallet(to));
	let slate = purse(&payer)
		.begin(amount, Fee::Total(LEFT), b"", b"")
		.unwrap();
	let answer = purse(&payee).answer(&slate, &|_| None, 0).unwrap();
	purse(&payer).finish(&answer, None).unwrap()
}

/// Gives `transaction` to the node of `server`.
fn given(server: &Server, transaction: crate::payment::Transaction) {
	let submit = server.console().unwrap().submit.unwrap();
	submit(transaction).unwrap();
}

/// The lines of `txs` that the prompt of `server` says.
fn txs(server: &Server) -> Vec<String> {
	said(server, "txs all").lines().map(String::from).collect()
}

/// Alice, a node that mines, and Bob, who follows her: each with a
/// wallet. Alice's blocks have leaves, which those who follow ask for.
/// Bob is paid by Alice, and a block has it.
fn alice_and_bob(
	dir: &Path,
	network: Network,
) -> ((Server, Running, SocketAddr), (Server, Running)) {
	let (alice, alices, at) = start(&dir.join("alice"), &[], network, true);
	mining(&alice, false);
	said(&alice, &format!("leaf 1 {}", "ab".repeat(32)));
	let (bob, bobs, _) = start(&dir.join("bob"), &[at], network, false);
	mine_to(&alice, height(&alice) + 10);
	given(&alice, paid(&alice, &bob, 50 * COIN));
	mine_to(&alice, height(&alice) + 1);
	let paid = || height(&bob) == height(&alice) && purse(&wallet(&bob)).balance().spendable > 0;
	assert!(until(paid));
	((alice, alices, at), (bob, bobs))
}

/// Bob pays Alice, and his payment is in her pool; and she pays him
/// again, which he answers: and he goes away. Her payment she gives to
/// her node then.
fn bob_goes(alice: &Server, bob: Server, bobs: Running) {
	given(&bob, paid(&bob, alice, 20 * COIN));
	let pooled = || chained(&alice.chain().unwrap()).pool.len() == 1;
	assert!(until(pooled));
	let later = paid(alice, &bob, 7 * COIN);
	stop(bob, bobs);
	given(alice, later);
}

/// What the prompt of Bob, back, says of what his wallet did while he
/// was away: paid twice, and his payment in a block, each so; and his
/// balance what that comes to.
fn bob_as_he_was(bob: &Server) {
	let confirmed = || {
		txs(bob)
			.iter()
			.filter(|row| row.contains("in block"))
			.count()
	};
	assert!(until(|| confirmed() == 3), "{:?}", txs(bob));
	let balance = purse(&wallet(bob)).balance();
	let expected = 57 * COIN - 20 * COIN - LEFT;
	let had = (
		balance.spendable + balance.young,
		balance.pending,
		balance.unverified,
	);
	assert_eq!(had, (expected, 0, 0), "{:?}", balance);
	assert!(
		!said(bob, "outputs").contains("sent, in"),
		"{}",
		said(bob, "outputs")
	);
}

#[test]
#[ignore]
fn scenario_caught_up_by_blocks() {
	// A node that was away for fewer blocks than it takes the chain's
	// proof for comes back by the blocks: soon, and never standing still
	// for long. Stopped as it comes back, it comes back the rest of the
	// way when it starts again. What its wallet was paid and paid while
	// it was away is in the blocks it had then, as its prompt says. And
	// the votes of the blocks it came back by are had soon after.
	let dir = fresh("scenario_caught_up_by_blocks");
	let network = network(2000);
	let ((alice, _alices, at), (bob, bobs)) = alice_and_bob(&dir, network);
	let was = height(&bob);
	bob_goes(&alice, bob, bobs);
	// Two hundred blocks while he is away: fewer than it takes the proof.
	mine_to(&alice, was + 200);
	// Back: and stopped as he comes back, and back again.
	let (bob, bobs, _) = start(&dir.join("bob"), &[at], network, false);
	assert!(until(|| height(&bob) > was + 50));
	stop(bob, bobs);
	let (bob, _bobs, _) = start(&dir.join("bob"), &[at], network, false);
	let (took, stood) = caught_up(&bob, &alice);
	let log = fs::read_to_string(dir.join("bob").join("main.log")).unwrap();
	assert!(!log.contains("Chain begun from the proof"), "{}", log);
	assert!(
		stood < Duration::from_secs(2),
		"stood still for {:?}",
		stood
	);
	assert!(took < Duration::from_secs(60), "took {:?}", took);
	let known = || !said(&bob, "consensus").contains("Not known");
	assert!(until(known), "{}", said(&bob, "consensus"));
	bob_as_he_was(&bob);
	println!(
		"caught up by the blocks in {:?}, standing still {:?} at the most",
		took, stood
	);
	let _ = fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn scenario_caught_up_by_proof() {
	// A node that was away for more blocks than it takes the chain's
	// proof for begins from it: soon, and never standing still for long.
	// What its wallet was paid and paid while it was away, it finds,
	// though it went through no block of that time: as its prompt says.
	let dir = fresh("scenario_caught_up_by_proof");
	let network = network(2000);
	let ((alice, _alices, at), (bob, bobs)) = alice_and_bob(&dir, network);
	let was = height(&bob);
	bob_goes(&alice, bob, bobs);
	// Four hundred blocks while he is away: more than it takes the proof.
	mine_to(&alice, was + 400);
	let (bob, _bobs, _) = start(&dir.join("bob"), &[at], network, false);
	let (took, stood) = caught_up(&bob, &alice);
	let log = || fs::read_to_string(dir.join("bob").join("main.log")).unwrap();
	assert!(
		until(|| log().contains("Chain begun from the proof of block")),
		"{}",
		log()
	);
	assert!(
		stood < Duration::from_secs(2),
		"stood still for {:?}",
		stood
	);
	assert!(took < Duration::from_secs(60), "took {:?}", took);
	// Each of what he took is told of as it begins and when it is done,
	// with how long it took: the headers, the state, and the blocks
	// after it. In that order.
	let told = log();
	let at = |line: &str| {
		told.find(line)
			.unwrap_or_else(|| panic!("no '{}':\n{}", line, told))
	};
	let order = [
		"] Header sync started: from block ",
		"] Header sync complete: ",
		"] State sync started: as of block ",
		"] State sync complete: as of block ",
		"] Block sync complete: ",
	];
	let places: Vec<usize> = order.iter().map(|line| at(line)).collect();
	assert!(places.is_sorted(), "{:?}\n{}", places, told);
	assert!(at("] Block sync started: from block ") < places[4]);
	assert!(!told.contains("stopped short"), "{}", told);
	let known = || !said(&bob, "consensus").contains("Not known");
	assert!(until(known), "{}", said(&bob, "consensus"));
	bob_as_he_was(&bob);
	let payments = said(&bob, "payments");
	assert!(payments.contains("proof ready"), "{}", payments);
	println!(
		"caught up by the proof in {:?}, standing still {:?} at the most",
		took, stood
	);
	let _ = fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn scenario_reorganised() {
	// Two nodes that part: each mines on its own, and one pays the other
	// in blocks of its own chain. When they come together the longer
	// chain is kept, and the wallet of the other says what that chain
	// says, of itself: what its own blocks paid it is gone; a payment of
	// what the two chains have both, in a block taken back, is in the
	// pool again, and then in a block of the chain that is kept; one of
	// what its own blocks paid it can never be, and is given up. Nothing
	// that never happened on the chain that is kept is told of.
	let dir = fresh("scenario_reorganised");
	let network = network(2000);
	let ((alice, alices, _), (bob, bobs)) = alice_and_bob(&dir, network);
	let parted = height(&bob);
	// Bob pays Alice of what she paid him: signed now, given to a node
	// when he is alone. And she answers another, which he signs then.
	let (bobs_wallet, alices_wallet) = (wallet(&bob), wallet(&alice));
	// (Both begun while he has what to pay them with: a slate sets
	// nothing aside.)
	let first = purse(&bobs_wallet)
		.begin(20 * COIN, Fee::Total(LEFT), b"", b"")
		.unwrap();
	let second = purse(&bobs_wallet)
		.begin(5 * COIN, Fee::Total(LEFT), b"", b"")
		.unwrap();
	let first = purse(&alices_wallet).answer(&first, &|_| None, 0).unwrap();
	let second = purse(&alices_wallet).answer(&second, &|_| None, 0).unwrap();
	let shared = purse(&bobs_wallet).finish(&first, None).unwrap().id();
	drop((bobs_wallet, alices_wallet));
	stop(alice, alices);
	stop(bob, bobs);
	// Bob, alone, mines a chain of his own: his node gives the first
	// payment to its pool as it starts, and a block has it; and then the
	// second, of what his blocks paid him.
	let (bob, bobs, _) = start(&dir.join("bob"), &[], network, true);
	mine_to(&bob, parted + 3);
	let own = purse(&wallet(&bob)).finish(&second, None).unwrap();
	given(&bob, own);
	mine_to(&bob, parted + 7);
	let rows = txs(&bob);
	let landed = |rows: &[String]| {
		rows.iter()
			.filter(|row| row.contains("sent") && row.contains("in block"))
			.count()
	};
	assert_eq!(landed(&rows), 2, "{:?}", rows);
	let mined = purse(&wallet(&bob)).balance();
	stop(bob, bobs);
	// Alice, alone, mines a longer one from where they parted.
	let (alice, _alices, at) = start(&dir.join("alice"), &[], network, true);
	mine_to(&alice, parted + 14);
	// Together: Bob goes over to her chain.
	let (bob, _bobs, _) = start(&dir.join("bob"), &[at], network, false);
	caught_up(&bob, &alice);
	let top = height(&alice);
	assert_eq!(block_at(&bob, top), block_at(&alice, top));
	let follows = || purse(&wallet(&bob)).at().map(|(height, _)| height) == Some(top);
	assert!(until(follows));
	// What his own blocks paid him is gone, of itself.
	let balance = purse(&wallet(&bob)).balance();
	assert!(balance.spendable + balance.young < mined.spendable + mined.young);
	// The first payment is in the pool again, and the wallet says so:
	// what it spends is not to be spent again. The second is given up.
	let pooled = || chained(&alice.chain().unwrap()).pool.get(&shared).is_some();
	assert!(until(pooled), "{:?}", txs(&bob));
	let rows = txs(&bob);
	let row = |amount: &str| {
		rows.iter()
			.find(|row| row.contains("sent") && row.contains(amount))
			.cloned()
			.unwrap()
	};
	assert!(row(" 20 ").contains("sent, in the pool"), "{:?}", rows);
	assert!(row(" 5 ").contains("given up"), "{:?}", rows);
	let balance = purse(&wallet(&bob)).balance();
	assert_eq!(balance.spendable + balance.young, 0, "{:?}", balance);
	// In a block of the chain that is kept: and only that.
	// (In whichever block of hers it comes to be: one she was at already
	// when it came may not have it.)
	mining(&alice, true);
	let landed = || {
		let rows = txs(&bob);
		let row = rows.iter().find(|row| row.contains(" 20 "))?.clone();
		let at = row
			.split("in block ")
			.nth(1)?
			.split(|c: char| !c.is_ascii_digit())
			.next()?;
		at.parse::<u32>().ok().filter(|at| *at > top)
	};
	assert!(until(|| landed().is_some()), "{:?}", txs(&bob));
	mining(&alice, false);
	let again = landed().unwrap();
	assert_eq!(block_at(&bob, again), block_at(&alice, again));
	let in_hers = format!("in block {}", again);
	let balance = purse(&wallet(&bob)).balance();
	let expected = 50 * COIN - 20 * COIN - LEFT;
	assert_eq!(balance.spendable + balance.young, expected, "{:?}", balance);
	let outputs = said(&bob, "outputs");
	assert!(!outputs.contains("sent, in"), "{}", outputs);
	let payments = said(&bob, "payments");
	assert!(
		payments.contains(&in_hers) && payments.contains("proof ready"),
		"{}",
		payments
	);
	let _ = fs::remove_dir_all(&dir);
}

/// The id of the wallet of `server`, as it is reached online.
fn wallet_id(server: &Server) -> crate::hash::Digest {
	chained(&server.chain().unwrap())
		.online
		.as_ref()
		.unwrap()
		.id()
}

/// Whether the wallet of `wallet` is held at one of `relays`, at the end
/// of a way ([`crate::relay::Where::Way`]), by what it announces now.
fn reached_by_way(relays: &[(Server, Running, SocketAddr)], wallet: &Server) -> bool {
	// (The announcement that it makes now: not one of before it was
	// stopped, which a relay holds until the new one comes.)
	let online = chained(&wallet.chain().unwrap())
		.online
		.as_ref()
		.map(|online| (online.id(), online.seq()));
	let Some((id, seq)) = online else {
		return false;
	};
	relays.iter().any(|(relay, _, _)| {
		let shared = relay.chain().unwrap();
		let guard = chained(&shared);
		let session = guard
			.relay
			.as_ref()
			.and_then(|relay| relay.session(&id).cloned());
		let by_way =
			|session: &crate::relay::Session| matches!(session.at, crate::relay::Where::Way(..));
		session.is_some_and(|session| by_way(&session) && session.seq == seq)
	})
}

/// Has Alice pay Bob `amount` online, along ways: and waits until a block
/// has it, and his wallet has it.
fn paid_online(alice: &Server, bob: &Server, amount: u64) {
	let before = purse(&wallet(bob)).balance();
	let had = before.spendable + before.young;
	mining(alice, false);
	let to = crate::address::encode(&wallet_id(bob));
	let told = said(alice, &format!("pay {} {} 1", amount, to));
	assert!(told.starts_with("Payment "), "{}", told);
	// Told of by a relay: and then in a block of hers.
	let pooled = || !chained(&alice.chain().unwrap()).pool.is_empty();
	assert!(until(pooled), "{:?}", txs(alice));
	mining(alice, true);
	let paid = || {
		let balance = purse(&wallet(bob)).balance();
		balance.spendable + balance.young == had + amount * COIN
	};
	assert!(until(paid), "{:?}", purse(&wallet(bob)).balance());
	mining(alice, false);
}

#[test]
#[ignore]
fn scenario_onion_away() {
	// Onion mode, with three relays: Bob is reached at one at the end of a
	// way, and is paid along ways. Away for two hundred blocks, he comes
	// back by the blocks as soon, is reached at a relay by a way again,
	// and is paid again: what he had he has still.
	let dir = fresh("scenario_onion_away");
	let network = network(2000);
	let mut relays: Vec<(Server, Running, SocketAddr)> = Vec::new();
	let mut addrs = Vec::new();
	for at in 0..3 {
		let relay = started(
			&dir.join(format!("relay{}", at)),
			&addrs,
			network,
			(false, true),
		);
		addrs.push(relay.2);
		relays.push(relay);
	}
	let (alice, _alices, _) = started(&dir.join("alice"), &addrs, network, (true, false));
	mining(&alice, false);
	let (bob, bobs, _) = start(&dir.join("bob"), &addrs, network, false);
	let lines: String = (relays.iter())
		.map(|(relay, _, at)| {
			format!(
				"relay {} {}\n",
				crate::address::encode(&wallet_id(relay)),
				at
			)
		})
		.collect();
	let file = format!("# the relays of the scenario\nmode onion\n{}", lines);
	let force = |server: &Server| {
		chained(&server.chain().unwrap())
			.consensus
			.force(file.as_bytes())
	};
	relays.iter().for_each(|(relay, _, _)| force(relay));
	force(&alice);
	force(&bob);
	assert!(until(|| reached_by_way(&relays, &bob)));
	mine_to(&alice, height(&alice) + 10);
	paid_online(&alice, &bob, 50);
	let was = height(&bob);
	stop(bob, bobs);
	// Away, for fewer blocks than it takes the proof.
	mine_to(&alice, was + 200);
	let (bob, _bobs, _) = start(&dir.join("bob"), &addrs, network, false);
	force(&bob);
	let (took, stood) = caught_up(&bob, &alice);
	assert!(
		stood < Duration::from_secs(2),
		"stood still for {:?}",
		stood
	);
	assert!(took < Duration::from_secs(60), "took {:?}", took);
	assert!(until(|| reached_by_way(&relays, &bob)));
	let balance = purse(&wallet(&bob)).balance();
	assert_eq!(
		balance.spendable + balance.young,
		50 * COIN,
		"{:?}",
		balance
	);
	// Paid again, along ways.
	paid_online(&alice, &bob, 7);
	let rows = txs(&bob);
	let received = rows
		.iter()
		.filter(|row| row.contains("received") && row.contains("in block"));
	assert_eq!(received.count(), 2, "{:?}", rows);
	println!(
		"in onion mode, caught up in {:?}, standing still {:?} at the most",
		took, stood
	);
	let _ = fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn scenario_peer_appears_later() {
	// A node whose only peer is away, with nothing at its address, keeps
	// trying it, each time a while longer after the last, and never
	// stops: and when a node comes to that address with a chain, it
	// takes the chain of it.
	let dir = fresh("scenario_peer_appears_later");
	let network = network(1000);
	let (alice, alices, at) = start(&dir.join("alice"), &[], network, true);
	mining(&alice, false);
	mine_to(&alice, 30);
	stop(alice, alices);
	let (bob, _bobs, _) = start(&dir.join("bob"), &[at], network, false);
	// Twenty seconds with nothing there: tried at the start, and two,
	// six and fourteen seconds after.
	sleep(Duration::from_secs(20));
	assert_eq!(height(&bob), 0);
	let (alice, _alices, again) =
		started_at(&dir.join("alice"), &[], network, (false, false), Some(at));
	assert_eq!(again, at);
	let (took, _) = caught_up(&bob, &alice);
	println!("taken {:?} after the peer came", took);
	let _ = fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn scenario_headers_once() {
	// A node that catches up by the blocks from four peers, which are
	// asked for the runs of headers together, and each run of two once
	// none is left that nobody is asked for: the work of each header is
	// done once, however many peers send it.
	let dir = fresh("scenario_headers_once");
	let network = network(2000);
	let (alice, _alices, at) = start(&dir.join("alice"), &[], network, true);
	mining(&alice, false);
	mine_to(&alice, 150);
	let mut seeds = vec![at];
	let mut others = Vec::new();
	for name in ["bob", "carol", "dave"] {
		let (other, others_running, addr) = start(&dir.join(name), &[at], network, false);
		caught_up(&other, &alice);
		seeds.push(addr);
		others.push((other, others_running));
	}
	let (erin, _erins, _) = start(&dir.join("erin"), &seeds, network, false);
	caught_up(&erin, &alice);
	let checked = chained(&erin.chain().unwrap()).sync.checked.clone();
	for height in 1..=150 {
		let id = block_at(&alice, height).unwrap();
		assert_eq!(checked.get(&id).copied(), Some(1), "header {}", height);
	}
	let _ = fs::remove_dir_all(&dir);
}

/// How many inputs a block of a miner as it is by default holds: fifteen
/// to a leaf of its proof, of so many leaves as it proves with unless it
/// is told otherwise. It is that miner's, and no rule of the chain's.
const DEFAULT_INPUTS: usize = super::INPUTS_A_LEAF * crate::config::DEFAULT_MAX_BLOCK_LEAVES;

/// Waits until `done` is true, for no longer than a minute: for what a
/// node does at once, or never does.
fn soon(done: impl Fn() -> bool) -> bool {
	let deadline = Instant::now() + Duration::from_secs(60);
	while !done() && Instant::now() < deadline {
		sleep(Duration::from_millis(10));
	}
	done()
}

/// Waits until the wallet of `server` has gone through every block of
/// its chain.
fn wallet_follows(server: &Server) {
	let at = || purse(&wallet(server)).at().map(|(height, _)| height);
	assert!(until(|| at() == Some(height(server))), "{:?}", at());
}

/// Gives `transaction` to the node of `server`: and what came of it.
fn offered(server: &Server, transaction: Transaction) -> Result<Digest, Unwanted> {
	let submit = server.console().unwrap().submit.unwrap();
	submit(transaction)
}

/// The transaction that spends the output at `position`, of `amount`,
/// that was paid to `key`, signed by its one-time key `leaf`: and makes
/// `outputs`. What they come short of the amount, it leaves.
fn signed(
	key: &Secret,
	leaf: u32,
	(position, amount): (u64, u64),
	outputs: Vec<Output>,
) -> Transaction {
	let public = key.public();
	let spent = [(commitment(&public.hash(), amount), position)];
	let id = Transaction::id_of(&spent, &outputs);
	Transaction {
		inputs: vec![Input {
			key: public,
			amount,
			position,
			signature: key.sign(leaf, &id),
		}],
		outputs,
		..Transaction::default()
	}
}

/// A transaction of one input, as [`signed`] makes it, that makes `count`
/// outputs to keys that nobody has, told apart by `tag`, and leaves
/// `rate` a unit of its weight: each output of the least amount that the
/// pool takes, but the last, which has the rest. It is many bytes, and
/// spends little.
fn of_outputs(
	key: &Secret,
	leaf: u32,
	spent: (u64, u64),
	count: usize,
	(rate, tag): (u64, u64),
) -> Transaction {
	let fee = rate * Weights::DEFAULT.of(1, count);
	let rest = spent.1 - fee - (count as u64 - 1) * DUST;
	assert!(rest >= DUST, "too little to make {} outputs", count);
	let outputs = (0..count).map(|at| Output {
		key: crate::blake3::hash(&[tag.to_le_bytes(), (at as u64).to_le_bytes()].concat()),
		amount: if at + 1 == count { rest } else { DUST },
		memo: [0; MEMO],
	});
	signed(key, leaf, spent, outputs.collect())
}

/// The outputs of the chain of `server` that are paid to the key whose
/// hash is `key`, and not spent: each with its position and amount, in
/// the order of their positions.
fn paid_to(server: &Server, key: &Digest) -> Vec<(u64, u64)> {
	let shared = server.chain().unwrap();
	let records = chained(&shared).chain.outputs().records();
	(records.into_iter())
		.filter(|(_, record)| record.commitment == commitment(key, record.amount))
		.map(|(position, record)| (position, record.amount))
		.collect()
}

/// The body of the block at `height` of the chain of `server`.
fn body_at(server: &Server, height: u32) -> Body {
	let shared = server.chain().unwrap();
	let guard = chained(&shared);
	let id = guard.chain.at(height).unwrap();
	let bytes = guard.chain.block(&id).unwrap();
	body::unpack(&bytes).unwrap().0
}

/// Has `server` mine until a block of its chain has `transaction`, and
/// stop: the height of that block, and its body. That it has it is held
/// to: all that it spends.
fn mined(server: &Server, transaction: &Transaction) -> (u32, Body) {
	let from = height(server) + 1;
	let first = transaction.inputs[0].position;
	let spent = || {
		let shared = server.chain().unwrap();
		chained(&shared).chain.outputs().record(first).is_none()
	};
	mining(server, true);
	assert!(until(spent), "A mined no block with the transaction");
	mining(server, false);
	let at = (from..=height(server))
		.find(|at| body_at(server, *at).spent.contains(&first))
		.expect("no block of A's has the transaction");
	let body = body_at(server, at);
	let all = transaction
		.spends()
		.all(|position| body.spent.contains(&position));
	assert!(all, "the block at {} has only some of the transaction", at);
	(at, body)
}

/// Whether the wallet of `server` has the transaction `id` in the block
/// at `at`, as its rows say.
fn confirmed(server: &Server, id: &Digest, at: u32) -> bool {
	let rows = purse(&wallet(server)).rows();
	(rows.iter()).any(|row| row.transaction == Some(*id) && row.stage == Stage::Confirmed(at))
}

/// Whether the pool of `server` holds the transaction `id`.
fn pooled(server: &Server, id: &Digest) -> bool {
	chained(&server.chain().unwrap()).pool.get(id).is_some()
}

/// The bytes that the pool of `server` holds, and that it may.
fn pool_of(server: &Server) -> (usize, usize) {
	let shared = server.chain().unwrap();
	let guard = chained(&shared);
	(guard.pool.bytes(), guard.pool.policy().capacity)
}

#[test]
#[ignore]
fn scenario_block_past_the_default_miner() {
	// This guards the line between the rules of the network and the
	// reference miner of this node. The chain takes a body of as many as
	// two million bytes, and has no rule of how many inputs it may have:
	// the miner of this node proves its blocks of so many leaves as it is
	// told, four unless it is told otherwise, which is some sixty inputs.
	// Others will mine larger blocks, on other machines. So a rule of the
	// pool, the wallet, the relay, or the checking of blocks, that takes
	// what the default miner holds for what the network holds, is wrong;
	// and any such rule, now or to come, is to fail here. This test is
	// not to be made weaker, nor taken out.
	//
	// Alice mines blocks of five leaves, a little past the default. Bob
	// is as he is by default, but that his pool is as small as a pool
	// may be, so that it is filled. Alice's wallet pays Bob, of more
	// inputs than a block of the default miner has: and that payment is
	// made, taken by both pools, and kept by Bob's when it is full of
	// what spends less and pays less for its weight (and one small that
	// pays more, so that the payment is not the first that a block would
	// have). Alice mines it, in one block of more inputs than a default
	// block has; Bob checks that block's proof and takes it, and both
	// wallets have the payment in it. Then Alice's wallet pays all that it
	// has to itself, of as many inputs, and that goes the same way.
	let began = Instant::now();
	let dir = fresh("scenario_block_past_the_default_miner");
	let network = network(1000);
	let leaves = crate::config::DEFAULT_MAX_BLOCK_LEAVES + 1;
	let to_alice = |config: &mut NodeConfig| config.max_block_leaves = leaves;
	let (alice, _alices, at, _) =
		configured(&dir.join("alice"), &[], network, (true, false), to_alice);
	mining(&alice, false);
	let to_bob = |config: &mut NodeConfig| config.pool_size = crate::config::LEAST_POOL_SIZE;
	let (bob, _bobs, _, bobs_proofs) =
		configured(&dir.join("bob"), &[at], network, (false, false), to_bob);
	// Somewhat more than a default block holds: and as many outputs to
	// Alice's wallet, and a few, one a block.
	let wide = DEFAULT_INPUTS + 8;
	mine_to(&alice, wide as u32 + 6);
	wallet_follows(&alice);
	let rate = MIN_FEE_PER_UNIT;
	// A key that the test holds, paid by her wallet: and that pays as
	// many outputs to itself, of which the transactions that fill Bob's
	// pool are made, one input each. (Each of another amount: so that no
	// two are alike.)
	let key = Secret::new(&crate::blake3::hash(b"the filler"), 7);
	let hash = key.public().hash();
	let funding = purse(&wallet(&alice))
		.pay(&hash, 121 * COIN, Fee::PerUnit(2 * rate))
		.unwrap();
	given(&alice, funding);
	mine_to(&alice, height(&alice) + 1);
	let funded = paid_to(&alice, &hash);
	assert_eq!(funded.len(), 1, "{:?}", funded);
	let spread = (0..120u64).map(|at| Output {
		key: hash,
		amount: COIN + at,
		memo: [0; MEMO],
	});
	given(&alice, signed(&key, 0, funded[0], spread.collect()));
	mine_to(&alice, height(&alice) + 1);
	let spread = paid_to(&alice, &hash);
	assert_eq!(spread.len(), 120);
	let mut spends = spread.into_iter().zip(1u32..);
	caught_up(&bob, &alice);
	wallet_follows(&alice);
	// The payment, of as many inputs as it takes: past the default block.
	let fee = Fee::PerUnit(4 * rate);
	let reward = crate::chain::subsidy(1);
	let amount = (wide as u64 - 1) * reward - reward / 2;
	let slate = purse(&wallet(&alice)).begin(amount, fee, b"", b"");
	let slate =
		slate.unwrap_or_else(|unable| panic!("the wallet refused the payment: {:?}", unable));
	let answer = purse(&wallet(&bob)).answer(&slate, &|_| None, 0).unwrap();
	let payment = purse(&wallet(&alice)).finish(&answer, None).unwrap();
	let (spent, size) = (payment.inputs.len(), pool::size_of(&payment));
	assert!(
		spent > DEFAULT_INPUTS,
		"the wallet made the payment of {} inputs: no more than a default block holds",
		spent
	);
	assert!(
		size <= crate::config::DEFAULT_MAX_TX_SIZE,
		"a payment of {} inputs is {} bytes: more than is relayed",
		spent,
		size
	);
	println!("the payment spends {} inputs, in {} bytes", spent, size);
	// Bob's pool filled, of transactions of one input each, and fewer
	// bytes than the payment, which pay the least that the pool takes:
	// until it takes no more of them.
	let filler = |spends: &mut dyn Iterator<Item = ((u64, u64), u32)>, rate: u64| {
		let (spent, leaf) = spends
			.next()
			.expect("no outputs left to fill the pool with");
		// (Of as many outputs as come to some seven eighths of the bytes
		// of the payment: each output is so many bytes, past the rest.)
		let one = pool::size_of(&of_outputs(&key, leaf, spent, 1, (rate, 0)));
		let two = pool::size_of(&of_outputs(&key, leaf, spent, 2, (rate, 0)));
		let count = (size * 7 / 8 - one) / (two - one) + 1;
		of_outputs(&key, leaf, spent, count, (rate, u64::from(leaf)))
	};
	let mut filled = 0;
	loop {
		let made = filler(&mut spends, rate);
		assert!(pool::size_of(&made) < size);
		match offered(&bob, made) {
			Ok(_) => filled += 1,
			Err(Unwanted::Full) => break,
			Err(other) => panic!("B's pool did not take what fills it: {}", other),
		}
	}
	let (bytes, capacity) = pool_of(&bob);
	assert!(bytes + size > capacity, "{} of {}", bytes, capacity);
	println!(
		"B's pool is full: {} transactions, {} of {} bytes",
		filled, bytes, capacity
	);
	// And one of an input and an output, which pays more for its weight
	// than the payment: which a block has first.
	let ((first, leaf), more) = (spends.next().unwrap(), 8 * rate);
	let small = Output {
		key: crate::blake3::hash(b"the first"),
		amount: first.1 - more * Weights::DEFAULT.of(1, 1),
		memo: [0; MEMO],
	};
	let taken = offered(&bob, signed(&key, leaf, first, vec![small]));
	assert!(
		taken.is_ok(),
		"B's pool did not take one that pays more: {:?}",
		taken
	);
	// The payment, given to Alice's node: taken by her pool, and told of
	// to Bob's, which takes it, putting out what pays less.
	let id = payment.id();
	let taken = offered(&alice, payment.clone());
	assert_eq!(
		taken,
		Ok(id),
		"A's pool did not take the payment of {} inputs",
		spent
	);
	if !soon(|| pooled(&bob, &id)) {
		let now = crate::time::now() / 1000;
		let why = chained(&bob.chain().unwrap())
			.pool
			.would_take(&payment, now);
		panic!(
			"B's pool did not take the {}-input transaction, which pays more for its weight than \
			 what it is full of: {:?}",
			spent, why
		);
	}
	// More, that pay more than those but less than the payment: none of
	// them puts it out.
	for _ in 0..3 {
		let _ = offered(&bob, filler(&mut spends, 3 * rate));
		assert!(
			pooled(&bob, &id),
			"B's pool put out the {}-input transaction for one that pays less",
			spent
		);
	}
	let (bytes, _) = pool_of(&bob);
	assert!(
		bytes + size > capacity,
		"B's pool is no longer full: {}",
		bytes
	);
	// Alice mines it, in a block of more inputs than a default block
	// holds: and Bob checks its proof, takes it, and is where she is.
	let checks = || {
		bobs_proofs
			.checks
			.load(std::sync::atomic::Ordering::Relaxed)
	};
	let checked = checks();
	let (at, body) = mined(&alice, &payment);
	assert!(
		body.spent.len() > DEFAULT_INPUTS,
		"A mined the payment in a block of {} inputs",
		body.spent.len()
	);
	println!("A mined a block of {} inputs, at {}", body.spent.len(), at);
	caught_up(&bob, &alice);
	assert_eq!(
		block_at(&bob, at),
		block_at(&alice, at),
		"B is not on A's chain"
	);
	assert!(
		checks() > checked,
		"B took A's blocks without checking a proof"
	);
	// Each wallet has it, in that block.
	let rows = |server: &Server| txs(server);
	assert!(
		until(|| confirmed(&alice, &id, at)),
		"A: {:?}",
		rows(&alice)
	);
	// (Bob's row is of what he was paid, by its amount: not of the
	// transaction, which he did not make.)
	let received = || {
		let rows = purse(&wallet(&bob)).rows();
		(rows.iter()).any(|row| row.amount == amount && row.stage == Stage::Confirmed(at))
	};
	assert!(until(received), "B: {:?}", rows(&bob));
	let balance = purse(&wallet(&bob)).balance();
	assert_eq!(balance.spendable + balance.young, amount, "{:?}", balance);
	// Then all that Alice's wallet has, paid to itself, once it has as
	// many outputs again.
	mining(&alice, true);
	let many = || {
		let balance = purse(&wallet(&alice)).balance();
		balance.outputs >= wide && balance.pending == 0
	};
	assert!(until(many), "{:?}", purse(&wallet(&alice)).balance());
	mining(&alice, false);
	wallet_follows(&alice);
	let own = said(&alice, "address");
	let told = said(&alice, &format!("pay all {} {}/unit", own.trim(), 4 * rate));
	assert!(
		told.starts_with("Paid ") && !told.contains("left out"),
		"the wallet would not pay all that it has in one: {}",
		told
	);
	let all = {
		let shared = alice.chain().unwrap();
		let held = chained(&shared).pool.all();
		let most = (held.into_iter()).max_by_key(|entry| entry.transaction.inputs.len());
		Transaction::clone(&most.unwrap().transaction)
	};
	let gathered = all.inputs.len();
	assert!(
		gathered > DEFAULT_INPUTS,
		"the wallet paid all in {} inputs: no more than a default block holds",
		gathered
	);
	let id = all.id();
	assert!(
		soon(|| pooled(&bob, &id)),
		"B's pool did not take the {}-input payment of all",
		gathered
	);
	let (at, body) = mined(&alice, &all);
	assert!(
		body.spent.len() > DEFAULT_INPUTS,
		"A mined the payment of all in a block of {} inputs",
		body.spent.len()
	);
	caught_up(&bob, &alice);
	assert_eq!(
		block_at(&bob, at),
		block_at(&alice, at),
		"B is not on A's chain"
	);
	assert!(
		until(|| confirmed(&alice, &id, at)),
		"A: {:?}",
		rows(&alice)
	);
	println!(
		"a payment of {} inputs, and one of all of {}, in {:?}",
		spent,
		gathered,
		began.elapsed()
	);
	let _ = fs::remove_dir_all(&dir);
}
