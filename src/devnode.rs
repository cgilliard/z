//! (A module of the server's, [`crate::server`]: kept in a file of its
//! own.)
//!
//! What a node of a dev network does that no other node does
//! ([`crate::dev`]): it begins with a state of many outputs, or with the
//! root of one; it makes its chain long at once; it mines full blocks of
//! spends of those outputs; and it tells what each block cost it. None
//! of it is built without the `dev` feature, and none of it is done but
//! by a node that was told that it is of a dev network.

use super::{Chained, Listener, MainLog, Server, Submit, chained};
use crate::backend::FileBackend;
use crate::body::{self, Body};
use crate::chain::{self, AHEAD, Chain, Proofs, Stored};
use crate::config::NodeConfig;
use crate::dev::{self, Stamps};
use crate::display;
use crate::error::{Code, Error};
use crate::fill::{self, Fill};
use crate::hash::Digest;
use crate::header::Header;
use crate::kept::Kept;
use crate::pagewindow;
use crate::signature::Secret;
use crate::store::Store;
use crate::sync::{self, Keep, Outcome};
use crate::time;
use crate::work;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

/// How many nonces are tried at a time, at the easy target of a dev
/// network, before it is looked whether the chain has moved on.
const TRIES: u64 = 64;

/// How many blocks are made at a time when the chain is made long at
/// once, and kept together.
const LONG_AT_ONCE: u32 = 1024;

impl Server {
	/// Makes the node's network the dev network that it was told it is
	/// of, if it was told so, and has its blocks' proofs be stand-ins
	/// ([`Stamps`]), unless it was told that blocks have none. A network
	/// that begins with a state is begun here: the state written before
	/// the chain is read, or its root made. A test's own network, or its
	/// proofs, are left as they are.
	pub(super) fn open_dev(&mut self, store: &mut Store, log: &mut MainLog) -> Result<(), Error> {
		let settings = self.config.dev;
		let Some(dev) = settings.network.filter(|_| self.network.is_none()) else {
			return Ok(());
		};
		let keep = self.config.max_undo_blocks.min(pagewindow::MOST);
		let mut tell = |told: &str| log.log_all(told);
		let network = match (settings.fill_outputs, settings.genesis_outputs) {
			(Some(fill), _) => dev::begin(dev, &self.data_path, &fill, (true, keep), &mut tell),
			(None, Some(fill)) => dev::begin(dev, &self.data_path, &fill, (false, keep), &mut tell),
			(None, None) => Ok(dev.network(None)),
		};
		let network =
			network.map_err(|err| log.failed("Cannot begin the dev network's state", err))?;
		// (Its first header by what the store has of its work, if it has
		// it: as of any network.)
		super::first_work(store, &network)
			.map_err(|err| log.failed("Cannot keep the dev network's first header", err))?;
		log.log_all(&format!(
			"debug network: the network is {}, whose first block is {}",
			dev.name(),
			display::hex(&network.beginning().id()[..8])
		));
		self.network = Some(network);
		if !self.config.no_proofs && self.proofs.is_none() {
			self.proofs = Some(Arc::new(Stamps) as Arc<dyn Proofs>);
		}
		Ok(())
	}
}

/// Makes `chain` as long as the configuration says (`--debug-blocks`), if
/// it is not so long yet: of empty blocks, each ten minutes after the
/// one before from when the network began, kept in `store` and `kept` as
/// they are made. Each has its work done, at its target, and its proof's
/// stand-in.
pub(super) fn lengthen(
	config: &NodeConfig,
	(store, kept): (&mut Store, &mut Kept<FileBackend>),
	chain: &mut Chain,
	log: &mut MainLog,
) -> Result<(), Error> {
	let Some(blocks) = config
		.dev
		.debug_blocks
		.filter(|blocks| *blocks > chain.height())
	else {
		return Ok(());
	};
	let (began, from) = (Instant::now(), chain.height());
	log.log_all(&format!(
		"debug blocks: making the chain {} blocks long, of empty blocks",
		display::commas(u64::from(blocks))
	));
	let network = *chain.network();
	let body = Body::default();
	let (spends, makes) = body.hashes();
	let mut told = Instant::now();
	while chain.height() < blocks {
		let mut txn = store.begin();
		for _ in 0..LONG_AT_ONCE.min(blocks - chain.height()) {
			let tip = chain.tip();
			let height = tip.height() + 1;
			let time = network.began + 600 * u64::from(height);
			let now = time::now() / 1000;
			if time > now + AHEAD {
				let told = "debug blocks: the chain cannot be so long, as its last blocks would be after now";
				log.log_all(told);
				return Err(Code::Fault.into());
			}
			let mut header = Header {
				before: tip.best(),
				height,
				time: time.max(tip.earliest()),
				body: chain::body_of(&spends, &makes),
				state: tip.last().state,
				statement: [0; 32],
				aux: [0; 32],
				mix: [0; 32],
				nonce: [0; 32],
			};
			header.statement = chain::reached(&header, tip.outputs(), &tip.names().root()).hash();
			let target = tip.target();
			let mut number = 0;
			while !chain::search(&network.work, &target, &mut header, number, TRIES) {
				number += TRIES;
			}
			// (Its work was just done, here: it is not done again.)
			let claimed = work::claimed(&header.work(), &header.nonce, &header.mix);
			chain.worked(vec![(header.id(), Some(claimed))]);
			let proof = dev::stamp(tip.last(), height, &body);
			let taken = chain.take_header(&header, now).and_then(|id| {
				chain.take_block(&id, body.clone(), proof.clone())?;
				Ok(id)
			});
			let Ok(id) = taken else {
				log.log_all(&format!(
					"debug blocks: block {} was not taken: {:?}",
					height, taken
				));
				return Err(Code::Fault.into());
			};
			chain::save_header(&mut txn, &header)?;
			chain::save_encoded(&mut txn, &id, &body::pack(&body, &proof))?;
		}
		txn.commit()?;
		let changes = chain.changes();
		// (With the headers that they tell of as settled, in the store
		// before the state is kept.)
		let mut txn = store.begin();
		for change in &changes {
			chain::save_settled(&mut txn, (&change.settled, change.unsettled))?;
		}
		txn.commit()?;
		let seq = changes.last().map_or(0, |change| change.seq);
		kept.keep(changes.into_iter().map(Keep::State).collect())?;
		let state = kept.snapshot();
		chain.rebase((state.clone(), state), Stored::of(store), seq);
		if told.elapsed() >= Duration::from_secs(10) {
			log.log_all(&format!(
				"debug blocks: the chain is {} blocks long",
				display::commas(u64::from(chain.height()))
			));
			told = Instant::now();
		}
	}
	log.log_all(&format!(
		"debug blocks: {} blocks made in {:.1} s",
		display::commas(u64::from(chain.height() - from)),
		began.elapsed().as_secs_f64()
	));
	Ok(())
}

impl Listener {
	/// What the thread that mines does for ever on a dev network, where it
	/// is told to make full blocks (`--debug-fill`): each of the most
	/// that a body may be, of `plan`'s outputs and spends of the outputs of
	/// `fill`, which the chain began with ([`dev::body`]). No transaction
	/// is in it, and so no signature, nor anything that pays this node.
	/// It makes none above the height `most`, if it is given.
	///
	/// What the block comes to is made once, as whoever makes a block does
	/// ([`crate::outputs::Outputs::apply_body`]), for its header: and it
	/// is then given to the chain, which applies it as any. How long each
	/// took is told of, with what the block is.
	/// None sooner than `every` milliseconds after the last that it mined,
	/// if that is said.
	pub(super) fn mine_full(
		mut self,
		fill: Fill,
		plan: (usize, usize),
		(most, every): (Option<u32>, Option<u64>),
	) {
		let Some(shared) = self.chain.clone() else {
			return;
		};
		let mut last_told = false;
		let mut mined: Option<Instant> = None;
		while !self.quit.load(Ordering::Relaxed) {
			let soon =
				|at: Instant| every.is_some_and(|ms| at.elapsed() < Duration::from_millis(ms));
			if mined.is_some_and(soon) {
				thread::sleep(Duration::from_millis(100));
				continue;
			}
			let tip = {
				let mut guard = chained(&shared);
				guard.idle = !guard.mining;
				let behind = guard.sync.behind(&guard.chain, time::now());
				let ready = guard.mining && behind == sync::Behind::No;
				let Chained { chain, .. } = &mut *guard;
				self.rebase(chain);
				// (Nor while much of what the last blocks did is yet to be
				// kept: as the miner waits.)
				let ready = ready && !chain.waits_to_be_kept();
				ready.then(|| chain.tip())
			};
			let Some(tip) = tip else {
				thread::sleep(Duration::from_millis(100));
				continue;
			};
			let height = tip.height() + 1;
			if most.is_some_and(|most| height > most) {
				if !last_told {
					let most = display::commas(u64::from(height - 1));
					self.main_log.log(&format!(
						"debug fill: block {} is the last mined here",
						most
					));
					last_told = true;
				}
				thread::sleep(Duration::from_millis(100));
				continue;
			}
			let began = Instant::now();
			let body = dev::body(&fill, plan, height);
			let (mut outputs, mut names) = (tip.outputs().clone(), tip.names().clone());
			if let Err(refused) = outputs.apply_body(&mut names, height, &body) {
				let told = format!("debug fill: block {} is not made: {:?}", height, refused);
				self.main_log.log(&told);
				thread::sleep(Duration::from_secs(1));
				continue;
			}
			let (spends, makes) = body.hashes();
			let mut header = Header {
				before: tip.best(),
				height,
				time: (time::now() / 1000).max(tip.earliest()),
				body: chain::body_of(&spends, &makes),
				state: chain::state_of(&outputs.root(), &names.root()),
				statement: [0; 32],
				aux: [0; 32],
				mix: [0; 32],
				nonce: [0; 32],
			};
			header.statement = chain::reached(&header, &outputs, &names.root()).hash();
			drop((outputs, names));
			let built = began.elapsed();
			let (target, work) = (tip.target(), tip.work());
			let mut number = 0;
			let found = loop {
				if chain::search(&work, &target, &mut header, number, TRIES) {
					break true;
				}
				number += TRIES;
				let guard = chained(&shared);
				if !guard.mining || guard.chain.best() != header.before {
					break false;
				}
			};
			if !found {
				continue;
			}
			// Its work is done again, as that of any header that is given
			// to the chain: before it is given.
			let worked = (header.id(), header.worked(&work));
			let proof = dev::stamp(tip.last(), height, &body);
			let packed = body::pack(&body, &proof);
			let (spent, made, bytes) = (body.spent.len(), body.made.len(), body.len());
			let now = time::now();
			let (taken, applied) = {
				let mut guard = chained(&shared);
				if !guard.mining {
					continue;
				}
				let Chained { chain, .. } = &mut *guard;
				self.rebase(chain);
				chain.worked(vec![worked]);
				let began = Instant::now();
				let taken = chain.take_header(&header, now / 1000).and_then(|id| {
					let moved = chain.take_block(&id, body, proof)?;
					Ok((id, moved))
				});
				let applied = began.elapsed();
				if let Ok((id, _)) = &taken {
					self.updates.keep(Keep::Header(header));
					self.updates.keep(Keep::Body(*id, packed));
				}
				for change in chain.changes() {
					self.updates.keep(Keep::State(change));
				}
				(taken, applied)
			};
			match taken {
				Ok((id, moved)) => {
					mined = Some(Instant::now());
					let height = display::commas(u64::from(height));
					let told = format!("Mined block {}: {}", height, display::hex(&id[..8]));
					self.main_log.log(&told);
					let count = |count: usize| display::commas(count as u64);
					self.main_log.log(&format!(
						"debug fill: block {}: {} bytes, {} spends, {} outputs, built in {:.3} s, applied in {:.3} s",
						height,
						count(bytes),
						count(spent),
						count(made),
						built.as_secs_f64(),
						applied.as_secs_f64()
					));
					if moved {
						self.moved(&self.peers.reachable(), now);
					}
				}
				Err(invalid) => {
					let told = format!("A block that was mined was not taken: {:?}", invalid);
					self.main_log.log(&told);
				}
			}
		}
	}

	/// Tells, on a dev network, how long the chain was held for what came
	/// from a peer, where the chain came to another block by it: which is
	/// how long it took to apply the blocks that came, from the height
	/// `was`. Not of a chain that was begun from a block by its proof,
	/// which is told of otherwise.
	pub(super) fn told_applied(
		&mut self,
		outcome: &Outcome,
		(was, begun): (Option<u32>, Option<Digest>),
		began: Instant,
	) {
		let Some(was) = was.filter(|_| outcome.moved && begun.is_none()) else {
			return;
		};
		let took = began.elapsed();
		let Some(shared) = self.chain.clone() else {
			return;
		};
		let (height, id, mind) = {
			let guard = chained(&shared);
			(
				guard.chain.height(),
				guard.chain.best(),
				guard.chain.in_mind(),
			)
		};
		self.main_log.log(&format!(
			"debug apply: block {}: {}, {} of the state and {} blocks in mind, {} blocks applied in {:.3} s",
			display::commas(u64::from(height)),
			display::hex(&id[..8]),
			display::commas(mind.0 as u64),
			mind.1,
			height.saturating_sub(was),
			took.as_secs_f64()
		));
	}

	/// The height of the chain, on a dev network: as it is before what
	/// comes from a peer is taken, for [`Listener::told_applied`].
	/// Makes `rate` transactions a second, each spending one of the outputs
	/// to be spent that the chain of `fill` began with ([`Fill::load`]), in
	/// their order, until all are spent or the node stops: each given to the
	/// node by `submit`, as the wallet's are, which tells the peers of it.
	/// It begins once the node has a peer; and tells what it has made
	/// every ten seconds, and once it is done.
	pub(super) fn load(mut self, fill: Fill, rate: u64, submit: Submit) {
		// The keys first: each a tree of thousands of one-time keys, on a
		// thread of its own.
		let made = Instant::now();
		let count = fill.load.div_ceil(fill::LOAD_LEAVES);
		let keys: Vec<Secret> = thread::scope(|scope| {
			let each: Vec<_> = (0..count)
				.map(|key| scope.spawn(move || fill::load_key(key)))
				.collect();
			let made = each.into_iter().map(|made| made.join());
			made.map(|key| key.expect("a key is made")).collect()
		});
		self.main_log.log(&format!(
			"Load: {} keys made in {:.1} s, to spend {} outputs, {} a second",
			keys.len(),
			made.elapsed().as_secs_f64(),
			display::commas(fill.load),
			display::commas(rate)
		));
		while self.peers.reachable().is_empty() {
			if self.quit.load(Ordering::Relaxed) {
				return;
			}
			thread::sleep(Duration::from_millis(100));
		}
		let began = Instant::now();
		let (mut sent, mut refused, mut told) = (0u64, 0u64, began);
		let say = |sent: u64, refused: u64, done: &str| {
			format!(
				"Load{}: {} made, {} of them not taken, in {:.1} s",
				done,
				display::commas(sent + refused),
				display::commas(refused),
				began.elapsed().as_secs_f64()
			)
		};
		for number in 0..fill.load {
			if self.quit.load(Ordering::Relaxed) {
				return;
			}
			// Each at its time: as many a second as said, however long
			// one took to make.
			let due = began + Duration::from_micros(number.saturating_mul(1_000_000) / rate);
			if let Some(wait) = due.checked_duration_since(Instant::now()) {
				thread::sleep(wait);
			}
			let key = &keys[(number / fill::LOAD_LEAVES) as usize];
			let spend = dev::load_spend(&fill, number, key, dev::LOAD_FEE);
			match submit(spend) {
				Ok(_) => sent += 1,
				Err(_) => refused += 1,
			}
			if told.elapsed() >= Duration::from_secs(10) {
				self.main_log.log(&say(sent, refused, ""));
				told = Instant::now();
			}
		}
		self.main_log.log(&say(sent, refused, " done"));
		// (A thread of the node does not end before the node does.)
		while !self.quit.load(Ordering::Relaxed) {
			thread::sleep(Duration::from_millis(200));
		}
	}

	pub(super) fn height_now(&self) -> Option<u32> {
		let guard = chained(self.chain.as_ref()?);
		dev::of(guard.chain.network()).then(|| guard.chain.height())
	}
}

#[cfg(test)]
mod test {
	use super::super::test::{block_at, height, local};
	use crate::config::NodeConfig;
	use crate::dev::{Dev, Settings};
	use crate::display::hex;
	use crate::fill::Fill;
	use crate::server::{Server, chained};
	use std::fs;
	use std::net::SocketAddr;
	use std::path::Path;
	use std::sync::atomic::Ordering;
	use std::thread::sleep;
	use std::time::{Duration, Instant};

	/// Waits until `done` is true, for a minute at the most.
	fn until(done: impl Fn() -> bool) -> bool {
		let deadline = Instant::now() + Duration::from_secs(60);
		while !done() && Instant::now() < deadline {
			sleep(Duration::from_millis(10));
		}
		done()
	}

	/// A node of the dev network `dev`, told `settings`, with its data in
	/// `dir`: which makes itself known to `peers`, and mines if it is to
	/// make full blocks. It is begun from a block four under the best,
	/// when it is eight behind, as a node of the scale tests is.
	fn node(dir: &Path, settings: Settings, peers: &[SocketAddr]) -> (Server, SocketAddr) {
		fs::create_dir_all(dir).unwrap();
		let config = NodeConfig {
			peers: peers.to_vec(),
			no_mine: settings.fill.is_none(),
			no_proofs: false,
			max_undo_blocks: 8,
			sync_point: 4,
			sync_behind: 8,
			dev: settings,
			..local()
		};
		crate::config::check_config(&config).unwrap();
		let mut server = Server::new(config, dir.to_path_buf(), dir.to_path_buf());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		server.run(opened).unwrap();
		(server, addr)
	}

	fn log(dir: &Path) -> String {
		fs::read_to_string(dir.join("main.log")).unwrap_or_default()
	}

	#[test]
	fn dev_nodes() {
		// A node of the dev network that begins with a state of outputs
		// mines full blocks of spends of them, to the height that it is
		// told and no further; and a node that has only the state's root
		// takes the state from it, by the chain's proof, and the blocks
		// after.
		let dir = crate::testing::scratch("dev_nodes");
		let _ = fs::remove_dir_all(&dir);
		let fill = Fill {
			n: 3_000,
			spacing: 5,
			load: 0,
		};
		let miner = Settings {
			network: Some(Dev::Quick),
			fill_outputs: Some(fill),
			fill: Some((40, 30)),
			blocks: Some(12),
			..Settings::default()
		};
		let (a, at) = node(&dir.join("a"), miner, &[]);
		assert!(until(|| height(&a) == 12));
		assert!(until(
			|| log(&dir.join("a")).contains("block 12 is the last mined here")
		));
		let told = log(&dir.join("a"));
		assert!(
			told.contains("debug fill: 3,000 outputs written in "),
			"{}",
			told
		);
		assert!(
			told.contains("debug fill: block 1: 2,590 bytes, 30 spends, 40 outputs, built in "),
			"{}",
			told
		);
		// What its first block spent is gone from the state, and what it
		// made is there.
		{
			let shared = a.chain().unwrap();
			let guard = chained(&shared);
			let first = guard.chain.body(&guard.chain.at(1).unwrap()).unwrap();
			let outputs = guard.chain.outputs();
			assert!(first.spent.iter().all(|at| outputs.record(*at).is_none()));
			assert_eq!(outputs.next(), fill.next() + 12 * 40);
		}
		let taker = Settings {
			network: Some(Dev::Quick),
			genesis_outputs: Some(fill),
			..Settings::default()
		};
		let (b, _) = node(&dir.join("b"), taker, &[at]);
		assert!(until(
			|| height(&b) == 12 && block_at(&b, 12) == block_at(&a, 12)
		));
		// (What it tells of the blocks it applied is written after the
		// chain is at them: and so is waited for.)
		let point = hex(&block_at(&a, 8).unwrap()[..8]);
		let begun = format!("Chain begun from the proof of block {}", point);
		let has = |what: &str| log(&dir.join("b")).contains(what);
		assert!(until(|| has(&begun)), "{}", log(&dir.join("b")));
		assert!(
			until(|| has("debug apply: block ")),
			"{}",
			log(&dir.join("b"))
		);
		let told = log(&dir.join("b"));
		assert!(!told.contains("Mined block"));
		for server in [&a, &b] {
			server.quit.store(true, Ordering::Relaxed);
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn dev_long() {
		// A node of the dev network is made a chain of empty blocks, at
		// once: and started again, is at its end, and makes no more.
		let dir = crate::testing::scratch("dev_long");
		let _ = fs::remove_dir_all(&dir);
		let settings = Settings {
			network: Some(Dev::Quick),
			debug_blocks: Some(30),
			..Settings::default()
		};
		let (a, _) = node(&dir, settings, &[]);
		assert_eq!(height(&a), 30);
		a.quit.store(true, Ordering::Relaxed);
		let first = block_at(&a, 30);
		drop(a);
		let told = log(&dir);
		assert!(
			told.contains("debug blocks: 30 blocks made in "),
			"{}",
			told
		);
		// (Once the first has let go of the store: which its threads do
		// when they have stopped, and that is not at once.)
		let store = dir.join(super::super::STORE_FILE);
		assert!(until(|| crate::store::Store::open(&store).is_ok()));
		let (again, _) = node(&dir, settings, &[]);
		assert_eq!((height(&again), block_at(&again, 30)), (30, first));
		assert_eq!(log(&dir).matches("blocks made in").count(), 1);
		again.quit.store(true, Ordering::Relaxed);
		let _ = fs::remove_dir_all(&dir);
	}
}
