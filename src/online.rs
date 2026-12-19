//! A wallet online: reached at the nodes that stand between wallets,
//! and paying and paid through them ([`crate::sealed`],
//! [`crate::relay`]).
//!
//! # Being reached
//!
//! The wallet has an id, of its key that signs, which is of its seed
//! ([`crate::sealed::identity`]). It makes a key to seal to, and an
//! announcement of it, and makes them anew every so often
//! ([`RENEW`]); a key is kept for as long as an announcement of it
//! holds, so that what was sealed to it a while ago is still opened.
//! To each node it is reached at it says, every so often
//! ([`SAY_EVERY`]), that it is there (SESSION): and where the node
//! holds another announcement than the last, the node asks for the
//! last of it.
//!
//! While no consensus file names relays, the nodes a wallet is
//! reached at are the seeds: all of them, where they are no more than
//! three ([`crate::sealed::reached_points`]).
//!
//! # Paying
//!
//! A payment to a wallet's id is a slate ([`crate::slate`]) that goes
//! there and back:
//!
//! 1. The wallet that pays asks a node the other is reached at for its
//!    announcement (GET_ANNOUNCE), and then for the announcement itself,
//!    which it checks is of that id.
//! 2. It seals the slate to it, with a key to seal the answer to, made
//!    for this payment alone, and offers it to that node (OFFER), which
//!    asks for it and offers it on to the wallet that is paid.
//! 3. That wallet answers the slate, as it answers one that it is given
//!    in a file, and seals the answer back, signed: it is offered to the
//!    node, which passes it back to whoever offered the slate.
//! 4. The wallet that pays opens the answer, holds it to be of the
//!    wallet that it pays, and finishes the payment: the transaction
//!    goes to the node, and to the network.
//!
//! A node that does not have the wallet, or does not answer, is passed
//! over for the next that the wallet is reached at; and when there is
//! none, the payment is given up, and nothing is spent.
//!
//! Nothing here sends anything: each thing done says what is to be
//! sent, and to whom ([`Out`]), and what the wallet is to do
//! ([`Event`]). So the whole of it runs in a test with no network.

use crate::hash::Digest;
use crate::mlkem;
use crate::relay::{Notice, Values};
use crate::routed::TAKEN_MOST;
use crate::sealed::{self, KIND_NAME, KIND_SLATE};
use crate::slate::Slate;
use crate::slhdsa;
use crate::subname;
use crate::sync::Object;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

/// How often, in milliseconds, a wallet says to each node it is
/// reached at that it is there.
pub const SAY_EVERY: u64 = 30_000;
/// How soon it says so again to a node that holds an older announcement
/// than its last, or none, which is to ask for the last: and twice as
/// long each time after, up to [`SAY_EVERY`], while the node holds it
/// still. A node that will not hold it, having no room, or holding the
/// announcement to be none, is not asked every second for ever.
pub const SAY_AGAIN: u64 = 1_000;
/// How often a new key to seal to is made, and announced.
pub const RENEW: u64 = 30 * 60_000;
/// How long an announcement holds, in milliseconds: and a key to seal
/// to is kept as long.
pub const LASTS: u64 = 2 * 3600 * 1000;
/// How long each step of a payment is waited for before the node is
/// passed over for the next.
pub const WAIT: u64 = 20_000;
/// How often, in milliseconds, what a step waits on is asked for again
/// while it waits: a datagram may be lost on the way, and one that is,
/// and is not asked for again, would have the step wait it out. (What
/// is asked again is answered as it was the first time: whoever has it
/// already is told again, and asks for nothing twice.)
pub const RESEND: u64 = 2_000;
/// How long what this wallet gives is kept to be asked for: a sealed
/// message, or an answer.
pub const KEPT: u64 = 300_000;

/// An answer that came, put by until its signature is checked: from
/// whom it came, its id, itself, and what is to be checked.
pub type Unchecked = (SocketAddr, Digest, Vec<u8>, slhdsa::Check);

/// Something for a wallet to sign, beside ([`Online::jobs`]): an
/// announcement of a new key to seal to, which comes with it; or the
/// announcement of the key that it has, as it is said along the way of
/// the number `bind`.
pub struct Job {
	key: Option<Box<mlkem::SecretKey>>,
	kyber: Vec<u8>,
	numbers: (u64, u64),
	bind: u64,
	made: u64,
}

impl Job {
	/// The announcement, signed by `identity`: which is the work of a
	/// third of a second, and more on a slow machine.
	pub fn signed(&self, identity: &slhdsa::SecretKey) -> Vec<u8> {
		let kyber = match &self.key {
			Some(key) => key.public_key(),
			None => &self.kyber[..],
		};
		let kyber = kyber.try_into().expect("a key to seal to");
		sealed::announce(identity, kyber, self.numbers, self.bind)
	}
}

/// What is to be sent, to whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
	/// "The wallet `id` is here, and what it last announced has this
	/// number, hash and length."
	Session(SocketAddr, Digest, u64, Digest, u32),
	/// "What has the wallet `id` announced?"
	GetAnnounce(SocketAddr, Digest),
	/// "Here is a sealed message, of this id and length, for `whom`."
	Offer(SocketAddr, Digest, Digest, u32),
	Notice(SocketAddr, Digest, Notice),
	/// Asked for of that node: an announcement, by its hash, or a sealed
	/// message, by its id.
	Fetch(SocketAddr, Object, Digest),
}

/// What the wallet is to do, or be told of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
	/// A slate came, to be answered: its answer is to be given back
	/// ([`Online::answer`]) with what is said here of it.
	Asked(Asked),
	/// The answer to a slate that this wallet began came, from the
	/// wallet of the id it was sent to: the payment is to be finished.
	Answered(Slate, Digest),
	/// A payment was passed on to the wallet it is to.
	Passed(Slate, Digest),
	/// A payment was given up, and why.
	Failed(Slate, Digest, String),
	/// A certificate of a name under a name came to this wallet, which it
	/// names ([`crate::subname`]): to be checked against the chain, and
	/// held.
	Named(Vec<u8>),
	/// A certificate that this wallet gave was passed on to the wallet it
	/// names; or was given up, and why.
	Given(Digest),
	NotGiven(Digest, String),
	/// Another node has announced this wallet at a node, since this
	/// one did: two copies of one wallet are running.
	Twin(SocketAddr),
	/// (Of the node, not the wallet: given along ways.) A transaction
	/// that came at the end of a way through this node, to be pooled and
	/// told of as its own, and answered down the way ([`crate::way::PUBLISH`]).
	Publish((SocketAddr, u64), Vec<u8>),
	/// What became of a transaction of the wallet's that it gave to a
	/// relay to be told of: its id, and whether the relay took it.
	Published(Digest, bool),
	/// (Of the node.) The peer at this address sent what no honest peer
	/// sends: an announcement that is forged, or not of the wallet that
	/// was asked for ([`crate::subname::forged`]).
	Misled(SocketAddr),
}

/// A slate that came, and how its answer goes back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
	pub slate: Slate,
	/// The key its answer is sealed to, the id of the message it came
	/// in, and the node it came by.
	pub reply: Vec<u8>,
	pub id: Digest,
	pub by: SocketAddr,
}

/// How far a payment has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
	/// Begun, and nothing asked yet.
	Begun,
	/// Its announcement is asked of a node.
	Looking,
	/// And is being fetched, by its hash.
	Fetching(Digest),
	/// The slate, sealed, is offered: by its id.
	Offered(Digest),
	/// And passed on to the wallet.
	Passed(Digest),
}

/// What is sent to a wallet: a slate, which is answered; or a
/// certificate of a name under a name, which is not.
#[derive(Clone, Debug)]
enum What {
	Slate(Box<Slate>),
	Cert(Vec<u8>),
}

/// A payment being made, or a certificate being given.
struct Paying {
	/// The wallet it is to: by its id, or, `named`, by the point of a name
	/// under a name, whose holder is found from what is announced for it.
	to: Digest,
	named: bool,
	holder: Option<Digest>,
	what: What,
	/// The nodes the wallet is reached at, and which of them is tried.
	nodes: Vec<SocketAddr>,
	tried: usize,
	stage: Stage,
	/// When the stage began, and when what it waits on was last asked
	/// for again.
	at: u64,
	again: u64,
	/// The key the answer is to be sealed to.
	reply: Option<mlkem::SecretKey>,
}

/// An answer that this wallet gave, offered to the node that the slate
/// came by until that node says what became of it: for whom (the id of
/// the message it answers), how long it is, and when it was last offered.
struct Answering {
	by: SocketAddr,
	whom: Digest,
	len: u32,
	offered: u64,
}

/// A name under a name that this wallet is reached by: its certificate,
/// and its announcement with the certificate after it, and that one's
/// hash.
struct Alias {
	cert: Arc<Vec<u8>>,
	announce: Arc<Vec<u8>>,
	hash: Digest,
}

/// A node this wallet is reached at, for its id or a name: the number of
/// the announcement it holds, and when it was last told that the wallet
/// is there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
	pub held: u64,
	pub said: u64,
	/// Whether it ever said what it holds.
	pub answered: bool,
	/// How long it is before the node is told again, while what it
	/// holds is older than the wallet's last ([`SAY_AGAIN`]): nothing,
	/// when it has not been told so yet.
	pub again: u64,
}

/// A wallet online.
pub struct Online {
	identity: slhdsa::SecretKey,
	id: Digest,
	/// The keys to seal to, the newest first, each with when it was
	/// made.
	keys: Vec<(mlkem::SecretKey, u64)>,
	/// The last announcement, its hash and number, and when it holds
	/// until (in seconds since 1970); and the same, said along each way
	/// that the wallet is reached by, by the way's number.
	announce: Arc<Vec<u8>>,
	hash: Digest,
	seq: u64,
	expires: u64,
	bound: HashMap<u64, Arc<Vec<u8>>>,
	/// Whether what the wallet signs is signed beside, by whoever takes
	/// what is to be signed ([`Online::jobs`]) and gives it back signed
	/// ([`Online::done`]): a signature is a third of a second and more,
	/// which the node does not wait for with its chain held. With it:
	/// whether a new key is being announced so, and the ways that an
	/// announcement is wanted for, and is being made for.
	beside: bool,
	/// The answers that came whose signatures have not been checked:
	/// each from whom it came, its id, itself, and what is to be checked.
	/// They are checked by whoever has let go of the wallet online, and
	/// given again ([`Online::sealed`]).
	unchecked: Vec<Unchecked>,
	renewing: bool,
	wanted: Vec<u64>,
	making: Vec<u64>,
	/// The nodes it is reached at, each for what it is reached by there:
	/// its id, or the point of a name.
	points: HashMap<(SocketAddr, Digest), Point>,
	/// The names under names that it is reached by, by their points.
	names: HashMap<Digest, Alias>,
	paying: Vec<Paying>,
	/// What this wallet gives, to be asked for: by id, with when it
	/// was made.
	giving: HashMap<Digest, (Arc<Vec<u8>>, u64, SocketAddr)>,
	/// The answers among them, by id, that no node has said what became
	/// of yet.
	answering: HashMap<Digest, Answering>,
	/// The messages that came, and when: each is taken once. And their
	/// ids, with when they came, in that order: so that no more are kept
	/// than so many ([`TAKEN_MOST`]), the first to come let go first.
	/// Anyone that knows the wallet's id may seal to it as many as they
	/// like, each of a new id; and one let go that comes again is opened
	/// again, and is nothing more, as a slate that was answered is not
	/// answered again.
	taken: HashMap<Digest, u64>,
	took: VecDeque<(u64, Digest)>,
	/// Whether another node was told of, as announcing this wallet.
	twin: bool,
	/// The slates that came and that the wallet has not yet said whether
	/// it takes ([`Online::decided`]): by the node they came by, the
	/// slate's id, and the message's.
	deciding: VecDeque<(SocketAddr, Digest, Digest)>,
	/// Whether the wallet says whether it takes a slate ([`Online::defer`]).
	defers: bool,
}

/// 64 random bytes, for a key to seal to; or none, if the system
/// gives none.
fn chance64(chance: &mut impl FnMut() -> Option<[u8; 32]>) -> Option<[u8; 64]> {
	let (a, b) = (chance()?, chance()?);
	let mut both = [0; 64];
	both[..32].copy_from_slice(&a);
	both[32..].copy_from_slice(&b);
	Some(both)
}

impl Online {
	/// A wallet online whose key that signs is `identity`, at the time
	/// `now` (in milliseconds): `chance` gives random bytes.
	pub fn new(
		identity: slhdsa::SecretKey,
		now: u64,
		chance: &mut impl FnMut() -> Option<[u8; 32]>,
	) -> Option<Self> {
		let id = sealed::id_of(identity.public_key());
		let mut online = Self {
			identity,
			id,
			keys: Vec::new(),
			announce: Arc::new(Vec::new()),
			hash: [0; 32],
			seq: 0,
			expires: 0,
			bound: HashMap::new(),
			beside: false,
			unchecked: Vec::new(),
			renewing: false,
			wanted: Vec::new(),
			making: Vec::new(),
			points: HashMap::new(),
			names: HashMap::new(),
			paying: Vec::new(),
			giving: HashMap::new(),
			answering: HashMap::new(),
			taken: HashMap::new(),
			took: VecDeque::new(),
			twin: false,
			deciding: VecDeque::new(),
			defers: false,
		};
		online.renew(now, chance)?;
		Some(online)
	}

	/// The wallet's id.
	pub fn id(&self) -> Digest {
		self.id
	}

	/// The number of the last announcement.
	pub fn seq(&self) -> u64 {
		self.seq
	}

	/// The nodes this wallet is reached at, each for what it is reached
	/// by there, and what each holds.
	pub fn points(&self) -> &HashMap<(SocketAddr, Digest), Point> {
		&self.points
	}

	/// What the node `at` holds of this wallet, for `id`: its own, or the
	/// point of a name.
	pub fn point(&self, at: &SocketAddr, id: &Digest) -> Option<&Point> {
		self.points.get(&(*at, *id))
	}

	/// Has the wallet be reached by the name under a name of the point
	/// `point` as well, by the certificate `cert` ([`crate::subname`]):
	/// in the place of one held for it before.
	pub fn hold(&mut self, point: Digest, cert: Vec<u8>) {
		let cert = Arc::new(cert);
		let announce = Arc::new([&self.announce[..], &cert].concat());
		let hash = sealed::announce_hash(&announce);
		let alias = Alias {
			cert,
			announce,
			hash,
		};
		self.names.insert(point, alias);
	}

	/// The wallet is reached by the name of the point `point` no longer.
	pub fn let_go(&mut self, point: &Digest) {
		self.names.remove(point);
		self.points.retain(|(_, id), _| id != point);
	}

	/// The points of the names under names that the wallet is reached by.
	pub fn names(&self) -> impl Iterator<Item = &Digest> {
		self.names.keys()
	}

	/// The certificate of the name under a name of the point `point`
	/// that the wallet is reached by ([`Online::hold`]).
	pub fn cert(&self, point: &Digest) -> Option<&[u8]> {
		self.names.get(point).map(|alias| &alias.cert[..])
	}

	/// What is announced for `id`, its hash and its length: of the
	/// wallet's own id, or of a name it is reached by.
	fn announced_for(&self, id: &Digest) -> Option<(Digest, u32)> {
		match *id == self.id {
			true => Some((self.hash, self.announce.len() as u32)),
			false => {
				let alias = self.names.get(id)?;
				Some((alias.hash, alias.announce.len() as u32))
			}
		}
	}

	/// How many payments are being made.
	pub fn paying(&self) -> usize {
		self.paying.len()
	}

	/// How many answers this wallet gave that no node has said what
	/// became of yet.
	pub fn answering(&self) -> usize {
		self.answering.len()
	}

	/// Makes another key to seal to, and announces it: of a number
	/// that is the time, so that it is higher than any made before,
	/// even by this wallet before it was started again.
	fn renew(&mut self, now: u64, chance: &mut impl FnMut() -> Option<[u8; 32]>) -> Option<()> {
		let job = self.renewal(now, mlkem::keygen(&chance64(chance)?));
		let announce = job.signed(&self.identity);
		self.done(job, announce);
		Some(())
	}

	/// Another key to seal to, `key`, to be announced: what is to be
	/// signed for that.
	fn renewal(&mut self, now: u64, key: mlkem::SecretKey) -> Job {
		let seq = now.max(self.seq + 1);
		let expires = (now + LASTS) / 1000;
		Job {
			key: Some(Box::new(key)),
			kyber: Vec::new(),
			numbers: (seq, expires),
			bind: 0,
			made: now,
		}
	}

	/// Whether another key to seal to is due at `now`, of a wallet whose
	/// signatures are made beside, and none is being announced: one is
	/// then to be made and given ([`Online::jobs`]).
	pub fn renews(&self, now: u64) -> bool {
		let renewed = self.keys.first().map_or(0, |key| key.1);
		self.beside && !self.renewing && now.saturating_sub(renewed) >= RENEW
	}

	/// The answers that came and were put by, their signatures being
	/// unchecked: to be checked, and given again.
	pub fn take_unchecked(&mut self) -> Vec<Unchecked> {
		std::mem::take(&mut self.unchecked)
	}

	/// What the wallet signs is signed beside from now on
	/// ([`Online::jobs`]).
	pub fn beside(&mut self) {
		self.beside = true;
	}

	/// What is to be signed, at `now`, of a wallet whose signatures are
	/// made beside: a new key announced, when one is due; and the
	/// announcement as it is said along each way that it was wanted for.
	/// Each is to be signed ([`Job::signed`]) and given back
	/// ([`Online::done`]).
	///
	/// `key` is the new key to seal to, made by whoever asks, where one
	/// is due ([`Online::renews`]).
	pub fn jobs(&mut self, now: u64, key: Option<mlkem::SecretKey>) -> Vec<Job> {
		let mut jobs = Vec::new();
		if let Some(key) = key.filter(|_| self.renews(now)) {
			jobs.push(self.renewal(now, key));
			self.renewing = true;
		}
		let kyber = self.keys.first().map(|(key, _)| key.public_key().to_vec());
		for bind in std::mem::take(&mut self.wanted) {
			let Some(kyber) = kyber.clone().filter(|_| !self.making.contains(&bind)) else {
				continue;
			};
			self.making.push(bind);
			jobs.push(Job {
				key: None,
				kyber,
				numbers: (self.seq, self.expires),
				bind,
				made: now,
			});
		}
		jobs
	}

	/// What was to be signed, `job`, signed: `announce`. A new key is the
	/// wallet's from now, and announced; an announcement for a way is
	/// said along it when the wallet next says that it is there.
	pub fn done(&mut self, job: Job, announce: Vec<u8>) {
		let (seq, expires) = job.numbers;
		let Some(key) = job.key else {
			self.making.retain(|bind| *bind != job.bind);
			if seq == self.seq {
				self.bound.insert(job.bind, Arc::new(announce));
				// (Said at the next look, and not when it is next due.)
				for point in self.points.values_mut() {
					point.said = 0;
				}
			}
			return;
		};
		let (key, now) = (*key, job.made);
		self.renewing = false;
		self.making.clear();
		self.hash = sealed::announce_hash(&announce);
		self.announce = Arc::new(announce);
		(self.seq, self.expires) = (seq, expires);
		self.bound.clear();
		// (Each node is told of it, and soon again until it holds it.)
		for point in self.points.values_mut() {
			point.again = 0;
		}
		// The names it is reached by, announced with the new key.
		let names: Vec<(Digest, Arc<Vec<u8>>)> = (self.names.iter())
			.map(|(point, alias)| (*point, Arc::clone(&alias.cert)))
			.collect();
		for (point, cert) in names {
			self.hold(point, cert.to_vec());
		}
		self.keys.insert(0, (key, now));
	}

	/// The wallet's key that signs: which, of a node that relays, is the
	/// key that the consensus file knows it by ([`crate::onion`]).
	pub fn identity(&self) -> &slhdsa::SecretKey {
		&self.identity
	}

	/// What is announced for `id` along the way of the number `bind`:
	/// the wallet's announcement ([`Online::bound`]), and of a name it is
	/// reached by, that name's certificate after it.
	///
	/// None, where it is signed beside and has not been yet: it is wanted
	/// from then, and said once it is made.
	pub fn bound_for(&mut self, bind: u64, id: &Digest) -> Option<Vec<u8>> {
		let bound = self.bound(bind)?;
		Some(match self.names.get(id) {
			Some(alias) => [&bound[..], &alias.cert].concat(),
			None => bound.to_vec(),
		})
	}

	/// The last announcement, as it is said along the way of the number
	/// `bind` ([`sealed::Announced::bind`]): made once for each way.
	pub fn bound(&mut self, bind: u64) -> Option<Arc<Vec<u8>>> {
		if let Some(made) = self.bound.get(&bind) {
			return Some(Arc::clone(made));
		}
		if self.beside {
			if !self.wanted.contains(&bind) && !self.making.contains(&bind) {
				self.wanted.push(bind);
			}
			return None;
		}
		let kyber = self.keys.first()?.0.public_key().to_vec();
		let job = Job {
			key: None,
			kyber,
			numbers: (self.seq, self.expires),
			bind,
			made: 0,
		};
		let made = Arc::new(job.signed(&self.identity));
		self.bound.insert(bind, Arc::clone(&made));
		Some(made)
	}

	/// The node at `point` holds nothing of the wallet that it knows of,
	/// as when the way that the wallet is reached there by is made anew:
	/// it is told that the wallet is there at the next look, as a node it
	/// was never told.
	pub fn unreached(&mut self, point: &SocketAddr) {
		self.points.retain(|(at, _), _| at != point);
	}

	/// What this wallet gives of what is asked for by `id`: its
	/// announcement, by its hash, or a message that it sealed.
	pub fn object(&self, id: &Digest) -> Option<Arc<Vec<u8>>> {
		if *id == self.hash {
			return Some(Arc::clone(&self.announce));
		}
		if let Some(alias) = self.names.values().find(|alias| alias.hash == *id) {
			return Some(Arc::clone(&alias.announce));
		}
		self.giving.get(id).map(|giving| Arc::clone(&giving.0))
	}

	/// The same, for the peer at `to` that asks for it by its id from its
	/// own address, and by no way: only of one that it was given to. Its
	/// announcement to a node that the wallet is reached at from its own
	/// address, a seed of init mode; a message that it sealed to the node
	/// that it offered it to, and no other. Nothing, `by_ways`, as of a
	/// wallet that says what it says along ways, by which all of it goes.
	/// Else whoever has the hash of an announcement, or the id of a
	/// message, which whoever it is for has, asks every node there is for
	/// it: and the one that gives it, and is no relay, is the wallet's.
	pub fn object_for(&self, id: &Digest, to: &SocketAddr, by_ways: bool) -> Option<Arc<Vec<u8>>> {
		if by_ways {
			return None;
		}
		let point = self.points.keys().any(|(at, _)| at == to);
		let own = *id == self.hash || self.names.values().any(|alias| alias.hash == *id);
		if own {
			return point.then(|| self.object(id)).flatten();
		}
		let giving = self.giving.get(id).filter(|giving| giving.2 == *to)?;
		Some(Arc::clone(&giving.0))
	}

	/// Whether what the peer at `from` says of this wallet from its own
	/// address, and by no way, is anything to it: only of a node that it
	/// is reached at so, a seed of init mode, and of none `by_ways`, as of
	/// a wallet that is reached along ways, by which all that is for it
	/// comes. Else a peer that has the wallet's address, and no more,
	/// offers it a message, or says that it holds nothing of it, and has
	/// of the one node that answers whose wallet it is.
	pub fn hears(&self, from: &SocketAddr, by_ways: bool) -> bool {
		!by_ways && self.points.keys().any(|(at, _)| at == from)
	}

	/// What is to be done at the time `now`, when the nodes the wallet
	/// is reached at are `nodes`, each for what it is reached by there
	/// (its id, or the point of a name): a new key made, if one is due;
	/// each told that the wallet is there, if it is due; and a payment
	/// whose step has not come passed on to the next node, or given up.
	pub fn tick(
		&mut self,
		nodes: &[(SocketAddr, Digest)],
		now: u64,
		chance: &mut impl FnMut() -> Option<[u8; 32]>,
	) -> (Vec<Out>, Vec<Event>) {
		let (mut out, mut events) = (Vec::new(), Vec::new());
		let renewed = self.keys.first().map_or(0, |key| key.1);
		if !self.beside && now.saturating_sub(renewed) >= RENEW {
			let _ = self.renew(now, chance);
		}
		self.keys
			.retain(|(_, made)| now.saturating_sub(*made) < LASTS + RENEW);
		self.giving
			.retain(|_, (_, made, _)| now.saturating_sub(*made) < KEPT);
		// (For as long as a key holds that a message may be sealed to: one
		// that came is not taken again of whoever kept it and sends it
		// later, while it can still be opened.)
		self.forget_taken(now);
		let giving = &self.giving;
		self.answering.retain(|id, _| giving.contains_key(id));
		self.points.retain(|at, _| nodes.contains(at));
		for (node, id) in nodes {
			let Some((hash, len)) = self.announced_for(id) else {
				continue;
			};
			let point = self.points.entry((*node, *id)).or_default();
			let behind = point.answered && point.held < self.seq;
			let wait = match behind {
				true => point.again.clamp(SAY_AGAIN, SAY_EVERY),
				false => SAY_EVERY,
			};
			if now.saturating_sub(point.said) >= wait {
				point.said = now;
				if behind {
					point.again = wait.saturating_mul(2).min(SAY_EVERY);
				}
				out.push(Out::Session(*node, *id, self.seq, hash, len));
			}
		}
		// Those begun are asked for.
		for paying in &mut self.paying {
			if paying.stage == Stage::Begun {
				paying.stage = Stage::Looking;
				(paying.at, paying.again) = (now, now);
				out.push(Out::GetAnnounce(paying.nodes[0], paying.to));
			}
		}
		// What a step waits on, asked for again, while it waits; and each
		// answer, offered again, until the node says what became of it.
		for paying in &mut self.paying {
			let stepped = now.saturating_sub(paying.at);
			if stepped >= WAIT || now.saturating_sub(paying.again) < RESEND {
				continue;
			}
			let Some(node) = paying.nodes.get(paying.tried).copied() else {
				continue;
			};
			let again = match paying.stage {
				Stage::Looking => Some(Out::GetAnnounce(node, paying.to)),
				Stage::Fetching(hash) => Some(Out::Fetch(node, Object::Announce, hash)),
				Stage::Offered(id) => giving
					.get(&id)
					.map(|(sealed, ..)| Out::Offer(node, paying.to, id, sealed.len() as u32)),
				Stage::Begun | Stage::Passed(_) => None,
			};
			if let Some(again) = again {
				paying.again = now;
				out.push(again);
			}
		}
		for (id, answering) in &mut self.answering {
			if now.saturating_sub(answering.offered) >= RESEND {
				answering.offered = now;
				let (by, whom, len) = (answering.by, answering.whom, answering.len);
				out.push(Out::Offer(by, whom, *id, len));
			}
		}
		let mut i = 0;
		while i < self.paying.len() {
			let paying = &self.paying[i];
			let late = now.saturating_sub(paying.at) >= WAIT;
			let waiting = !matches!(paying.stage, Stage::Passed(_));
			// (One passed on waits for its answer for as long as a
			// message is kept to be taken.)
			let given_up =
				matches!(paying.stage, Stage::Passed(_)) && now.saturating_sub(paying.at) >= KEPT;
			if !((late && waiting) || given_up) {
				i += 1;
				continue;
			}
			// (One given up is no longer there: the next is at its
			// place.)
			let (sent, failed) = self.next(i, now, "it did not come in time");
			if failed.is_empty() {
				i += 1;
			}
			out.extend(sent);
			events.extend(failed);
		}
		(out, events)
	}

	/// The node at `from` holds, for the wallet `id`, the announcement
	/// of the number `seq`: and, `twice`, holds it for another node that
	/// has the same wallet, which says so as this one does
	/// ([`crate::relay::Relay::still`]).
	pub fn state(&mut self, from: SocketAddr, id: &Digest, seq: u64, twice: bool) -> Option<Event> {
		let point = self.points.get_mut(&(from, *id))?;
		point.held = seq;
		point.answered = true;
		// (One that holds the last is told as soon as ever of the next.)
		if seq >= self.seq {
			point.again = 0;
		}
		// Of a higher number than this wallet made, or of the same for
		// another node: another node has it, which is told of once.
		let other = seq > self.seq || (twice && seq == self.seq);
		if *id == self.id && other && !self.twin {
			self.twin = true;
			return Some(Event::Twin(from));
		}
		None
	}

	/// Begins a payment of `slate` to the wallet `to`, which is reached
	/// at `nodes`: its announcement is asked of the first, when next it
	/// is time ([`Online::tick`]). `to` is a wallet's id; or, `named`,
	/// the point of a name under a name, which the wallet it names is
	/// reached by.
	pub fn pay(
		&mut self,
		(to, named): (Digest, bool),
		slate: Slate,
		nodes: Vec<SocketAddr>,
		now: u64,
	) -> Result<(), String> {
		self.send((to, named), What::Slate(Box::new(slate)), nodes, now)
	}

	/// Begins to give the certificate `cert` to the wallet `to` that it
	/// names, which is reached at `nodes`, as a payment is begun.
	pub fn give(
		&mut self,
		to: Digest,
		cert: Vec<u8>,
		nodes: Vec<SocketAddr>,
		now: u64,
	) -> Result<(), String> {
		self.send((to, false), What::Cert(cert), nodes, now)
	}

	fn send(
		&mut self,
		(to, named): (Digest, bool),
		what: What,
		nodes: Vec<SocketAddr>,
		now: u64,
	) -> Result<(), String> {
		if nodes.is_empty() {
			return Err(String::from(
				"none of the nodes that wallets are reached at is a peer",
			));
		}
		let paying = Paying {
			to,
			named,
			holder: None,
			what,
			nodes,
			tried: 0,
			stage: Stage::Begun,
			at: now,
			again: now,
			reply: None,
		};
		self.paying.push(paying);
		Ok(())
	}

	/// The wallet that what is sent is to: the holder of the name, if it
	/// was found, or the wallet `to` is the id of.
	fn whom(paying: &Paying) -> Digest {
		paying.holder.unwrap_or(paying.to)
	}

	/// What tells that what was sent, `paying`, was given up, and why.
	fn failed(paying: Paying, why: &str) -> Event {
		let whom = Self::whom(&paying);
		match paying.what {
			What::Slate(slate) => Event::Failed(*slate, whom, String::from(why)),
			What::Cert(_) => Event::NotGiven(whom, String::from(why)),
		}
	}

	/// Has the payment `i` go on at the next node the wallet it pays is
	/// reached at, because of `why`: what is to be sent for that. Or, if
	/// there is none, gives it up, and says so: and it is then no longer
	/// there.
	fn next(&mut self, i: usize, now: u64, why: &str) -> (Vec<Out>, Vec<Event>) {
		let paying = &mut self.paying[i];
		paying.tried += 1;
		(paying.at, paying.again) = (now, now);
		paying.reply = None;
		let Some(node) = paying.nodes.get(paying.tried).copied() else {
			let paying = self.paying.remove(i);
			return (Vec::new(), vec![Self::failed(paying, why)]);
		};
		paying.stage = Stage::Looking;
		(vec![Out::GetAnnounce(node, paying.to)], Vec::new())
	}

	/// The payment that is at the node `from`, at the stage `stage`.
	fn find(&self, from: SocketAddr, stage: impl Fn(&Stage) -> bool) -> Option<usize> {
		let at = |paying: &Paying| paying.nodes.get(paying.tried) == Some(&from);
		self.paying
			.iter()
			.position(|paying| at(paying) && stage(&paying.stage))
	}

	/// The node at `from` said that the wallet `id` announced what has
	/// the hash `hash`: or, if that is nothing, that it holds nothing
	/// of it. It is asked for; or the next node is tried.
	pub fn announced_is(
		&mut self,
		from: SocketAddr,
		id: &Digest,
		hash: &Digest,
		now: u64,
	) -> (Vec<Out>, Vec<Event>) {
		let looking = |stage: &Stage| *stage == Stage::Looking;
		let found = self
			.find(from, looking)
			.filter(|i| self.paying[*i].to == *id);
		let Some(i) = found else {
			return (Vec::new(), Vec::new());
		};
		if *hash == [0; 32] {
			return self.next(i, now, "the wallet is not reached at any node");
		}
		let paying = &mut self.paying[i];
		paying.stage = Stage::Fetching(*hash);
		(paying.at, paying.again) = (now, now);
		(vec![Out::Fetch(from, Object::Announce, *hash)], Vec::new())
	}

	/// The announcement `bytes`, of the hash `hash`, came of `from`: what
	/// is sent that it is for is sealed to it, and offered to that node.
	/// Of a name under a name, the announcement is of the holder, with the
	/// certificate after it, which is to be signed by the key that the
	/// name stands for (`values`, of the chain): and what is sent is
	/// sealed for the name's point, which the node passes it on by.
	pub fn announcement(
		&mut self,
		from: SocketAddr,
		(hash, bytes): (&Digest, &[u8]),
		values: Values,
		now: u64,
		chance: &mut impl FnMut() -> Option<[u8; 32]>,
	) -> (Vec<Out>, Vec<Event>) {
		let fetching = |stage: &Stage| *stage == Stage::Fetching(*hash);
		let Some(i) = self.find(from, fetching) else {
			return (Vec::new(), Vec::new());
		};
		let (to, named) = (self.paying[i].to, self.paying[i].named);
		let reached = subname::reached(bytes, now / 1000, values);
		// One that is forged, or that holds and is not of the wallet that
		// was asked for, is what no honest node gives. (One that has run
		// out, or of a name that stands for another key now, may be.)
		let other = |(at, _, cert): &(Digest, _, Option<_>)| *at != to || cert.is_some() != named;
		let misled = match &reached {
			Some(reached) => other(reached),
			None => subname::forged(bytes),
		};
		if misled {
			let (outs, mut events) = self.next(
				i,
				now,
				"what the node gave was not the wallet's announcement",
			);
			events.push(Event::Misled(from));
			return (outs, events);
		}
		let sealed = reached.and_then(|(_, read, _)| {
			let reply = mlkem::keygen(&chance64(chance)?);
			let (kind, body) = match &self.paying[i].what {
				What::Slate(slate) => (KIND_SLATE, slate.to_bytes()),
				What::Cert(cert) => (KIND_NAME, cert.clone()),
			};
			let sealed = sealed::seal_for(&read, &to, reply.public_key(), kind, &body, &chance()?)?;
			Some((reply, sealed, read.id()))
		});
		let Some((reply, sealed, holder)) = sealed else {
			let why = "what the node gave was not the wallet's announcement";
			return self.next(i, now, why);
		};
		let id = sealed::sealed_id(&sealed);
		let len = sealed.len() as u32;
		self.giving.insert(id, (Arc::new(sealed), now, from));
		let paying = &mut self.paying[i];
		paying.reply = Some(reply);
		paying.holder = Some(holder);
		paying.stage = Stage::Offered(id);
		(paying.at, paying.again) = (now, now);
		(vec![Out::Offer(from, to, id, len)], Vec::new())
	}

	/// The node at `from` says what became of the message `id`.
	pub fn noticed(
		&mut self,
		from: SocketAddr,
		id: &Digest,
		notice: Notice,
		now: u64,
	) -> (Vec<Out>, Vec<Event>) {
		// Of an answer that this wallet gave: it is offered no more,
		// whatever became of it.
		if self
			.answering
			.get(id)
			.is_some_and(|answering| answering.by == from)
		{
			self.answering.remove(id);
			return (Vec::new(), Vec::new());
		}
		let offered = |stage: &Stage| *stage == Stage::Offered(*id);
		let Some(i) = self.find(from, offered) else {
			return (Vec::new(), Vec::new());
		};
		if notice == Notice::Passed {
			// A certificate is given, and is answered by nothing.
			if matches!(self.paying[i].what, What::Cert(_)) {
				let paying = self.paying.remove(i);
				return (Vec::new(), vec![Event::Given(Self::whom(&paying))]);
			}
			let paying = &mut self.paying[i];
			paying.stage = Stage::Passed(*id);
			(paying.at, paying.again) = (now, now);
			let What::Slate(slate) = paying.what.clone() else {
				return (Vec::new(), Vec::new());
			};
			let passed = Event::Passed(*slate, Self::whom(paying));
			return (Vec::new(), vec![passed]);
		}
		self.next(i, now, notice.name())
	}

	/// The message `id` came, at `now`, and was taken: it is not taken
	/// again ([`Online::sealed`]).
	fn took(&mut self, id: Digest, now: u64) {
		self.taken.insert(id, now);
		self.took.push_back((now, id));
		self.forget_taken(now);
	}

	/// Lets go of the ids of messages that came, of those that came
	/// longer ago than a key holds, and of the first that came while more
	/// are kept than may be.
	fn forget_taken(&mut self, now: u64) {
		while let Some(&(at, first)) = self.took.front() {
			let late = now.saturating_sub(at) >= LASTS + RENEW;
			if !late && self.taken.len() <= TAKEN_MOST {
				break;
			}
			self.took.pop_front();
			// (Not of one that came again since, which is further on.)
			if self.taken.get(&first) == Some(&at) {
				self.taken.remove(&first);
			}
		}
	}

	/// The node at `from` offers the sealed message `id`, of `len`
	/// bytes, for `whom`, from its own address and by no way: asked for,
	/// if it is for this wallet, or is an answer to a message that this
	/// wallet sent by that node, and has not come. One that came already
	/// is offered again where the node was not told that it was taken: it
	/// is told again. Nothing of a node that the wallet is not reached at
	/// ([`Online::hears`]), nor of one that its message did not go by, nor
	/// anything `by_ways`: such a node is answered as by any node whose
	/// wallet this is not.
	pub fn offered_at(
		&mut self,
		from: SocketAddr,
		whom: &Digest,
		id: &Digest,
		(len, by_ways): (u32, bool),
	) -> Option<Out> {
		let answers = |paying: &Paying| {
			let at = paying.nodes.get(paying.tried) == Some(&from);
			at && match paying.stage {
				Stage::Offered(sent) | Stage::Passed(sent) => sent == *whom,
				_ => false,
			}
		};
		let named = self.names.contains_key(whom);
		let own = (*whom == self.id || named) && self.hears(&from, by_ways);
		let answer = !by_ways && self.paying.iter().any(answers);
		if !own && !answer {
			return None;
		}
		self.offered(from, whom, id, len)
	}

	/// The same, of what came down the wallet's own way, or of a node
	/// that is known to be one to hear: asked for if it is for this
	/// wallet, or is an answer to a message that it sent.
	pub fn offered(
		&mut self,
		from: SocketAddr,
		whom: &Digest,
		id: &Digest,
		len: u32,
	) -> Option<Out> {
		if self.taken.contains_key(id) {
			return Some(Out::Notice(from, *id, Notice::Taken));
		}
		if len as usize > sealed::MAX_SEALED {
			return None;
		}
		let answers = |paying: &Paying| match paying.stage {
			Stage::Offered(sent) | Stage::Passed(sent) => sent == *whom,
			_ => false,
		};
		let named = self.names.contains_key(whom);
		let ours = *whom == self.id || named || self.paying.iter().any(answers);
		ours.then_some(Out::Fetch(from, Object::Sealed, *id))
	}

	/// The sealed message `bytes`, of the id `id`, came of `from`: a
	/// slate for this wallet, to be answered, or the answer to one that
	/// it sent. The node is told that it was taken; or, of one for this
	/// wallet that it does not take, that it would not be, so that the
	/// node keeps it no more ([`crate::relay::Relay::noticed`]): one that
	/// it cannot open, one of a kind that it does not take, and one that
	/// is no slate to be answered, or no certificate.
	pub fn sealed(
		&mut self,
		from: SocketAddr,
		id: &Digest,
		bytes: &[u8],
		now: u64,
	) -> (Vec<Out>, Vec<Event>) {
		if self.taken.contains_key(id) {
			return (Vec::new(), Vec::new());
		}
		let taken = vec![Out::Notice(from, *id, Notice::Taken)];
		// For this wallet, or a name it is reached by: opened by whichever
		// key it was sealed to. A certificate of a name, to this wallet's
		// own id; or a slate.
		let to = sealed::sealed_to(bytes);
		if let Some(to) = to.filter(|to| *to == self.id || self.names.contains_key(to)) {
			// (What anyone may seal to it, and is not taken, is not kept
			// as taken either: else it is theirs to fill.)
			let refused = vec![Out::Notice(from, *id, Notice::Refused)];
			let opened = self
				.keys
				.iter()
				.find_map(|(key, _)| sealed::open(key, &to, bytes));
			let Some(opened) = opened else {
				return (refused, Vec::new());
			};
			if opened.kind == KIND_NAME && to == self.id {
				if opened.body.len() != subname::CERT_LEN {
					return (refused, Vec::new());
				}
				self.took(*id, now);
				// (Whether it is held is the wallet's to say, as of a
				// slate: [`Online::decided_named`].)
				if !self.defers {
					return (taken, vec![Event::Named(opened.body)]);
				}
				let key = Self::deciding_of(&opened.body);
				self.deciding.push_back((from, key, *id));
				while self.deciding.len() > TAKEN_MOST {
					self.deciding.pop_front();
				}
				return (Vec::new(), vec![Event::Named(opened.body)]);
			}
			if opened.kind != KIND_SLATE {
				return (refused, Vec::new());
			}
			let slate = Slate::from_bytes(&opened.body).filter(|slate| slate.to.is_none());
			let Some(slate) = slate else {
				return (refused, Vec::new());
			};
			self.took(*id, now);
			let asked = Asked {
				slate,
				reply: opened.reply,
				id: opened.id,
				by: from,
			};
			// Whether it is taken is the wallet's to say, where it says
			// it, once it knows whether it answers it
			// ([`Online::decided`]): not before, as whoever sent it is
			// told then that it was passed on, and waits for an answer.
			if !self.defers {
				return (taken, vec![Event::Asked(asked)]);
			}
			self.deciding
				.push_back((from, Self::deciding_of(&asked.slate.id), *id));
			while self.deciding.len() > TAKEN_MOST {
				self.deciding.pop_front();
			}
			return (Vec::new(), vec![Event::Asked(asked)]);
		}
		// The answer to a slate that this wallet sent: of the wallet it
		// was sent to, and to that slate, answered.
		let Some(answers) = sealed::sealed_answers(bytes) else {
			return (Vec::new(), Vec::new());
		};
		let sent = |paying: &Paying| match paying.stage {
			Stage::Offered(sent) | Stage::Passed(sent) => {
				sent == answers && matches!(paying.what, What::Slate(_))
			}
			_ => false,
		};
		let Some(i) = self.paying.iter().position(sent) else {
			return (Vec::new(), Vec::new());
		};
		let paying = &self.paying[i];
		let Some(reply) = &paying.reply else {
			return (Vec::new(), Vec::new());
		};
		// Of the wallet that it was sent to: the holder of a name.
		let whom = Self::whom(paying);
		// (Its signature is checked with the wallet online let go of:
		// where it has not been, the answer is put by, to be given again
		// once it has.)
		let check = sealed::answer_check(reply, &answers, bytes).filter(|_| self.beside);
		if let Some(check) = check.filter(|check| check.known().is_none()) {
			if !self.unchecked.iter().any(|unchecked| unchecked.1 == *id) {
				self.unchecked.push((from, *id, bytes.to_vec(), check));
			}
			return (Vec::new(), Vec::new());
		}
		let opened = sealed::open_answer(reply, &answers, bytes);
		let opened = opened.filter(|opened| opened.from == Some(whom) && opened.kind == KIND_SLATE);
		let answer = opened.and_then(|opened| Slate::from_bytes(&opened.body));
		let What::Slate(begun) = paying.what.clone() else {
			return (Vec::new(), Vec::new());
		};
		let same = |slate: &Slate| {
			let of = (slate.id, slate.amount, slate.fee);
			of == (begun.id, begun.amount, begun.fee) && slate.to.is_some()
		};
		let Some(answer) = answer.filter(same) else {
			return (Vec::new(), Vec::new());
		};
		self.took(*id, now);
		self.paying.remove(i);
		(taken, vec![Event::Answered(answer, whom)])
	}

	/// Has the wallet say of each slate that comes whether it takes it
	/// ([`Online::decided`]), as a node's wallet does: and the node that it
	/// came by not told that it was taken before then.
	pub fn defer(&mut self) {
		self.defers = true;
	}

	/// The slate that came as `asked` is taken, or not (`taken`), by
	/// the wallet: and the node that it came by is told so. One that is
	/// not is not kept as taken: whoever sent it is told at once, and may
	/// send it again, or to another. None, if nothing came so.
	pub fn decided(&mut self, asked: &Asked, taken: bool) -> Option<Out> {
		let key = Self::deciding_of(&asked.slate.id);
		let of = |(by, of, _): &(SocketAddr, Digest, Digest)| *by == asked.by && *of == key;
		self.decide(of, taken)
	}

	/// The same, of the certificate `cert` of a name under a name, which
	/// the wallet holds or not.
	pub fn decided_named(&mut self, cert: &[u8], taken: bool) -> Option<Out> {
		let key = Self::deciding_of(cert);
		self.decide(|(_, of, _)| *of == key, taken)
	}

	/// What a slate's id, or a certificate, is waited on by
	/// ([`Online::deciding`]).
	fn deciding_of(bytes: &[u8]) -> Digest {
		crate::blake3::hash(bytes)
	}

	/// Of the first that waits on the wallet and is `of`: taken or not.
	fn decide(
		&mut self,
		of: impl Fn(&(SocketAddr, Digest, Digest)) -> bool,
		taken: bool,
	) -> Option<Out> {
		let at = self.deciding.iter().position(of)?;
		let (by, _, id) = self.deciding.remove(at)?;
		if !taken {
			self.taken.remove(&id);
		}
		let notice = match taken {
			true => Notice::Taken,
			false => Notice::Refused,
		};
		Some(Out::Notice(by, id, notice))
	}

	/// Gives back `answer`, the answer to the slate that came as
	/// `asked`: sealed to the key it carried, signed, and offered to
	/// the node it came by, to pass back.
	pub fn answer(
		&mut self,
		asked: &Asked,
		answer: &Slate,
		now: u64,
		chance: &mut impl FnMut() -> Option<[u8; 32]>,
	) -> Option<Out> {
		let sealed = Self::sealed_answer(&self.identity, asked, answer, &chance()?)?;
		Some(self.answered(asked, sealed, now))
	}

	/// `answer`, the answer to the slate that came as `asked`, sealed to
	/// the key that it carried and signed by `identity`: which is a third
	/// of a second's work and more, for whoever has let go of the wallet
	/// online to do, and then give it ([`Online::answered`]). `chance` is
	/// 32 random bytes.
	pub fn sealed_answer(
		identity: &slhdsa::SecretKey,
		asked: &Asked,
		answer: &Slate,
		chance: &[u8; 32],
	) -> Option<Vec<u8>> {
		let body = answer.to_bytes();
		sealed::seal_answer(identity, &asked.reply, &asked.id, KIND_SLATE, &body, chance)
	}

	/// Gives back the answer to the slate that came as `asked`, sealed
	/// and signed already, `sealed`: offered to the node it came by, to
	/// pass back.
	pub fn answered(&mut self, asked: &Asked, sealed: Vec<u8>, now: u64) -> Out {
		let id = sealed::sealed_id(&sealed);
		let len = sealed.len() as u32;
		self.giving.insert(id, (Arc::new(sealed), now, asked.by));
		let answering = Answering {
			by: asked.by,
			whom: asked.id,
			len,
			offered: now,
		};
		self.answering.insert(id, answering);
		Out::Offer(asked.by, asked.id, id, len)
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::name::Name;
	use crate::online::{Event, KEPT, Online, Out, RENEW, RESEND, SAY_EVERY, WAIT};
	use crate::relay::{Act, Notice, Relay, Values};
	use crate::sealed;
	use crate::slate::Slate;
	use crate::slhdsa;
	use crate::subname;
	use crate::sync::Object;
	use std::collections::VecDeque;
	use std::net::SocketAddr;

	fn addr(host: u8) -> SocketAddr {
		SocketAddr::from(([10, 0, 0, host], 3737))
	}

	/// Random bytes that are the same in each run: a count, hashed.
	fn chance() -> impl FnMut() -> Option<[u8; 32]> {
		let mut count = 0u64;
		move || {
			count += 1;
			Some(crate::blake3::hash(&count.to_le_bytes()))
		}
	}

	fn online(seed: u8, now: u64) -> Online {
		Online::new(slhdsa::keygen(&[seed; 32]), now, &mut chance()).unwrap()
	}

	fn slate(amount: u64) -> Slate {
		Slate::begun([amount as u8; 16], (amount, 1), [2; 32], b"", b"")
	}

	/// A slate answered: with a receipt of nothing, which is not looked
	/// at here.
	fn with_answer(slate: Slate, to: Digest) -> Slate {
		let receipt = crate::proofs::Receipt {
			key: vec![0; slhdsa::PK_LEN],
			signature: vec![0; slhdsa::SIG_LEN],
		};
		Slate {
			to: Some(to),
			receipt: Some(receipt),
			..slate
		}
	}

	#[test]
	fn online_signs_beside() {
		// A wallet whose signatures are made beside signs nothing itself:
		// what is to be signed is taken, signed, and given back. Its
		// announcement for a way is not there until then, and is wanted
		// once; a new key is the wallet's when its announcement is signed,
		// and not before.
		const T: u64 = 1_000_000;
		let key = |now: u64| crate::mlkem::keygen(&[now as u8; 64]);
		let mut wallet = online(1, T);
		let identity = wallet.identity().clone();
		let (seq, id) = (wallet.seq(), wallet.id());
		// (Not beside: made as it is asked for.)
		assert!(wallet.bound(7).is_some());
		assert!(wallet.jobs(T, None).is_empty());
		wallet.beside();
		assert_eq!(
			wallet.bound(7).map(|bound| bound.len()),
			Some(sealed::ANNOUNCE_LEN)
		);
		assert_eq!(wallet.bound_for(8, &id), None);
		assert_eq!(wallet.bound_for(8, &id), None);
		let mut jobs = wallet.jobs(T + 1, None);
		assert_eq!(jobs.len(), 1);
		// (Being made: not wanted again.)
		assert_eq!(wallet.bound_for(8, &id), None);
		assert!(wallet.jobs(T + 2, None).is_empty());
		let job = jobs.pop().unwrap();
		let announce = job.signed(&identity);
		wallet.done(job, announce.clone());
		assert_eq!(wallet.bound_for(8, &id), Some(announce.clone()));
		let read = sealed::Announced::read(&announce, T / 1000).unwrap();
		assert_eq!((read.bind(), read.seq()), (8, seq));
		// A new key, when it is due: asked for once, and the wallet's when
		// it is signed. What was made for the ways is of the key before,
		// and is wanted again.
		let later = T + RENEW;
		let (outs, _) = wallet.tick(&[], later, &mut chance());
		assert!(outs.is_empty());
		assert_eq!(wallet.seq(), seq);
		let mut jobs = wallet.jobs(later, Some(key(later)));
		assert_eq!(jobs.len(), 1);
		assert!(wallet.jobs(later + 1, Some(key(later + 1))).is_empty());
		assert_eq!(wallet.seq(), seq);
		let job = jobs.pop().unwrap();
		let announce = job.signed(&identity);
		wallet.done(job, announce);
		assert!(wallet.seq() > seq);
		assert_eq!(wallet.bound_for(8, &id), None);
		let mut jobs = wallet.jobs(later + 2, Some(key(later + 2)));
		assert_eq!(jobs.len(), 1);
		// One made for the key before, that comes late: not taken.
		let stale = super::Job {
			key: None,
			kyber: vec![0; crate::mlkem::EK_LEN],
			numbers: (seq, 0),
			bind: 9,
			made: later,
		};
		let announce = stale.signed(&identity);
		wallet.done(stale, announce);
		assert_eq!(wallet.bound_for(9, &id), None);
		let job = jobs.pop().unwrap();
		let announce = job.signed(&identity);
		wallet.done(job, announce);
		assert!(wallet.bound_for(8, &id).is_some());
		assert!(wallet.jobs(later + 3, Some(key(later + 3))).len() == 1);
	}

	#[test]
	fn online_says_again() {
		// A node that holds none of the wallet's announcements, or an
		// older one, is told again a second after it said so, and then
		// after twice as long each time, as seldom at last as any node
		// is told: and as soon as ever again when it has held the last.
		let now = 1_000_000;
		let mut alice = online(1, now);
		let id = alice.id();
		let nodes = [(addr(1), id)];
		assert_eq!(alice.tick(&nodes, now, &mut chance()).0.len(), 1);
		let mut said = Vec::new();
		for second in 1..=100u64 {
			let at = now + second * 1000;
			assert_eq!(alice.state(addr(1), &id, 0, false), None);
			if !alice.tick(&nodes, at, &mut chance()).0.is_empty() {
				said.push(second);
			}
		}
		assert_eq!(said, [1, 3, 7, 15, 31, 61, 91]);
		// It holds the last: and is told as often as any is.
		let seq = alice.seq();
		assert_eq!(alice.state(addr(1), &id, seq, false), None);
		assert_eq!(alice.point(&addr(1), &id).unwrap().again, 0);
		let later = now + 91_000 + SAY_EVERY;
		assert!(alice.tick(&nodes, later - 1, &mut chance()).0.is_empty());
		assert_eq!(alice.tick(&nodes, later, &mut chance()).0.len(), 1);
		// And of a later one, a second after it says that it holds
		// the one before.
		alice.renew(later, &mut chance()).unwrap();
		assert_eq!(alice.state(addr(1), &id, seq, false), None);
		assert!(alice.tick(&nodes, later + 999, &mut chance()).0.is_empty());
		assert_eq!(alice.tick(&nodes, later + 1000, &mut chance()).0.len(), 1);
	}

	#[test]
	fn online_sessions() {
		// The wallet says it is there to each node, every so often, and
		// at once to one that holds less than its last: and makes a new
		// key now and then, announced by a higher number.
		let now = 1_000_000;
		let mut alice = online(1, now);
		let nodes = [(addr(1), alice.id()), (addr(2), alice.id())];
		let (out, _) = alice.tick(&nodes, now, &mut chance());
		let hash = sealed::announce_hash(&alice.object(&alice.hash).unwrap());
		let len = sealed::ANNOUNCE_LEN as u32;
		let id = alice.id();
		assert_eq!(out.len(), 2);
		assert!(out.contains(&Out::Session(addr(1), id, now, hash, len)));
		assert!(out.contains(&Out::Session(addr(2), id, now, hash, len)));
		assert!(
			alice
				.tick(&nodes, now + SAY_EVERY - 1, &mut chance())
				.0
				.is_empty()
		);
		assert_eq!(alice.state(addr(1), &alice.id(), now, false), None);
		assert_eq!(alice.point(&addr(1), &alice.id()).unwrap().held, now);
		assert_eq!(
			alice.tick(&nodes, now + SAY_EVERY, &mut chance()).0.len(),
			2
		);
		// A node that holds an older one is told again soon.
		assert_eq!(alice.state(addr(2), &alice.id(), now - 1, false), None);
		let (out, _) = alice.tick(&nodes, now + SAY_EVERY + 1000, &mut chance());
		assert_eq!(out.len(), 1);
		// Renewed, of a higher number.
		let later = now + RENEW;
		alice.tick(&nodes, later, &mut chance());
		assert_eq!(alice.seq(), later);
		assert!(alice.object(&hash).is_none());
		// A node that holds one of a higher number than this wallet
		// made: another copy of it is running, told of once.
		assert_eq!(
			alice.state(addr(1), &alice.id(), later + 5, false),
			Some(Event::Twin(addr(1)))
		);
		assert_eq!(alice.state(addr(1), &alice.id(), later + 6, false), None);
		// A node it is no longer reached at is let go.
		alice.tick(&nodes[..1], later + 1, &mut chance());
		assert_eq!(alice.points().len(), 1);
	}

	#[test]
	fn online_twin_of_the_same_number() {
		// A relay that holds this wallet's announcement, of the number
		// that it made, for another node that runs the same wallet, says so
		// ([`crate::relay::Relay::still`]): which is told of once, as one of
		// a higher number is. And the wallet is held there, as it is: it
		// says no more than that it is still there.
		let now = 1_000_000;
		let mut alice = online(1, now);
		let (id, nodes) = (alice.id(), [(addr(1), alice.id())]);
		alice.tick(&nodes, now, &mut chance());
		let seq = alice.seq();
		assert_eq!(alice.state(addr(1), &id, seq, false), None);
		assert_eq!(
			alice.state(addr(1), &id, seq, true),
			Some(Event::Twin(addr(1)))
		);
		assert_eq!(alice.state(addr(1), &id, seq, true), None);
		assert_eq!(alice.point(&addr(1), &id).unwrap().held, seq);
	}

	/// Carries what `out` says to the relay `relay`, at `at`, of
	/// `wallets`, until nothing more is said: the events of each
	/// wallet.
	fn carry(
		relay: &mut Relay,
		at: SocketAddr,
		wallets: &mut [(&mut Online, SocketAddr)],
		out: Vec<(SocketAddr, Out)>,
		now: u64,
	) -> Vec<(usize, Event)> {
		carry_named(relay, at, wallets, out, &none, now)
	}

	/// No name stands for anything.
	fn none(_: &Name) -> Option<Digest> {
		None
	}

	/// The same, where names stand for what `values` says.
	fn carry_named(
		relay: &mut Relay,
		at: SocketAddr,
		wallets: &mut [(&mut Online, SocketAddr)],
		out: Vec<(SocketAddr, Out)>,
		values: Values,
		now: u64,
	) -> Vec<(usize, Event)> {
		let mut events = Vec::new();
		let mut queue: Vec<(SocketAddr, Out)> = out;
		while let Some((from, out)) = queue.pop() {
			let who = |addr: SocketAddr, wallets: &[(&mut Online, SocketAddr)]| {
				wallets.iter().position(|w| w.1 == addr)
			};
			match out {
				Out::Session(to, id, seq, hash, _) => {
					assert_eq!(to, at);
					let (held, act) = relay.said(from, (id, seq, hash), now);
					let w = who(from, wallets).unwrap();
					if let Some(event) = wallets[w].0.state(at, &id, held, false) {
						events.push((w, event));
					}
					if let Some(Act::Fetch(of, _, hash)) = act {
						let bytes = wallets[who(of, wallets).unwrap()].0.object(&hash).unwrap();
						// (Held, or not: what is held is looked at after.)
						relay.announced(of, &hash, bytes.to_vec(), values, now);
					}
				}
				Out::GetAnnounce(_, id) => {
					let w = who(from, wallets).unwrap();
					let hash = relay.announcement(&id).map_or([0; 32], |held| held.0);
					let (out, evs) = wallets[w].0.announced_is(at, &id, &hash, now);
					queue.extend(out.into_iter().map(|out| (from, out)));
					events.extend(evs.into_iter().map(|event| (w, event)));
				}
				Out::Fetch(_, Object::Announce, hash) => {
					let w = who(from, wallets).unwrap();
					let bytes = relay.object(&hash).unwrap();
					let (out, evs) =
						wallets[w]
							.0
							.announcement(at, (&hash, &bytes), values, now, &mut chance());
					queue.extend(out.into_iter().map(|out| (from, out)));
					events.extend(evs.into_iter().map(|event| (w, event)));
				}
				Out::Offer(_, whom, id, len) => {
					let mut acts: Vec<Act> = relay
						.offered(from, (whom, id, len), now)
						.into_iter()
						.collect();
					while let Some(act) = acts.pop() {
						match act {
							Act::Fetch(of, _, id) => {
								let bytes =
									wallets[who(of, wallets).unwrap()].0.object(&id).unwrap();
								acts.extend(relay.came(of, &id, bytes.to_vec(), now));
							}
							Act::Offer(to, whom, id, len) => {
								let w = who(to, wallets).unwrap();
								if let Some(Out::Fetch(_, Object::Sealed, id)) =
									wallets[w].0.offered(at, &whom, &id, len)
								{
									let bytes = relay.object(&id).unwrap();
									let (out, evs) = wallets[w].0.sealed(at, &id, &bytes, now);
									queue.extend(out.into_iter().map(|out| (to, out)));
									events.extend(evs.into_iter().map(|event| (w, event)));
								}
							}
							Act::Notice(to, id, notice) => {
								let w = who(to, wallets).unwrap();
								let (out, evs) = wallets[w].0.noticed(at, &id, notice, now);
								queue.extend(out.into_iter().map(|out| (to, out)));
								events.extend(evs.into_iter().map(|event| (w, event)));
							}
							// (No ways here: every wallet is at an
							// address.)
							Act::Say(..) | Act::Publish(..) => unreachable!("no ways here"),
						}
					}
				}
				Out::Notice(_, id, notice) => {
					acts_of(
						relay,
						wallets,
						at,
						from,
						&id,
						notice,
						now,
						&mut queue,
						&mut events,
					);
				}
				Out::Fetch(..) => panic!("not asked of a relay here"),
			}
		}
		events
	}

	#[allow(clippy::too_many_arguments)]
	fn acts_of(
		relay: &mut Relay,
		wallets: &mut [(&mut Online, SocketAddr)],
		at: SocketAddr,
		from: SocketAddr,
		id: &Digest,
		notice: Notice,
		now: u64,
		queue: &mut Vec<(SocketAddr, Out)>,
		events: &mut Vec<(usize, Event)>,
	) {
		if let Some(Act::Notice(to, id, notice)) = relay.noticed(from, id, notice) {
			let w = wallets.iter().position(|w| w.1 == to).unwrap();
			let (out, evs) = wallets[w].0.noticed(at, &id, notice, now);
			queue.extend(out.into_iter().map(|out| (to, out)));
			events.extend(evs.into_iter().map(|event| (w, event)));
		}
	}

	#[test]
	fn online_paid() {
		// Alice pays Bob, who is reached at a relay: the slate goes to
		// Bob, who answers, and the answer comes back to Alice, of Bob.
		let now = 1_000_000;
		let (mut alice, mut bob) = (online(1, now), online(2, now));
		let (relay_at, alice_at, bob_at) = (addr(9), addr(1), addr(2));
		let mut relay = Relay::new(10);
		let (out, _) = bob.tick(&[(relay_at, bob.id())], now, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
		let mut wallets = [(&mut alice, alice_at), (&mut bob, bob_at)];
		carry(&mut relay, relay_at, &mut wallets, out, now);
		assert_eq!(relay.sessions(), 1);
		let bob_id = wallets[1].0.id();
		let paid = wallets[0]
			.0
			.pay((bob_id, false), slate(50), vec![relay_at], now);
		assert_eq!(paid, Ok(()));
		// (Asked for when it is next time.)
		let (first, _) = wallets[0].0.tick(&[], now, &mut chance());
		assert_eq!(first, [Out::GetAnnounce(relay_at, bob_id)]);
		let first = first.into_iter().map(|out| (alice_at, out)).collect();
		let events = carry(&mut relay, relay_at, &mut wallets, first, now);
		// Bob is asked, and Alice told that it was passed on.
		let asked = events.iter().find_map(|(w, event)| match event {
			Event::Asked(asked) if *w == 1 => Some(asked.clone()),
			_ => None,
		});
		let asked = asked.expect("Bob is asked");
		assert_eq!(asked.slate, slate(50));
		assert!(events.contains(&(0, Event::Passed(slate(50), bob_id))));
		// Bob answers: Alice has the answer, of Bob.
		let answered = with_answer(slate(50), [7; 32]);
		let out = wallets[1]
			.0
			.answer(&asked, &answered, now, &mut chance())
			.unwrap();
		let events = carry(&mut relay, relay_at, &mut wallets, vec![(bob_at, out)], now);
		assert!(
			events.contains(&(0, Event::Answered(answered.clone(), bob_id))),
			"{:?}",
			events
		);
		assert_eq!(wallets[0].0.paying(), 0);
		// The same message again is nothing.
		let out = wallets[1]
			.0
			.answer(&asked, &answered, now, &mut chance())
			.unwrap();
		let events = carry(&mut relay, relay_at, &mut wallets, vec![(bob_at, out)], now);
		assert!(!events.iter().any(|(w, _)| *w == 0));
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn online_paid_though_its_announcement_was_said_again_from_elsewhere() {
		// Bob is reached at a relay, at his address. Mallory asks the relay
		// what Bob announced, as anyone may, and has it. The relay is
		// started anew, and holds nothing: and Mallory says that Bob is
		// there, of the same number, from her own address, before Bob says
		// so again, and gives the announcement when it is asked for. Bob
		// goes on saying that he is there, as he did, and Mallory too. Some
		// minutes after, long before Bob would make a new key of himself
		// ([`RENEW`]), Alice pays Bob: and Bob is to be asked, for he never
		// left. (He is not: he is told that he is held, of his own number,
		// and so says no more than that; and what is for him is offered to
		// Mallory, who cannot open it, and is kept for her to take while
		// Alice waits.)
		let now = 1_000_000;
		let (mut alice, mut bob, mut mallory) = (online(1, now), online(2, now), online(3, now));
		let (relay_at, alice_at, bob_at, mallory_at) = (addr(9), addr(1), addr(2), addr(3));
		let mut relay = Relay::new(10);
		let bob_id = bob.id();
		let nodes = [(relay_at, bob_id)];
		let (out, _) = bob.tick(&nodes, now, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
		let mut wallets = [
			(&mut alice, alice_at),
			(&mut bob, bob_at),
			(&mut mallory, mallory_at),
		];
		carry(&mut relay, relay_at, &mut wallets, out, now);
		assert_eq!(relay.sessions(), 1);
		// What Mallory has of Bob: all of it asked of the relay.
		let seq = relay.session(&bob_id).unwrap().seq;
		let (hash, _) = relay.announcement(&bob_id).unwrap();
		let bobs = relay.object(&hash).unwrap().to_vec();
		// The relay anew: and for five minutes each says that Bob is there,
		// every so often, Mallory first.
		let mut relay = Relay::new(10);
		let minutes = 5 * 60;
		assert!(minutes * 1000 < RENEW);
		for second in 1..=minutes {
			let at = now + second * 1000;
			relay.tick(at);
			if second % (SAY_EVERY / 1000) == 1 {
				let (_, asked) = relay.said(mallory_at, (bob_id, seq, hash), at);
				if asked.is_some() {
					relay.announced(mallory_at, &hash, bobs.clone(), &none, at);
				}
			}
			let (out, _) = wallets[1].0.tick(&nodes, at, &mut chance());
			let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
			carry(&mut relay, relay_at, &mut wallets, out, at);
		}
		// Alice pays Bob.
		let then = now + minutes * 1000;
		let paid = wallets[0]
			.0
			.pay((bob_id, false), slate(50), vec![relay_at], then);
		assert_eq!(paid, Ok(()));
		let (first, _) = wallets[0].0.tick(&[], then, &mut chance());
		let first = first.into_iter().map(|out| (alice_at, out)).collect();
		let events = carry(&mut relay, relay_at, &mut wallets, first, then);
		let asked = events
			.iter()
			.any(|(w, event)| *w == 1 && matches!(event, Event::Asked(_)));
		assert!(
			asked,
			"Bob, at {}, said that he was there for {} minutes and is not asked for what Alice \
			 pays him: the relay holds him at {:?}, and he takes it to hold number {} of his {}; \
			 it keeps {} message to be taken there",
			bob_at,
			minutes / 60,
			relay.session(&bob_id).map(|session| session.at),
			wallets[1].0.point(&relay_at, &bob_id).map_or(0, |p| p.held),
			wallets[1].0.seq(),
			relay.held()
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn online_signing_beside_paid_though_its_announcement_was_said_again_from_elsewhere() {
		// The same, of Bob's wallet as a node runs it: what it signs is
		// signed beside ([`Online::beside`]). It makes no key of itself as
		// it looks about ([`Online::tick`]): it says when one is due
		// ([`Online::renews`]), is given one, and what it has to be signed
		// is signed and given back ([`Online::jobs`], [`Online::done`]), as
		// the node does twice a second. Mallory says what Bob announced
		// again from her address, at a relay begun anew, before Bob says
		// that he is there, and goes on saying so: and Bob, who never left,
		// is to be asked for what Alice pays him some minutes after. (He is
		// not: he is told that he is held, of his own number, so that no key
		// is due and nothing is to be signed; and what is for him is offered
		// to Mallory.)
		let now = 1_000_000;
		let (mut alice, mut bob, mut mallory) = (online(1, now), online(2, now), online(3, now));
		let (relay_at, alice_at, bob_at, mallory_at) = (addr(9), addr(1), addr(2), addr(3));
		bob.beside();
		let identity = bob.identity().clone();
		let mut relay = Relay::new(10);
		let bob_id = bob.id();
		let nodes = [(relay_at, bob_id)];
		let (out, _) = bob.tick(&nodes, now, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
		let mut wallets = [
			(&mut alice, alice_at),
			(&mut bob, bob_at),
			(&mut mallory, mallory_at),
		];
		carry(&mut relay, relay_at, &mut wallets, out, now);
		assert_eq!(relay.sessions(), 1);
		let seq = relay.session(&bob_id).unwrap().seq;
		let (hash, _) = relay.announcement(&bob_id).unwrap();
		let bobs = relay.object(&hash).unwrap().to_vec();
		let mut relay = Relay::new(10);
		let minutes = 5 * 60;
		assert!(minutes * 1000 < RENEW);
		let mut signed = 0;
		for second in 1..=minutes {
			let at = now + second * 1000;
			relay.tick(at);
			if second % (SAY_EVERY / 1000) == 1 {
				let (_, asked) = relay.said(mallory_at, (bob_id, seq, hash), at);
				if asked.is_some() {
					relay.announced(mallory_at, &hash, bobs.clone(), &none, at);
				}
			}
			// (What the node does beside: a key, where one is due, and what
			// is to be signed, signed.)
			let key = (wallets[1].0.renews(at)).then(|| crate::mlkem::keygen(&[second as u8; 64]));
			for job in wallets[1].0.jobs(at, key) {
				let announce = job.signed(&identity);
				wallets[1].0.done(job, announce);
				signed += 1;
			}
			let (out, _) = wallets[1].0.tick(&nodes, at, &mut chance());
			let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
			carry(&mut relay, relay_at, &mut wallets, out, at);
		}
		let then = now + minutes * 1000;
		let paid = wallets[0]
			.0
			.pay((bob_id, false), slate(50), vec![relay_at], then);
		assert_eq!(paid, Ok(()));
		let (first, _) = wallets[0].0.tick(&[], then, &mut chance());
		let first = first.into_iter().map(|out| (alice_at, out)).collect();
		let events = carry(&mut relay, relay_at, &mut wallets, first, then);
		let asked = events
			.iter()
			.any(|(w, event)| *w == 1 && matches!(event, Event::Asked(_)));
		assert!(
			asked,
			"Bob, whose node signs beside, said that he was there for {} minutes and is not \
			 asked for what Alice pays him: the relay holds him at {:?}, and he takes it to hold \
			 number {} of his {}; {} announcements were to be signed meanwhile",
			minutes / 60,
			relay.session(&bob_id).map(|session| session.at),
			wallets[1].0.point(&relay_at, &bob_id).map_or(0, |p| p.held),
			wallets[1].0.seq(),
			signed
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn online_named_paid_though_the_names_announcement_was_said_again_from_elsewhere() {
		// Bob is reached by `pay@shop` as well as by his id, at a relay:
		// which holds for the name what he announced, with the certificate
		// after it, and gives it to whoever asks, as it gives his own.
		// Mallory has it. The relay is begun anew, and Mallory says that
		// the name is there, of the same number, from her address, before
		// Bob does, and goes on saying so: of Bob's own id she says
		// nothing, and he is held for that where he is. Some minutes after,
		// Alice pays `pay@shop`: and Bob is to be asked, who never left.
		// (He is not: of the name too he is told his own number, and takes
		// it to be held; and what is for the name is offered to Mallory.)
		let now = 1_000_000;
		let (mut alice, mut bob, mut mallory) = (online(1, now), online(2, now), online(3, now));
		let (relay_at, alice_at, bob_at, mallory_at) = (addr(9), addr(1), addr(2), addr(3));
		let shopkeeper = slhdsa::keygen(&[4; 32]);
		let shop_id = sealed::id_of(shopkeeper.public_key());
		let (label, shop) = (Name::new("pay").unwrap(), Name::new("shop").unwrap());
		let values = |name: &Name| (*name == shop).then_some(shop_id);
		let point = subname::point(&label, &shop);
		let bob_id = bob.id();
		let expires = now / 1000 + subname::HOLDS;
		let cert = subname::certify(&shopkeeper, (&label, &shop), &bob_id, (1, expires));
		bob.hold(point, cert);
		let mut relay = Relay::new(10);
		let nodes = [(relay_at, bob_id), (relay_at, point)];
		let (out, _) = bob.tick(&nodes, now, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
		let mut wallets = [
			(&mut alice, alice_at),
			(&mut bob, bob_at),
			(&mut mallory, mallory_at),
		];
		carry_named(&mut relay, relay_at, &mut wallets, out, &values, now);
		assert_eq!(relay.sessions(), 2);
		// What Mallory has of the name: all of it asked of the relay.
		let seq = relay.session(&point).unwrap().seq;
		let (hash, _) = relay.announcement(&point).unwrap();
		let names = relay.object(&hash).unwrap().to_vec();
		let mut relay = Relay::new(10);
		let minutes = 5 * 60;
		assert!(minutes * 1000 < RENEW);
		for second in 1..=minutes {
			let at = now + second * 1000;
			relay.tick(at);
			if second % (SAY_EVERY / 1000) == 1 {
				let (_, asked) = relay.said(mallory_at, (point, seq, hash), at);
				if asked.is_some() {
					relay.announced(mallory_at, &hash, names.clone(), &values, at);
				}
			}
			let (out, _) = wallets[1].0.tick(&nodes, at, &mut chance());
			let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
			carry_named(&mut relay, relay_at, &mut wallets, out, &values, at);
		}
		// Alice pays the name.
		let then = now + minutes * 1000;
		let paid = wallets[0]
			.0
			.pay((point, true), slate(50), vec![relay_at], then);
		assert_eq!(paid, Ok(()));
		let (first, _) = wallets[0].0.tick(&[], then, &mut chance());
		let first = first.into_iter().map(|out| (alice_at, out)).collect();
		let events = carry_named(&mut relay, relay_at, &mut wallets, first, &values, then);
		let asked = events
			.iter()
			.any(|(w, event)| *w == 1 && matches!(event, Event::Asked(_)));
		assert!(
			asked,
			"Bob, at {}, said that he was there by the name for {} minutes and is not asked for \
			 what Alice pays it: the relay holds the name at {:?} and Bob himself at {:?}, and \
			 he takes it to hold number {} of his {} for the name",
			bob_at,
			minutes / 60,
			relay.session(&point).map(|session| session.at),
			relay.session(&bob_id).map(|session| session.at),
			wallets[1].0.point(&relay_at, &point).map_or(0, |p| p.held),
			wallets[1].0.seq()
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn online_paid_soon_after_its_own_address_changed() {
		// Nobody says anything again here but Bob. He is reached at a
		// relay, and what he is behind gives him another address, as such
		// do of one that was quiet a while. He says that he is there, every
		// so often, as he did: from the new one. A minute and a half after,
		// Alice pays him: and Bob is to be asked. (He is not: the relay
		// holds him where he was, of the same number, and says that number
		// back to him where he is, so that he takes himself to be held and
		// announces nothing new; what is for him is offered where he is no
		// more, until the relay has forgotten him there and he next says
		// that he is there.)
		let now = 1_000_000;
		let (mut alice, mut bob, mut other) = (online(1, now), online(2, now), online(3, now));
		let (relay_at, alice_at, was_at, bob_at) = (addr(9), addr(1), addr(2), addr(4));
		let mut relay = Relay::new(10);
		let bob_id = bob.id();
		let nodes = [(relay_at, bob_id)];
		let (out, _) = bob.tick(&nodes, now, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (was_at, out)).collect();
		let mut wallets = [
			(&mut alice, alice_at),
			(&mut bob, was_at),
			(&mut other, addr(5)),
		];
		carry(&mut relay, relay_at, &mut wallets, out, now);
		assert_eq!(relay.sessions(), 1);
		// Bob is at another address from now: and whoever has his old one
		// is none of his.
		(wallets[1].1, wallets[2].1) = (bob_at, was_at);
		let seconds = 90;
		assert!(seconds * 1000 < crate::relay::IDLE);
		for second in 1..=seconds {
			let at = now + second * 1000;
			relay.tick(at);
			let (out, _) = wallets[1].0.tick(&nodes, at, &mut chance());
			let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
			carry(&mut relay, relay_at, &mut wallets, out, at);
		}
		let then = now + seconds * 1000;
		let paid = wallets[0]
			.0
			.pay((bob_id, false), slate(50), vec![relay_at], then);
		assert_eq!(paid, Ok(()));
		let (first, _) = wallets[0].0.tick(&[], then, &mut chance());
		let first = first.into_iter().map(|out| (alice_at, out)).collect();
		let events = carry(&mut relay, relay_at, &mut wallets, first, then);
		let asked = events
			.iter()
			.any(|(w, event)| *w == 1 && matches!(event, Event::Asked(_)));
		assert!(
			asked,
			"Bob, at {} for {} seconds, said that he was there from it and is not asked for \
			 what Alice pays him: the relay holds him at {:?}, and he takes it to hold number \
			 {} of his {}",
			bob_at,
			seconds,
			relay.session(&bob_id).map(|session| session.at),
			wallets[1].0.point(&relay_at, &bob_id).map_or(0, |p| p.held),
			wallets[1].0.seq()
		);
	}

	#[test]
	fn online_taken_is_bounded() {
		// Whoever knows a wallet's id may seal to it as many slates as he
		// will, each sealed anew and so of a new id: each that comes is
		// kept as taken, for as long as a key holds. The wallet keeps no
		// more of them than so many, as a relay keeps no more than
		// TAKEN_MOST; else its memory is the sender's to fill.
		use crate::routed::TAKEN_MOST;
		let now = 1_000_000;
		let mut bob = online(2, now);
		let from = addr(66);
		let bobs = bob.object(&bob.hash).unwrap().to_vec();
		let to = sealed::Announced::read(&bobs, now / 1000).unwrap();
		let reply = crate::mlkem::keygen(&[5; 64]);
		let body = slate(5).to_bytes();
		let mut chance = chance();
		let sent = 2 * TAKEN_MOST + 2;
		for _ in 0..sent {
			let bytes = sealed::seal(
				&to,
				reply.public_key(),
				sealed::KIND_SLATE,
				&body,
				&chance().unwrap(),
			)
			.unwrap();
			let id = sealed::sealed_id(&bytes);
			let (_, events) = bob.sealed(from, &id, &bytes, now);
			assert!(matches!(&events[..], [Event::Asked(_)]), "{:?}", events);
		}
		assert!(
			bob.taken.len() <= TAKEN_MOST + 1,
			"the wallet keeps {} messages as taken, of {} that one sender sealed to it",
			bob.taken.len(),
			sent
		);
	}

	#[test]
	fn online_opened_but_unread_is_said() {
		// Whoever knows a wallet's announcement may seal to it what opens,
		// and is yet no slate that it takes: of another kind, or of a body
		// that is no slate, or of a slate that was answered. The wallet
		// says nothing of such a one, and so the relay keeps it, counted
		// to the wallet, until it runs out of its time: as many as may be
		// kept for it, and no payment is passed on to it. It ought to say
		// that it came, as of one it cannot open.
		let now = 1_000_000;
		let mut bob = online(2, now);
		let from = addr(66);
		let bobs = bob.object(&bob.hash).unwrap().to_vec();
		let to = sealed::Announced::read(&bobs, now / 1000).unwrap();
		let reply = crate::mlkem::keygen(&[5; 64]);
		let answered = with_answer(slate(5), [7; 32]).to_bytes();
		let unread: [(&str, u8, &[u8]); 3] = [
			("of no kind", 9, b"slate"),
			("no slate", sealed::KIND_SLATE, b"slate"),
			("answered", sealed::KIND_SLATE, &answered),
		];
		let mut chance = chance();
		for (what, kind, body) in unread {
			let bytes =
				sealed::seal(&to, reply.public_key(), kind, body, &chance().unwrap()).unwrap();
			let id = sealed::sealed_id(&bytes);
			assert!(sealed::open(&bob.keys[0].0, &bob.id, &bytes).is_some());
			let (out, _) = bob.sealed(from, &id, &bytes, now);
			assert!(
				matches!(out[..], [Out::Notice(at, said, _)] if at == from && said == id),
				"{}: nothing said of it to the relay: {:?}",
				what,
				out
			);
		}
	}

	#[test]
	fn online_taken_is_bounded_of_names() {
		// The same, of messages that say they are certificates of names:
		// whatever they hold, each that opens is kept as taken, before it
		// is known whether it is a certificate at all. The wallet keeps no
		// more of them than so many either, of one that seals nothing
		// but those.
		use crate::routed::TAKEN_MOST;
		let now = 1_000_000;
		let mut bob = online(2, now);
		let from = addr(66);
		let bobs = bob.object(&bob.hash).unwrap().to_vec();
		let to = sealed::Announced::read(&bobs, now / 1000).unwrap();
		let reply = crate::mlkem::keygen(&[5; 64]);
		let mut chance = chance();
		let sent = 2 * TAKEN_MOST + 2;
		for _ in 0..sent {
			let bytes = sealed::seal(
				&to,
				reply.public_key(),
				sealed::KIND_NAME,
				b"no certificate",
				&chance().unwrap(),
			)
			.unwrap();
			let id = sealed::sealed_id(&bytes);
			bob.sealed(from, &id, &bytes, now);
		}
		assert!(
			bob.taken.len() <= TAKEN_MOST + 1,
			"the wallet keeps {} messages as taken, of {} that one sender sealed to it as names",
			bob.taken.len(),
			sent
		);
	}

	#[test]
	fn online_taken_after_many() {
		// Of the messages kept as taken, the first to come are let go
		// when more come than are kept: not those that come after. So a
		// true slate that comes after as many as one sender cared to seal
		// is asked of the wallet all the same, and is then taken once;
		// and what was let go, coming again, is opened again, and is
		// nothing more to the wallet than a slate that came again.
		use crate::routed::TAKEN_MOST;
		let now = 1_000_000;
		let mut bob = online(2, now);
		let from = addr(66);
		let bobs = bob.object(&bob.hash).unwrap().to_vec();
		let to = sealed::Announced::read(&bobs, now / 1000).unwrap();
		let reply = crate::mlkem::keygen(&[5; 64]);
		let mut chance = chance();
		let mut seal = |amount: u64| {
			let body = slate(amount).to_bytes();
			let kind = sealed::KIND_SLATE;
			sealed::seal(&to, reply.public_key(), kind, &body, &chance().unwrap()).unwrap()
		};
		let first = seal(1);
		let first_id = sealed::sealed_id(&first);
		assert!(matches!(
			bob.sealed(from, &first_id, &first, now).1[..],
			[Event::Asked(_)]
		));
		for _ in 0..TAKEN_MOST + 1 {
			let bytes = seal(5);
			bob.sealed(from, &sealed::sealed_id(&bytes), &bytes, now);
		}
		assert!(bob.taken.len() <= TAKEN_MOST && bob.took.len() == bob.taken.len());
		let true_one = seal(7);
		let id = sealed::sealed_id(&true_one);
		let (out, events) = bob.sealed(from, &id, &true_one, now + 1);
		assert_eq!(out, [Out::Notice(from, id, Notice::Taken)]);
		assert!(matches!(&events[..], [Event::Asked(asked)] if asked.slate == slate(7)));
		assert_eq!(
			bob.sealed(from, &id, &true_one, now + 2),
			(Vec::new(), Vec::new())
		);
		assert_eq!(
			bob.offered(from, &bob.id(), &id, true_one.len() as u32),
			Some(Out::Notice(from, id, Notice::Taken))
		);
		// The first was let go: it is asked of the wallet again, which
		// answers a slate once ([`crate::wallet::Wallet::answered_slate`]).
		assert!(!bob.taken.contains_key(&first_id));
		assert!(matches!(
			bob.sealed(from, &first_id, &first, now + 3).1[..],
			[Event::Asked(_)]
		));
		// And all are let go when no key that they were sealed to holds.
		bob.tick(&[], now + 3 + super::LASTS + RENEW, &mut self::chance());
		assert!(bob.taken.is_empty() && bob.took.is_empty());
	}

	#[test]
	fn online_named() {
		// Carol, whose address `@shop` stands for, gives `pay@shop` to Bob:
		// the certificate goes to him as a slate does, and he is reached by
		// it at the relay, which holds his announcement with it as the
		// name's. Alice pays `pay@shop`: the slate goes to Bob, sealed for
		// the name, and his answer comes back to her, of Bob.
		let now = 1_000_000;
		let (mut alice, mut bob, mut carol) = (online(1, now), online(2, now), online(3, now));
		let (relay_at, alice_at, bob_at, carol_at) = (addr(9), addr(1), addr(2), addr(3));
		let (bob_id, carol_id) = (bob.id(), carol.id());
		let (label, shop) = (Name::new("pay").unwrap(), Name::new("shop").unwrap());
		let values = |name: &Name| (*name == shop).then_some(carol_id);
		let point = subname::point(&label, &shop);
		let expires = now / 1000 + subname::HOLDS;
		let cert = subname::certify(carol.identity(), (&label, &shop), &bob_id, (1, expires));
		let mut relay = Relay::new(10);
		let (out, _) = bob.tick(&[(relay_at, bob_id)], now, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
		let mut wallets = [
			(&mut alice, alice_at),
			(&mut bob, bob_at),
			(&mut carol, carol_at),
		];
		carry_named(&mut relay, relay_at, &mut wallets, out, &values, now);
		// The certificate, given: Bob has it, and Carol is told.
		let given = wallets[2].0.give(bob_id, cert.clone(), vec![relay_at], now);
		assert_eq!(given, Ok(()));
		let (first, _) = wallets[2].0.tick(&[], now, &mut chance());
		let first = first.into_iter().map(|out| (carol_at, out)).collect();
		let events = carry_named(&mut relay, relay_at, &mut wallets, first, &values, now);
		assert!(
			events.contains(&(1, Event::Named(cert.clone()))),
			"{:?}",
			events
		);
		assert!(events.contains(&(2, Event::Given(bob_id))), "{:?}", events);
		assert_eq!(wallets[2].0.paying(), 0);
		// Bob is reached by it: the relay holds his announcement for the
		// name, with the certificate after it.
		wallets[1].0.hold(point, cert.clone());
		assert_eq!(wallets[1].0.names().collect::<Vec<_>>(), [&point]);
		let nodes = [(relay_at, bob_id), (relay_at, point)];
		let (out, _) = wallets[1].0.tick(&nodes, now, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
		carry_named(&mut relay, relay_at, &mut wallets, out, &values, now);
		let session = relay.session(&point).expect("held for the name");
		assert_eq!(&session.announce[sealed::ANNOUNCE_LEN..], &cert[..]);
		// Alice pays the name.
		let paid = wallets[0]
			.0
			.pay((point, true), slate(50), vec![relay_at], now);
		assert_eq!(paid, Ok(()));
		let (first, _) = wallets[0].0.tick(&[], now, &mut chance());
		let first = first.into_iter().map(|out| (alice_at, out)).collect();
		let events = carry_named(&mut relay, relay_at, &mut wallets, first, &values, now);
		let asked = events.iter().find_map(|(w, event)| match event {
			Event::Asked(asked) if *w == 1 => Some(asked.clone()),
			_ => None,
		});
		let asked = asked.expect("Bob is asked, by the name");
		assert!(events.contains(&(0, Event::Passed(slate(50), bob_id))));
		let answered = with_answer(slate(50), [7; 32]);
		let out = wallets[1]
			.0
			.answer(&asked, &answered, now, &mut chance())
			.unwrap();
		let events = carry_named(
			&mut relay,
			relay_at,
			&mut wallets,
			vec![(bob_at, out)],
			&values,
			now,
		);
		assert!(
			events.contains(&(0, Event::Answered(answered.clone(), bob_id))),
			"{:?}",
			events
		);
		// A relay that finds that the name stands for nobody holds nothing
		// for it; nor for a certificate that Bob signed himself.
		let mut other = Relay::new(10);
		let (out, _) = wallets[1].0.tick(&nodes, now + SAY_EVERY, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
		carry_named(&mut other, relay_at, &mut wallets, out, &none, now);
		assert!(other.session(&point).is_none() && other.session(&bob_id).is_some());
		// Let go, it is reached by it no more.
		wallets[1].0.let_go(&point);
		assert_eq!(wallets[1].0.names().count(), 0);
	}

	#[test]
	fn online_unreached() {
		// A wallet that is reached at none of the nodes: each is tried,
		// and the payment given up.
		let now = 1_000_000;
		let mut alice = online(1, now);
		let (one, two) = (addr(8), addr(9));
		let nobody = [5; 32];
		assert_eq!(
			alice.pay((nobody, false), slate(5), vec![one, two], now),
			Ok(())
		);
		let (out, _) = alice.tick(&[], now, &mut chance());
		assert_eq!(out, [Out::GetAnnounce(one, nobody)]);
		// Of another node than was asked, nothing.
		assert_eq!(
			alice.announced_is(two, &nobody, &[0; 32], now),
			(Vec::new(), Vec::new())
		);
		assert_eq!(
			alice.announced_is(one, &nobody, &[0; 32], now),
			(vec![Out::GetAnnounce(two, nobody)], Vec::new())
		);
		let (out, events) = alice.announced_is(two, &nobody, &[0; 32], now);
		assert!(out.is_empty());
		assert!(
			matches!(&events[..], [Event::Failed(failed, to, _)] if *failed == slate(5) && *to == nobody)
		);
		assert_eq!(alice.paying(), 0);
		// And one whose step does not come in time, likewise.
		alice
			.pay((nobody, false), slate(6), vec![one], now)
			.unwrap();
		alice.tick(&[], now, &mut chance());
		assert!(alice.tick(&[], now + WAIT - 1, &mut chance()).1.is_empty());
		let (_, events) = alice.tick(&[], now + WAIT, &mut chance());
		assert!(matches!(&events[..], [Event::Failed(..)]));
		// And with no node at all, it is not begun.
		assert!(
			alice
				.pay((nobody, false), slate(7), Vec::new(), now)
				.is_err()
		);
		// One passed on waits for its answer longer, and is then given
		// up.
		let (relay_at, mut bob) = (addr(9), online(2, now));
		let bob_id = bob.id();
		alice
			.pay((bob_id, false), slate(8), vec![relay_at], now)
			.unwrap();
		alice.tick(&[], now, &mut chance());
		let bobs = bob.object(&bob.hash).unwrap();
		let hash = sealed::announce_hash(&bobs);
		alice.announced_is(relay_at, &bob_id, &hash, now);
		let (out, _) = alice.announcement(relay_at, (&hash, &bobs), &none, now, &mut chance());
		let [Out::Offer(_, _, id, _)] = out[..] else {
			panic!("{:?}", out)
		};
		alice.noticed(relay_at, &id, Notice::Passed, now);
		assert!(alice.tick(&[], now + WAIT, &mut chance()).1.is_empty());
		let (_, events) = alice.tick(&[], now + KEPT, &mut chance());
		assert!(matches!(&events[..], [Event::Failed(..)]));
		let _ = bob.tick(&[], now, &mut chance());
	}

	#[test]
	fn online_forged() {
		// An answer that is not of the wallet paid, or not of the slate
		// sent, is nothing: and an announcement that is not of the
		// wallet paid has the next node tried.
		let now = 1_000_000;
		let (mut alice, mut bob, mut carol) = (online(1, now), online(2, now), online(3, now));
		let relay_at = addr(9);
		let bob_id = bob.id();
		alice
			.pay((bob_id, false), slate(5), vec![relay_at], now)
			.unwrap();
		alice.tick(&[], now, &mut chance());
		let carols = carol.object(&carol.hash).unwrap();
		let hash = sealed::announce_hash(&carols);
		alice.announced_is(relay_at, &bob_id, &hash, now);
		let (out, events) =
			alice.announcement(relay_at, (&hash, &carols), &none, now, &mut chance());
		assert!(out.is_empty());
		// And the node that gave it is told of, as one that misled.
		assert!(matches!(&events[..], [Event::Failed(..), Event::Misled(at)] if *at == relay_at));
		// Forged: a bit of Bob's announcement other than it was.
		alice
			.pay((bob_id, false), slate(5), vec![relay_at], now)
			.unwrap();
		alice.tick(&[], now, &mut chance());
		let mut forged = bob.object(&bob.hash).unwrap().to_vec();
		forged[slhdsa::PK_LEN + 3] ^= 1;
		let hash = sealed::announce_hash(&forged);
		alice.announced_is(relay_at, &bob_id, &hash, now);
		let (_, events) = alice.announcement(relay_at, (&hash, &forged), &none, now, &mut chance());
		assert!(
			matches!(&events[..], [Event::Failed(..), Event::Misled(_)]),
			"{:?}",
			events
		);
		// Run out: not told of, as an honest node may give that.
		alice
			.pay((bob_id, false), slate(5), vec![relay_at], now)
			.unwrap();
		alice.tick(&[], now, &mut chance());
		let bobs = bob.object(&bob.hash).unwrap();
		let hash = sealed::announce_hash(&bobs);
		alice.announced_is(relay_at, &bob_id, &hash, now);
		let late = now + 3 * 3_600_000;
		let (_, events) = alice.announcement(relay_at, (&hash, &bobs), &none, late, &mut chance());
		assert!(
			!events.iter().any(|event| matches!(event, Event::Misled(_))),
			"{:?}",
			events
		);
		// Sealed to Bob: Carol answers in his place, and is not taken.
		alice
			.pay((bob_id, false), slate(5), vec![relay_at], now)
			.unwrap();
		alice.tick(&[], now, &mut chance());
		let bobs = bob.object(&bob.hash).unwrap();
		let hash = sealed::announce_hash(&bobs);
		alice.announced_is(relay_at, &bob_id, &hash, now);
		let (out, _) = alice.announcement(relay_at, (&hash, &bobs), &none, now, &mut chance());
		let [Out::Offer(_, _, id, _)] = out[..] else {
			panic!("{:?}", out)
		};
		let sent = alice.object(&id).unwrap();
		let (_, events) = bob.sealed(relay_at, &id, &sent, now);
		let [Event::Asked(asked)] = &events[..] else {
			panic!("{:?}", events)
		};
		let answered = with_answer(slate(5), [7; 32]);
		let Some(Out::Offer(_, _, forged, _)) = carol.answer(asked, &answered, now, &mut chance())
		else {
			panic!()
		};
		let forged_bytes = carol.object(&forged).unwrap();
		assert_eq!(
			alice.sealed(relay_at, &forged, &forged_bytes, now),
			(Vec::new(), Vec::new())
		);
		// Bob's answer to another slate than was sent: not taken.
		let other = with_answer(slate(6), [7; 32]);
		let Some(Out::Offer(_, _, wrong, _)) = bob.answer(asked, &other, now, &mut chance()) else {
			panic!()
		};
		let wrong_bytes = bob.object(&wrong).unwrap();
		assert_eq!(
			alice.sealed(relay_at, &wrong, &wrong_bytes, now),
			(Vec::new(), Vec::new())
		);
		// And Bob's answer to it is.
		let Some(Out::Offer(_, _, right, _)) = bob.answer(asked, &answered, now, &mut chance())
		else {
			panic!()
		};
		let right_bytes = bob.object(&right).unwrap();
		let (out, events) = alice.sealed(relay_at, &right, &right_bytes, now);
		assert_eq!(out, [Out::Notice(relay_at, right, Notice::Taken)]);
		assert_eq!(events, [Event::Answered(answered, bob_id)]);
	}

	/// A datagram on its way between the wallets and the relay, in
	/// [`lossy`]: what a wallet says to the relay, what the relay says to
	/// a wallet, or the relay's answer to GET_ANNOUNCE.
	enum Gram {
		Up(SocketAddr, Out),
		Down(Act),
		Announce(SocketAddr, Digest, Digest),
	}

	/// The kind of `gram`, by which it may be lost: none, for what is
	/// asked for by its hash, which is the node's to ask for again
	/// ([`crate::sync::Sync::fetch_object`]), and for saying that a
	/// wallet is there, which is said again every so often.
	fn kind(gram: &Gram) -> Option<&'static str> {
		match gram {
			Gram::Up(_, Out::GetAnnounce(..)) => Some("get announce"),
			Gram::Announce(..) => Some("announce"),
			Gram::Up(_, Out::Offer(..)) => Some("offer"),
			Gram::Up(_, Out::Notice(..)) => Some("taken"),
			Gram::Down(Act::Offer(..)) => Some("offer on"),
			Gram::Down(Act::Notice(..)) => Some("notice"),
			_ => None,
		}
	}

	/// Of Alice and Bob, whichever is at `at`.
	fn pick<'a>(
		(alice, alice_at): (&'a mut Online, SocketAddr),
		bob: &'a mut Online,
		at: SocketAddr,
	) -> &'a mut Online {
		if at == alice_at { alice } else { bob }
	}

	/// Alice pays Bob through a relay, each of the three ticking every
	/// second, where the first `times` datagrams of the kind `lose` are
	/// lost on the way: how long it was until Alice had Bob's answer and
	/// Bob was told that his answer was passed on, and how many were lost.
	fn lossy(lose: &str, times: usize) -> (u64, usize) {
		let begun = 1_000_000;
		let (mut alice, mut bob) = (online(1, begun), online(2, begun));
		let (relay_at, alice_at, bob_at) = (addr(9), addr(1), addr(2));
		let mut relay = Relay::new(10);
		let bob_id = bob.id();
		let nodes = [(relay_at, bob_id)];
		let (out, _) = bob.tick(&nodes, begun, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
		carry(
			&mut relay,
			relay_at,
			&mut [(&mut alice, alice_at), (&mut bob, bob_at)],
			out,
			begun,
		);
		assert_eq!(
			alice.pay((bob_id, false), slate(50), vec![relay_at], begun),
			Ok(())
		);
		let answered = with_answer(slate(50), [7; 32]);
		let (mut queue, mut lost, mut done) = (VecDeque::new(), 0, false);
		for second in 0..60 {
			let now = begun + second * 1000;
			let mut events = Vec::new();
			let (out, evs) = alice.tick(&[], now, &mut chance());
			queue.extend(out.into_iter().map(|out| Gram::Up(alice_at, out)));
			events.extend(evs.into_iter().map(|event| (alice_at, event)));
			let (out, evs) = bob.tick(&nodes, now, &mut chance());
			queue.extend(out.into_iter().map(|out| Gram::Up(bob_at, out)));
			events.extend(evs.into_iter().map(|event| (bob_at, event)));
			queue.extend(relay.tick(now).into_iter().map(Gram::Down));
			// (A payment given up is given up by a tick.)
			for (_, event) in &events {
				if let Event::Failed(_, _, why) = event {
					panic!("given up: {}", why);
				}
			}
			while let Some(gram) = queue.pop_front() {
				if kind(&gram) == Some(lose) && lost < times {
					lost += 1;
					continue;
				}
				let (out, evs, at) = match gram {
					Gram::Up(from, Out::Session(_, id, seq, hash, _)) => {
						let (held, _) = relay.said(from, (id, seq, hash), now);
						let wallet = pick((&mut alice, alice_at), &mut bob, from);
						(
							Vec::new(),
							wallet
								.state(relay_at, &id, held, false)
								.into_iter()
								.collect(),
							from,
						)
					}
					Gram::Up(from, Out::GetAnnounce(_, id)) => {
						let hash = relay.announcement(&id).map_or([0; 32], |held| held.0);
						queue.push_back(Gram::Announce(from, id, hash));
						continue;
					}
					Gram::Announce(to, id, hash) => {
						let wallet = pick((&mut alice, alice_at), &mut bob, to);
						let (out, evs) = wallet.announced_is(relay_at, &id, &hash, now);
						(out, evs, to)
					}
					Gram::Up(from, Out::Fetch(_, Object::Announce, hash)) => {
						let bytes = relay.object(&hash).unwrap();
						let wallet = pick((&mut alice, alice_at), &mut bob, from);
						let got = (&hash, &bytes[..]);
						let (out, evs) =
							wallet.announcement(relay_at, got, &none, now, &mut chance());
						(out, evs, from)
					}
					Gram::Up(from, Out::Fetch(_, _, id)) => {
						let Some(bytes) = relay.object(&id) else {
							continue;
						};
						let wallet = pick((&mut alice, alice_at), &mut bob, from);
						let (out, evs) = wallet.sealed(relay_at, &id, &bytes, now);
						(out, evs, from)
					}
					Gram::Up(from, Out::Offer(_, whom, id, len)) => {
						queue.extend(relay.offered(from, (whom, id, len), now).map(Gram::Down));
						continue;
					}
					Gram::Up(from, Out::Notice(_, id, notice)) => {
						queue.extend(relay.noticed(from, &id, notice).map(Gram::Down));
						continue;
					}
					Gram::Down(Act::Fetch(of, _, id)) => {
						let wallet = pick((&mut alice, alice_at), &mut bob, of);
						let Some(bytes) = wallet.object(&id) else {
							continue;
						};
						let acts = relay.came(of, &id, bytes.to_vec(), now);
						queue.extend(acts.into_iter().map(Gram::Down));
						continue;
					}
					Gram::Down(Act::Offer(to, whom, id, len)) => {
						let wallet = pick((&mut alice, alice_at), &mut bob, to);
						let out = wallet.offered(relay_at, &whom, &id, len);
						(out.into_iter().collect(), Vec::new(), to)
					}
					Gram::Down(Act::Notice(to, id, notice)) => {
						let wallet = pick((&mut alice, alice_at), &mut bob, to);
						let (out, evs) = wallet.noticed(relay_at, &id, notice, now);
						(out, evs, to)
					}
					Gram::Down(Act::Say(..) | Act::Publish(..)) => unreachable!("no ways here"),
				};
				queue.extend(out.into_iter().map(|out| Gram::Up(at, out)));
				events.extend(evs.into_iter().map(|event| (at, event)));
				// Bob answers what he is asked, there and then.
				for (at, event) in events.drain(..) {
					match event {
						Event::Asked(asked) if at == bob_at => {
							let out = bob.answer(&asked, &answered, now, &mut chance());
							queue.push_back(Gram::Up(bob_at, out.unwrap()));
						}
						Event::Answered(slate, from) if at == alice_at => {
							assert_eq!((slate, from), (answered.clone(), bob_id));
							done = true;
						}
						Event::Failed(_, _, why) => panic!("given up: {}", why),
						_ => {}
					}
				}
			}
			if done && alice.paying() == 0 && bob.answering() == 0 {
				return (now - begun, lost);
			}
		}
		panic!("not paid in a minute, with {} lost", lost)
	}

	#[test]
	fn online_lossy() {
		// With nothing lost, the payment is made at once.
		assert_eq!(lossy("none", 0), (0, 0));
		// Each datagram of a payment that may be lost on the way, lost
		// once and then again: it is asked for, or offered, again, and the
		// payment is made well before any node would be passed over for
		// it (WAIT). (Each kind is lost as often as it is sent, up to the
		// number asked: of the offers and notices, there are those of the
		// slate and of the answer.)
		for (lose, times) in [
			("get announce", 2),
			("announce", 2),
			("offer", 3),
			("offer on", 3),
			("taken", 2),
			("notice", 3),
		] {
			let (took, lost) = lossy(lose, times);
			assert_eq!(lost, times, "{}", lose);
			assert!(took <= (times as u64 + 1) * RESEND, "{}: {} ms", lose, took);
			assert!(took < WAIT, "{}: {} ms", lose, took);
		}
	}
}
