//! Which endpoints may use the relay and the registry, read from the chain.

use std::{
	collections::{HashMap, HashSet},
	sync::{Arc, Mutex},
};

use acurast_p2p_proto::{ROLE_REGISTERED, ROLE_RELAY};
use futures::{Stream, StreamExt};
use iroh_relay::server::{Access, AccessControl, ClientRequest};

use crate::{ChainView, EndpointId};

const LOG_TARGET: &str = "p2p-relay";

/// Upper bound of the role cache; it is emptied when full.
const MAX_CACHED_ROLES: usize = 100_000;

/// Admits endpoints that are registered on chain or are relay nodes, plus those in `allow`.
///
/// Roles are cached for the current best block, so removing an endpoint on chain affects new
/// connections from the next block on. Access is checked once when an endpoint connects;
/// established connections are kept.
pub struct ChainAccessControl<C: ChainView> {
	chain: Arc<C>,
	allow: HashSet<EndpointId>,
	cache: Mutex<RoleCache<C::Hash>>,
}

struct RoleCache<H> {
	at: Option<H>,
	roles: HashMap<EndpointId, u8>,
}

impl<C: ChainView> ChainAccessControl<C> {
	pub fn new(chain: Arc<C>, allow: &[EndpointId]) -> Self {
		Self {
			chain,
			allow: allow.iter().copied().collect(),
			cache: Mutex::new(RoleCache { at: None, roles: HashMap::new() }),
		}
	}

	fn chain_roles(&self, id: &EndpointId) -> Result<u8, String> {
		let best = self.chain.best_hash();
		{
			let mut cache = self.cache.lock().expect("role cache lock poisoned");
			if cache.at != Some(best) {
				cache.roles.clear();
				cache.at = Some(best);
			}
			if let Some(roles) = cache.roles.get(id) {
				return Ok(*roles);
			}
		}

		// Unknown ids get no roles without a runtime call: anyone can connect with a fresh key.
		let roles = if self.chain.is_known(best, id)? { self.chain.roles(best, id)? } else { 0 };

		let mut cache = self.cache.lock().expect("role cache lock poisoned");
		if cache.at == Some(best) {
			if cache.roles.len() >= MAX_CACHED_ROLES {
				cache.roles.clear();
			}
			cache.roles.insert(*id, roles);
		}
		Ok(roles)
	}
}

impl<C: ChainView> ChainAccessControl<C> {
	/// Whether the connections of `id` must end because block `at` removed it: it is neither
	/// allowed nor known any more. A failed read keeps the connections.
	pub(crate) fn is_removed(&self, at: C::Hash, id: &EndpointId) -> bool {
		!self.allow.contains(id) && self.chain.is_known(at, id) == Ok(false)
	}
}

impl<C: ChainView> std::fmt::Debug for ChainAccessControl<C> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("ChainAccessControl").field("allow", &self.allow.len()).finish()
	}
}

impl<C: ChainView> AccessControl for ChainAccessControl<C> {
	async fn on_connect(&self, request: &ClientRequest) -> Access {
		let endpoint_id = request.endpoint_id();
		let id = endpoint_id.as_bytes();
		if self.allow.contains(id) {
			return Access::Allow;
		}
		match self.chain_roles(id) {
			Ok(roles) if roles & (ROLE_REGISTERED | ROLE_RELAY) != 0 => Access::Allow,
			Ok(_) => {
				log::debug!(target: LOG_TARGET, "Refused endpoint {endpoint_id}: not registered");
				Access::Deny { reason: Some("not registered".into()) }
			},
			Err(e) => {
				log::debug!(target: LOG_TARGET, "Refused endpoint {endpoint_id}: {e}");
				Access::Deny { reason: Some("not registered".into()) }
			},
		}
	}
}

/// Roles for the registry, with the same view of the chain as the relay: allowed endpoints count
/// as registered.
impl<C: ChainView> acurast_p2p_registry::RoleSource for ChainAccessControl<C> {
	fn roles(&self, id: &EndpointId) -> Result<u8, String> {
		if self.allow.contains(id) {
			return Ok(ROLE_REGISTERED);
		}
		self.chain_roles(id)
	}
}

/// Whether this relay appears in the on-chain relay list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listing {
	Listed,
	NotListed,
	/// The runtime has no P2P pallet.
	Unavailable,
}

fn listing<C: ChainView>(chain: &C, at: C::Hash, hostname: &str) -> Listing {
	let Ok(relays) = chain.relay_nodes(at) else {
		return Listing::Unavailable;
	};
	let listed = relays.iter().any(|node| {
		let host = node.url.strip_prefix(b"https://").unwrap_or(&node.url);
		// The listed URL may carry an explicit port.
		let host = host.split(|b| *b == b':').next().unwrap_or(host);
		host == hostname.as_bytes()
	});
	if listed {
		Listing::Listed
	} else {
		Listing::NotListed
	}
}

/// Logs whether this relay is listed on chain, at start and whenever that changes.
///
/// The relay serves endpoints either way, so operators can test it before it is listed.
pub(crate) async fn watch_listing<C: ChainView>(
	chain: Arc<C>,
	hostname: String,
	mut best_blocks: impl Stream<Item = C::Hash> + Unpin,
) {
	let mut last = None;
	let mut at = chain.best_hash();
	loop {
		let current = listing(chain.as_ref(), at, &hostname);
		if last != Some(current) {
			match current {
				Listing::Listed => {
					log::info!(target: LOG_TARGET, "Relay https://{hostname} is listed on chain")
				},
				Listing::NotListed => log::warn!(
					target: LOG_TARGET,
					"Relay https://{hostname} is not listed on chain: processors will not use it"
				),
				Listing::Unavailable => log::warn!(
					target: LOG_TARGET,
					"The runtime has no P2P pallet: the relay refuses every endpoint not explicitly allowed"
				),
			}
			last = Some(current);
		}
		match best_blocks.next().await {
			Some(hash) => at = hash,
			None => return,
		}
	}
}

#[cfg(test)]
mod tests {
	use std::{
		net::Ipv4Addr,
		sync::atomic::{AtomicUsize, Ordering},
	};

	use acurast_p2p_proto::ROLE_MANAGER;
	use iroh_base::{RelayUrl, SecretKey};
	use iroh_dns::dns::DnsResolver;
	use iroh_relay::{
		client::ClientBuilder,
		server::{RelayConfig, Server, ServerConfig},
	};

	use super::*;
	use crate::{AssignmentNotices, RelayNodeInfo};

	async fn connect(url: &RelayUrl, key: SecretKey) -> bool {
		client(url, key).await.is_ok()
	}

	async fn client(
		url: &RelayUrl,
		key: SecretKey,
	) -> Result<iroh_relay::client::Client, iroh_relay::client::ConnectError> {
		let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
			rustls::crypto::ring::default_provider(),
		))
		.with_safe_default_protocol_versions()
		.unwrap()
		.with_root_certificates(rustls::RootCertStore::empty())
		.with_no_client_auth();
		ClientBuilder::new(url.clone(), key, DnsResolver::new())
			.tls_client_config(tls)
			.connect()
			.await
	}

	/// Chain state kept in memory; the best block changes with [`MockChain::new_block`].
	#[derive(Default)]
	struct MockChain {
		block: AtomicUsize,
		roles: Mutex<HashMap<EndpointId, u8>>,
		relays: Mutex<Option<Vec<RelayNodeInfo>>>,
		role_queries: AtomicUsize,
	}

	impl MockChain {
		fn set_roles(&self, id: EndpointId, roles: u8) {
			self.roles.lock().unwrap().insert(id, roles);
		}

		fn new_block(&self) {
			self.block.fetch_add(1, Ordering::SeqCst);
		}

		fn set_relay_urls(&self, urls: Option<&[&str]>) {
			*self.relays.lock().unwrap() = urls.map(|urls| {
				urls.iter()
					.map(|url| RelayNodeInfo { id: [1; 32], url: url.as_bytes().to_vec() })
					.collect()
			});
		}
	}

	impl ChainView for MockChain {
		type Hash = u64;

		fn best_hash(&self) -> u64 {
			self.block.load(Ordering::SeqCst) as u64
		}

		fn is_known(&self, _at: u64, id: &EndpointId) -> Result<bool, String> {
			Ok(self.roles.lock().unwrap().get(id).is_some_and(|roles| *roles != 0))
		}

		fn roles(&self, _at: u64, id: &EndpointId) -> Result<u8, String> {
			self.role_queries.fetch_add(1, Ordering::SeqCst);
			Ok(self.roles.lock().unwrap().get(id).copied().unwrap_or_default())
		}

		fn relay_nodes(&self, _at: u64) -> Result<Vec<RelayNodeInfo>, String> {
			self.relays.lock().unwrap().clone().ok_or_else(|| "no P2P pallet".into())
		}

		fn block_number(&self, at: u64) -> Result<u32, String> {
			Ok(at as u32)
		}

		fn assignment_notices(&self, _at: u64) -> Result<AssignmentNotices, String> {
			Ok(Vec::new())
		}

		fn endpoint_owner(&self, _at: u64, _id: &EndpointId) -> Result<Option<String>, String> {
			Ok(None)
		}
	}

	async fn spawn_relay(access: ChainAccessControl<MockChain>) -> (Server, RelayUrl) {
		let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
		relay.access = Arc::new(access);
		let mut config = ServerConfig::default();
		config.relay = Some(relay);
		let server = Server::spawn(config).await.unwrap();
		let url = format!("http://{}", server.http_addr().unwrap()).parse().unwrap();
		(server, url)
	}

	#[tokio::test]
	async fn relay_admits_registered_endpoints_and_relays() {
		let registered = SecretKey::generate();
		let manager = SecretKey::generate();
		let relay = SecretKey::generate();
		let unknown = SecretKey::generate();

		let chain = Arc::new(MockChain::default());
		chain.set_roles(*registered.public().as_bytes(), ROLE_REGISTERED);
		chain.set_roles(*manager.public().as_bytes(), ROLE_REGISTERED | ROLE_MANAGER);
		chain.set_roles(*relay.public().as_bytes(), ROLE_RELAY);
		let (_server, url) = spawn_relay(ChainAccessControl::new(chain, &[])).await;

		assert!(connect(&url, registered).await, "registered endpoint must be admitted");
		assert!(connect(&url, manager).await, "manager endpoint must be admitted");
		assert!(connect(&url, relay).await, "relay must be admitted");
		assert!(!connect(&url, unknown).await, "unknown endpoint must be refused");
	}

	#[tokio::test]
	async fn relay_admits_allowlisted_endpoints() {
		let allowed = SecretKey::generate();
		let chain = Arc::new(MockChain::default());
		let access = ChainAccessControl::new(chain, &[*allowed.public().as_bytes()]);
		let (_server, url) = spawn_relay(access).await;

		assert!(connect(&url, allowed).await, "allowlisted endpoint must be admitted");
	}

	#[tokio::test]
	async fn endpoints_removed_on_chain_are_disconnected() {
		use futures::StreamExt;

		let removed = SecretKey::generate();
		let id = *removed.public().as_bytes();
		let chain = Arc::new(MockChain::default());
		chain.set_roles(id, ROLE_REGISTERED);
		let access = Arc::new(ChainAccessControl::new(chain.clone(), &[]));
		let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
		relay.access = access.clone();
		let mut config = ServerConfig::default();
		config.relay = Some(relay);
		let server = Server::spawn(config).await.unwrap();
		let url: RelayUrl = format!("http://{}", server.http_addr().unwrap()).parse().unwrap();
		let mut connection = client(&url, removed).await.unwrap();

		chain.set_roles(id, 0);
		chain.new_block();
		let clients = server.relay_service().unwrap().clients();
		crate::server::disconnect_removed(clients, access.as_ref(), chain.best_hash(), &[id]);

		let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
			while let Some(Ok(_)) = connection.next().await {}
		})
		.await;
		assert!(ended.is_ok(), "the removed endpoint must be disconnected");
	}

	#[test]
	fn roles_are_cached_until_the_next_block() {
		let id = [7; 32];
		let chain = Arc::new(MockChain::default());
		chain.set_roles(id, ROLE_REGISTERED);
		let access = ChainAccessControl::new(chain.clone(), &[]);

		assert_eq!(access.chain_roles(&id), Ok(ROLE_REGISTERED));
		// Removed on chain, but still the same block: the cached role is used.
		chain.set_roles(id, 0);
		assert_eq!(access.chain_roles(&id), Ok(ROLE_REGISTERED));
		assert_eq!(chain.role_queries.load(Ordering::SeqCst), 1);

		chain.new_block();
		assert_eq!(access.chain_roles(&id), Ok(0));
		// No longer known: no runtime call.
		assert_eq!(chain.role_queries.load(Ordering::SeqCst), 1);
	}

	#[test]
	fn unknown_endpoints_get_no_roles_without_a_runtime_call() {
		let chain = Arc::new(MockChain::default());
		let access = ChainAccessControl::new(chain.clone(), &[]);

		assert_eq!(access.chain_roles(&[9; 32]), Ok(0));
		assert_eq!(chain.role_queries.load(Ordering::SeqCst), 0);
	}

	#[test]
	fn only_endpoints_no_longer_known_or_allowed_are_removed() {
		let (registered, allowed, gone) = ([1; 32], [2; 32], [3; 32]);
		let chain = Arc::new(MockChain::default());
		chain.set_roles(registered, ROLE_REGISTERED);
		let access = ChainAccessControl::new(chain.clone(), &[allowed]);
		let at = chain.best_hash();

		assert!(!access.is_removed(at, &registered));
		assert!(!access.is_removed(at, &allowed));
		assert!(access.is_removed(at, &gone));
	}

	#[test]
	fn relay_listing_matches_the_hostname() {
		let chain = MockChain::default();
		let at = chain.best_hash();

		chain.set_relay_urls(None);
		assert_eq!(listing(&chain, at, "relay.example.com"), Listing::Unavailable);

		chain.set_relay_urls(Some(&["https://other.example.com"]));
		assert_eq!(listing(&chain, at, "relay.example.com"), Listing::NotListed);

		chain.set_relay_urls(Some(&["https://other.example.com", "https://relay.example.com"]));
		assert_eq!(listing(&chain, at, "relay.example.com"), Listing::Listed);

		chain.set_relay_urls(Some(&["https://relay.example.com:8443"]));
		assert_eq!(listing(&chain, at, "relay.example.com"), Listing::Listed);
	}
}
