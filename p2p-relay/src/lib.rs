//! Relay node of the Acurast P2P layer, run by Acurast nodes started as relays.
//!
//! - An iroh relay: processors keep a connection to it, it introduces peers to each other and
//!   forwards their traffic when no direct path is possible. QUIC address discovery tells clients
//!   their public address. It admits only endpoints registered on chain or listed as relay nodes.
//! - The node's own iroh endpoint, which serves the registry, sends assignment notices to
//!   processors and accepts their network reports.
//!
//! The crate does not depend on the chain: the node gives it the chain state through
//! [`ChainView`] and runs the futures of [`tasks`].

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use futures::Stream;

pub use acurast_p2p_proto::EndpointId;

mod access;
mod assignments;
mod endpoint;
mod server;
mod telemetry;

pub use access::ChainAccessControl;
pub use endpoint::endpoint_id;
pub use server::{
	build_config, BehindTunnel, RelayOptions, RelaySetup, TunnelCert, DEFAULT_ENDPOINT_PORT,
	DEFAULT_QUIC_PORT,
};
pub use telemetry::Telemetry;

/// A relay node listed on chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayNodeInfo {
	pub id: EndpointId,
	/// Relay URL, `https://host[:port]`, ASCII.
	pub url: Vec<u8>,
}

/// Endpoints with the SCALE-encoded ids of the jobs assigned to their processors.
pub type AssignmentNotices = Vec<(EndpointId, Vec<Vec<u8>>)>;

/// P2P state of the chain, as seen by the node.
pub trait ChainView: Send + Sync + 'static {
	/// Block hash.
	type Hash: Copy + Eq + fmt::Display + Send + Sync + 'static;

	/// Hash of the current best block.
	fn best_hash(&self) -> Self::Hash;
	/// Whether the endpoint `id` is registered or is a relay node at block `at`.
	///
	/// Called for every connecting endpoint before [`ChainView::roles`], so it must be cheap: a
	/// plain storage read, not a runtime call.
	fn is_known(&self, at: Self::Hash, id: &EndpointId) -> Result<bool, String>;
	/// Role bits (`acurast_p2p_proto::ROLE_*`) of the endpoint `id` at block `at`. Called only for
	/// endpoints that [`ChainView::is_known`] reports.
	fn roles(&self, at: Self::Hash, id: &EndpointId) -> Result<u8, String>;
	/// Relay nodes listed at block `at`.
	fn relay_nodes(&self, at: Self::Hash) -> Result<Vec<RelayNodeInfo>, String>;
	/// Number of the block `at`.
	fn block_number(&self, at: Self::Hash) -> Result<u32, String>;
	/// Endpoints of the processors that jobs were assigned to in block `at`, each with the
	/// SCALE-encoded ids of those jobs.
	fn assignment_notices(&self, at: Self::Hash) -> Result<AssignmentNotices, String>;
	/// Account that registered the endpoint `id` at block `at`, as printed in the logs.
	fn endpoint_owner(&self, at: Self::Hash, id: &EndpointId) -> Result<Option<String>, String>;
}

/// A task of the relay node, to spawn as a node background task.
pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The tasks of the relay node, see [`tasks`].
pub struct Tasks {
	/// The iroh relay.
	pub relay: Task,
	/// The node's endpoint: registry, assignment notices, network reports.
	pub endpoint: Task,
	/// Logs whether this relay is listed on chain; `None` without a public hostname.
	pub listing: Option<Task>,
}

/// The tasks of the relay node with the node key `node_secret`, reading the chain from `chain`.
///
/// `best_blocks` yields every new best block. `finalized_blocks` yields the finalized blocks to
/// send assignment notices for: only finalized blocks, so notices never point processors at
/// assignments that a reorg drops. `removed_endpoints` yields, for imported blocks, the endpoints
/// whose registration or relay entry the block removed: the relay disconnects those that are no
/// longer known. The metrics of the processors' network reports go to `prometheus` when given.
pub fn tasks<C: ChainView>(
	setup: RelaySetup,
	node_secret: [u8; 32],
	chain: Arc<C>,
	best_blocks: impl Stream<Item = C::Hash> + Send + Unpin + 'static,
	finalized_blocks: impl Stream<Item = C::Hash> + Send + Unpin + 'static,
	removed_endpoints: impl Stream<Item = (C::Hash, Vec<EndpointId>)> + Send + Unpin + 'static,
	prometheus: Option<&prometheus::Registry>,
) -> Tasks {
	let RelaySetup { mut server, mut allow, hostname, endpoint, behind_tunnel } = setup;

	// The node's own endpoint uses this relay even before it is listed on chain.
	allow.push(endpoint_id(&node_secret));
	let access = Arc::new(ChainAccessControl::new(chain.clone(), &allow));
	if let Some(relay) = server.relay.as_mut() {
		relay.access = access.clone();
	}
	let telemetry = Telemetry::new(chain.clone(), access.clone(), prometheus);

	Tasks {
		relay: Box::pin(server::run(server, behind_tunnel, access.clone(), removed_endpoints)),
		endpoint: Box::pin(endpoint::run(
			node_secret,
			endpoint,
			access,
			chain.clone(),
			finalized_blocks,
			telemetry,
		)),
		listing: hostname.map(|hostname| -> Task {
			Box::pin(access::watch_listing(chain, hostname, best_blocks))
		}),
	}
}
