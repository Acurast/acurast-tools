//! The relay node's own iroh endpoint. Identified by the node key, it is reached through this
//! node's relay, serves the registry to registered endpoints and sends assignment notices to the
//! processors whose records it holds.

use std::{
	net::{Ipv4Addr, Ipv6Addr, SocketAddr},
	sync::Arc,
};

use acurast_p2p_proto::{ALPN_REGISTRY, ALPN_TELEMETRY};
use acurast_p2p_registry::{Registry, RoleSource};
use futures::Stream;
use iroh::{
	endpoint::presets, protocol::Router, Endpoint, RelayConfig, RelayMap, RelayMode, RelayUrl,
	SecretKey,
};

use crate::{ChainView, Telemetry};

const LOG_TARGET: &str = "p2p-endpoint";

/// Everything needed to start the endpoint.
#[derive(Debug, Clone)]
pub(crate) struct EndpointSetup {
	/// UDP port the endpoint binds, on IPv4 and IPv6.
	pub port: u16,
	/// The relay this node serves, used as the endpoint's home relay.
	pub home_relay: RelayUrl,
}

/// The endpoint id of the node key `secret`, as listed for this node on chain.
pub fn endpoint_id(secret: &[u8; 32]) -> [u8; 32] {
	*SecretKey::from_bytes(secret).public().as_bytes()
}

/// Binds the endpoint with the node key `secret` and serves the registry, with the roles of the
/// callers read from `roles`, and the network reports of processors to `telemetry`. Sends the
/// assignment notices of every block in `finalized_blocks`, read from `chain`, until the node
/// stops.
pub(crate) async fn run<C: ChainView>(
	secret: [u8; 32],
	setup: EndpointSetup,
	roles: Arc<dyn RoleSource>,
	chain: Arc<C>,
	finalized_blocks: impl Stream<Item = C::Hash> + Unpin,
	telemetry: Telemetry<C>,
) {
	let endpoint = match bind(secret, &setup).await {
		Ok(endpoint) => endpoint,
		Err(e) => {
			log::error!(target: LOG_TARGET, "Failed to start the P2P endpoint: {e}");
			return;
		},
	};
	log::info!(
		target: LOG_TARGET,
		"P2P endpoint {} on UDP port {}, home relay {}, serving the registry and network reports",
		endpoint.id(),
		setup.port,
		setup.home_relay,
	);

	let registry = Registry::new(roles);
	// The router stops when dropped, so it lives as long as this task.
	let _router = Router::builder(endpoint.clone())
		.accept(ALPN_REGISTRY, registry.clone())
		.accept(ALPN_TELEMETRY, telemetry)
		.spawn();
	crate::assignments::run(endpoint, registry, chain, finalized_blocks).await;
	std::future::pending::<()>().await;
}

async fn bind(secret: [u8; 32], setup: &EndpointSetup) -> Result<Endpoint, String> {
	let home_relay =
		RelayMap::from_iter([Arc::new(RelayConfig::new(setup.home_relay.clone(), None))]);
	Endpoint::builder(presets::Minimal)
		.secret_key(SecretKey::from_bytes(&secret))
		.relay_mode(RelayMode::Custom(home_relay))
		.bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, setup.port)))
		.and_then(|builder| {
			builder.bind_addr(SocketAddr::from((Ipv6Addr::UNSPECIFIED, setup.port)))
		})
		.map_err(|e| e.to_string())?
		.bind()
		.await
		.map_err(|e| e.to_string())
}
