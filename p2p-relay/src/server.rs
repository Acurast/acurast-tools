//! The iroh relay server and its configuration.

use std::{
	net::{Ipv4Addr, Ipv6Addr, SocketAddr},
	num::NonZeroU32,
	path::PathBuf,
	sync::Arc,
	time::Duration,
};

use futures::{Stream, StreamExt};
use iroh_relay::server::{
	clients::Clients, AcmeConfig, CertConfig, ClientRateLimit, QuicConfig, RelayConfig, Server,
	ServerConfig, TlsConfig,
};

use crate::{endpoint::EndpointSetup, ChainAccessControl, ChainView, EndpointId};

const LOG_TARGET: &str = "p2p-relay";

/// UDP port of the relay's QUIC address discovery when none is given.
pub const DEFAULT_QUIC_PORT: u16 = 7842;
/// UDP port of the node's own endpoint when none is given.
pub const DEFAULT_ENDPOINT_PORT: u16 = 7843;

/// HTTP port in dev mode when none is given.
const DEV_HTTP_PORT: u16 = 3340;
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;
/// HTTPS port on 127.0.0.1 behind the tunnel when none is given.
const BEHIND_TUNNEL_HTTPS_PORT: u16 = 3443;
/// How often the relay re-reads the tunnel's certificate, which the tunnel renews.
const TUNNEL_CERT_RELOAD_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// How often the relay looks for the tunnel's certificate before the tunnel has provisioned it.
const TUNNEL_CERT_WAIT_INTERVAL: Duration = Duration::from_secs(10);

/// Options of the relay node, as given to the node.
#[derive(Debug, Clone)]
pub struct RelayOptions {
	/// Local testing only: plain HTTP, without TLS and without QUIC address discovery.
	pub dev: bool,
	/// Public DNS name of the relay; clients reach it at `https://<hostname>`. Behind the tunnel
	/// it defaults to the tunnel's domain.
	pub hostname: Option<String>,
	/// Port of the plain HTTP listener; defaults to 80, or 3340 in dev mode.
	pub http_port: Option<u16>,
	/// Port of the HTTPS listener; defaults to 443, or 3443 on 127.0.0.1 behind the tunnel.
	pub https_port: Option<u16>,
	/// UDP port of QUIC address discovery.
	pub quic_port: u16,
	/// Directory where the Let's Encrypt certificate is cached.
	pub cert_dir: PathBuf,
	/// Contact email of the Let's Encrypt account.
	pub acme_email: Option<String>,
	/// Use the Let's Encrypt staging environment.
	pub acme_staging: bool,
	/// Per-client receive limit in bytes per second.
	pub client_rate: Option<u32>,
	/// Endpoints admitted without being registered on chain.
	pub allow: Vec<EndpointId>,
	/// UDP port of the node's own endpoint.
	pub endpoint_port: u16,
	/// Set when the node also runs the tunnel: the relay then sits behind it, unless in dev mode.
	pub tunnel: Option<TunnelCert>,
}

/// The tunnel's domain and the certificate it manages for it.
#[derive(Debug, Clone)]
pub struct TunnelCert {
	pub domain: Option<String>,
	pub cert_path: PathBuf,
	pub key_path: PathBuf,
}

/// Everything needed to start the relay node, see [`crate::tasks`].
pub struct RelaySetup {
	pub(crate) server: ServerConfig,
	/// Endpoints admitted without being registered on chain.
	pub(crate) allow: Vec<EndpointId>,
	/// Public DNS name of this relay, used to check that it is listed on chain.
	pub(crate) hostname: Option<String>,
	/// The node's own endpoint, which serves the registry.
	pub(crate) endpoint: EndpointSetup,
	pub(crate) behind_tunnel: Option<BehindTunnel>,
}

impl RelaySetup {
	/// Set when the relay runs behind the tunnel.
	pub fn behind_tunnel(&self) -> Option<&BehindTunnel> {
		self.behind_tunnel.as_ref()
	}
}

/// The relay behind the tunnel: the tunnel keeps port 443, passes the connections for `hostname`
/// on unchanged to `target`, and owns the certificate the relay serves.
#[derive(Debug, Clone)]
pub struct BehindTunnel {
	pub hostname: String,
	pub target: SocketAddr,
	/// The tunnel's ACME-managed certificate and key.
	pub cert_path: PathBuf,
	pub key_path: PathBuf,
}

/// Builds the relay setup from `options`.
pub fn build_config(options: RelayOptions) -> Result<RelaySetup, String> {
	let bind = |port: u16| SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
	let tunnel = options.tunnel.as_ref().filter(|_| !options.dev);
	let hostname = options
		.hostname
		.clone()
		.or_else(|| tunnel.and_then(|tunnel| tunnel.domain.clone()));

	let home_relay = if options.dev {
		format!("http://127.0.0.1:{}", options.http_port.unwrap_or(DEV_HTTP_PORT))
	} else {
		// Clients always reach the relay on 443.
		format!("https://{}", hostname.as_deref().ok_or("missing relay hostname")?)
	};
	let endpoint = EndpointSetup {
		port: options.endpoint_port,
		home_relay: home_relay
			.parse()
			.map_err(|e| format!("invalid relay URL {home_relay}: {e}"))?,
	};

	let mut behind = None;
	let mut relay = if options.dev {
		// Plain HTTP, no TLS: QUIC address discovery needs TLS, so it stays off.
		RelayConfig::new(bind(options.http_port.unwrap_or(DEV_HTTP_PORT)))
	} else if let Some(tunnel) = tunnel {
		// TLS is set up once the tunnel has its certificate, see `run`.
		let hostname = hostname.clone().ok_or("missing tunnel domain")?;
		let port = options.https_port.unwrap_or(BEHIND_TUNNEL_HTTPS_PORT);
		behind = Some(BehindTunnel {
			hostname,
			target: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
			cert_path: tunnel.cert_path.clone(),
			key_path: tunnel.key_path.clone(),
		});
		RelayConfig::new(bind(options.http_port.unwrap_or(HTTP_PORT)))
	} else {
		let hostname = hostname.clone().ok_or("missing relay hostname")?;
		let email = options.acme_email.clone().ok_or("missing Let's Encrypt contact email")?;

		let acme_config = AcmeConfig::letsencrypt(!options.acme_staging)
			.domains(vec![hostname])
			.contact(vec![format!("mailto:{email}")])
			.cache_path(options.cert_dir.clone());
		let server_config_builder = rustls::ServerConfig::builder_with_provider(Arc::new(
			rustls::crypto::ring::default_provider(),
		))
		.with_safe_default_protocol_versions()
		.map_err(|e| format!("TLS setup failed: {e}"))?
		.with_no_client_auth();

		let mut relay = RelayConfig::new(bind(options.http_port.unwrap_or(HTTP_PORT)));
		relay.tls = Some(TlsConfig::new(
			bind(options.https_port.unwrap_or(HTTPS_PORT)),
			CertConfig::LetsEncrypt { acme_config, server_config_builder },
		));
		relay
	};

	if let Some(rate) = options.client_rate {
		let rate = NonZeroU32::new(rate).ok_or("the client rate must be greater than 0")?;
		relay.limits.client_rx = Some(ClientRateLimit::new(rate));
	}

	let mut server = ServerConfig::default();
	server.relay = Some(relay);
	if !options.dev {
		// Reuses the relay's TLS certificate.
		server.quic = Some(QuicConfig::new(bind(options.quic_port)));
	}
	Ok(RelaySetup {
		server,
		allow: options.allow,
		hostname: if options.dev { None } else { hostname },
		endpoint,
		behind_tunnel: behind,
	})
}

/// Runs the relay until it stops, disconnecting the endpoints that `removed_endpoints` reports
/// and `access` no longer admits.
pub(crate) async fn run<C: ChainView>(
	mut config: ServerConfig,
	behind_tunnel: Option<BehindTunnel>,
	access: Arc<ChainAccessControl<C>>,
	mut removed_endpoints: impl Stream<Item = (C::Hash, Vec<EndpointId>)> + Unpin,
) {
	if let (Some(behind), Some(relay)) = (behind_tunnel, config.relay.as_mut()) {
		relay.tls = Some(tunnel_tls(&behind).await);
	}
	let mut server = match Server::spawn(config).await {
		Ok(server) => server,
		Err(e) => {
			log::error!(target: LOG_TARGET, "Failed to start the iroh relay: {e:?}");
			return;
		},
	};
	log::info!(
		target: LOG_TARGET,
		"iroh relay running (http: {:?}, https: {:?}, quic: {:?})",
		server.http_addr(),
		server.https_addr(),
		server.quic_addr(),
	);
	let clients = server.relay_service().map(|relay| relay.clients().clone());
	let result = loop {
		tokio::select! {
			result = server.join() => break result,
			Some((at, ids)) = removed_endpoints.next(), if clients.is_some() => {
				let clients = clients.as_ref().expect("checked by the select guard");
				disconnect_removed(clients, access.as_ref(), at, &ids);
			},
		}
	};
	match result {
		Ok(Ok(())) => log::warn!(target: LOG_TARGET, "iroh relay stopped"),
		Ok(Err(e)) => log::error!(target: LOG_TARGET, "iroh relay stopped with error: {e:?}"),
		Err(e) => log::error!(target: LOG_TARGET, "iroh relay task failed: {e:?}"),
	}
}

/// Ends the connections of the endpoints in `ids` that block `at` removed. Access is checked only
/// when an endpoint connects, so without this a removed endpoint keeps its connection.
pub(crate) fn disconnect_removed<C: ChainView>(
	clients: &Clients,
	access: &ChainAccessControl<C>,
	at: C::Hash,
	ids: &[EndpointId],
) {
	for id in ids.iter().filter(|id| access.is_removed(at, id)) {
		let Ok(endpoint) = iroh::EndpointId::from_bytes(id) else {
			continue;
		};
		if clients.disconnect(endpoint, None) {
			log::info!(target: LOG_TARGET, "Disconnected endpoint {endpoint}: removed on chain");
		}
	}
}

/// TLS of the relay behind the tunnel, with the tunnel's certificate re-read as the tunnel
/// renews it. Waits until the tunnel has provisioned the certificate.
async fn tunnel_tls(behind: &BehindTunnel) -> TlsConfig {
	let provider = rustls::crypto::ring::default_provider();
	let mut waiting_logged = false;
	let resolver = loop {
		match iroh_relay::server::reloading_resolver(
			&provider,
			behind.cert_path.clone(),
			behind.key_path.clone(),
			TUNNEL_CERT_RELOAD_INTERVAL,
		)
		.await
		{
			Ok(resolver) => break resolver,
			Err(e) => {
				if !waiting_logged {
					log::info!(
						target: LOG_TARGET,
						"Waiting for the tunnel's certificate at {}: {e:#}",
						behind.cert_path.display(),
					);
					waiting_logged = true;
				}
				tokio::time::sleep(TUNNEL_CERT_WAIT_INTERVAL).await;
			},
		}
	};
	let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
		.with_safe_default_protocol_versions()
		.expect("ring supports the default TLS versions")
		.with_no_client_auth()
		.with_cert_resolver(resolver);
	log::info!(
		target: LOG_TARGET,
		"Relay behind the tunnel on {}, with the certificate at {}",
		behind.target,
		behind.cert_path.display(),
	);
	TlsConfig::new(behind.target, CertConfig::Manual { server_config })
}

#[cfg(test)]
mod tests {
	use super::*;

	fn options() -> RelayOptions {
		RelayOptions {
			dev: false,
			hostname: Some("relay.example.com".into()),
			http_port: None,
			https_port: None,
			quic_port: DEFAULT_QUIC_PORT,
			cert_dir: "/tmp/p2p-relay/acme".into(),
			acme_email: Some("ops@example.com".into()),
			acme_staging: false,
			client_rate: None,
			allow: vec![],
			endpoint_port: DEFAULT_ENDPOINT_PORT,
			tunnel: None,
		}
	}

	fn tunnel(domain: &str) -> Option<TunnelCert> {
		Some(TunnelCert {
			domain: Some(domain.into()),
			cert_path: "/certs/cert.pem".into(),
			key_path: "/certs/key.pem".into(),
		})
	}

	#[test]
	fn default_ports() {
		let setup = build_config(options()).unwrap();
		let relay = setup.server.relay.unwrap();
		assert_eq!(relay.http_bind_addr.port(), 80);
		assert_eq!(relay.tls.unwrap().https_bind_addr.port(), 443);
		assert_eq!(setup.server.quic.unwrap().bind_addr.port(), 7842);
		assert_eq!(setup.endpoint.port, 7843);
		assert_eq!(setup.endpoint.home_relay.as_str(), "https://relay.example.com/");
	}

	#[test]
	fn docker_ports() {
		let setup = build_config(RelayOptions {
			http_port: Some(8080),
			https_port: Some(8443),
			..options()
		})
		.unwrap();
		let relay = setup.server.relay.unwrap();
		assert_eq!(relay.http_bind_addr.port(), 8080);
		assert_eq!(relay.tls.unwrap().https_bind_addr.port(), 8443);
	}

	#[test]
	fn behind_the_tunnel_the_relay_takes_the_tunnel_domain() {
		let setup = build_config(RelayOptions {
			hostname: None,
			acme_email: None,
			tunnel: tunnel("relay.example.com"),
			..options()
		})
		.unwrap();
		let behind = setup.behind_tunnel().unwrap();
		assert_eq!(behind.hostname, "relay.example.com");
		assert_eq!(behind.target, SocketAddr::from((Ipv4Addr::LOCALHOST, 3443)));
		assert_eq!(behind.cert_path, PathBuf::from("/certs/cert.pem"));
		assert_eq!(setup.hostname.as_deref(), Some("relay.example.com"));
		// TLS comes from the tunnel's certificate once it exists.
		assert!(setup.server.relay.unwrap().tls.is_none());
	}

	#[test]
	fn dev_mode_ignores_the_tunnel() {
		let setup = build_config(RelayOptions {
			dev: true,
			hostname: None,
			tunnel: tunnel("relay.example.com"),
			..options()
		})
		.unwrap();
		assert!(setup.behind_tunnel().is_none());
		assert!(setup.hostname.is_none());
		assert!(setup.server.quic.is_none());
		assert_eq!(setup.server.relay.unwrap().http_bind_addr.port(), 3340);
	}
}
