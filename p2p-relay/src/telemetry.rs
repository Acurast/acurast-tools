//! Network reports of processors. Every processor sends one to the relay node of its home relay
//! every 30 minutes; the node keeps the latest per processor and exposes Prometheus metrics of
//! the whole set: how many processors reach their relay, how many can only use the relay, how
//! often their connections get a direct path. The report of each processor is only logged
//! (target `p2p-telemetry`, debug level), so the metrics have no per-processor labels.

use std::{
	collections::HashMap,
	sync::{Arc, Mutex},
	time::{Duration, Instant},
};

use acurast_p2p_proto::{
	frame::{self, HEADER_LEN},
	messages::{NetworkReport, TelemetryError, TelemetryPlatform, TelemetryReply, TelemetryReport},
	CLOSE_NORMAL, ERR_PROTOCOL, MAX_FRAME, MAX_STATUS_TEXT_LEN, ROLE_PROCESSOR,
	TELEMETRY_INTERVAL_SECS, TELEMETRY_MIN_INTERVAL_SECS,
};
use acurast_p2p_registry::RoleSource;
use iroh::{
	endpoint::Connection,
	protocol::{AcceptError, ProtocolHandler},
};
use prometheus::{
	core::{AtomicF64 as F64, AtomicU64 as U64, Collector, GenericCounterVec, GenericGaugeVec},
	Error as PrometheusError, Opts, Registry,
};

use crate::{ChainView, EndpointId};

type CounterVec<P> = GenericCounterVec<P>;
type GaugeVec<P> = GenericGaugeVec<P>;

const LOG_TARGET: &str = "p2p-telemetry";
/// How long the node waits for the processor to close the connection after the reply.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
/// A processor whose latest report is older than this is no longer counted in the metrics.
const REPORT_EXPIRY: Duration = Duration::from_secs(2 * TELEMETRY_INTERVAL_SECS + 5 * 60);
/// Minimum time between two drops of old reports, each followed by a recomputation of the
/// per-group gauges.
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Serves `acurast/telemetry/1`: accepts the reports of processors.
pub struct Telemetry<C> {
	chain: Arc<C>,
	roles: Arc<dyn RoleSource>,
	state: Arc<Mutex<State>>,
	metrics: Option<Metrics>,
}

impl<C> Clone for Telemetry<C> {
	fn clone(&self) -> Self {
		Self {
			chain: self.chain.clone(),
			roles: self.roles.clone(),
			state: self.state.clone(),
			metrics: self.metrics.clone(),
		}
	}
}

impl<C> std::fmt::Debug for Telemetry<C> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Telemetry").finish_non_exhaustive()
	}
}

/// The latest report of every processor, and when old reports were last dropped.
#[derive(Default)]
struct State {
	latest: HashMap<EndpointId, (Instant, TelemetryReport)>,
	refreshed: Option<Instant>,
}

impl<C: ChainView> Telemetry<C> {
	/// Accepts the reports of endpoints with the processor role read from `roles`. Registers its
	/// metrics in `registry` if the node exposes Prometheus metrics.
	pub fn new(chain: Arc<C>, roles: Arc<dyn RoleSource>, registry: Option<&Registry>) -> Self {
		let metrics = registry.and_then(|registry| match Metrics::register(registry) {
			Ok(metrics) => Some(metrics),
			Err(e) => {
				log::warn!(target: LOG_TARGET, "Cannot register the P2P telemetry metrics: {e}");
				None
			},
		});
		Self { chain, roles, state: Default::default(), metrics }
	}

	/// The reply to `report` of the endpoint `from` at `now`, storing the report if it is accepted.
	fn handle(&self, from: EndpointId, report: &TelemetryReport, now: Instant) -> TelemetryReply {
		let reply = self.check(from, report, now);
		if let Some(metrics) = &self.metrics {
			metrics.reports.with_label_values(&[result_label(&reply)]).inc();
		}
		if reply != TelemetryReply::Ok {
			return reply;
		}
		let mut state = self.state.lock().expect("telemetry lock poisoned");
		state.latest.insert(from, (now, report.clone()));
		if let Some(metrics) = &self.metrics {
			metrics.count_connections(report);
		}
		// Old reports are dropped with or without metrics: the map also serves `TooOften`.
		if state.refreshed.is_none_or(|at| now.duration_since(at) >= REFRESH_INTERVAL) {
			state
				.latest
				.retain(|_, (received, _)| now.duration_since(*received) < REPORT_EXPIRY);
			if let Some(metrics) = &self.metrics {
				metrics.set_processors(state.latest.values().map(|(_, report)| report));
			}
			state.refreshed = Some(now);
		}
		reply
	}

	fn check(&self, from: EndpointId, report: &TelemetryReport, now: Instant) -> TelemetryReply {
		let is_processor = self.roles.roles(&from).is_ok_and(|roles| roles & ROLE_PROCESSOR != 0);
		if !is_processor {
			return TelemetryReply::Err(TelemetryError::Forbidden);
		}
		if report.app_version.len() > MAX_STATUS_TEXT_LEN {
			return TelemetryReply::Err(TelemetryError::Invalid);
		}
		let min_interval = Duration::from_secs(TELEMETRY_MIN_INTERVAL_SECS);
		let previous = self
			.state
			.lock()
			.expect("telemetry lock poisoned")
			.latest
			.get(&from)
			.map(|e| e.0);
		if previous.is_some_and(|at| now.duration_since(at) < min_interval) {
			return TelemetryReply::Err(TelemetryError::TooOften);
		}
		TelemetryReply::Ok
	}

	/// Logs the accepted report with the account of the processor.
	fn log(&self, from: EndpointId, report: &TelemetryReport) {
		if !log::log_enabled!(target: LOG_TARGET, log::Level::Debug) {
			return;
		}
		let processor = match self.chain.endpoint_owner(self.chain.best_hash(), &from) {
			Ok(Some(account)) => account,
			Ok(None) => "unknown".into(),
			Err(e) => format!("unknown ({e})"),
		};
		log::debug!(
			target: LOG_TARGET,
			"Report of processor {processor} (endpoint {}): {} {}, network {}, home relay {}, \
			 connections {} direct / {} relayed, average time to direct {}",
			hex::encode(from),
			platform_label(report.platform),
			report.app_version,
			network_label(&report.network),
			if report.home_relay_connected { "connected" } else { "disconnected" },
			report.connections.direct,
			report.connections.relayed,
			report
				.connections
				.avg_time_to_direct_ms
				.map_or_else(|| "-".into(), |ms| format!("{ms} ms")),
		);
	}

	async fn receive(&self, conn: &Connection) {
		let Ok((mut send, mut recv)) = conn.accept_bi().await else {
			return;
		};
		let Ok(bytes) = recv.read_to_end(HEADER_LEN + MAX_FRAME).await else {
			conn.close(ERR_PROTOCOL.into(), b"protocol");
			return;
		};
		let report = match frame::decode::<TelemetryReport>(&bytes) {
			Ok((report, used)) if used == bytes.len() => report,
			_ => {
				conn.close(ERR_PROTOCOL.into(), b"protocol");
				return;
			},
		};
		let from = *conn.remote_id().as_bytes();
		let reply = self.handle(from, &report, Instant::now());
		if let Ok(bytes) = frame::encode(&reply) {
			let _ = send.write_all(&bytes).await;
			let _ = send.finish();
		}
		if reply == TelemetryReply::Ok {
			self.log(from, &report);
		}
		// The processor closes the connection once it has read the reply.
		if tokio::time::timeout(CLOSE_TIMEOUT, conn.closed()).await.is_err() {
			conn.close(CLOSE_NORMAL.into(), b"done");
		}
	}
}

impl<C: ChainView> ProtocolHandler for Telemetry<C> {
	async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
		self.receive(&conn).await;
		Ok(())
	}
}

/// Prometheus metrics of the reports.
#[derive(Clone)]
struct Metrics {
	/// Reports received, by result.
	reports: CounterVec<U64>,
	/// Processors with a recent report, by platform, app version, network and home relay state.
	processors: GaugeVec<U64>,
	/// Connections of processors to other processors and managers, by platform and path.
	connections: CounterVec<U64>,
	/// Sum of the times to the first direct path of the direct connections, by platform. Divided
	/// by the direct connections it gives the average.
	time_to_direct: CounterVec<F64>,
}

impl Metrics {
	fn register(registry: &Registry) -> Result<Self, PrometheusError> {
		Ok(Self {
			reports: register(
				CounterVec::new(
					Opts::new(
						"acurast_p2p_telemetry_reports",
						"Network reports received by result",
					),
					&["result"],
				)?,
				registry,
			)?,
			processors: register(
				GaugeVec::new(
					Opts::new(
						"acurast_p2p_processors",
						"Processors with a network report in the last hour, by platform, app \
						 version, network type and home relay connection",
					),
					&["platform", "app_version", "network", "home_relay"],
				)?,
				registry,
			)?,
			connections: register(
				CounterVec::new(
					Opts::new(
						"acurast_p2p_connections",
						"Connections of processors to other processors and managers, by path",
					),
					&["platform", "path"],
				)?,
				registry,
			)?,
			time_to_direct: register(
				CounterVec::new(
					Opts::new(
						"acurast_p2p_time_to_direct_seconds",
						"Sum of the times to the first direct path of direct connections",
					),
					&["platform"],
				)?,
				registry,
			)?,
		})
	}

	fn count_connections(&self, report: &TelemetryReport) {
		let platform = platform_label(report.platform);
		let stats = &report.connections;
		self.connections
			.with_label_values(&[platform, "direct"])
			.inc_by(stats.direct.into());
		self.connections
			.with_label_values(&[platform, "relayed"])
			.inc_by(stats.relayed.into());
		if let Some(avg_ms) = stats.avg_time_to_direct_ms {
			let total_secs = f64::from(avg_ms) * f64::from(stats.direct) / 1000.0;
			self.time_to_direct.with_label_values(&[platform]).inc_by(total_secs);
		}
	}

	fn set_processors<'a>(&self, reports: impl Iterator<Item = &'a TelemetryReport>) {
		let mut groups: HashMap<[&str; 4], u64> = HashMap::new();
		for report in reports {
			let key = [
				platform_label(report.platform),
				report.app_version.as_str(),
				network_label(&report.network),
				if report.home_relay_connected { "connected" } else { "disconnected" },
			];
			*groups.entry(key).or_default() += 1;
		}
		self.processors.reset();
		for (labels, count) in groups {
			self.processors.with_label_values(&labels).set(count);
		}
	}
}

/// Registers `metric` in `registry` and returns it.
fn register<T: Clone + Collector + 'static>(
	metric: T,
	registry: &Registry,
) -> Result<T, PrometheusError> {
	registry.register(Box::new(metric.clone()))?;
	Ok(metric)
}

fn platform_label(platform: TelemetryPlatform) -> &'static str {
	match platform {
		TelemetryPlatform::Android => "android",
		TelemetryPlatform::Ios => "ios",
		TelemetryPlatform::Other => "other",
	}
}

/// Network type: `open` (direct paths likely), `symmetric_nat` or `no_udp` (relay only),
/// `unknown` (no network check yet).
fn network_label(network: &Option<NetworkReport>) -> &'static str {
	match network {
		None => "unknown",
		Some(n) if !n.udp_v4 && !n.udp_v6 => "no_udp",
		Some(n) if n.symmetric_nat == Some(true) => "symmetric_nat",
		Some(_) => "open",
	}
}

fn result_label(reply: &TelemetryReply) -> &'static str {
	match reply {
		TelemetryReply::Ok => "ok",
		TelemetryReply::Err(TelemetryError::Forbidden) => "forbidden",
		TelemetryReply::Err(TelemetryError::TooOften) => "too_often",
		TelemetryReply::Err(TelemetryError::Invalid) => "invalid",
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use acurast_p2p_proto::messages::ConnectionStats;

	use crate::{AssignmentNotices, RelayNodeInfo};

	struct NoChain;

	impl ChainView for NoChain {
		type Hash = u64;

		fn best_hash(&self) -> u64 {
			0
		}
		fn is_known(&self, _: u64, _: &EndpointId) -> Result<bool, String> {
			unreachable!()
		}
		fn roles(&self, _: u64, _: &EndpointId) -> Result<u8, String> {
			unreachable!()
		}
		fn relay_nodes(&self, _: u64) -> Result<Vec<RelayNodeInfo>, String> {
			unreachable!()
		}
		fn block_number(&self, _: u64) -> Result<u32, String> {
			unreachable!()
		}
		fn assignment_notices(&self, _: u64) -> Result<AssignmentNotices, String> {
			unreachable!()
		}
		fn endpoint_owner(&self, _: u64, _: &EndpointId) -> Result<Option<String>, String> {
			Ok(None)
		}
	}

	/// `[1; 32]` is a processor, every other endpoint only registered.
	struct Roles1IsProcessor;

	impl RoleSource for Roles1IsProcessor {
		fn roles(&self, id: &[u8; 32]) -> Result<u8, String> {
			Ok(if id == &[1; 32] { ROLE_PROCESSOR | 1 } else { 1 })
		}
	}

	fn report(network: Option<NetworkReport>, direct: u32, relayed: u32) -> TelemetryReport {
		TelemetryReport {
			platform: TelemetryPlatform::Android,
			app_version: "1.0 (1)".into(),
			network,
			home_relay_connected: true,
			connections: ConnectionStats {
				direct,
				relayed,
				avg_time_to_direct_ms: (direct > 0).then_some(500),
			},
		}
	}

	fn open() -> Option<NetworkReport> {
		Some(NetworkReport {
			udp_v4: true,
			udp_v6: false,
			global_v4: true,
			global_v6: false,
			symmetric_nat: Some(false),
		})
	}

	fn telemetry(registry: &Registry) -> Telemetry<NoChain> {
		Telemetry::new(Arc::new(NoChain), Arc::new(Roles1IsProcessor), Some(registry))
	}

	#[test]
	fn only_processors_may_report_and_not_too_often() {
		let registry = Registry::new();
		let telemetry = telemetry(&registry);
		let now = Instant::now();

		assert_eq!(
			telemetry.handle([2; 32], &report(open(), 0, 0), now),
			TelemetryReply::Err(TelemetryError::Forbidden)
		);
		assert_eq!(telemetry.handle([1; 32], &report(open(), 0, 0), now), TelemetryReply::Ok);
		assert_eq!(
			telemetry.handle([1; 32], &report(open(), 0, 0), now + Duration::from_secs(60)),
			TelemetryReply::Err(TelemetryError::TooOften)
		);
		let later = now + Duration::from_secs(TELEMETRY_MIN_INTERVAL_SECS);
		assert_eq!(telemetry.handle([1; 32], &report(open(), 0, 0), later), TelemetryReply::Ok);

		let mut invalid = report(open(), 0, 0);
		invalid.app_version = "x".repeat(MAX_STATUS_TEXT_LEN + 1);
		let much_later = later + Duration::from_secs(TELEMETRY_MIN_INTERVAL_SECS);
		assert_eq!(
			telemetry.handle([1; 32], &invalid, much_later),
			TelemetryReply::Err(TelemetryError::Invalid)
		);

		let metrics = telemetry.metrics.as_ref().unwrap();
		assert_eq!(metrics.reports.with_label_values(&["ok"]).get(), 2);
		assert_eq!(metrics.reports.with_label_values(&["forbidden"]).get(), 1);
		assert_eq!(metrics.reports.with_label_values(&["too_often"]).get(), 1);
		assert_eq!(metrics.reports.with_label_values(&["invalid"]).get(), 1);
	}

	#[test]
	fn old_reports_are_dropped_without_metrics() {
		let telemetry = Telemetry::new(Arc::new(NoChain), Arc::new(Roles1IsProcessor), None);
		let now = Instant::now();
		telemetry.handle([1; 32], &report(open(), 0, 0), now);
		assert_eq!(telemetry.state.lock().unwrap().latest.len(), 1);

		// Another processor reports after the first one's report expired.
		struct AllProcessors;
		impl RoleSource for AllProcessors {
			fn roles(&self, _: &[u8; 32]) -> Result<u8, String> {
				Ok(ROLE_PROCESSOR | 1)
			}
		}
		let telemetry = Telemetry { roles: Arc::new(AllProcessors), ..telemetry };
		telemetry.handle([2; 32], &report(open(), 0, 0), now + REPORT_EXPIRY);
		let state = telemetry.state.lock().unwrap();
		assert_eq!(state.latest.keys().collect::<Vec<_>>(), vec![&[2; 32]]);
	}

	#[test]
	fn metrics_count_connections_and_processors_by_group() {
		let registry = Registry::new();
		let telemetry = telemetry(&registry);
		telemetry.handle([1; 32], &report(open(), 3, 1), Instant::now());

		let metrics = telemetry.metrics.as_ref().unwrap();
		assert_eq!(metrics.connections.with_label_values(&["android", "direct"]).get(), 3);
		assert_eq!(metrics.connections.with_label_values(&["android", "relayed"]).get(), 1);
		assert_eq!(metrics.time_to_direct.with_label_values(&["android"]).get(), 1.5);
		assert_eq!(
			metrics
				.processors
				.with_label_values(&["android", "1.0 (1)", "open", "connected"])
				.get(),
			1
		);
	}

	#[test]
	fn processor_gauges_group_the_latest_reports_and_drop_old_ones() {
		let registry = Registry::new();
		let metrics = Metrics::register(&registry).unwrap();
		let symmetric = Some(NetworkReport { symmetric_nat: Some(true), ..open().unwrap() });
		let reports = [report(open(), 0, 0), report(open(), 0, 0), report(symmetric, 0, 0)];
		metrics.set_processors(reports.iter());
		let gauge = |network| {
			metrics
				.processors
				.with_label_values(&["android", "1.0 (1)", network, "connected"])
				.get()
		};
		assert_eq!(gauge("open"), 2);
		assert_eq!(gauge("symmetric_nat"), 1);

		metrics.set_processors(reports[2..].iter());
		assert_eq!(gauge("open"), 0);
		assert_eq!(gauge("symmetric_nat"), 1);
	}

	#[test]
	fn network_types() {
		assert_eq!(network_label(&None), "unknown");
		assert_eq!(network_label(&open()), "open");
		let no_udp = NetworkReport { udp_v4: false, udp_v6: false, ..open().unwrap() };
		assert_eq!(network_label(&Some(no_udp)), "no_udp");
		let symmetric = NetworkReport { symmetric_nat: Some(true), ..open().unwrap() };
		assert_eq!(network_label(&Some(symmetric)), "symmetric_nat");
		let unmeasured = NetworkReport { symmetric_nat: None, ..open().unwrap() };
		assert_eq!(network_label(&Some(unmeasured)), "open");
	}
}
