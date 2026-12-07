//! Notices of new job assignments. On every finalized block the relay node tells the processors
//! it is a home registry of which jobs were assigned to them, so they need not poll the chain.
//! Each processor has two home registries, so it gets the notice twice at most.

use std::{sync::Arc, time::Duration};

use acurast_p2p_proto::{
	frame::{self, HEADER_LEN},
	hash::home_registries,
	messages::{AssignmentNotice, AssignmentNoticeReply, Record},
	EndpointId, ALPN_ASSIGNMENTS, CLOSE_NORMAL, MAX_FRAME, REGISTRY_REPLICAS,
};
use acurast_p2p_registry::Registry;
use futures::{Stream, StreamExt};
use iroh::{Endpoint, EndpointAddr, EndpointId as IrohEndpointId, RelayUrl};

use crate::{AssignmentNotices, ChainView};

const LOG_TARGET: &str = "p2p-assignments";
/// Longest one attempt may take, from connecting to the processor to its reply.
const NOTICE_TIMEOUT: Duration = Duration::from_secs(8);
/// Pauses before the second and third attempt. A processor may have just changed network or
/// restarted: by then its registry record usually carries its new address. All attempts end within
/// about 30 seconds, while the processor can still acknowledge most assignments in time.
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(4)];

/// Sends the assignment notices of every block in `finalized_blocks` until the stream ends.
pub(crate) async fn run<C: ChainView>(
	endpoint: Endpoint,
	registry: Registry,
	chain: Arc<C>,
	mut finalized_blocks: impl Stream<Item = C::Hash> + Unpin,
) {
	let own_id = *endpoint.id().as_bytes();
	while let Some(at) = finalized_blocks.next().await {
		if let Err(e) = notify_block(&endpoint, &registry, chain.as_ref(), own_id, at) {
			log::debug!(target: LOG_TARGET, "No assignment notices for block {at}: {e}");
		}
	}
}

fn notify_block<C: ChainView>(
	endpoint: &Endpoint,
	registry: &Registry,
	chain: &C,
	own_id: EndpointId,
	at: C::Hash,
) -> Result<(), String> {
	let notices = chain.assignment_notices(at)?;
	if notices.is_empty() {
		return Ok(());
	}
	let relays: Vec<EndpointId> = chain.relay_nodes(at)?.into_iter().map(|node| node.id).collect();
	let block = chain.block_number(at)?;

	for (target, jobs) in notices_to_send(own_id, notices, &relays) {
		let notice = AssignmentNotice { block, jobs };
		tokio::spawn(send(endpoint.clone(), registry.clone(), target, notice));
	}
	Ok(())
}

/// The notices this node sends: those for the endpoints it is a home registry of.
fn notices_to_send(
	own_id: EndpointId,
	notices: AssignmentNotices,
	relays: &[EndpointId],
) -> AssignmentNotices {
	notices
		.into_iter()
		.filter(|(target, _)| home_registries(target, relays, REGISTRY_REPLICAS).contains(&own_id))
		.collect()
}

/// Why an attempt to deliver a notice failed.
enum Attempt {
	/// The processor answered with an error: trying again would not change its answer.
	Refused(String),
	/// The processor could not be reached; a later attempt may succeed.
	Unreachable(String),
}

/// Sends `notice` to `target` until it acknowledges it, trying up to `1 + RETRY_DELAYS.len()`
/// times and reading its address from the registry before each attempt.
async fn send(
	endpoint: Endpoint,
	registry: Registry,
	target: EndpointId,
	notice: AssignmentNotice,
) {
	let id = hex::encode(target);
	let (jobs, block) = (notice.jobs.len(), notice.block);
	let mut delays = RETRY_DELAYS.iter();
	loop {
		let failure = match attempt(&endpoint, &registry, &target, &notice).await {
			Ok(()) => {
				log::info!(
					target: LOG_TARGET,
					"Notified {id} of {jobs} job(s) assigned in block {block}",
				);
				return;
			},
			Err(Attempt::Refused(e)) => {
				log::warn!(target: LOG_TARGET, "{id} refused the notice of block {block}: {e}");
				return;
			},
			Err(Attempt::Unreachable(e)) => e,
		};
		match delays.next() {
			Some(delay) => {
				log::debug!(target: LOG_TARGET, "Notice to {id} failed, retrying: {failure}");
				tokio::time::sleep(*delay).await;
			},
			None => {
				log::warn!(
					target: LOG_TARGET,
					"Gave up notifying {id} of {jobs} job(s) assigned in block {block}: {failure}",
				);
				return;
			},
		}
	}
}

async fn attempt(
	endpoint: &Endpoint,
	registry: &Registry,
	target: &EndpointId,
	notice: &AssignmentNotice,
) -> Result<(), Attempt> {
	let record = registry
		.lookup(target)
		.ok_or_else(|| Attempt::Unreachable("no registry record".into()))?;
	match tokio::time::timeout(NOTICE_TIMEOUT, deliver(endpoint, &record, notice)).await {
		Ok(Ok(AssignmentNoticeReply::Ok)) => Ok(()),
		Ok(Ok(AssignmentNoticeReply::Err(e))) => Err(Attempt::Refused(format!("{e:?}"))),
		Ok(Err(e)) => Err(Attempt::Unreachable(e)),
		Err(_) => Err(Attempt::Unreachable("timed out".into())),
	}
}

async fn deliver(
	endpoint: &Endpoint,
	record: &Record,
	notice: &AssignmentNotice,
) -> Result<AssignmentNoticeReply, String> {
	let conn = endpoint
		.connect(endpoint_addr(record)?, ALPN_ASSIGNMENTS)
		.await
		.map_err(|e| e.to_string())?;
	let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
	let bytes = frame::encode(notice).map_err(|e| e.to_string())?;
	send.write_all(&bytes).await.map_err(|e| e.to_string())?;
	send.finish().map_err(|e| e.to_string())?;
	let reply = recv.read_to_end(HEADER_LEN + MAX_FRAME).await.map_err(|e| e.to_string())?;
	let (reply, _) = frame::decode::<AssignmentNoticeReply>(&reply).map_err(|e| e.to_string())?;
	conn.close(CLOSE_NORMAL.into(), b"done");
	Ok(reply)
}

/// Address of the endpoint of `record`: its home relay and direct addresses.
fn endpoint_addr(record: &Record) -> Result<EndpointAddr, String> {
	let id = IrohEndpointId::from_bytes(&record.id).map_err(|e| e.to_string())?;
	let mut addr = EndpointAddr::new(id);
	if let Some(url) = &record.relay_url {
		addr = addr.with_relay_url(url.parse::<RelayUrl>().map_err(|e| e.to_string())?);
	}
	for direct in &record.direct {
		addr = addr.with_ip_addr(*direct);
	}
	Ok(addr)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn only_home_registries_send_the_notice() {
		let relays: Vec<EndpointId> = (1..=5).map(|i| [i; 32]).collect();
		let target = [42; 32];
		let homes = home_registries(&target, &relays, REGISTRY_REPLICAS);
		let notices = || vec![(target, vec![vec![7]])];

		for relay in &relays {
			let sent = notices_to_send(*relay, notices(), &relays);
			assert_eq!(!sent.is_empty(), homes.contains(relay), "relay {}", relay[0]);
		}
		assert_eq!(homes.len(), REGISTRY_REPLICAS);
	}

	#[test]
	fn a_node_not_listed_as_relay_sends_nothing() {
		let relays: Vec<EndpointId> = (1..=3).map(|i| [i; 32]).collect();

		assert!(notices_to_send([9; 32], vec![([42; 32], vec![vec![7]])], &relays).is_empty());
	}

	#[test]
	fn endpoint_address_comes_from_the_record() {
		let id = *iroh::SecretKey::from_bytes(&[3; 32]).public().as_bytes();
		let record = Record {
			id,
			seq: 1,
			relay_url: Some("https://relay.example.com".into()),
			direct: vec!["192.168.1.14:4000".parse().unwrap()],
			namespaces: vec![],
			expires_in_secs: 600,
		};

		let addr = endpoint_addr(&record).unwrap();

		assert_eq!(addr.relay_urls().count(), 1);
		assert_eq!(addr.ip_addrs().copied().collect::<Vec<_>>(), record.direct);
	}
}
