//! The relay's H2 ACME wait against a hand-rolled agent: a live agent stays
//! registered for challenges, a silent one is dropped by PING liveness.

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::*;
use rustls::pki_types::ServerName;

/// Connects an agent and walks it into the ACME wait: authenticated, a
/// non-empty key_auth sent, `/_ctrl/done` received and left unanswered.
async fn agent_in_acme_wait(api_port: u16) -> (AgentConn, String, h2::server::SendResponse<Bytes>) {
    let (domain, sig) = identity_proof(&p256_key());
    let mut conn = agent_announce(api_port, &domain, &sig).await;
    let (_, resp) = next_request(&mut conn, "/_ctrl/key_auth").await;
    reply(resp, b"test-key-authorization");
    let (_, done) = next_request(&mut conn, "/_ctrl/done").await;
    (conn, domain, done)
}

#[tokio::test]
async fn relay_drops_an_agent_that_goes_silent_during_the_acme_wait() {
    let relay = Relay::start(|_| {});
    let pub_port = relay.pub_port;

    let (mut conn, domain, _done) = agent_in_acme_wait(relay.api_port).await;

    // Live agent: polling answers the PINGs, so several intervals pass unharmed.
    assert_open(&mut conn, Duration::from_secs(1), "live agent").await;

    // Still registered for challenges: an acme-tls/1 hello reaches the agent.
    let probe = tokio::spawn(async move {
        let tcp = connect_retrying(pub_port).await;
        let name = ServerName::try_from(domain).expect("name");
        let _ = tls_connector(None, b"acme-tls/1").connect(name, tcp).await;
    });
    let (_, resp) = next_request(&mut conn, "/_ctrl/alpn").await;
    drop(resp);
    probe.abort();

    // Silent agent: socket open, nothing polled, PINGs unanswered.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_closed(&mut conn, "silent agent in the ACME wait").await;

    relay.stop().await;
}
