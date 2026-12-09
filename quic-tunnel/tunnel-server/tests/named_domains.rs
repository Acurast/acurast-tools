//! Named domains (`<label>.<zone>`) and terminating agents on demand, against
//! hand-rolled H2 agents.

mod common;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use common::*;
use rustls::pki_types::ServerName;
use tunnel_common::{CTRL_REJECT_PATH, H2KeepAlive, MAX_CTRL_FRAME, collect_h2_body};
use tunnel_server::{AgentControl, AuthHandler, AuthRequest};

/// `(domain, named)` of every request the handler saw.
type Seen = Arc<Mutex<Vec<(String, bool)>>>;

/// A handler that allows every agent and records what it saw.
fn recording_handler(seen: Seen) -> AuthHandler {
    Arc::new(move |req: Arc<AuthRequest>| {
        seen.lock().unwrap().push((req.domain.clone(), req.named));
        Box::pin(async { Ok(None) })
    })
}

/// A relay with `auth_handler` and `agent_control`. Agents here are not polled
/// continuously, so PING liveness is kept out of the way.
fn start_relay(auth_handler: Option<AuthHandler>, agent_control: Option<AgentControl>) -> Relay {
    Relay::start(|config| {
        config.h2_keepalive = H2KeepAlive::default();
        config.auth_handler = auth_handler;
        config.agent_control = agent_control;
    })
}

/// Expects the relay's `/_ctrl/reject` carrying `reason`, and answers it.
async fn assert_rejected(conn: &mut AgentConn, reason: &str) {
    let (req, resp) = next_request(conn, CTRL_REJECT_PATH).await;
    let body = collect_h2_body(req.into_body(), MAX_CTRL_FRAME)
        .await
        .expect("reject body");
    assert_eq!(String::from_utf8_lossy(&body), reason);
    reply(resp, b"");
}

/// Announces `label.localhost`, signed by a fresh identity.
fn named(label: &str) -> (String, Vec<u8>) {
    let domain = format!("{label}.localhost");
    let sig = sign_domain(&p256_key(), &domain);
    (domain, sig)
}

/// Completes the key-auth step with a cached cert, so the agent is registered.
async fn finish_registration(conn: &mut AgentConn) {
    let (_, resp) = next_request(conn, "/_ctrl/key_auth").await;
    reply(resp, b"");
    // Registration follows the reply; give it a moment while polling.
    assert_open(conn, Duration::from_millis(200), "registering agent").await;
}

/// Opens a public TLS connection for `host` and expects the relay to proxy it
/// to `conn` as a tunnel stream.
async fn assert_routes(pub_port: u16, host: &str, conn: &mut AgentConn) {
    let host = host.to_string();
    let probe = tokio::spawn(async move {
        let tcp = connect_retrying(pub_port).await;
        let name = ServerName::try_from(host).expect("name");
        let _ = tls_connector(None, b"").connect(name, tcp).await;
    });
    let _ = next_request(conn, "/").await;
    probe.abort();
}

#[tokio::test]
async fn named_domain_is_refused_without_an_auth_handler() {
    let relay = start_relay(None, None);
    let api_port = relay.api_port;
    {
        let (domain, sig) = named("myapp");
        let mut conn = agent_announce(api_port, &domain, &sig).await;
        assert_rejected(
            &mut conn,
            "unauthorized: named domains need an auth handler",
        )
        .await;
    }
    relay.stop().await;
}

#[tokio::test]
async fn named_domain_routes_and_terminate_disconnects_only_matching_agents() {
    let seen: Seen = Default::default();
    let control = AgentControl::new();
    let relay = start_relay(Some(recording_handler(seen.clone())), Some(control.clone()));
    let (api_port, pub_port) = (relay.api_port, relay.pub_port);
    {
        // Mixed case and a root dot: routed and authorized in normalized form.
        let announced = "MyApp.localhost.";
        let sig = sign_domain(&p256_key(), announced);
        let mut named_agent = agent_announce(api_port, announced, &sig).await;
        finish_registration(&mut named_agent).await;

        let (hex_domain, hex_sig) = identity_proof(&p256_key());
        let mut hex_agent = agent_announce(api_port, &hex_domain, &hex_sig).await;
        finish_registration(&mut hex_agent).await;

        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                ("myapp.localhost".to_string(), true),
                (hex_domain.clone(), false)
            ]
        );
        assert_routes(pub_port, "myapp.localhost", &mut named_agent).await;
        assert_routes(pub_port, &hex_domain, &mut hex_agent).await;

        let terminated = control.terminate(|req| req.named && req.domain == "myapp.localhost");
        assert_eq!(terminated, 1);
        assert_rejected(&mut named_agent, "unauthorized: terminated").await;
        assert_closed(&mut named_agent, "terminated named agent").await;
        assert_open(&mut hex_agent, Duration::from_secs(1), "hex agent").await;
    }
    relay.stop().await;
}

#[tokio::test]
async fn terminate_reaches_an_agent_not_yet_registered() {
    let control = AgentControl::new();
    let relay = start_relay(
        Some(recording_handler(Default::default())),
        Some(control.clone()),
    );
    let api_port = relay.api_port;
    {
        // Authorized, then parked in the ACME wait: not yet routable.
        let (domain, sig) = named("myapp");
        let mut conn = agent_announce(api_port, &domain, &sig).await;
        let (_, resp) = next_request(&mut conn, "/_ctrl/key_auth").await;
        reply(resp, b"test-key-authorization");
        let (_, _done) = next_request(&mut conn, "/_ctrl/done").await;

        assert_eq!(control.terminate(|_| true), 1);
        assert_rejected(&mut conn, "unauthorized: terminated").await;
        assert_closed(&mut conn, "agent in the ACME wait").await;
        // Gone from the control once its connection ended.
        tokio::time::timeout(STEP_TIMEOUT, async {
            while control.terminate(|_| true) != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("agent still tracked after its connection ended");
    }
    relay.stop().await;
}
