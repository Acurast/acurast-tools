//! Helpers for driving the relay with a hand-rolled H2 agent.
#![allow(dead_code)]

use std::{
    collections::HashSet,
    net::{Ipv4Addr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use bytes::Bytes;
use p256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use rcgen::SigningKey;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tunnel_common::{H2KeepAlive, NoVerify};
use tunnel_server::ServerConfig;

pub const KEEPALIVE: H2KeepAlive = H2KeepAlive {
    interval: Duration::from_millis(200),
    timeout: Duration::from_millis(300),
};
pub const STEP_TIMEOUT: Duration = Duration::from_secs(5);

pub type AgentConn = h2::server::Connection<TlsStream<TcpStream>, Bytes>;
pub type CtrlReq = (
    http::Request<h2::RecvStream>,
    h2::server::SendResponse<Bytes>,
);

/// A port free for both TCP and UDP, since the relay binds both on the API port,
/// never handed to two callers in this process. Still racy against other processes.
pub fn free_port() -> u16 {
    static TAKEN: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let taken = TAKEN.get_or_init(Default::default);
    for _ in 0..100 {
        let tcp = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind tcp");
        let port = tcp.local_addr().expect("local_addr").port();
        if StdUdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
            && taken.lock().unwrap_or_else(|e| e.into_inner()).insert(port)
        {
            return port;
        }
    }
    panic!("no port free on both TCP and UDP");
}

pub fn relay_config(api_port: u16, pub_port: u16) -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1".into(),
        api_port,
        pub_port,
        domain_suffixes: vec![],
        cert_path: None,
        key_path: None,
        acme_domain: None,
        acme_email: None,
        acme_creds_path: std::env::temp_dir()
            .join("tunnel_server_tests_unused_creds.json")
            .to_string_lossy()
            .into_owned(),
        acme_staging: true,
        acme_directory_url: None,
        acme_root_ca_path: None,
        acme_renew_days_before_expiry: 30,
        auth_handler: None,
        agent_control: None,
        h2_keepalive: KEEPALIVE,
        sni_passthrough: Vec::new(),
    }
}

pub fn tls_connector(cert_key: Option<&rcgen::KeyPair>, alpn: &[u8]) -> TlsConnector {
    let builder = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify));
    let mut config = match cert_key {
        Some(key) => {
            let cert = rcgen::CertificateParams::new(vec!["agent".to_string()])
                .expect("cert params")
                .self_signed(key)
                .expect("self-signed agent cert");
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
            builder
                .with_client_auth_cert(vec![cert.der().clone()], key_der)
                .expect("client auth cert")
        }
        None => builder.with_no_client_auth(),
    };
    if !alpn.is_empty() {
        config.alpn_protocols = vec![alpn.to_vec()];
    }
    TlsConnector::from(Arc::new(config))
}

pub async fn connect_retrying(port: u16) -> TcpStream {
    for _ in 0..100 {
        if let Ok(tcp) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
            return tcp;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("relay never accepted on port {port}");
}

/// The client id `identity` announces as its first label.
pub fn client_id(identity: &rcgen::KeyPair) -> String {
    let vk = VerifyingKey::from_sec1_bytes(identity.public_key_raw()).expect("identity pubkey");
    tunnel_common::client_id(vk.to_sec1_point(true).as_bytes())
}

/// 65-byte recoverable signature by `identity` over `domain`.
pub fn sign_domain(identity: &rcgen::KeyPair, domain: &str) -> Vec<u8> {
    let vk = VerifyingKey::from_sec1_bytes(identity.public_key_raw()).expect("identity pubkey");
    let der = identity.sign(domain.as_bytes()).expect("sign domain");
    let sig = Signature::from_der(&der).expect("DER signature");
    let sig = sig.normalize_s();
    let v =
        RecoveryId::trial_recovery_from_msg(&vk, domain.as_bytes(), &sig).expect("trial recovery");
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(v.to_byte());
    bytes
}

/// Domain and 65-byte recoverable signature binding it to `identity`.
pub fn identity_proof(identity: &rcgen::KeyPair) -> (String, Vec<u8>) {
    let domain = format!("{}.localhost", client_id(identity));
    let sig = sign_domain(identity, &domain);
    (domain, sig)
}

/// A fresh P-256 key, as agents use for both the TLS cert and the identity.
pub fn p256_key() -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256 key")
}

/// Connects a fresh agent to the relay's H2 listener and answers the domain
/// and signature steps with `domain` and `sig`.
pub async fn agent_announce(api_port: u16, domain: &str, sig: &[u8]) -> AgentConn {
    let tcp = connect_retrying(api_port).await;
    let tls = tls_connector(Some(&p256_key()), b"")
        .connect(ServerName::try_from("localhost").expect("name"), tcp)
        .await
        .expect("agent TLS handshake");
    let mut conn: AgentConn = h2::server::handshake(tls).await.expect("h2 handshake");
    let (_, resp) = next_request(&mut conn, "/_ctrl/domain").await;
    reply(resp, domain.as_bytes());
    let (_, resp) = next_request(&mut conn, "/_ctrl/sig").await;
    reply(resp, sig);
    conn
}

/// Waits until the relay closes `conn`, failing on any request it sends instead.
pub async fn assert_closed(conn: &mut AgentConn, what: &str) {
    match timeout(STEP_TIMEOUT, conn.accept()).await {
        Ok(None) | Ok(Some(Err(_))) => {}
        Ok(Some(Ok((req, _)))) => panic!("{what}: unexpected request {}", req.uri()),
        Err(_) => panic!("{what}: relay kept the connection open"),
    }
}

/// Polls `conn` for `wait`, failing if the relay closes it or sends a request.
pub async fn assert_open(conn: &mut AgentConn, wait: Duration, what: &str) {
    let idle = timeout(wait, conn.accept()).await;
    assert!(
        idle.is_err(),
        "{what}: relay ended the idle connection: {idle:?}"
    );
}

pub async fn next_request(conn: &mut AgentConn, expected: &str) -> CtrlReq {
    let (req, resp) = timeout(STEP_TIMEOUT, conn.accept())
        .await
        .unwrap_or_else(|_| panic!("relay never sent {expected}"))
        .unwrap_or_else(|| panic!("connection closed before {expected}"))
        .expect("accept stream");
    assert_eq!(req.uri().path(), expected);
    (req, resp)
}

pub fn reply(mut resp: h2::server::SendResponse<Bytes>, body: &[u8]) {
    let mut send = resp
        .send_response(http::Response::new(()), false)
        .expect("send response");
    send.send_data(Bytes::copy_from_slice(body), true)
        .expect("send body");
}

/// A relay running on fresh ports until [`Relay::stop`].
pub struct Relay {
    pub api_port: u16,
    pub pub_port: u16,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Relay {
    /// Starts a relay with [`relay_config`], adjusted by `customize`.
    pub fn start(customize: impl FnOnce(&mut ServerConfig)) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (api_port, pub_port) = (free_port(), free_port());
        let mut config = relay_config(api_port, pub_port);
        customize(&mut config);
        let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(tunnel_server::run_until(config, async {
            let _ = stop_rx.await;
        }));
        Self {
            api_port,
            pub_port,
            stop,
            task,
        }
    }

    /// Shuts the relay down and checks it ended cleanly.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        timeout(STEP_TIMEOUT, self.task)
            .await
            .expect("relay shuts down")
            .expect("relay task")
            .expect("relay result");
    }
}
