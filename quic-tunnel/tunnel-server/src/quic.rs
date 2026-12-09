use log::{debug, warn};
use std::net::SocketAddr;
use tokio::sync::OwnedSemaphorePermit;
use tunnel_common::{CLOSE_TIMEOUT, REJECT_UNAUTHORIZED, ctrl_read, ctrl_write};

use crate::admission::{AUTH_EXCHANGE_TIMEOUT, Admission, KEY_AUTH_TIMEOUT};
use std::sync::Arc;

use crate::auth::{AuthError, AuthorizedGuard, Revoke, admit};
use crate::util::{custom_data_from_cert, pubkey_from_cert, register};
use crate::{
    Agent, ListenerCtx, PendingAlpnConn, PendingAlpnMap, pending_alpn_insert, pending_alpn_remove,
};

pub(crate) async fn run_quic_listener(endpoint: quinn::Endpoint, ctx: ListenerCtx) {
    let mut admission = Admission::new("QUIC");
    while let Some(incoming) = endpoint.accept().await {
        let remote = incoming.remote_address();
        let Some(permit) = admission.try_admit(remote) else {
            incoming.refuse();
            continue;
        };
        debug!("QUIC: incoming connection from {}", remote);
        tokio::spawn(handle_quic_connection(
            incoming,
            remote,
            ctx.clone(),
            permit,
        ));
    }
}

async fn handle_quic_connection(
    incoming: quinn::Incoming,
    remote: SocketAddr,
    ctx: ListenerCtx,
    permit: OwnedSemaphorePermit,
) -> Option<()> {
    let conn = match incoming.await {
        Ok(c) => c,
        Err(e) => {
            warn!("QUIC: handshake failed from {}: {}", remote, e);
            return None;
        }
    };
    let peer_certs: Vec<rustls::pki_types::CertificateDer> =
        *conn.peer_identity()?.downcast().ok()?;
    let first_cert = peer_certs.first()?.as_ref();
    let custom_data = custom_data_from_cert(first_cert);
    if let Some(ref att) = custom_data {
        debug!("QUIC: {} custom data ({} bytes)", remote, att.len());
    }
    // Only the auth handler reads the key, so only it requires one.
    let agent_pubkey = match pubkey_from_cert(first_cert) {
        Some(pk) => pk,
        None if ctx.auth_handler.is_none() => Vec::new(),
        None => {
            warn!("QUIC: could not extract pubkey from {}", remote);
            conn.close(
                quinn::VarInt::from_u32(REJECT_UNAUTHORIZED),
                b"unauthorized: client certificate",
            );
            return None;
        }
    };
    debug!("QUIC: {} starting control exchange", remote);

    let (mut ctrl_send, mut ctrl_recv, guard) =
        match tokio::time::timeout(AUTH_EXCHANGE_TIMEOUT, async {
            let (ctrl_send, mut ctrl_recv) = match conn.accept_bi().await {
                Ok(s) => s,
                Err(e) => {
                    warn!(
                        "QUIC: failed to accept control stream from {}: {}",
                        remote, e
                    );
                    return None;
                }
            };
            let guard = quic_auth_exchange(
                &conn,
                &mut ctrl_recv,
                remote,
                &ctx,
                agent_pubkey,
                custom_data,
            )
            .await?;
            Some((ctrl_send, ctrl_recv, guard))
        })
        .await
        {
            Ok(Some(v)) => v,
            Ok(None) => return None,
            Err(_) => {
                warn!(
                    "QUIC: authentication exchange from {} timed out after {:?}",
                    remote, AUTH_EXCHANGE_TIMEOUT
                );
                conn.close(
                    quinn::VarInt::from_u32(CLOSE_TIMEOUT),
                    b"authentication exchange timeout",
                );
                return None;
            }
        };

    // Authenticated: stop counting against the unauthenticated budget.
    drop(permit);
    let domain = guard.request.domain.clone();

    // Step 3: key_auth — empty means the cert is cached, non-empty means an ACME
    // challenge is in progress.
    let key_auth = match tokio::time::timeout(KEY_AUTH_TIMEOUT, ctrl_read(&mut ctrl_recv)).await {
        Ok(Ok(k)) => k,
        Ok(Err(e)) => {
            warn!("QUIC: failed to read key_auth from {}: {}", domain, e);
            return None;
        }
        Err(_) => {
            warn!(
                "QUIC: {} did not send key_auth within {:?}",
                domain, KEY_AUTH_TIMEOUT
            );
            return None;
        }
    };

    if !key_auth.is_empty() {
        quic_acme_wait(&conn, &mut ctrl_send, &mut ctrl_recv, &domain, &ctx.pending).await?;
    }
    drop((ctrl_send, ctrl_recv));

    let done = {
        let conn = conn.clone();
        async move {
            let _ = conn.closed().await;
        }
    };
    register(&ctx.agents, guard, Agent::Quic(conn), done);
    Some(())
}

/// Reads and verifies the peer's identity: the announced domain, the recoverable
/// signature over it, the suffix allowlist and the authorization (auth handler
/// and DNS TXT). The key-auth frame is read by the caller.
async fn quic_auth_exchange(
    conn: &quinn::Connection,
    ctrl_recv: &mut quinn::RecvStream,
    remote: SocketAddr,
    ctx: &ListenerCtx,
    agent_pubkey: Vec<u8>,
    custom_data: Option<Vec<u8>>,
) -> Option<AuthorizedGuard> {
    // Step 1: read domain from client
    let domain_bytes = match ctrl_read(ctrl_recv).await {
        Ok(d) => d,
        Err(e) => {
            warn!("QUIC: failed to read domain from {}: {}", remote, e);
            return None;
        }
    };
    let domain = match std::str::from_utf8(&domain_bytes) {
        Ok(d) => d.to_string(),
        Err(e) => {
            warn!("QUIC: invalid domain from {}: {}", remote, e);
            return None;
        }
    };

    // Step 2: read identity signature over the domain (P-256 recoverable, 65 bytes)
    let sig_bytes = match ctrl_read(ctrl_recv).await {
        Ok(s) => s,
        Err(e) => {
            warn!(
                "QUIC: failed to read identity signature from {}: {}",
                remote, e
            );
            return None;
        }
    };
    let revoke: Revoke = {
        let conn = conn.clone();
        Arc::new(move || {
            conn.close(
                quinn::VarInt::from_u32(REJECT_UNAUTHORIZED),
                b"unauthorized: terminated",
            )
        })
    };
    match admit(ctx, &domain, &sig_bytes, agent_pubkey, custom_data, revoke).await {
        Ok(guard) => {
            let req = &guard.request;
            debug!("QUIC: {} domain={} named={}", remote, req.domain, req.named);
            Some(guard)
        }
        Err(e) => {
            warn!("QUIC: {} not authorized: {}", remote, e);
            if let AuthError::Denied { reason, .. } = e {
                conn.close(
                    quinn::VarInt::from_u32(REJECT_UNAUTHORIZED),
                    reason.as_bytes(),
                );
            }
            None
        }
    }
}

/// Services the client's TLS-ALPN-01 challenge: registers the connection so
/// `handle_acme` can proxy Let's Encrypt's port-443 connections through it, then
/// blocks — unbounded, the ACME server drives it — until the client reports done.
async fn quic_acme_wait(
    conn: &quinn::Connection,
    ctrl_send: &mut quinn::SendStream,
    ctrl_recv: &mut quinn::RecvStream,
    domain: &str,
    pending: &PendingAlpnMap,
) -> Option<()> {
    let token = pending_alpn_insert(pending, domain, PendingAlpnConn::Quic(conn.clone()));
    // ACK so client knows it can start handling ALPN challenge streams
    if let Err(e) = ctrl_write(ctrl_send, b"ack").await {
        warn!("QUIC: failed to send ACK to {}: {}", domain, e);
        pending_alpn_remove(pending, domain, token);
        return None;
    }
    // Wait for client to signal ACME finalize is complete
    if let Err(e) = ctrl_read(ctrl_recv).await {
        warn!("QUIC: failed to read done signal from {}: {}", domain, e);
    }
    pending_alpn_remove(pending, domain, token);
    Some(())
}
