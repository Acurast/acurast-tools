//! Agent authorization, shared by both listeners, and termination on demand.

use dashmap::DashMap;
use log::warn;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tunnel_common::{client_id, is_client_id_label};

use crate::util::{allowed_suffix, normalize_host, recover_signer, txt_authorizes};
use crate::{AuthHandler, AuthRequest, ListenerCtx};

pub(crate) enum AuthError {
    /// The agent is not authorized; `reason` is sent to it.
    Denied {
        reason: &'static str,
        detail: String,
    },
    /// Authorization could not be decided, e.g. the TXT lookup failed.
    Failed(String),
}

impl AuthError {
    fn denied(reason: &'static str, detail: impl Into<String>) -> Self {
        Self::Denied {
            reason,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied { reason, detail } => write!(f, "{reason} ({detail})"),
            Self::Failed(detail) => f.write_str(detail),
        }
    }
}

const REJECT_SIGNATURE: &str = "unauthorized: identity signature";

/// Verifies the agent's announce and authorizes it. The connection can be
/// terminated from before the auth handler runs until the guard drops.
pub(crate) async fn admit(
    ctx: &ListenerCtx,
    announced: &str,
    sig: &[u8],
    agent_pubkey: Vec<u8>,
    custom_data: Option<Vec<u8>>,
    revoke: Revoke,
) -> Result<AuthorizedGuard, AuthError> {
    let (domain, named, identity_pubkey) = verify_announce(announced, sig, &ctx.domain_suffixes)?;
    // Its TLS-ALPN challenges would reach the agent, which could then get the relay's cert.
    if ctx.acme_domain.as_deref() == Some(domain.as_str()) {
        return Err(AuthError::denied(
            "unauthorized: domain reserved",
            format!("domain {domain} is the relay's own"),
        ));
    }
    let request = AuthRequest {
        agent_pubkey,
        custom_data,
        domain,
        named,
        identity_pubkey,
    };
    let guard = AuthorizedGuard::track(&ctx.agent_control, request, revoke);
    authorize(
        ctx.auth_handler.as_ref(),
        &ctx.resolver,
        guard.request.clone(),
    )
    .await?;
    Ok(guard)
}

/// Checks the announced domain and the identity signature over it. A first label
/// that is a client id must be the id of the signing key; any other first label
/// is a named domain. Returns the normalized domain, whether it is named, and the
/// signer's SEC1-compressed key.
fn verify_announce(
    announced: &str,
    sig: &[u8],
    domain_suffixes: &[String],
) -> Result<(String, bool, Vec<u8>), AuthError> {
    let domain = normalize_host(announced);
    let identity_pubkey = recover_signer(announced, sig).ok_or_else(|| {
        AuthError::denied(
            REJECT_SIGNATURE,
            format!("no key recovers from the signature over {announced}"),
        )
    })?;
    let first_label = domain.split('.').next().unwrap_or_default();
    if first_label.is_empty() {
        return Err(AuthError::denied(
            "unauthorized: invalid domain",
            format!("domain {announced} has an empty first label"),
        ));
    }
    let named = !is_client_id_label(first_label);
    if !named && client_id(&identity_pubkey) != first_label {
        return Err(AuthError::denied(
            REJECT_SIGNATURE,
            format!("identity signature does not bind to id in domain {announced}"),
        ));
    }
    if !allowed_suffix(&domain, domain_suffixes) {
        return Err(AuthError::denied(
            "unauthorized: domain suffix not allowed",
            format!("domain {domain} has no allowed suffix (allowed: {domain_suffixes:?})"),
        ));
    }
    Ok((domain, named, identity_pubkey))
}

/// Runs the auth handler and, when it returns a deployment source, the DNS TXT
/// check at `_acu.<domain without its first label>`. Without a handler, every
/// `<client_id>.<suffix>` is allowed and every named domain refused.
async fn authorize(
    handler: Option<&AuthHandler>,
    resolver: &hickory_resolver::TokioAsyncResolver,
    request: Arc<AuthRequest>,
) -> Result<(), AuthError> {
    let Some(handler) = handler else {
        if request.named {
            return Err(AuthError::denied(
                "unauthorized: named domains need an auth handler",
                format!(
                    "named domain {} announced to a relay without auth handler",
                    request.domain
                ),
            ));
        }
        return Ok(());
    };
    let deployment_source = handler(request.clone())
        .await
        .map_err(|e| AuthError::denied("unauthorized: auth handler rejected", format!("{e:#}")))?;
    let Some(deployment_source) = deployment_source else {
        return Ok(());
    };
    let host = request.domain.split_once('.').map_or("", |x| x.1);
    let txt_name = format!("_acu.{host}.");
    let lookup = resolver
        .txt_lookup(&txt_name)
        .await
        .map_err(|e| AuthError::Failed(format!("TXT lookup failed for {txt_name}: {e}")))?;
    let values: Vec<&[u8]> = lookup
        .iter()
        .flat_map(|r| r.txt_data().iter().map(|d| d.as_ref()))
        .collect();
    if !txt_authorizes(&values, &deployment_source, host) {
        return Err(AuthError::denied(
            "unauthorized: deployment source not authorized by TXT",
            format!("TXT record mismatch for {txt_name}"),
        ));
    }
    Ok(())
}

/// Disconnects an agent.
pub(crate) type Revoke = Arc<dyn Fn() + Send + Sync>;

/// A connection whose announce verified, from then until it ends.
struct Authorized {
    request: Arc<AuthRequest>,
    revoke: Revoke,
}

/// Keeps a connection terminable until dropped.
pub(crate) struct AuthorizedGuard {
    control: AgentControl,
    /// Unique per connection.
    pub(crate) uid: u64,
    pub(crate) request: Arc<AuthRequest>,
}

impl AuthorizedGuard {
    /// Tracks `request` before it is authorized: a [`AgentControl::terminate`]
    /// either sees the connection or ran before the auth handler did.
    fn track(control: &AgentControl, request: AuthRequest, revoke: Revoke) -> Self {
        let uid = NEXT_UID.fetch_add(1, Ordering::Relaxed);
        let request = Arc::new(request);
        control.agents.insert(
            uid,
            Authorized {
                request: request.clone(),
                revoke,
            },
        );
        Self {
            control: control.clone(),
            uid,
            request,
        }
    }
}

impl Drop for AuthorizedGuard {
    fn drop(&mut self) {
        self.control.agents.remove(&self.uid);
    }
}

static NEXT_UID: AtomicU64 = AtomicU64::new(0);

/// Lets the embedder disconnect agents, e.g. when state the auth handler reads
/// has changed. Create it before [`crate::run_until`], pass it in
/// [`crate::ServerConfig::agent_control`] and keep a clone.
#[derive(Clone, Default)]
pub struct AgentControl {
    agents: Arc<DashMap<u64, Authorized>>,
}

impl AgentControl {
    pub fn new() -> Self {
        Self::default()
    }

    /// Disconnects every agent for which `filter` returns true, including agents
    /// still completing their connection. Returns how many it disconnected.
    pub fn terminate(&self, filter: impl Fn(&AuthRequest) -> bool) -> usize {
        // Snapshot first: neither the filter nor a revoke runs under the map's locks.
        let agents: Vec<(Arc<AuthRequest>, Revoke)> = self
            .agents
            .iter()
            .map(|a| (a.request.clone(), a.revoke.clone()))
            .collect();
        let mut terminated = 0;
        for (request, revoke) in agents {
            if filter(&request) {
                warn!("TERMINATE: disconnecting an agent for {}", request.domain);
                revoke();
                terminated += 1;
            }
        }
        terminated
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;

    fn random_key() -> SigningKey {
        SigningKey::from_slice(&rand::random::<[u8; 32]>()).expect("valid scalar")
    }

    fn sign(key: &SigningKey, domain: &str) -> Vec<u8> {
        let (sig, v) = key.sign_recoverable(domain.as_bytes());
        let mut bytes = sig.to_bytes().to_vec();
        bytes.push(v.to_byte());
        bytes
    }

    fn client_id(key: &SigningKey) -> String {
        tunnel_common::client_id(key.verifying_key().to_sec1_point(true).as_bytes())
    }

    fn reason(r: Result<(String, bool, Vec<u8>), AuthError>) -> &'static str {
        match r {
            Err(AuthError::Denied { reason, .. }) => reason,
            Err(AuthError::Failed(e)) => panic!("expected a denial, got {e}"),
            Ok(v) => panic!("expected a denial, got {:?}", v.0),
        }
    }

    #[test]
    fn hex_domain_binds_to_its_signer() {
        let key = random_key();
        let domain = format!("{}.example.com", client_id(&key));
        let (normalized, named, signer) = verify_announce(&domain, &sign(&key, &domain), &[])
            .ok()
            .expect("ok");
        assert_eq!(normalized, domain);
        assert!(!named);
        assert_eq!(signer, key.verifying_key().to_sec1_point(true).as_bytes());

        let other = random_key();
        let r = verify_announce(&domain, &sign(&other, &domain), &[]);
        assert_eq!(reason(r), REJECT_SIGNATURE);
    }

    #[test]
    fn named_domain_accepts_any_signer() {
        let key = random_key();
        let domain = "MyApp.canary.acu.run.";
        let (normalized, named, _) = verify_announce(domain, &sign(&key, domain), &[])
            .ok()
            .expect("ok");
        assert_eq!(normalized, "myapp.canary.acu.run");
        assert!(named);
    }

    #[test]
    fn suffix_allowlist_applies_to_named_domains() {
        let key = random_key();
        let domain = "myapp.canary.acu.run";
        let r = verify_announce(domain, &sign(&key, domain), &["other.com".into()]);
        assert_eq!(reason(r), "unauthorized: domain suffix not allowed");
    }

    #[test]
    fn empty_first_label_is_denied() {
        let key = random_key();
        let domain = ".canary.acu.run";
        let r = verify_announce(domain, &sign(&key, domain), &["acu.run".into()]);
        assert_eq!(reason(r), "unauthorized: invalid domain");
    }

    #[test]
    fn garbage_signature_is_denied() {
        let r = verify_announce("myapp.acu.run", &[0u8; 65], &[]);
        assert_eq!(reason(r), REJECT_SIGNATURE);
    }
}
