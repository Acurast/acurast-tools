//! uniffi bindings of `acurast-p2p`, consumed by the Android (AAR) and iOS (xcframework)
//! processors.
//!
//! The app implements [`KeyStore`] and [`ChainClient`] and starts a [`P2pNode`] with them; it
//! implements [`AssignmentListener`] and [`ManagerCommandHandler`] for the services it serves.

use std::sync::Arc;

use acurast_p2p::{
    EndpointId, ManageCommand, ManageError, ManageReply, P2pEndpoint, PingPath, Registration,
    RoleCache, platform,
};

#[cfg(target_os = "android")]
mod android;

uniffi::setup_scaffolding!();

/// Version of this library, so the app can log which one it runs.
#[uniffi::export]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Errors returned to the app, and thrown by the app from its callbacks.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum P2pError {
    /// A callback of the app failed.
    #[error("{reason}")]
    Platform { reason: String },
    /// The library failed.
    #[error("{reason}")]
    Internal { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for P2pError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Platform { reason: e.reason }
    }
}

impl From<acurast_p2p::Error> for P2pError {
    fn from(e: acurast_p2p::Error) -> Self {
        match e {
            acurast_p2p::Error::Platform(platform::PlatformError(reason)) => {
                Self::Platform { reason }
            }
            other => Self::Internal {
                reason: other.to_string(),
            },
        }
    }
}

impl From<P2pError> for platform::PlatformError {
    fn from(e: P2pError) -> Self {
        Self(e.to_string())
    }
}

/// Secure storage of the endpoint seed (Android Keystore, iOS Keychain).
#[uniffi::export(with_foreign)]
pub trait KeyStore: Send + Sync {
    /// The stored seed, `null`/`nil` before the first start.
    fn load_seed(&self) -> Result<Option<Vec<u8>>, P2pError>;
    /// Stores the seed so it survives app restarts and updates.
    fn store_seed(&self, seed: Vec<u8>) -> Result<(), P2pError>;
}

/// The chain, as reached by the processor.
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait ChainClient: Send + Sync {
    /// SCALE-encoded account of this processor (32 bytes).
    fn account(&self) -> Vec<u8>;
    /// Hash of the chain's genesis block (32 bytes).
    async fn genesis_hash(&self) -> Result<Vec<u8>, P2pError>;
    /// `state_call` of the runtime API `method` with SCALE-encoded `args`, at the best block.
    async fn state_call(&self, method: String, args: Vec<u8>) -> Result<Vec<u8>, P2pError>;
    /// Like `state_call`, at the last finalized block.
    async fn finalized_state_call(
        &self,
        method: String,
        args: Vec<u8>,
    ) -> Result<Vec<u8>, P2pError>;
    /// Submits `AcurastP2p::register_endpoint(id, proof)` signed with the processor key and
    /// returns once it is submitted.
    async fn register_endpoint(&self, id: Vec<u8>, proof: Vec<u8>) -> Result<(), P2pError>;
}

/// Receives the assignment notices of relay nodes.
#[uniffi::export(with_foreign)]
pub trait AssignmentListener: Send + Sync {
    /// Jobs were assigned to this processor in `block`; `jobs` holds their SCALE-encoded ids. Only
    /// a hint: the app reads its assignments from the chain. Called on a library thread, so it
    /// should return quickly.
    fn on_assignments(&self, block: u32, jobs: Vec<Vec<u8>>);
}

/// A command of the processor's manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ManagerCommand {
    /// Current state of the processor.
    Status,
    /// Restarts the device. Without `force` it should be refused while a deployment runs.
    Reboot { force: bool },
    /// Restarts the processor app. Without `force` it should be refused while a deployment runs.
    RestartApp { force: bool },
}

/// Why the processor does not run a command of its manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ManagerCommandRefusal {
    /// The caller is not the manager of this processor.
    Forbidden,
    /// The command is too old.
    Stale,
    /// A deployment runs and the command was not forced.
    Busy,
    /// The processor cannot run this command.
    Unsupported,
    /// The command could not be run.
    Failed,
}

/// State of the processor, as reported to its manager.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProcessorState {
    pub app_version: String,
    /// Operating system and its version.
    pub os: String,
    /// Battery level in percent.
    pub battery_percent: Option<u8>,
    pub charging: Option<bool>,
    /// Whether a deployment runs.
    pub busy: bool,
    /// Seconds since the app started.
    pub uptime_secs: u64,
}

/// The processor's answer to a command of its manager.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ManagerCommandReply {
    /// Answer to [`ManagerCommand::Status`].
    Status {
        state: ProcessorState,
    },
    /// The command will run: the library calls [`ManagerCommandHandler::execute`] once the manager
    /// got the reply.
    Accepted,
    Refused {
        reason: ManagerCommandRefusal,
    },
}

/// Handles the commands of the processor's manager. The library already checked that they come
/// from the manager and are recent.
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait ManagerCommandHandler: Send + Sync {
    /// SCALE-encoded account of this processor's manager (32 bytes), `null`/`nil` while it is not
    /// paired.
    async fn manager(&self) -> Option<Vec<u8>>;
    /// Answer to `command`: the state, `Accepted` if it will run, or why not.
    async fn prepare(&self, command: ManagerCommand) -> ManagerCommandReply;
    /// Runs a command answered with `Accepted`.
    async fn execute(&self, command: ManagerCommand);
}

impl From<ManageCommand> for ManagerCommand {
    fn from(command: ManageCommand) -> Self {
        match command {
            ManageCommand::Status => Self::Status,
            ManageCommand::Reboot { force } => Self::Reboot { force },
            ManageCommand::RestartApp { force } => Self::RestartApp { force },
        }
    }
}

impl From<ManagerCommandReply> for ManageReply {
    fn from(reply: ManagerCommandReply) -> Self {
        match reply {
            ManagerCommandReply::Status { state } => Self::Status(acurast_p2p::ProcessorStatus {
                app_version: state.app_version,
                os: state.os,
                battery_percent: state.battery_percent,
                charging: state.charging,
                busy: state.busy,
                uptime_secs: state.uptime_secs,
            }),
            ManagerCommandReply::Accepted => Self::Accepted,
            ManagerCommandReply::Refused { reason } => Self::Err(match reason {
                ManagerCommandRefusal::Forbidden => ManageError::Forbidden,
                ManagerCommandRefusal::Stale => ManageError::Stale,
                ManagerCommandRefusal::Busy => ManageError::Busy,
                ManagerCommandRefusal::Unsupported => ManageError::Unsupported,
                ManagerCommandRefusal::Failed => ManageError::Failed,
            }),
        }
    }
}

/// The app's command handler, seen by `acurast-p2p`.
struct ManageBridge(Arc<dyn ManagerCommandHandler>);

#[async_trait::async_trait]
impl acurast_p2p::ManageHandler for ManageBridge {
    async fn manager(&self) -> Option<Vec<u8>> {
        self.0.manager().await
    }

    async fn prepare(&self, command: ManageCommand) -> ManageReply {
        self.0.prepare(command.into()).await.into()
    }

    async fn execute(&self, command: ManageCommand) {
        self.0.execute(command.into()).await
    }
}

/// The app's key store, seen by `acurast-p2p` as its platform key store.
struct KeyStoreBridge(Arc<dyn KeyStore>);

impl platform::KeyStore for KeyStoreBridge {
    fn load_seed(&self) -> Result<Option<Vec<u8>>, platform::PlatformError> {
        Ok(self.0.load_seed()?)
    }

    fn store_seed(&self, seed: Vec<u8>) -> Result<(), platform::PlatformError> {
        Ok(self.0.store_seed(seed)?)
    }
}

/// The app's chain client, seen by `acurast-p2p` as its platform chain.
struct ChainBridge(Arc<dyn ChainClient>);

#[async_trait::async_trait]
impl platform::Chain for ChainBridge {
    fn account(&self) -> Vec<u8> {
        self.0.account()
    }

    async fn genesis_hash(&self) -> Result<Vec<u8>, platform::PlatformError> {
        Ok(self.0.genesis_hash().await?)
    }

    async fn state_call(
        &self,
        method: String,
        args: Vec<u8>,
    ) -> Result<Vec<u8>, platform::PlatformError> {
        Ok(self.0.state_call(method, args).await?)
    }

    async fn finalized_state_call(
        &self,
        method: String,
        args: Vec<u8>,
    ) -> Result<Vec<u8>, platform::PlatformError> {
        Ok(self.0.finalized_state_call(method, args).await?)
    }

    async fn register_endpoint(
        &self,
        id: Vec<u8>,
        proof: Vec<u8>,
    ) -> Result<(), platform::PlatformError> {
        Ok(self.0.register_endpoint(id, proof).await?)
    }
}

/// Whether a chain's runtime has the P2P layer, as returned by [`runtime_support`].
#[derive(Debug, PartialEq, Eq, uniffi::Record)]
pub struct RuntimeSupport {
    /// Version of the runtime that was asked, to ask again only once it changes.
    pub spec_version: u32,
    /// Whether the runtime offers the P2P layer: without it no endpoint can register.
    pub p2p: bool,
}

/// Reads from the runtime of `chain` whether it has the P2P layer, before starting a node.
#[uniffi::export(async_runtime = "tokio")]
pub async fn runtime_support(chain: Arc<dyn ChainClient>) -> Result<RuntimeSupport, P2pError> {
    let support = acurast_p2p::runtime_support(&ChainBridge(chain)).await?;
    Ok(RuntimeSupport {
        spec_version: support.spec_version,
        p2p: support.p2p,
    })
}

/// Outcome of [`P2pNode::ping`].
#[derive(Debug, uniffi::Record)]
pub struct PingResult {
    /// Milliseconds to set up the connection.
    pub connect_ms: u64,
    /// Milliseconds from sending `ping` to receiving `pong`.
    pub rtt_ms: u64,
    /// Whether the connection went directly over IP rather than through a relay.
    pub direct: bool,
    /// The peer's address on a direct connection.
    pub remote_addr: Option<String>,
    /// Whether the direct connection stays in the local network.
    pub local: bool,
}

/// The processor's P2P endpoint.
#[derive(uniffi::Object)]
pub struct P2pNode {
    chain: Arc<ChainBridge>,
    endpoint: P2pEndpoint,
    roles: Arc<RoleCache>,
    registered_now: bool,
}

#[uniffi::export(async_runtime = "tokio")]
impl P2pNode {
    /// Loads or creates the endpoint key, registers it on chain if needed, reads the relays listed on
    /// chain and binds the endpoint.
    #[uniffi::constructor]
    pub async fn start(
        key_store: Arc<dyn KeyStore>,
        chain: Arc<dyn ChainClient>,
    ) -> Result<Arc<Self>, P2pError> {
        let chain = Arc::new(ChainBridge(chain));
        let (endpoint, registration) =
            acurast_p2p::start(&KeyStoreBridge(key_store), chain.as_ref(), Vec::new()).await?;
        Ok(Arc::new(Self {
            roles: Arc::new(RoleCache::new(chain.clone())),
            chain,
            endpoint,
            registered_now: registration == Registration::Registered,
        }))
    }

    /// This processor's `EndpointId`, hex-encoded.
    pub fn endpoint_id(&self) -> String {
        hex::encode(self.endpoint.id().as_bytes())
    }

    /// Whether the endpoint is connected to its home relay right now. Relay nodes notify new
    /// assignments only while it is, so the app polls the chain more often while it is not.
    pub fn relay_connected(&self) -> bool {
        self.endpoint.home_relay_connected()
    }

    /// Whether this start registered the key on chain (first start, or a new key).
    pub fn registered_now(&self) -> bool {
        self.registered_now
    }

    /// URLs of the relays in use.
    pub fn relays(&self) -> Vec<String> {
        self.endpoint
            .relays()
            .iter()
            .map(|r| r.url.to_string())
            .collect()
    }

    /// Re-reads the relays listed on chain; returns whether they changed.
    pub async fn refresh_relays(&self) -> Result<bool, P2pError> {
        Ok(self.endpoint.refresh_relays(self.chain.as_ref()).await?)
    }

    /// Roles of the hex-encoded `endpoint_id`, as a bit set (1 registered, 2 processor, 4 manager,
    /// 8 relay), cached like for incoming connections.
    pub async fn roles(&self, endpoint_id: String) -> Result<u8, P2pError> {
        let id = parse_endpoint_id(&endpoint_id)?;
        Ok(self.roles.roles(&id).await?.0)
    }

    /// Starts answering the pings of registered peers. (Async so that it runs on the library's
    /// runtime, which accepting connections needs.)
    pub async fn serve_ping(&self) {
        self.endpoint.serve_ping(self.roles.clone());
    }

    /// Starts accepting the assignment notices of relay nodes, passing each to `listener`; a
    /// later call replaces the listener. (Async for the same reason as [`Self::serve_ping`].)
    pub async fn serve_assignments(&self, listener: Arc<dyn AssignmentListener>) {
        self.endpoint.serve_assignments(
            self.roles.clone(),
            Arc::new(move |notice| listener.on_assignments(notice.block, notice.jobs)),
        );
    }

    /// Starts accepting the commands of this processor's manager, passing them to `handler`; a
    /// later call replaces the handler. (Async for the same reason as [`Self::serve_ping`].)
    pub async fn serve_manager_commands(&self, handler: Arc<dyn ManagerCommandHandler>) {
        self.endpoint.serve_manage(
            self.roles.clone(),
            self.chain.clone(),
            Arc::new(ManageBridge(handler)),
        );
    }

    /// Starts sending a network report (network type, home relay, direct and relayed connections)
    /// every 30 minutes to the relay node of the home relay; a later call replaces the previous
    /// one. (Async for the same reason as [`Self::serve_ping`].)
    pub async fn start_telemetry(&self, app_version: String) {
        self.endpoint.start_telemetry(app_version);
    }

    /// Pings the hex-encoded `endpoint_id`, whose address comes from the registry.
    pub async fn ping(&self, endpoint_id: String) -> Result<PingResult, P2pError> {
        let id = parse_endpoint_id(&endpoint_id)?;
        let report = self.endpoint.ping(id).await?;
        Ok(PingResult {
            connect_ms: report.connect.as_millis() as u64,
            rtt_ms: report.rtt.as_millis() as u64,
            direct: matches!(report.path, PingPath::Direct(_)),
            remote_addr: match report.path {
                PingPath::Direct(addr) => Some(addr.to_string()),
                PingPath::Relay => None,
            },
            local: report.path.is_local(),
        })
    }

    /// Closes the endpoint and its connections. (Not `close`, which the Kotlin bindings use to
    /// free the object.)
    pub async fn shutdown(&self) {
        self.endpoint.close().await
    }
}

fn parse_endpoint_id(hex_id: &str) -> Result<EndpointId, P2pError> {
    let invalid = || P2pError::Internal {
        reason: format!("invalid endpoint id {hex_id}"),
    };
    let bytes: [u8; 32] = hex::decode(hex_id.trim_start_matches("0x"))
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())?;
    EndpointId::from_bytes(&bytes).map_err(|_| invalid())
}
