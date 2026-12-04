//! ConfigSync gRPC client and transactional snapshot application.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use futures_util::StreamExt;
use hyper_util::rt::TokioIo;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use roger_proto::{
    SyncRequest, SyncResponse, compiled_ir_from_proto,
    proto::{
        self, Ack, Hello, Nack, config_sync_client::ConfigSyncClient as GeneratedClient,
        sync_request::Payload as RequestPayload, sync_response::Payload as ResponsePayload,
    },
};
use tokio::{
    net::UnixStream,
    sync::mpsc,
    time::{Instant, sleep, timeout},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

use crate::{CachedSnapshot, DynamicListenerManager, ProxyRuntime, SyncError};

/// Configuration for the control-plane snapshot stream.
#[derive(Debug, Clone)]
pub struct ConfigSyncConfig {
    /// `tcp://host:port` or `unix:///path/to/socket`.
    pub endpoint: String,
    /// Stable identity sent in the initial Hello.
    pub client_id: String,
    /// Optional last-known-good snapshot cache.
    pub cache_path: Option<PathBuf>,
    /// Initial reconnect delay.
    pub reconnect_min: Duration,
    /// Maximum reconnect delay.
    pub reconnect_max: Duration,
    /// Maximum time spent acquiring the very first snapshot.
    pub startup_timeout: Duration,
    /// Request-channel capacity for bidi-stream control messages.
    pub request_channel_size: usize,
}

impl ConfigSyncConfig {
    /// Creates a configuration with production-oriented reconnect defaults.
    pub fn new(endpoint: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            client_id: client_id.into(),
            cache_path: None,
            reconnect_min: Duration::from_millis(100),
            reconnect_max: Duration::from_secs(30),
            startup_timeout: Duration::from_secs(30),
            request_channel_size: 16,
        }
    }
}

/// Pingora background service that maintains the ConfigSync bidi stream.
#[derive(Clone)]
pub struct ConfigSyncer {
    runtime: ProxyRuntime,
    listener_manager: Option<DynamicListenerManager>,
    config: ConfigSyncConfig,
    cache_writer: Arc<OnceLock<CacheWriter>>,
}

impl std::fmt::Debug for ConfigSyncer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConfigSyncer")
            .field("endpoint", &self.config.endpoint)
            .field("client_id", &self.config.client_id)
            .field("cache_path", &self.config.cache_path)
            .finish()
    }
}

impl ConfigSyncer {
    /// Creates a sync client for `runtime`.
    pub fn new(runtime: ProxyRuntime, config: ConfigSyncConfig) -> Self {
        Self {
            runtime,
            listener_manager: None,
            config,
            cache_writer: Arc::new(OnceLock::new()),
        }
    }

    /// Creates a sync client that applies snapshots through dynamic LDS.
    pub fn with_listener_manager(
        runtime: ProxyRuntime,
        config: ConfigSyncConfig,
        listener_manager: DynamicListenerManager,
    ) -> Self {
        Self {
            runtime,
            listener_manager: Some(listener_manager),
            config,
            cache_writer: Arc::new(OnceLock::new()),
        }
    }

    /// Tries the local cache first, then obtains a first generation from the
    /// control plane. This is used before binding fixed Pingora listeners.
    pub async fn bootstrap(&self) -> Result<(), SyncError> {
        self.bootstrap_with_listener_requirement(true).await
    }

    pub(crate) async fn bootstrap_with_listener_requirement(
        &self,
        require_listener: bool,
    ) -> Result<(), SyncError> {
        if self.runtime.snapshot().has_listeners() {
            return Ok(());
        }
        if let Some(cache_path) = &self.config.cache_path {
            match self.runtime.load_cache(cache_path).await {
                Ok(true) if self.runtime.snapshot().has_listeners() || !require_listener => {
                    return Ok(());
                }
                Ok(_) => {}
                Err(error) => log::warn!("ignoring invalid snapshot cache: {error}"),
            }
        }
        if !require_listener {
            return Ok(());
        }

        let deadline = Instant::now() + self.config.startup_timeout;
        let mut backoff = self.config.reconnect_min;
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SyncError::InvalidEndpoint {
                    endpoint: self.config.endpoint.clone(),
                    message: "timed out waiting for the first snapshot".to_owned(),
                });
            }
            match timeout(remaining, self.run_connection_once(true, shutdown.clone())).await {
                Ok(Ok(())) if self.runtime.snapshot().has_listeners() => return Ok(()),
                Ok(Ok(())) => {}
                Ok(Err(error)) => log::warn!(
                    "initial config-sync connection failed for {}: {error}",
                    self.config.endpoint
                ),
                Err(_) => {
                    return Err(SyncError::InvalidEndpoint {
                        endpoint: self.config.endpoint.clone(),
                        message: "timed out waiting for the first snapshot".to_owned(),
                    });
                }
            }
            sleep(backoff.min(deadline.saturating_duration_since(Instant::now()))).await;
            backoff = (backoff * 2).min(self.config.reconnect_max);
        }
    }

    /// Runs the reconnect loop until `shutdown` becomes true.
    pub async fn run(&self, shutdown: ShutdownWatch) {
        <Self as BackgroundService>::start(self, shutdown).await;
    }

    async fn run_connection_once(
        &self,
        stop_after_apply: bool,
        mut shutdown: ShutdownWatch,
    ) -> Result<(), SyncError> {
        let channel = connect_channel(&self.config.endpoint).await?;
        let mut client = GeneratedClient::new(channel);
        let (request_tx, request_rx) = mpsc::channel(self.config.request_channel_size.max(1));
        let response = client
            .stream_config(ReceiverStream::new(request_rx))
            .await?
            .into_inner();
        let known = self.runtime.snapshot();
        let hello = SyncRequest {
            payload: Some(RequestPayload::Hello(Hello {
                client_id: self.config.client_id.clone(),
                known_hash: (!known.snapshot_hash().is_empty())
                    .then(|| known.snapshot_hash().to_owned()),
                known_version: (!known.ir().version.is_empty()).then(|| known.ir().version.clone()),
            })),
        };
        tokio::select! {
            result = request_tx.send(hello) => result.map_err(|_| {
                tonic::Status::unavailable("config-sync request stream closed")
            })?,
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
        }
        drop(known);
        drop(client);
        self.consume_responses(response, request_tx, stop_after_apply, shutdown)
            .await
    }

    async fn send_request(
        &self,
        request_tx: &mpsc::Sender<SyncRequest>,
        request: SyncRequest,
        shutdown: &mut ShutdownWatch,
    ) -> Result<bool, SyncError> {
        tokio::select! {
            result = request_tx.send(request) => {
                result.map_err(|_| tonic::Status::unavailable(
                    "config-sync request stream closed",
                ))?;
                Ok(true)
            }
            changed = shutdown.changed() => Ok(!(changed.is_err() || *shutdown.borrow())),
        }
    }

    async fn consume_responses(
        &self,
        mut responses: tonic::Streaming<SyncResponse>,
        request_tx: mpsc::Sender<SyncRequest>,
        stop_after_apply: bool,
        mut shutdown: ShutdownWatch,
    ) -> Result<(), SyncError> {
        loop {
            let response = tokio::select! {
                response = responses.next() => response,
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
            };
            let Some(response) = response else {
                break;
            };
            let response = response?;
            match response.payload {
                Some(ResponsePayload::Snapshot(snapshot)) => {
                    let hash = snapshot.hash.clone();
                    let result = self.apply_snapshot(snapshot).await;
                    match result {
                        Ok(()) => {
                            if !self
                                .send_request(
                                    &request_tx,
                                    SyncRequest {
                                        payload: Some(RequestPayload::Ack(Ack {
                                            snapshot_hash: hash,
                                        })),
                                    },
                                    &mut shutdown,
                                )
                                .await?
                            {
                                return Ok(());
                            }
                            if stop_after_apply && self.runtime.snapshot().has_listeners() {
                                return Ok(());
                            }
                        }
                        Err(error) => {
                            let message = error.to_string();
                            log::warn!("rejecting snapshot {hash}: {message}");
                            if !self
                                .send_request(
                                    &request_tx,
                                    SyncRequest {
                                        payload: Some(RequestPayload::Nack(Nack {
                                            snapshot_hash: hash,
                                            error_message: message,
                                        })),
                                    },
                                    &mut shutdown,
                                )
                                .await?
                            {
                                return Ok(());
                            }
                        }
                    }
                }
                Some(ResponsePayload::Error(error)) => {
                    let status =
                        tonic::Status::new(tonic::Code::from_i32(error.code), error.message);
                    if error.retryable {
                        return Err(SyncError::Status(Box::new(status)));
                    }
                    log::error!("control plane rejected config sync: {status}");
                }
                None => {
                    log::warn!("control plane sent an empty SyncResponse");
                }
            }
        }
        Err(SyncError::Status(Box::new(tonic::Status::unavailable(
            "config-sync response stream ended",
        ))))
    }

    async fn apply_snapshot(&self, snapshot: proto::Snapshot) -> Result<(), SyncError> {
        let wire_ir = snapshot
            .ir
            .ok_or(roger_proto::ConversionError::MissingField {
                field: "snapshot.ir",
            })?;
        let ir = compiled_ir_from_proto(wire_ir)?;
        if !snapshot.version.is_empty() && snapshot.version != ir.version {
            return Err(SyncError::VersionMismatch {
                snapshot: snapshot.version,
                ir: ir.version,
            });
        }
        let computed = roger_proto::compute_hash(&ir);
        if snapshot.hash != computed {
            return Err(SyncError::HashMismatch {
                provided: snapshot.hash,
                computed,
            });
        }
        if let Some(listener_manager) = &self.listener_manager {
            listener_manager
                .reconcile_ir(ir.clone(), snapshot.hash.clone())
                .await?;
        } else {
            self.runtime
                .apply_ir(ir.clone(), snapshot.hash.clone())
                .await?;
        }

        if let Some(writer) = self.cache_writer.get() {
            writer.enqueue(CachedSnapshot::new(ir, snapshot.hash));
        } else if let Some(path) = &self.config.cache_path
            && let Err(error) = CachedSnapshot::new(ir, snapshot.hash).write(path).await
        {
            log::error!("failed to persist bootstrap snapshot cache: {error}");
        }
        Ok(())
    }

    fn next_backoff(current: Duration, maximum: Duration, attempt: u32) -> Duration {
        let factor = 1_u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX);
        current.saturating_mul(factor).min(maximum)
    }

    fn ensure_cache_writer(&self) {
        if let Some(path) = &self.config.cache_path {
            self.cache_writer
                .get_or_init(|| CacheWriter::spawn(path.as_path()));
        }
    }
}

#[async_trait]
impl BackgroundService for ConfigSyncer {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        self.ensure_cache_writer();
        if let Some(cache_path) = &self.config.cache_path
            && !self.runtime.snapshot().has_listeners()
            && let Err(error) = self.runtime.load_cache(cache_path).await
        {
            log::warn!("failed to load snapshot cache: {error}");
        }

        let mut attempt = 0;
        while !*shutdown.borrow() {
            let result = tokio::select! {
                result = self.run_connection_once(false, shutdown.clone()) => result,
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
            };
            match result {
                Ok(()) => attempt = 0,
                Err(error) => {
                    log::warn!(
                        "config sync for {} disconnected: {error}",
                        self.config.endpoint
                    );
                }
            }
            if *shutdown.borrow() {
                break;
            }
            let delay = Self::next_backoff(
                self.config.reconnect_min,
                self.config.reconnect_max,
                attempt,
            );
            attempt = attempt.saturating_add(1);
            tokio::select! {
                () = sleep(delay) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

async fn connect_channel(address: &str) -> Result<Channel, SyncError> {
    if let Some(path) = address.strip_prefix("unix://") {
        let path = PathBuf::from(path);
        let endpoint =
            Endpoint::from_static("http://localhost").connect_timeout(Duration::from_secs(5));
        return endpoint
            .connect_with_connector(service_fn(move |_| {
                let path = path.clone();
                async move {
                    UnixStream::connect(path).await.map(TokioIo::new).map_err(
                        |error: std::io::Error| -> Box<dyn std::error::Error + Send + Sync> {
                            Box::new(error)
                        },
                    )
                }
            }))
            .await
            .map_err(|error| SyncError::InvalidEndpoint {
                endpoint: address.to_owned(),
                message: error.to_string(),
            });
    }

    let http_endpoint = address
        .strip_prefix("tcp://")
        .map(|rest| format!("http://{rest}"))
        .unwrap_or_else(|| address.to_owned());
    Endpoint::from_shared(http_endpoint.clone())
        .map_err(|error| SyncError::InvalidEndpoint {
            endpoint: address.to_owned(),
            message: error.to_string(),
        })?
        .connect_timeout(Duration::from_secs(5))
        .connect()
        .await
        .map_err(|error| SyncError::InvalidEndpoint {
            endpoint: address.to_owned(),
            message: error.to_string(),
        })
}

#[derive(Clone)]
struct CacheWriter {
    sender: mpsc::UnboundedSender<CachedSnapshot>,
}

impl CacheWriter {
    fn spawn(path: &Path) -> Self {
        let (sender, mut receiver) = mpsc::unbounded_channel::<CachedSnapshot>();
        let path = path.to_owned();
        tokio::spawn(async move {
            while let Some(snapshot) = receiver.recv().await {
                if let Err(error) = snapshot.write(&path).await {
                    log::error!("failed to persist snapshot cache: {error}");
                }
            }
        });
        Self { sender }
    }

    fn enqueue(&self, snapshot: CachedSnapshot) {
        if self.sender.send(snapshot).is_err() {
            log::warn!("snapshot cache writer has stopped");
        }
    }
}
