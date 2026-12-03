use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use roger_ir::{ConfigProvider, MergeError, Merger, PartialIR, ProviderUpdate};
use roger_proto::compute_hash;
use thiserror::Error;
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, sleep_until},
};
use tracing::{debug, warn};

/// Error returned by a type-erased provider.
pub type ErasedProviderError = Box<dyn Error + Send + Sync>;

/// Object-safe provider interface used by the aggregator.
#[async_trait]
pub trait ErasedConfigProvider: Send + Sync {
    /// Stable provider identity.
    fn id(&self) -> &str;

    /// Loads the provider's current snapshot.
    async fn load(&self) -> Result<ProviderUpdate, ErasedProviderError>;

    /// Streams provider updates until shutdown.
    async fn watch(
        &self,
        tx: mpsc::Sender<ProviderUpdate>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), ErasedProviderError>;
}

#[async_trait]
impl<T> ErasedConfigProvider for T
where
    T: ConfigProvider,
{
    fn id(&self) -> &str {
        ConfigProvider::id(self)
    }

    async fn load(&self) -> Result<ProviderUpdate, ErasedProviderError> {
        ConfigProvider::load(self)
            .await
            .map_err(|error| Box::new(error) as ErasedProviderError)
    }

    async fn watch(
        &self,
        tx: mpsc::Sender<ProviderUpdate>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), ErasedProviderError> {
        ConfigProvider::watch(self, tx, shutdown)
            .await
            .map_err(|error| Box::new(error) as ErasedProviderError)
    }
}

/// Shared provider handle accepted by [`Aggregator`].
pub type ProviderRef = Arc<dyn ErasedConfigProvider>;

/// Aggregator timing configuration.
#[derive(Debug, Clone, Copy)]
pub struct AggregatorConfig {
    /// Global quiet period before publishing a merged snapshot.
    pub debounce: Duration,
}

impl Default for AggregatorConfig {
    fn default() -> Self {
        Self {
            debounce: Duration::from_millis(200),
        }
    }
}

/// Immutable compiled snapshot distributed to data-plane clients.
#[derive(Debug, Clone)]
pub struct CompiledSnapshot {
    /// Compiled and validated IR.
    pub ir: roger_ir::CompiledIR,
    /// SHA-256 hash used by the wire protocol and client verification.
    pub hash: String,
    /// Version-independent content hash used only for Aggregator deduplication.
    pub content_hash: String,
    /// Wall-clock creation time in Unix milliseconds.
    pub created_at_unix_ms: u64,
}

impl CompiledSnapshot {
    /// Creates a snapshot and computes a hash over configuration content.
    ///
    /// Provider-generated version strings are deliberately excluded so a
    /// periodic reconciliation with unchanged resources does not trigger a
    /// data-plane reload.
    pub fn new(ir: roger_ir::CompiledIR) -> Self {
        let mut content_only = ir.clone();
        content_only.version.clear();
        Self {
            hash: compute_hash(&ir),
            content_hash: compute_hash(&content_only),
            ir,
            created_at_unix_ms: unix_time_ms(),
        }
    }
}

/// Aggregator construction errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AggregatorError {
    /// Provider identity is empty.
    #[error("provider ID must not be empty")]
    EmptyProviderId,
    /// Two providers use the same identity.
    #[error("duplicate provider ID `{provider_id}`")]
    DuplicateProviderId {
        /// Duplicated provider identity.
        provider_id: String,
    },
}

/// Merges provider snapshots and publishes the latest compiled configuration.
pub struct Aggregator {
    providers: Vec<ProviderRef>,
    config: AggregatorConfig,
    output: watch::Sender<Option<Arc<CompiledSnapshot>>>,
}

impl Aggregator {
    /// Creates an aggregator and its latest-only output channel.
    pub fn new(
        providers: Vec<ProviderRef>,
        config: AggregatorConfig,
    ) -> Result<Self, AggregatorError> {
        let mut provider_ids = BTreeSet::new();
        for provider in &providers {
            let provider_id = provider.id();
            if provider_id.trim().is_empty() {
                return Err(AggregatorError::EmptyProviderId);
            }
            if !provider_ids.insert(provider_id.to_owned()) {
                return Err(AggregatorError::DuplicateProviderId {
                    provider_id: provider_id.to_owned(),
                });
            }
        }

        let (output, _) = watch::channel(None);
        Ok(Self {
            providers,
            config,
            output,
        })
    }

    /// Subscribes to latest compiled snapshots.
    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<CompiledSnapshot>>> {
        self.output.subscribe()
    }

    /// Returns the most recently published snapshot.
    pub fn current(&self) -> Option<Arc<CompiledSnapshot>> {
        self.output.borrow().clone()
    }

    /// Runs provider watchers and the global debounce loop until shutdown.
    pub async fn run(self, shutdown: watch::Receiver<bool>) -> Result<(), AggregatorError> {
        let Self {
            providers,
            config,
            output,
        } = self;
        let (event_tx, mut event_rx) = mpsc::channel::<(String, ProviderUpdate)>(64);
        let (provider_shutdown_tx, provider_shutdown_rx) = watch::channel(false);

        for provider in providers {
            spawn_provider(provider, event_tx.clone(), provider_shutdown_rx.clone());
        }
        drop(event_tx);

        let mut snapshots = BTreeMap::<String, PartialIR>::new();
        let mut publish_at = None::<Instant>;
        let mut event_channel_open = true;

        loop {
            let debounce_timer = async {
                match publish_at {
                    Some(deadline) => sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                _ = wait_for_shutdown(shutdown.clone()) => {
                    break;
                }
                _ = debounce_timer => {
                    publish_merged(&output, &snapshots);
                    publish_at = None;
                    if !event_channel_open {
                        break;
                    }
                }
                event = event_rx.recv(), if event_channel_open => {
                    match event {
                        Some((provider_id, update)) => {
                            if accept_update(&provider_id, update, &mut snapshots) {
                                publish_at = Some(Instant::now() + config.debounce);
                            }
                        }
                        None => {
                            event_channel_open = false;
                            if publish_at.is_none() {
                                break;
                            }
                        }
                    }
                }
            }
        }

        let _ = provider_shutdown_tx.send(true);
        debug!("aggregation loop stopped");
        Ok(())
    }
}

fn accept_update(
    provider_id: &str,
    update: ProviderUpdate,
    snapshots: &mut BTreeMap<String, PartialIR>,
) -> bool {
    if update.source() != provider_id {
        warn!(
            provider_id,
            update_source = update.source(),
            "rejecting provider update with mismatched identity"
        );
        return false;
    }

    let previous = snapshots.insert(provider_id.to_owned(), update.partial_ir);
    match merge_snapshots(snapshots) {
        Ok(_) => true,
        Err(error) => {
            warn!(provider_id, %error, "rejecting invalid provider update");
            match previous {
                Some(previous) => {
                    snapshots.insert(provider_id.to_owned(), previous);
                }
                None => {
                    snapshots.remove(provider_id);
                }
            }
            false
        }
    }
}

fn publish_merged(
    output: &watch::Sender<Option<Arc<CompiledSnapshot>>>,
    snapshots: &BTreeMap<String, PartialIR>,
) {
    let snapshot = match merge_snapshots(snapshots) {
        Ok(ir) => CompiledSnapshot::new(ir),
        Err(error) => {
            warn!(%error, "compiled snapshot failed validation during publish");
            return;
        }
    };

    if output
        .borrow()
        .as_ref()
        .is_some_and(|current| current.content_hash == snapshot.content_hash)
    {
        debug!(
            content_hash = snapshot.content_hash,
            "compiled content unchanged; skipping publish"
        );
        return;
    }

    debug!(
        version = snapshot.ir.version,
        hash = snapshot.hash,
        content_hash = snapshot.content_hash,
        "publishing compiled snapshot"
    );
    let _ = output.send(Some(Arc::new(snapshot)));
}

fn merge_snapshots(
    snapshots: &BTreeMap<String, PartialIR>,
) -> Result<roger_ir::CompiledIR, MergeError> {
    let parts = snapshots.values().cloned().collect::<Vec<_>>();
    Merger::merge(&parts)
}

fn spawn_provider(
    provider: ProviderRef,
    events: mpsc::Sender<(String, ProviderUpdate)>,
    shutdown: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let provider_id = provider.id().to_owned();
        let (updates_tx, mut updates_rx) = mpsc::channel::<ProviderUpdate>(16);
        let forward_events = events.clone();
        let forward_provider_id = provider_id.clone();
        let forward = tokio::spawn(async move {
            while let Some(update) = updates_rx.recv().await {
                if forward_events
                    .send((forward_provider_id.clone(), update))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        if let Err(error) = provider.watch(updates_tx, shutdown).await {
            warn!(%provider_id, %error, "provider watch failed");
        }
        let _ = forward.await;
    });
}

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, convert::Infallible};

    use async_trait::async_trait;
    use roger_ir::{
        Listener, ListenerProtocol, MatchAST, Metadata, Route, RouteAction, SecretBytes,
    };
    use tokio::time::{sleep, timeout};

    use super::*;

    struct MockProvider {
        provider_id: String,
        initial: ProviderUpdate,
        updates: Vec<(Duration, ProviderUpdate)>,
    }

    #[async_trait]
    impl ConfigProvider for MockProvider {
        type Error = Infallible;

        fn id(&self) -> &str {
            &self.provider_id
        }

        async fn load(&self) -> Result<ProviderUpdate, Self::Error> {
            Ok(self.initial.clone())
        }

        async fn watch(
            &self,
            tx: mpsc::Sender<ProviderUpdate>,
            mut shutdown: watch::Receiver<bool>,
        ) -> Result<(), Self::Error> {
            if *shutdown.borrow() || tx.send(self.initial.clone()).await.is_err() {
                return Ok(());
            }
            for (delay, update) in &self.updates {
                tokio::select! {
                    _ = sleep(*delay) => {}
                    _ = shutdown.changed() => return Ok(()),
                }
                if *shutdown.borrow() || tx.send(update.clone()).await.is_err() {
                    return Ok(());
                }
            }
            Ok(())
        }
    }

    fn provider_update(version: &str, valid: bool) -> ProviderUpdate {
        let action = if valid {
            RouteAction::DirectResponse {
                status_code: 200,
                headers: BTreeMap::new(),
                body: SecretBytes::new(b"ok".to_vec()),
            }
        } else {
            RouteAction::Forward {
                cluster_id: "missing".to_owned(),
                rewrite_path: None,
            }
        };
        ProviderUpdate::new(PartialIR {
            source: "mock".to_owned(),
            version: version.to_owned(),
            listeners: vec![Listener {
                id: "web".to_owned(),
                address: "127.0.0.1:8080".to_owned(),
                protocol: ListenerProtocol::Http,
                tls_bundle_ids: Vec::new(),
                routes: vec![Route {
                    id: "root".to_owned(),
                    match_ast: MatchAST::PathPrefix {
                        value: "/".to_owned(),
                    },
                    action,
                    filter_ids: Vec::new(),
                    metadata: Metadata::default(),
                }],
                metadata: Metadata::default(),
            }],
            ..PartialIR::default()
        })
    }

    fn mock(updates: Vec<(Duration, ProviderUpdate)>) -> ProviderRef {
        Arc::new(MockProvider {
            provider_id: "mock".to_owned(),
            initial: provider_update("1", true),
            updates,
        })
    }

    fn assert_no_pending_change(receiver: &watch::Receiver<Option<Arc<CompiledSnapshot>>>) {
        if let Ok(changed) = receiver.has_changed() {
            assert!(!changed);
        }
    }

    #[tokio::test]
    async fn debounces_multiple_updates_into_one_snapshot() {
        let provider = mock(vec![
            (Duration::from_millis(5), provider_update("2", true)),
            (Duration::from_millis(5), provider_update("3", true)),
        ]);
        let aggregator = Aggregator::new(
            vec![provider],
            AggregatorConfig {
                debounce: Duration::from_millis(25),
            },
        )
        .expect("valid aggregator");
        let mut output = aggregator.subscribe();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(aggregator.run(shutdown_rx));

        timeout(Duration::from_secs(1), output.changed())
            .await
            .expect("debounce deadline")
            .expect("snapshot published");
        let snapshot = output
            .borrow()
            .clone()
            .expect("compiled snapshot available");
        assert_eq!(snapshot.ir.version, "mock:3");

        sleep(Duration::from_millis(40)).await;
        assert_no_pending_change(&output);
        task.await
            .expect("aggregator task")
            .expect("aggregator result");
    }

    #[tokio::test]
    async fn rejects_failed_source_update_and_keeps_last_valid_snapshot() {
        let provider = mock(vec![(
            Duration::from_millis(30),
            provider_update("2", false),
        )]);
        let aggregator = Aggregator::new(
            vec![provider],
            AggregatorConfig {
                debounce: Duration::from_millis(10),
            },
        )
        .expect("valid aggregator");
        let mut output = aggregator.subscribe();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(aggregator.run(shutdown_rx));

        output.changed().await.expect("initial snapshot");
        let snapshot = output
            .borrow()
            .clone()
            .expect("compiled snapshot available");
        assert_eq!(snapshot.ir.version, "mock:1");

        sleep(Duration::from_millis(50)).await;
        assert_no_pending_change(&output);
        task.await
            .expect("aggregator task")
            .expect("aggregator result");
    }

    #[tokio::test]
    async fn skips_publish_when_hash_is_unchanged() {
        let provider = mock(vec![(
            Duration::from_millis(30),
            provider_update("2", true),
        )]);
        let aggregator = Aggregator::new(
            vec![provider],
            AggregatorConfig {
                debounce: Duration::from_millis(10),
            },
        )
        .expect("valid aggregator");
        let mut output = aggregator.subscribe();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(aggregator.run(shutdown_rx));

        output.changed().await.expect("initial snapshot");
        let first_hash = output
            .borrow()
            .as_ref()
            .expect("compiled snapshot available")
            .hash
            .clone();
        sleep(Duration::from_millis(50)).await;
        assert_no_pending_change(&output);
        assert_eq!(
            output
                .borrow()
                .as_ref()
                .expect("compiled snapshot available")
                .hash,
            first_hash
        );
        task.await
            .expect("aggregator task")
            .expect("aggregator result");
    }

    #[test]
    fn content_hash_ignores_provider_version() {
        let first = CompiledSnapshot::new(roger_ir::CompiledIR {
            version: "file-100".to_owned(),
            ..roger_ir::CompiledIR::default()
        });
        let second = CompiledSnapshot::new(roger_ir::CompiledIR {
            version: "file-200".to_owned(),
            ..roger_ir::CompiledIR::default()
        });

        assert_eq!(first.content_hash, second.content_hash);
        assert_ne!(first.hash, second.hash);
    }
}
