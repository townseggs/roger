use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use roger_proto::{
    Snapshot, SyncRequest, SyncResponse,
    proto::{self, sync_request, sync_response},
};
use serde::Serialize;
use tokio::sync::{RwLock, watch};
use tokio_stream::{Stream, StreamExt, wrappers::WatchStream};
use tonic::{Request, Response, Status, Streaming};
use tracing::debug;

use crate::aggregator::CompiledSnapshot;

/// Latest ACK and NACK state for one connected data plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientStatus {
    /// Client identity supplied in `Hello`.
    pub client_id: String,
    /// Hash most recently reported by `Hello`.
    pub known_hash: Option<String>,
    /// Time of the latest `Hello` or response in Unix milliseconds.
    pub last_seen_unix_ms: u64,
    /// Most recently acknowledged snapshot hash.
    pub acknowledged_hash: Option<String>,
    /// Time of the latest ACK in Unix milliseconds.
    pub last_ack_unix_ms: Option<u64>,
    /// Hash from the latest NACK.
    pub nack_hash: Option<String>,
    /// Error message from the latest NACK.
    pub nack_error_message: Option<String>,
    /// Time of the latest NACK in Unix milliseconds.
    pub last_nack_unix_ms: Option<u64>,
}

/// Global and per-client control-plane state exposed by the admin API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminStatus {
    /// Current compiled configuration version.
    pub version: Option<String>,
    /// Current compiled configuration hash.
    pub hash: Option<String>,
    /// Known data-plane clients ordered by client ID.
    pub clients: Vec<ClientStatus>,
}

struct SyncHubInner {
    snapshots: watch::Receiver<Option<Arc<CompiledSnapshot>>>,
    clients: RwLock<BTreeMap<String, ClientStatus>>,
    next_connection_id: AtomicU64,
}

/// Cloneable gRPC sync service backed by latest-only snapshot state.
#[derive(Clone)]
pub struct SyncHub {
    inner: Arc<SyncHubInner>,
}

impl SyncHub {
    /// Creates a sync hub from the aggregator's snapshot subscription.
    pub fn new(snapshots: watch::Receiver<Option<Arc<CompiledSnapshot>>>) -> Self {
        Self {
            inner: Arc::new(SyncHubInner {
                snapshots,
                clients: RwLock::new(BTreeMap::new()),
                next_connection_id: AtomicU64::new(1),
            }),
        }
    }

    /// Returns the current version, hash, and client ACK/NACK state.
    pub async fn status(&self) -> AdminStatus {
        let snapshot = self.current_snapshot();
        let clients = self.inner.clients.read().await.values().cloned().collect();
        AdminStatus {
            version: snapshot
                .as_ref()
                .map(|snapshot| snapshot.ir.version.clone()),
            hash: snapshot.as_ref().map(|snapshot| snapshot.hash.clone()),
            clients,
        }
    }

    /// Renders Prometheus-compatible text metrics.
    pub async fn metrics(&self) -> String {
        let status = self.status().await;
        let acked = status
            .clients
            .iter()
            .filter(|client| client.acknowledged_hash.is_some())
            .count();
        let nacked = status
            .clients
            .iter()
            .filter(|client| client.nack_error_message.is_some())
            .count();
        let snapshot_available = u8::from(status.hash.is_some());
        let version = status.version.as_deref().unwrap_or("");
        let hash = status.hash.as_deref().unwrap_or("");

        format!(
            "# TYPE roger_sync_snapshot_available gauge\n\
             roger_sync_snapshot_available {snapshot_available}\n\
             # TYPE roger_sync_clients_total gauge\n\
             roger_sync_clients_total {}\n\
             # TYPE roger_sync_acked_clients gauge\n\
             roger_sync_acked_clients {acked}\n\
             # TYPE roger_sync_nacked_clients gauge\n\
             roger_sync_nacked_clients {nacked}\n\
             # TYPE roger_sync_config_info gauge\n\
             roger_sync_config_info{{version=\"{version}\",hash=\"{hash}\"}} 1\n",
            status.clients.len()
        )
    }

    fn current_snapshot(&self) -> Option<Arc<CompiledSnapshot>> {
        self.inner.snapshots.borrow().clone()
    }

    async fn record_hello(&self, client_id: &str, known_hash: Option<String>) {
        let now = unix_time_ms();
        let mut clients = self.inner.clients.write().await;
        let client = clients
            .entry(client_id.to_owned())
            .or_insert_with(|| ClientStatus {
                client_id: client_id.to_owned(),
                known_hash: None,
                last_seen_unix_ms: now,
                acknowledged_hash: None,
                last_ack_unix_ms: None,
                nack_hash: None,
                nack_error_message: None,
                last_nack_unix_ms: None,
            });
        client.known_hash = known_hash;
        client.last_seen_unix_ms = now;
    }

    async fn record_ack(&self, client_id: &str, snapshot_hash: String) {
        let now = unix_time_ms();
        let mut clients = self.inner.clients.write().await;
        let client = clients
            .entry(client_id.to_owned())
            .or_insert_with(|| ClientStatus {
                client_id: client_id.to_owned(),
                known_hash: None,
                last_seen_unix_ms: now,
                acknowledged_hash: None,
                last_ack_unix_ms: None,
                nack_hash: None,
                nack_error_message: None,
                last_nack_unix_ms: None,
            });
        client.acknowledged_hash = Some(snapshot_hash);
        client.last_ack_unix_ms = Some(now);
        client.nack_hash = None;
        client.nack_error_message = None;
        client.last_nack_unix_ms = None;
        client.last_seen_unix_ms = now;
    }

    async fn record_nack(&self, client_id: &str, snapshot_hash: String, error_message: String) {
        let now = unix_time_ms();
        let mut clients = self.inner.clients.write().await;
        let client = clients
            .entry(client_id.to_owned())
            .or_insert_with(|| ClientStatus {
                client_id: client_id.to_owned(),
                known_hash: None,
                last_seen_unix_ms: now,
                acknowledged_hash: None,
                last_ack_unix_ms: None,
                nack_hash: None,
                nack_error_message: None,
                last_nack_unix_ms: None,
            });
        client.nack_hash = Some(snapshot_hash);
        client.nack_error_message = Some(error_message);
        client.last_nack_unix_ms = Some(now);
        client.last_seen_unix_ms = now;
    }

    async fn send_latest(
        &self,
        sender: &watch::Sender<Option<Result<SyncResponse, Status>>>,
        known_hash: &mut Option<String>,
    ) -> bool {
        let Some(snapshot) = self.current_snapshot() else {
            return true;
        };
        if known_hash.as_deref() == Some(snapshot.hash.as_str()) {
            return true;
        }

        let response = sync_response(&snapshot);
        *known_hash = Some(snapshot.hash.clone());
        sender.send(Some(Ok(response))).is_ok()
    }
}

#[tonic::async_trait]
impl proto::config_sync_server::ConfigSync for SyncHub {
    type StreamConfigStream =
        Pin<Box<dyn Stream<Item = Result<SyncResponse, Status>> + Send + 'static>>;

    async fn stream_config(
        &self,
        request: Request<Streaming<SyncRequest>>,
    ) -> Result<Response<Self::StreamConfigStream>, Status> {
        let mut incoming = request.into_inner();
        let hub = self.clone();
        let connection_id = hub.inner.next_connection_id.fetch_add(1, Ordering::Relaxed);
        let mut snapshots = hub.inner.snapshots.clone();
        let (response_tx, response_rx) = watch::channel(None::<Result<SyncResponse, Status>>);

        tokio::spawn(async move {
            let mut client_id = format!("connection-{connection_id}");
            let mut known_hash = None;
            let mut hello_received = false;

            loop {
                tokio::select! {
                    message = incoming.message() => {
                        match message {
                            Ok(Some(request)) => {
                                match request.payload {
                                    Some(sync_request::Payload::Hello(hello)) => {
                                        client_id = if hello.client_id.trim().is_empty() {
                                            format!("connection-{connection_id}")
                                        } else {
                                            hello.client_id
                                        };
                                        known_hash = hello.known_hash;
                                        hello_received = true;
                                        hub.record_hello(&client_id, known_hash.clone()).await;
                                        if !hub.send_latest(&response_tx, &mut known_hash).await {
                                            break;
                                        }
                                    }
                                    Some(sync_request::Payload::SnapshotRequest(_)) => {
                                        if !hello_received {
                                            continue;
                                        }
                                        known_hash = None;
                                        if !hub.send_latest(&response_tx, &mut known_hash).await {
                                            break;
                                        }
                                    }
                                    Some(sync_request::Payload::Ack(ack)) => {
                                        if hello_received {
                                            hub.record_ack(&client_id, ack.snapshot_hash).await;
                                        }
                                    }
                                    Some(sync_request::Payload::Nack(nack))
                                        if hello_received =>
                                    {
                                        hub.record_nack(
                                            &client_id,
                                            nack.snapshot_hash,
                                            nack.error_message,
                                        )
                                        .await;
                                    }
                                    Some(sync_request::Payload::Nack(_)) => {}
                                    None => {}
                                }
                            }
                            Ok(None) => break,
                            Err(status) => {
                                debug!(%status, "config sync request stream failed");
                                break;
                            }
                        }
                    }
                    changed = snapshots.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        if hello_received
                            && !hub.send_latest(&response_tx, &mut known_hash).await
                        {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(
            WatchStream::new(response_rx).filter_map(|response| response),
        )))
    }
}

fn sync_response(snapshot: &CompiledSnapshot) -> SyncResponse {
    SyncResponse {
        payload: Some(sync_response::Payload::Snapshot(Snapshot {
            version: snapshot.ir.version.clone(),
            hash: snapshot.hash.clone(),
            created_at_unix_ms: snapshot.created_at_unix_ms.try_into().unwrap_or(i64::MAX),
            ir: Some(roger_proto::compiled_ir_to_proto(&snapshot.ir)),
        })),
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
    use std::time::Duration;

    use roger_ir::{CompiledIR, Metadata};
    use roger_proto::{
        ConfigSyncClient, ConfigSyncServer, Nack, SyncRequest, SyncResponse,
        compiled_ir_from_proto, compute_hash,
        proto::{sync_request, sync_response},
    };
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio::time::{sleep, timeout};
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
    use tonic::{Request, transport::Server};

    use super::*;

    fn snapshot(version: &str) -> Arc<CompiledSnapshot> {
        Arc::new(CompiledSnapshot::new(CompiledIR {
            version: version.to_owned(),
            metadata: Metadata {
                name: version.to_owned(),
                ..Metadata::default()
            },
            ..CompiledIR::default()
        }))
    }

    fn hello(known_hash: Option<String>) -> SyncRequest {
        SyncRequest {
            payload: Some(sync_request::Payload::Hello(proto::Hello {
                client_id: "proxy-1".to_owned(),
                known_hash,
                known_version: None,
            })),
        }
    }

    fn received_snapshot(response: SyncResponse) -> Snapshot {
        match response.payload {
            Some(sync_response::Payload::Snapshot(snapshot)) => snapshot,
            _ => panic!("expected snapshot response"),
        }
    }

    async fn wait_for_status<F>(hub: &SyncHub, predicate: F)
    where
        F: Fn(&ClientStatus) -> bool,
    {
        for _ in 0..50 {
            if hub.status().await.clients.iter().any(&predicate) {
                return;
            }
            sleep(Duration::from_millis(5)).await;
        }
        panic!("client status did not update");
    }

    #[tokio::test]
    async fn grpc_stream_completes_hello_snapshot_ack_and_nack_flow() {
        let initial = snapshot("v1");
        let (snapshot_tx, snapshot_rx) = watch::channel(Some(initial.clone()));
        let hub = SyncHub::new(snapshot_rx);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_hub = hub.clone();
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(ConfigSyncServer::new(server_hub))
                .serve_with_incoming_shutdown(
                    TcpListenerStream::new(listener),
                    super::super::transport::wait_for_true(shutdown_rx),
                )
                .await
        });
        sleep(Duration::from_millis(10)).await;

        let mut client = ConfigSyncClient::connect(format!("http://{address}"))
            .await
            .expect("connect sync client");
        let (request_tx, request_rx) = mpsc::channel(8);
        let mut responses = client
            .stream_config(Request::new(ReceiverStream::new(request_rx)))
            .await
            .expect("open sync stream")
            .into_inner();

        request_tx.send(hello(None)).await.expect("send hello");
        let first = timeout(Duration::from_secs(1), responses.message())
            .await
            .expect("initial snapshot deadline")
            .expect("initial snapshot response")
            .expect("initial snapshot message");
        let first = received_snapshot(first);
        assert_eq!(first.version, "v1");
        assert_eq!(first.hash, initial.hash);
        let first_ir = compiled_ir_from_proto(first.ir.expect("snapshot IR"))
            .expect("snapshot IR must validate");
        assert_eq!(first_ir.version, "v1");
        assert_eq!(
            first.hash,
            compute_hash(&first_ir),
            "wire hash must match the proxy/client verification algorithm"
        );

        request_tx
            .send(SyncRequest {
                payload: Some(sync_request::Payload::Ack(proto::Ack {
                    snapshot_hash: initial.hash.clone(),
                })),
            })
            .await
            .expect("send ack");
        wait_for_status(&hub, |client| {
            client.acknowledged_hash.as_deref() == Some(initial.hash.as_str())
        })
        .await;

        let next = snapshot("v2");
        snapshot_tx
            .send(Some(next.clone()))
            .expect("publish next snapshot");
        let second = timeout(Duration::from_secs(1), responses.message())
            .await
            .expect("updated snapshot deadline")
            .expect("updated snapshot response")
            .expect("updated snapshot message");
        let second = received_snapshot(second);
        assert_eq!(second.version, "v2");
        assert_eq!(second.hash, next.hash);

        request_tx
            .send(SyncRequest {
                payload: Some(sync_request::Payload::Nack(Nack {
                    snapshot_hash: next.hash.clone(),
                    error_message: "validation failed".to_owned(),
                })),
            })
            .await
            .expect("send nack");
        wait_for_status(&hub, |client| {
            client.nack_hash.as_deref() == Some(next.hash.as_str())
                && client.nack_error_message.as_deref() == Some("validation failed")
        })
        .await;

        assert!(
            timeout(Duration::from_millis(100), responses.message())
                .await
                .is_err(),
            "Nack must not immediately resend the rejected snapshot"
        );

        request_tx
            .send(SyncRequest {
                payload: Some(sync_request::Payload::SnapshotRequest(
                    proto::SnapshotRequest {
                        known_hash: Some(next.hash.clone()),
                    },
                )),
            })
            .await
            .expect("request snapshot retry");
        let retry = timeout(Duration::from_secs(1), responses.message())
            .await
            .expect("forced snapshot deadline")
            .expect("forced snapshot response")
            .expect("forced snapshot message");
        assert_eq!(received_snapshot(retry).hash, next.hash);

        request_tx
            .send(SyncRequest {
                payload: Some(sync_request::Payload::Ack(proto::Ack {
                    snapshot_hash: next.hash.clone(),
                })),
            })
            .await
            .expect("send recovering ack");
        wait_for_status(&hub, |client| {
            client.acknowledged_hash.as_deref() == Some(next.hash.as_str())
                && client.nack_hash.is_none()
                && client.nack_error_message.is_none()
                && client.last_nack_unix_ms.is_none()
        })
        .await;

        drop(request_tx);
        shutdown_tx.send(true).expect("stop test server");
        server.await.expect("server task").expect("server result");
    }
}
