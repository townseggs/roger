use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{Stream, StreamExt};
use openssl::{asn1::Asn1Time, rsa::Rsa};
use pingora::{
    apps::HttpServerApp,
    protocols::http::server::Session as DownstreamHttpSession,
    protocols::l4::stream::Stream as L4Stream,
    proxy::http_proxy,
    server::{ShutdownWatch, configuration::ServerConf},
    tls::{
        hash::MessageDigest,
        pkey::PKey,
        x509::{X509Builder, X509NameBuilder},
    },
};
use roger_ir::{
    Cluster, ClusterProtocol, CompiledIR, Endpoint, FailureMode, Filter, Listener,
    ListenerProtocol, LoadBalancingPolicy, MatchAST, Metadata, Route, RouteAction, SecretBytes,
    TlsBundle,
};
use roger_proxy::{
    ConfigSyncConfig, ConfigSyncer, DataPlane, DataPlaneConfig, DynamicProxy, ProxyRuntime,
    StaticListenerConfig,
    proto::{
        compiled_ir_to_proto, compute_hash,
        proto::{
            Snapshot, SyncRequest, SyncResponse,
            config_sync_server::{ConfigSync, ConfigSyncServer},
            sync_request::Payload as RequestPayload,
            sync_response::Payload as ResponsePayload,
        },
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream, UnixListenerStream};
use tonic::{Request, Response, Status, Streaming};

#[derive(Debug)]
enum MockEvent {
    Hello,
    Request(SyncRequest),
}

#[derive(Clone)]
struct MockConfigSync {
    initial: SyncResponse,
    commands: Arc<Mutex<Option<mpsc::UnboundedReceiver<SyncResponse>>>>,
    events: mpsc::UnboundedSender<MockEvent>,
}

#[tonic::async_trait]
impl ConfigSync for MockConfigSync {
    type StreamConfigStream =
        Pin<Box<dyn Stream<Item = Result<SyncResponse, Status>> + Send + 'static>>;

    async fn stream_config(
        &self,
        request: Request<Streaming<SyncRequest>>,
    ) -> Result<Response<Self::StreamConfigStream>, Status> {
        let mut inbound = request.into_inner();
        let initial = self.initial.clone();
        let events = self.events.clone();
        let mut commands = self
            .commands
            .lock()
            .expect("mock command lock")
            .take()
            .ok_or_else(|| Status::already_exists("mock stream already opened"))?;
        let (responses_tx, responses_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            if inbound.message().await.ok().flatten().is_none() {
                return;
            }
            let _ = events.send(MockEvent::Hello);
            if responses_tx.send(initial).await.is_err() {
                return;
            }
            loop {
                let command = async { commands.recv().await };
                tokio::select! {
                    request = inbound.message() => {
                        match request {
                            Ok(Some(request)) => {
                                let _ = events.send(MockEvent::Request(request));
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    response = command => {
                        let Some(response) = response else {
                            break;
                        };
                        if responses_tx.send(response).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(
            ReceiverStream::new(responses_rx).map(Ok),
        )))
    }
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    path: String,
    injected_header: Option<String>,
    forwarded_for: Option<String>,
    forwarded_proto: Option<String>,
}

async fn spawn_upstream(
    label: &'static str,
) -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<RecordedRequest>>>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let mut buffer = [0_u8; 2048];
                while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    let Ok(read) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&buffer[..read]);
                }
                let text = String::from_utf8_lossy(&bytes);
                let path = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                let header = |name: &str| {
                    text.lines().find_map(|line| {
                        let (actual, value) = line.split_once(':')?;
                        actual
                            .eq_ignore_ascii_case(name)
                            .then(|| value.trim().to_owned())
                    })
                };
                recorded.lock().unwrap().push(RecordedRequest {
                    path: path.clone(),
                    injected_header: header("x-test"),
                    forwarded_for: header("x-forwarded-for"),
                    forwarded_proto: header("x-forwarded-proto"),
                });
                let body = format!("{label}:{path}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, requests, task)
}

async fn start_http_client(
    proxy_address: std::net::SocketAddr,
    runtime: ProxyRuntime,
    shutdown: ShutdownWatch,
) -> JoinHandle<()> {
    let listener = TcpListener::bind(proxy_address).await.unwrap();
    let proxy = Arc::new(http_proxy(
        &Arc::new(ServerConf::default()),
        DynamicProxy::new(runtime),
    ));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let proxy = Arc::clone(&proxy);
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                let session = DownstreamHttpSession::new_http1(Box::new(L4Stream::from(stream)));
                let _ = proxy.process_new_http(session, &shutdown).await;
            });
        }
    })
}

async fn http_get(address: std::net::SocketAddr, path: &str) -> (String, String) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: app.example.com\r\nX-Real-IP: 203.0.113.9\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    (headers.to_owned(), body.to_owned())
}

fn sample_ir(
    listener_address: std::net::SocketAddr,
    upstream_address: std::net::SocketAddr,
    version: &str,
) -> CompiledIR {
    CompiledIR {
        version: version.to_owned(),
        listeners: vec![Listener {
            id: "public".to_owned(),
            address: listener_address.to_string(),
            protocol: ListenerProtocol::Http,
            tls_bundle_ids: Vec::new(),
            routes: vec![Route {
                id: "app".to_owned(),
                match_ast: MatchAST::And {
                    expressions: vec![
                        MatchAST::Host {
                            value: "app.example.com".to_owned(),
                        },
                        MatchAST::PathPrefix {
                            value: "/".to_owned(),
                        },
                    ],
                },
                action: RouteAction::Forward {
                    cluster_id: "app".to_owned(),
                    rewrite_path: (version == "v2").then(|| "/rewritten".to_owned()),
                },
                filter_ids: vec!["request-header".to_owned(), "response-header".to_owned()],
                metadata: Metadata::default(),
            }],
            metadata: Metadata::default(),
        }],
        clusters: vec![Cluster {
            id: "app".to_owned(),
            endpoints: vec![Endpoint {
                address: upstream_address.to_string(),
                weight: 1,
            }],
            protocol: ClusterProtocol::Http1,
            load_balancing: LoadBalancingPolicy::RoundRobin,
            connect_timeout_ms: Some(1_000),
            metadata: Metadata::default(),
        }],
        filters: vec![
            Filter {
                id: "request-header".to_owned(),
                kind: "header".to_owned(),
                failure_mode: FailureMode::Reject,
                config: BTreeMap::from([
                    ("name".to_owned(), "x-test".to_owned()),
                    ("value".to_owned(), "injected".to_owned()),
                    ("direction".to_owned(), "request".to_owned()),
                ]),
                metadata: Metadata::default(),
            },
            Filter {
                id: "response-header".to_owned(),
                kind: "header".to_owned(),
                failure_mode: FailureMode::Reject,
                config: BTreeMap::from([
                    ("name".to_owned(), "x-filtered".to_owned()),
                    ("value".to_owned(), "yes".to_owned()),
                    ("direction".to_owned(), "response".to_owned()),
                ]),
                metadata: Metadata::default(),
            },
        ],
        tls_bundles: BTreeMap::new(),
        secrets: BTreeMap::new(),
        metadata: Metadata::default(),
    }
}

fn snapshot(ir: CompiledIR) -> SyncResponse {
    let hash = compute_hash(&ir);
    SyncResponse {
        payload: Some(ResponsePayload::Snapshot(Snapshot {
            version: ir.version.clone(),
            hash,
            created_at_unix_ms: 0,
            ir: Some(compiled_ir_to_proto(&ir)),
        })),
    }
}

async fn wait_for_request(
    events: &mut mpsc::UnboundedReceiver<MockEvent>,
    expected_hash: &str,
    expect_ack: bool,
) -> SyncRequest {
    timeout(Duration::from_secs(10), async {
        loop {
            match events.recv().await.expect("mock event channel") {
                MockEvent::Hello => {}
                MockEvent::Request(request) => {
                    assert!(
                        !matches!(&request.payload, Some(RequestPayload::SnapshotRequest(_))),
                        "ConfigSyncer must rely on Hello.known_hash instead of forcing a snapshot"
                    );
                    let matched = match &request.payload {
                        Some(RequestPayload::Ack(ack)) if expect_ack => {
                            ack.snapshot_hash == expected_hash
                        }
                        Some(RequestPayload::Nack(nack)) if !expect_ack => {
                            nack.snapshot_hash == expected_hash
                        }
                        _ => false,
                    };
                    if matched {
                        return request;
                    }
                }
            }
        }
    })
    .await
    .expect("timed out waiting for sync acknowledgement")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_snapshot_push_forwards_hot_updates_and_nacks_bad_config() {
    let (upstream_one, requests_one, upstream_one_task) = spawn_upstream("v1").await;
    let (upstream_two, requests_two, upstream_two_task) = spawn_upstream("v2").await;
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = reserved.local_addr().unwrap();
    drop(reserved);

    let runtime = ProxyRuntime::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let proxy_task = start_http_client(proxy_address, runtime.clone(), shutdown_rx.clone()).await;

    let (command_tx, command_rx) = mpsc::unbounded_channel();
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let initial_ir = sample_ir(proxy_address, upstream_one, "v1");
    let initial_hash = compute_hash(&initial_ir);
    let mock = MockConfigSync {
        initial: snapshot(initial_ir),
        commands: Arc::new(Mutex::new(Some(command_rx))),
        events: event_tx,
    };
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_address = grpc_listener.local_addr().unwrap();
    let grpc_task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(ConfigSyncServer::new(mock))
            .serve_with_incoming(TcpListenerStream::new(grpc_listener))
            .await
            .unwrap();
    });

    let mut sync_config =
        ConfigSyncConfig::new(format!("tcp://{grpc_address}"), "agent3-integration-test");
    sync_config.reconnect_min = Duration::from_millis(20);
    sync_config.reconnect_max = Duration::from_millis(200);
    let syncer = ConfigSyncer::new(runtime.clone(), sync_config);
    let sync_task = tokio::spawn(async move {
        syncer.run(shutdown_rx).await;
    });

    let ack = wait_for_request(&mut event_rx, &initial_hash, true).await;
    assert!(matches!(ack.payload, Some(RequestPayload::Ack(_))));
    while let Ok(Some(MockEvent::Request(request))) =
        timeout(Duration::from_millis(50), event_rx.recv()).await
    {
        assert!(
            !matches!(request.payload, Some(RequestPayload::SnapshotRequest(_))),
            "reconnect Hello must not be followed by a forced SnapshotRequest"
        );
    }
    assert_eq!(runtime.snapshot().snapshot_hash(), initial_hash);

    let (headers, body) = http_get(proxy_address, "/initial").await;
    assert!(headers.starts_with("HTTP/1.1 200"), "{headers:?}");
    assert!(headers.contains("x-filtered: yes"));
    assert_eq!(body, "v1:/initial");
    let first = requests_one.lock().unwrap().last().cloned().unwrap();
    assert_eq!(first.injected_header.as_deref(), Some("injected"));
    assert_eq!(first.forwarded_proto.as_deref(), Some("http"));
    assert!(first.forwarded_for.is_some());

    let updated_ir = sample_ir(proxy_address, upstream_two, "v2");
    let updated_hash = compute_hash(&updated_ir);
    command_tx.send(snapshot(updated_ir)).unwrap();
    wait_for_request(&mut event_rx, &updated_hash, true).await;

    let (headers, body) = http_get(proxy_address, "/after-update").await;
    assert!(headers.starts_with("HTTP/1.1 200"));
    assert_eq!(body, "v2:/rewritten");
    let second = requests_two.lock().unwrap().last().cloned().unwrap();
    assert_eq!(second.path, "/rewritten");
    assert_eq!(second.injected_header.as_deref(), Some("injected"));

    let mut invalid_ir = sample_ir(proxy_address, upstream_two, "bad");
    invalid_ir.clusters[0].endpoints.clear();
    let invalid_hash = compute_hash(&invalid_ir);
    command_tx.send(snapshot(invalid_ir)).unwrap();
    let nack = wait_for_request(&mut event_rx, &invalid_hash, false).await;
    let Some(RequestPayload::Nack(nack)) = nack.payload else {
        panic!("expected Nack");
    };
    assert!(nack.error_message.contains("no endpoints"));
    assert_eq!(runtime.snapshot().snapshot_hash(), updated_hash);

    let (_, body) = http_get(proxy_address, "/still-healthy").await;
    assert_eq!(body, "v2:/rewritten");

    shutdown_tx.send(true).unwrap();
    sync_task.abort();
    proxy_task.abort();
    grpc_task.abort();
    upstream_one_task.abort();
    upstream_two_task.abort();
}

#[tokio::test]
async fn local_snapshot_cache_can_restore_a_startup_generation() {
    let directory = tempfile::tempdir().unwrap();
    let cache_path = directory.path().join("snapshot.json");
    let ir = sample_ir(
        "127.0.0.1:41880".parse().unwrap(),
        "127.0.0.1:41881".parse().unwrap(),
        "cached-v1",
    );
    let hash = compute_hash(&ir);
    let first = ProxyRuntime::new();
    first.apply_ir(ir, hash.clone()).await.unwrap();
    first.write_cache(&cache_path).await.unwrap();

    let restored = ProxyRuntime::new();
    assert!(restored.load_cache(&cache_path).await.unwrap());
    assert_eq!(restored.snapshot().snapshot_hash(), hash);
    assert_eq!(restored.snapshot().ir().version, "cached-v1");
}

#[tokio::test]
async fn unchanged_clusters_are_reused_across_snapshot_generations() {
    let runtime = ProxyRuntime::new();
    let first_ir = sample_ir(
        "127.0.0.1:41980".parse().unwrap(),
        "127.0.0.1:41981".parse().unwrap(),
        "v1",
    );
    let first = runtime.apply_ir(first_ir.clone(), "first").await.unwrap();

    let mut next_ir = first_ir;
    next_ir.version = "v1-routes-only".to_owned();
    let next = runtime.apply_ir(next_ir, "second").await.unwrap();
    assert_eq!(next.reused_clusters, 1);
    assert!(Arc::ptr_eq(
        first.state.health_registry(),
        next.state.health_registry()
    ));

    let changed_ir = sample_ir(
        "127.0.0.1:41980".parse().unwrap(),
        "127.0.0.1:41982".parse().unwrap(),
        "v2",
    );
    let changed = runtime.apply_ir(changed_ir, "third").await.unwrap();
    assert_eq!(changed.reused_clusters, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_sync_connects_over_a_unix_domain_socket() {
    let directory = tempfile::tempdir().unwrap();
    let socket_path = directory.path().join("config-sync.sock");
    let (_command_tx, command_rx) = mpsc::unbounded_channel();
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let initial_ir = sample_ir(
        "127.0.0.1:41890".parse().unwrap(),
        "127.0.0.1:41891".parse().unwrap(),
        "uds-v1",
    );
    let initial_hash = compute_hash(&initial_ir);
    let mock = MockConfigSync {
        initial: snapshot(initial_ir),
        commands: Arc::new(Mutex::new(Some(command_rx))),
        events: event_tx,
    };
    let listener = UnixListener::bind(&socket_path).unwrap();
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(ConfigSyncServer::new(mock))
            .serve_with_incoming(UnixListenerStream::new(listener))
            .await
            .unwrap();
    });

    let runtime = ProxyRuntime::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let syncer = ConfigSyncer::new(
        runtime.clone(),
        ConfigSyncConfig::new(
            format!("unix://{}", socket_path.display()),
            "uds-integration-test",
        ),
    );
    let sync = tokio::spawn(async move {
        syncer.run(shutdown_rx).await;
    });

    wait_for_request(&mut event_rx, &initial_hash, true).await;
    assert_eq!(runtime.snapshot().snapshot_hash(), initial_hash);
    assert_eq!(runtime.snapshot().ir().version, "uds-v1");

    shutdown_tx.send(true).unwrap();
    sync.abort();
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_sync_exits_promptly_when_shutdown_is_requested() {
    let initial_ir = sample_ir(
        "127.0.0.1:41894".parse().unwrap(),
        "127.0.0.1:41895".parse().unwrap(),
        "shutdown-v1",
    );
    let initial_hash = compute_hash(&initial_ir);
    let (_command_tx, command_rx) = mpsc::unbounded_channel();
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let mock = MockConfigSync {
        initial: snapshot(initial_ir),
        commands: Arc::new(Mutex::new(Some(command_rx))),
        events: event_tx,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(ConfigSyncServer::new(mock))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });

    let runtime = ProxyRuntime::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let syncer = ConfigSyncer::new(
        runtime.clone(),
        ConfigSyncConfig::new(format!("tcp://{address}"), "shutdown-test"),
    );
    let sync = tokio::spawn(async move {
        syncer.run(shutdown_rx).await;
    });
    wait_for_request(&mut event_rx, &initial_hash, true).await;

    shutdown_tx.send(true).unwrap();
    timeout(Duration::from_secs(1), sync)
        .await
        .expect("ConfigSyncer must observe shutdown while its response stream remains open")
        .unwrap();
    server.abort();
}

#[tokio::test]
async fn static_listener_allows_cold_start_without_an_initial_snapshot() {
    let mut config = DataPlaneConfig::new(ConfigSyncConfig::new(
        "tcp://127.0.0.1:1",
        "cold-start-test",
    ));
    config.static_listeners.push(StaticListenerConfig::new(
        "public",
        "127.0.0.1:41896",
        ListenerProtocol::Http,
    ));
    let budget = std::time::Instant::now() + Duration::from_millis(500);
    let prepared = DataPlane::new(config).bootstrap().await.unwrap();
    assert_eq!(prepared.listener_count(), 1);
    assert!(std::time::Instant::now() < budget);
}

#[test]
fn config_syncer_can_be_constructed_outside_a_tokio_runtime() {
    let _syncer = ConfigSyncer::new(
        ProxyRuntime::new(),
        ConfigSyncConfig::new("tcp://127.0.0.1:1", "outside-runtime"),
    );
}

fn test_certificate(common_name: &str) -> (Vec<u8>, Vec<u8>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", common_name).unwrap();
    let name = name.build();
    let mut certificate = X509Builder::new().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate
        .set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
        .unwrap();
    certificate
        .set_not_after(Asn1Time::days_from_now(1).unwrap().as_ref())
        .unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate.sign(&key, MessageDigest::sha256()).unwrap();
    (
        certificate.build().to_pem().unwrap(),
        key.private_key_to_pem_pkcs8().unwrap(),
    )
}

#[tokio::test]
async fn dynamic_tls_selects_exact_wildcard_and_default_certificates() {
    let exact = test_certificate("api.example.com");
    let wildcard = test_certificate("*.example.com");
    let fallback = test_certificate("fallback.invalid");
    let bundle = |certificate: (Vec<u8>, Vec<u8>), domains: &[&str], is_default| TlsBundle {
        certificate_chain: SecretBytes::new(certificate.0),
        private_key: SecretBytes::new(certificate.1),
        ca_bundle: None,
        domains: domains.iter().map(|domain| (*domain).to_owned()).collect(),
        is_default,
    };
    let ir = CompiledIR {
        version: "tls-test".to_owned(),
        listeners: vec![Listener {
            id: "tls".to_owned(),
            address: "127.0.0.1:41882".to_owned(),
            protocol: ListenerProtocol::Https,
            tls_bundle_ids: vec![
                "exact".to_owned(),
                "wildcard".to_owned(),
                "fallback".to_owned(),
            ],
            routes: Vec::new(),
            metadata: Metadata::default(),
        }],
        clusters: Vec::new(),
        filters: Vec::new(),
        tls_bundles: BTreeMap::from([
            (
                "exact".to_owned(),
                bundle(exact, &["api.example.com"], false),
            ),
            (
                "wildcard".to_owned(),
                bundle(wildcard, &["*.example.com"], false),
            ),
            (
                "fallback".to_owned(),
                bundle(fallback, &["fallback.invalid"], true),
            ),
        ]),
        secrets: BTreeMap::new(),
        metadata: Metadata::default(),
    };
    let runtime = ProxyRuntime::new();
    runtime.apply_ir(ir, "tls-hash").await.unwrap();
    let tls = runtime.dynamic_tls("tls");

    assert_eq!(
        tls.resolve(Some("API.example.com")).unwrap().bundle_id(),
        "exact"
    );
    assert_eq!(
        tls.resolve(Some("www.example.com")).unwrap().bundle_id(),
        "wildcard"
    );
    assert_eq!(
        tls.resolve(Some("unmatched.invalid")).unwrap().bundle_id(),
        "fallback"
    );
    assert_eq!(tls.resolve(None).unwrap().bundle_id(), "fallback");
}
