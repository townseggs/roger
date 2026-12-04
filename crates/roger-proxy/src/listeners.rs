//! Transactional dynamic listener management.

use std::{
    collections::{HashMap, HashSet},
    hash::{Hash, Hasher},
    net::SocketAddr,
    sync::Arc,
};

use async_trait::async_trait;
use pingora::{
    apps::HttpServerApp,
    protocols::{
        GetSocketDigest, SocketDigest, http::ServerSession, l4::stream::Stream,
        tls::server::handshake_with_callback,
    },
    proxy::HttpProxy,
    server::{ShutdownWatch, configuration::ServerConf},
    services::background::BackgroundService,
    tls::ssl::{SslAcceptor, SslMethod},
};
use roger_ir::{CompiledIR, ListenerProtocol};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, watch},
    task::JoinHandle,
};

use crate::{
    AccessLogConfig, BuildOutcome, DynamicProxy, DynamicTls, ListenerError, ProxyRuntime,
    RuntimeState, runtime::ListenerSpec,
};

/// Owns the shared Pingora proxy core and all dynamically bound listeners.
#[derive(Clone)]
pub struct DynamicListenerManager {
    inner: Arc<ManagerInner>,
}

struct ManagerInner {
    runtime: ProxyRuntime,
    proxy: Arc<HttpProxy<DynamicProxy>>,
    active: Mutex<HashMap<ListenerKey, RunningListener>>,
    reconcile_lock: Mutex<()>,
}

#[derive(Debug)]
struct RunningListener {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ListenerKey {
    id: String,
    address: SocketAddr,
    protocol: ListenerProtocol,
}

impl Hash for ListenerKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
        self.address.hash(state);
        (self.protocol as u8).hash(state);
    }
}

struct PreparedListener {
    key: ListenerKey,
    listener: TcpListener,
    tls: Option<TlsRuntime>,
}

struct TlsRuntime {
    acceptor: Arc<SslAcceptor>,
    callback: DynamicTls,
}

impl DynamicListenerManager {
    /// Creates a manager with an initialized shared [`HttpProxy`] core.
    pub fn new(runtime: ProxyRuntime, server_conf: Arc<ServerConf>) -> Self {
        Self::with_access_log(runtime, server_conf, AccessLogConfig::default())
    }

    /// Creates a manager with explicit access-log configuration.
    pub fn with_access_log(
        runtime: ProxyRuntime,
        server_conf: Arc<ServerConf>,
        access_log: AccessLogConfig,
    ) -> Self {
        let mut proxy = HttpProxy::new(
            DynamicProxy::with_access_log(runtime.clone(), access_log),
            server_conf,
        );
        proxy.handle_init_modules();
        Self {
            inner: Arc::new(ManagerInner {
                runtime,
                proxy: Arc::new(proxy),
                active: Mutex::new(HashMap::new()),
                reconcile_lock: Mutex::new(()),
            }),
        }
    }

    /// Builds and transactionally applies a new IR generation.
    pub async fn reconcile_ir(
        &self,
        ir: CompiledIR,
        snapshot_hash: impl Into<String>,
    ) -> Result<BuildOutcome, ListenerError> {
        let _reconcile_guard = self.inner.reconcile_lock.lock().await;
        let outcome = self.inner.runtime.prepare_ir(ir, snapshot_hash).await?;
        self.reconcile_locked(Arc::clone(&outcome.state)).await?;
        Ok(outcome)
    }

    /// Transactionally publishes a prepared runtime generation.
    pub async fn reconcile(&self, state: Arc<RuntimeState>) -> Result<(), ListenerError> {
        let _reconcile_guard = self.inner.reconcile_lock.lock().await;
        self.reconcile_locked(state).await
    }

    async fn reconcile_locked(&self, state: Arc<RuntimeState>) -> Result<(), ListenerError> {
        let desired = desired_listeners(&state)?;
        let active_keys = {
            let active = self.inner.active.lock().await;
            active.keys().cloned().collect::<HashSet<_>>()
        };

        let to_keep = desired
            .keys()
            .filter(|key| active_keys.contains(*key))
            .cloned()
            .collect::<Vec<_>>();
        let to_add = desired
            .iter()
            .filter(|(key, _)| !active_keys.contains(*key))
            .map(|(key, spec)| (key.clone(), *spec))
            .collect::<Vec<_>>();
        let to_remove = active_keys
            .into_iter()
            .filter(|key| !desired.contains_key(key))
            .collect::<Vec<_>>();
        log::debug!(
            "reconciling dynamic listeners: keep={}, add={}, remove={}",
            to_keep.len(),
            to_add.len(),
            to_remove.len()
        );

        let mut prepared = Vec::with_capacity(to_add.len());
        for (key, spec) in to_add {
            let listener =
                TcpListener::bind(spec.address)
                    .await
                    .map_err(|source| ListenerError::Bind {
                        listener: key.id.clone(),
                        address: spec.address,
                        source,
                    })?;
            let tls = match spec.protocol {
                ListenerProtocol::Http => None,
                ListenerProtocol::Https => Some(build_tls(&key.id, &self.inner.runtime)?),
                ListenerProtocol::Tcp | ListenerProtocol::TcpTls => {
                    return Err(ListenerError::Tls {
                        listener: key.id,
                        message: "raw TCP listeners are not supported".to_owned(),
                    });
                }
            };
            prepared.push(PreparedListener { key, listener, tls });
        }

        self.inner.runtime.publish_prepared(Arc::clone(&state));

        let removed = {
            let mut active = self.inner.active.lock().await;
            for prepared in prepared {
                let (stop, shutdown) = watch::channel(false);
                let proxy = Arc::clone(&self.inner.proxy);
                let task = tokio::spawn(run_accept_loop(
                    prepared.listener,
                    proxy,
                    prepared.tls,
                    shutdown,
                ));
                active.insert(prepared.key, RunningListener { stop, task });
            }
            to_remove
                .into_iter()
                .filter_map(|key| active.remove(&key))
                .collect::<Vec<_>>()
        };
        for listener in &removed {
            let _ = listener.stop.send(true);
        }
        for listener in removed {
            let _ = listener.task.await;
        }
        Ok(())
    }

    /// Stops all accept loops and waits for their listener ports to be released.
    pub async fn shutdown_all(&self) {
        let _reconcile_guard = self.inner.reconcile_lock.lock().await;
        let running = {
            let mut active = self.inner.active.lock().await;
            active
                .drain()
                .map(|(_, running)| running)
                .collect::<Vec<_>>()
        };
        for listener in &running {
            let _ = listener.stop.send(true);
        }
        for listener in running {
            let _ = listener.task.await;
        }
    }

    /// Number of currently active dynamic listeners.
    pub async fn active_listener_count(&self) -> usize {
        self.inner.active.lock().await.len()
    }

    /// Whether a listener identity is currently active.
    pub async fn is_active(
        &self,
        id: &str,
        address: SocketAddr,
        protocol: ListenerProtocol,
    ) -> bool {
        self.inner.active.lock().await.contains_key(&ListenerKey {
            id: id.to_owned(),
            address,
            protocol,
        })
    }
}

#[async_trait]
impl BackgroundService for DynamicListenerManager {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let state = self.inner.runtime.snapshot().clone();
        if let Err(error) = self.reconcile(state).await {
            log::error!("initial dynamic listener reconciliation failed: {error}");
        }

        if !*shutdown.borrow() {
            let _ = shutdown.changed().await;
        }
        self.shutdown_all().await;
    }
}

fn desired_listeners(
    state: &RuntimeState,
) -> Result<HashMap<ListenerKey, ListenerSpec>, ListenerError> {
    let mut desired = HashMap::new();
    let mut addresses = HashMap::<SocketAddr, String>::new();
    for (id, spec) in state.listener_specs() {
        let key = ListenerKey {
            id: id.to_owned(),
            address: spec.address,
            protocol: spec.protocol,
        };
        if let Some(previous) = addresses.insert(spec.address, id.to_owned())
            && previous != id
        {
            return Err(ListenerError::DuplicateAddress {
                address: spec.address,
            });
        }
        desired.insert(key, spec);
    }
    Ok(desired)
}

fn build_tls(listener_id: &str, runtime: &ProxyRuntime) -> Result<TlsRuntime, ListenerError> {
    // Pingora's per-listener Acceptor type is crate-private. Building the
    // public OpenSSL acceptor and using Pingora's public callback handshake
    // provides the same dynamic-certificate behavior without unsafe code.
    let acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(|error| {
        ListenerError::Tls {
            listener: listener_id.to_owned(),
            message: error.to_string(),
        }
    })?;
    Ok(TlsRuntime {
        acceptor: Arc::new(acceptor.build()),
        callback: DynamicTls::new(listener_id, runtime.state_handle()),
    })
}

async fn run_accept_loop(
    listener: TcpListener,
    proxy: Arc<HttpProxy<DynamicProxy>>,
    tls: Option<TlsRuntime>,
    mut shutdown: ShutdownWatch,
) {
    let tls = tls.map(Arc::new);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        if !*shutdown.borrow() {
                            log::warn!("dynamic listener accept failed: {error}");
                        }
                        continue;
                    }
                };
                let proxy = Arc::clone(&proxy);
                let connection_shutdown = shutdown.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    process_connection(proxy, stream, tls, connection_shutdown).await;
                });
            }
        }
    }
}

async fn process_connection(
    proxy: Arc<HttpProxy<DynamicProxy>>,
    stream: TcpStream,
    tls: Option<Arc<TlsRuntime>>,
    shutdown: ShutdownWatch,
) {
    let stream = pingora_stream(stream);
    let session = match tls {
        None => ServerSession::new_http1(Box::new(stream)),
        Some(tls) => {
            let stream =
                match handshake_with_callback(tls.acceptor.as_ref(), stream, &tls.callback).await {
                    Ok(stream) => stream,
                    Err(error) => {
                        log::warn!("dynamic HTTPS handshake failed: {error}");
                        return;
                    }
                };
            ServerSession::new_http1(Box::new(stream))
        }
    };
    let _ = proxy.process_new_http(session, &shutdown).await;
}

fn pingora_stream(stream: TcpStream) -> Stream {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;

        let local_addr = stream
            .local_addr()
            .ok()
            .map(pingora::protocols::l4::socket::SocketAddr::Inet);
        let peer_addr = stream
            .peer_addr()
            .ok()
            .map(pingora::protocols::l4::socket::SocketAddr::Inet);
        let digest = SocketDigest::from_raw_fd(stream.as_raw_fd());
        let _ = digest.local_addr.set(local_addr);
        let _ = digest.peer_addr.set(peer_addr);
        let mut stream = Stream::from(stream);
        stream.set_socket_digest(digest);
        stream
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;

        let local_addr = stream
            .local_addr()
            .ok()
            .map(pingora::protocols::l4::socket::SocketAddr::Inet);
        let peer_addr = stream
            .peer_addr()
            .ok()
            .map(pingora::protocols::l4::socket::SocketAddr::Inet);
        let digest = SocketDigest::from_raw_socket(stream.as_raw_socket());
        let _ = digest.local_addr.set(local_addr);
        let _ = digest.peer_addr.set(peer_addr);
        let mut stream = Stream::from(stream);
        stream.set_socket_digest(digest);
        stream
    }

    #[cfg(not(any(unix, windows)))]
    {
        Stream::from(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::ListenerKey;

    #[test]
    fn listener_key_hash_is_stable_for_equal_values() {
        use std::hash::{DefaultHasher, Hash, Hasher};

        let key = ListenerKey {
            id: "web".to_owned(),
            address: "127.0.0.1:8080".parse().unwrap(),
            protocol: roger_ir::ListenerProtocol::Http,
        };
        let mut first = DefaultHasher::new();
        key.hash(&mut first);
        let mut second = DefaultHasher::new();
        key.clone().hash(&mut second);
        assert_eq!(first.finish(), second.finish());
    }
}
