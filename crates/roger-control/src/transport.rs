use std::{path::PathBuf, str::FromStr};

use thiserror::Error;
use tokio::{net::TcpListener, sync::watch};
use tokio_stream::wrappers::{TcpListenerStream, UnixListenerStream};
use tonic::transport::Server;

use crate::{ConfigSyncServer, SyncHub};

/// Supported control-plane gRPC listen endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenEndpoint {
    /// TCP socket address, parsed from `tcp://host:port`.
    Tcp(String),
    /// Unix-domain socket path, parsed from `unix:///path/to/socket`.
    Unix(PathBuf),
}

impl std::fmt::Display for ListenEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(address) => write!(formatter, "tcp://{address}"),
            Self::Unix(path) => write!(formatter, "unix://{}", path.display()),
        }
    }
}

impl FromStr for ListenEndpoint {
    type Err = ControlError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some(address) = value.strip_prefix("tcp://") {
            if address.is_empty() {
                return Err(ControlError::InvalidEndpoint(value.to_owned()));
            }
            return Ok(Self::Tcp(address.to_owned()));
        }
        if let Some(path) = value.strip_prefix("unix://") {
            if path.is_empty() {
                return Err(ControlError::InvalidEndpoint(value.to_owned()));
            }
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        Err(ControlError::InvalidEndpoint(value.to_owned()))
    }
}

/// Control-plane transport error.
#[derive(Debug, Error)]
pub enum ControlError {
    /// Endpoint does not start with `tcp://` or `unix://`, or is empty.
    #[error("invalid control endpoint `{0}`; expected tcp://host:port or unix:///path")]
    InvalidEndpoint(String),
    /// Filesystem or socket I/O failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Tonic server failed.
    #[error(transparent)]
    Transport(#[from] tonic::transport::Error),
}

/// Serves the ConfigSync gRPC service on TCP or Unix-domain sockets.
pub async fn serve_grpc(
    endpoint: &str,
    hub: SyncHub,
    shutdown: watch::Receiver<bool>,
) -> Result<(), ControlError> {
    match endpoint.parse::<ListenEndpoint>()? {
        ListenEndpoint::Tcp(address) => {
            let listener = TcpListener::bind(&address).await?;
            Server::builder()
                .add_service(ConfigSyncServer::new(hub))
                .serve_with_incoming_shutdown(
                    TcpListenerStream::new(listener),
                    wait_for_true(shutdown),
                )
                .await?;
            Ok(())
        }
        ListenEndpoint::Unix(path) => serve_unix(&path, hub, shutdown).await,
    }
}

#[cfg(unix)]
async fn serve_unix(
    path: &std::path::Path,
    hub: SyncHub,
    shutdown: watch::Receiver<bool>,
) -> Result<(), ControlError> {
    use std::os::unix::fs::FileTypeExt;

    if path.exists() {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_socket() {
            return Err(ControlError::InvalidEndpoint(format!(
                "unix://{}",
                path.display()
            )));
        }
        std::fs::remove_file(path)?;
    }

    let listener = tokio::net::UnixListener::bind(path)?;
    let result = Server::builder()
        .add_service(ConfigSyncServer::new(hub))
        .serve_with_incoming_shutdown(UnixListenerStream::new(listener), wait_for_true(shutdown))
        .await;
    let _ = std::fs::remove_file(path);
    result?;
    Ok(())
}

#[cfg(not(unix))]
async fn serve_unix(
    _path: &std::path::Path,
    _hub: SyncHub,
    _shutdown: watch::Receiver<bool>,
) -> Result<(), ControlError> {
    Err(ControlError::InvalidEndpoint(
        "unix:// endpoints are unsupported on this platform".to_owned(),
    ))
}

/// Resolves when the shutdown flag becomes true or its sender is dropped.
pub async fn wait_for_true(mut shutdown: watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

/// Alias documenting the standard shutdown-receiver convention.
pub async fn wait_for_shutdown(shutdown: watch::Receiver<bool>) {
    wait_for_true(shutdown).await;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::{sleep, timeout};

    #[cfg(unix)]
    use std::os::unix::fs::FileTypeExt;

    use super::*;

    #[test]
    fn parses_tcp_and_unix_endpoints() {
        assert_eq!(
            "tcp://127.0.0.1:50051"
                .parse::<ListenEndpoint>()
                .expect("TCP endpoint"),
            ListenEndpoint::Tcp("127.0.0.1:50051".to_owned())
        );
        assert_eq!(
            "unix:///tmp/roger-control.sock"
                .parse::<ListenEndpoint>()
                .expect("Unix endpoint"),
            ListenEndpoint::Unix(PathBuf::from("/tmp/roger-control.sock"))
        );
        assert!("127.0.0.1:50051".parse::<ListenEndpoint>().is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_grpc_server_binds_and_cleans_up_socket() {
        let socket_path = std::env::temp_dir().join(format!(
            "roger-control-test-{}-{}.sock",
            std::process::id(),
            unix_time_nanos()
        ));
        let endpoint = format!("unix://{}", socket_path.display());
        let (_snapshot_tx, snapshots) = watch::channel(None);
        let hub = SyncHub::new(snapshots);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(async move { serve_grpc(&endpoint, hub, shutdown_rx).await });

        for _ in 0..100 {
            if socket_path.exists() {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        assert!(
            std::fs::metadata(&socket_path)
                .expect("Unix socket metadata")
                .file_type()
                .is_socket()
        );

        shutdown_tx
            .send(true)
            .expect("request Unix server shutdown");
        timeout(Duration::from_secs(2), server)
            .await
            .expect("Unix server shutdown deadline")
            .expect("Unix server task")
            .expect("Unix server result");
        assert!(!socket_path.exists());
    }

    #[cfg(unix)]
    fn unix_time_nanos() -> u128 {
        use std::time::{SystemTime, UNIX_EPOCH};

        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    }
}
