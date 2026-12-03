//! File-backed configuration and certificate discovery.
//!
//! YAML is decoded directly into Roger's structured IR. Certificate and key
//! files in the configured PEM directory are paired by file stem, and the
//! resulting snapshots are emitted after filesystem changes settle.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use notify::{RecursiveMode, Watcher};
use roger_ir::{
    Cluster, ConfigProvider, Filter, Listener, Metadata, PartialIR, ProviderUpdate, SecretBytes,
    TlsBundle,
};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tracing::{error, warn};

/// Configuration for [`FileProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProviderConfig {
    /// Provider identity emitted in partial IR.
    pub provider_id: String,
    /// Optional structured YAML configuration file.
    pub config_path: Option<PathBuf>,
    /// Optional directory containing PEM certificates and private keys.
    pub certificate_dir: Option<PathBuf>,
    /// Time without further filesystem events before reloading.
    pub debounce: Duration,
}

impl FileProviderConfig {
    /// Creates a file provider config without a certificate directory.
    pub fn new(config_path: impl Into<PathBuf>) -> Self {
        Self {
            provider_id: "file".to_owned(),
            config_path: Some(config_path.into()),
            certificate_dir: None,
            debounce: Duration::from_millis(200),
        }
    }

    /// Creates a provider that watches only a PEM certificate directory.
    pub fn certificate_only(certificate_dir: impl Into<PathBuf>) -> Self {
        Self {
            provider_id: "file".to_owned(),
            config_path: None,
            certificate_dir: Some(certificate_dir.into()),
            debounce: Duration::from_millis(200),
        }
    }
}

/// Errors returned by the file provider.
#[derive(Debug, Error)]
pub enum FileError {
    /// A configuration or certificate file could not be read.
    #[error("failed to read `{path}`: {source}")]
    Io {
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The YAML document is invalid.
    #[error("failed to parse `{path}`: {source}")]
    Yaml {
        /// Path containing the invalid YAML.
        path: PathBuf,
        /// YAML parser error.
        #[source]
        source: serde_yaml::Error,
    },
    /// A certificate directory could not be enumerated.
    #[error("failed to read certificate directory `{path}`: {source}")]
    CertificateDirectory {
        /// Invalid directory.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Filesystem notification setup failed.
    #[error("filesystem watcher error: {0}")]
    Watcher(#[from] notify::Error),
    /// The debounce channel closed unexpectedly.
    #[error("filesystem watcher stopped unexpectedly")]
    WatcherClosed,
    /// The provider configuration is invalid.
    #[error("invalid file provider configuration: {0}")]
    InvalidConfiguration(String),
}

/// Local structured YAML and certificate provider.
#[derive(Debug, Clone)]
pub struct FileProvider {
    config: FileProviderConfig,
}

impl FileProvider {
    /// Creates a provider after validating its paths and debounce interval.
    pub fn new(config: FileProviderConfig) -> Result<Self, FileError> {
        if config.provider_id.trim().is_empty() {
            return Err(FileError::InvalidConfiguration(
                "provider_id must not be empty".to_owned(),
            ));
        }
        if config.debounce.is_zero() {
            return Err(FileError::InvalidConfiguration(
                "debounce must be greater than zero".to_owned(),
            ));
        }
        if config.config_path.is_none() && config.certificate_dir.is_none() {
            return Err(FileError::InvalidConfiguration(
                "config_path or certificate_dir must be configured".to_owned(),
            ));
        }
        Ok(Self { config })
    }

    /// Returns the provider configuration.
    pub fn config(&self) -> &FileProviderConfig {
        &self.config
    }

    async fn reload(&self) -> Result<ProviderUpdate, FileError> {
        self.load().await
    }
}

#[async_trait]
impl ConfigProvider for FileProvider {
    type Error = FileError;

    fn id(&self) -> &str {
        &self.config.provider_id
    }

    async fn load(&self) -> Result<ProviderUpdate, Self::Error> {
        let document = if let Some(config_path) = &self.config.config_path {
            let contents = fs::read_to_string(config_path).map_err(|source| FileError::Io {
                path: config_path.clone(),
                source,
            })?;
            serde_yaml::from_str::<FileDocument>(&contents).map_err(|source| FileError::Yaml {
                path: config_path.clone(),
                source,
            })?
        } else {
            FileDocument::default()
        };
        let tls_bundles = self.load_tls_bundles(document.tls_bundles)?;
        let source = document
            .source
            .filter(|source| !source.trim().is_empty())
            .unwrap_or_else(|| self.config.provider_id.clone());
        let version = document
            .version
            .filter(|version| !version.trim().is_empty())
            .unwrap_or_else(snapshot_version);
        let secrets = document
            .secrets
            .into_iter()
            .map(|(id, value)| (id, SecretBytes::new(value.into_bytes())))
            .collect();

        Ok(ProviderUpdate::new(PartialIR {
            source,
            version,
            listeners: document.listeners,
            clusters: document.clusters,
            filters: document.filters,
            tls_bundles,
            secrets,
            metadata: document.metadata,
        }))
    }

    async fn watch(
        &self,
        tx: mpsc::Sender<ProviderUpdate>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), Self::Error> {
        if *shutdown.borrow() {
            return Ok(());
        }
        match self.reload().await {
            Ok(update) => {
                if tx.send(update).await.is_err() {
                    return Ok(());
                }
            }
            Err(error) => error!(%error, "initial file configuration load failed"),
        }
        if *shutdown.borrow() {
            return Ok(());
        }

        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let mut watcher = notify::recommended_watcher(move |result| {
            let _ = event_tx.send(result);
        })?;
        for directory in self.watched_directories() {
            watcher.watch(&directory, RecursiveMode::NonRecursive)?;
        }

        let Some(first_event) = next_event_or_shutdown(&mut event_rx, &mut shutdown).await? else {
            return Ok(());
        };
        log_watcher_result(first_event);
        loop {
            let mut deadline = tokio::time::Instant::now() + self.config.debounce;
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return Ok(());
                        }
                    }
                    result = event_rx.recv() => {
                        let Some(result) = result else {
                            return Err(FileError::WatcherClosed);
                        };
                        log_watcher_result(result);
                        deadline = tokio::time::Instant::now() + self.config.debounce;
                    }
                    _ = tokio::time::sleep_until(deadline) => break,
                }
            }

            match self.reload().await {
                Ok(update) => {
                    if tx.send(update).await.is_err() {
                        return Ok(());
                    }
                }
                Err(error) => error!(%error, "file configuration reload failed"),
            }

            let Some(next_event) = next_event_or_shutdown(&mut event_rx, &mut shutdown).await?
            else {
                return Ok(());
            };
            log_watcher_result(next_event);
        }
    }
}

impl FileProvider {
    fn watched_directories(&self) -> BTreeSet<PathBuf> {
        let mut directories = BTreeSet::new();
        if let Some(config_path) = &self.config.config_path {
            let config_parent = config_path
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            directories.insert(config_parent.to_path_buf());
        }
        if let Some(directory) = &self.config.certificate_dir {
            directories.insert(directory.clone());
        }
        directories
    }

    fn load_tls_bundles(
        &self,
        declarations: BTreeMap<String, TlsDeclaration>,
    ) -> Result<BTreeMap<String, TlsBundle>, FileError> {
        let mut materials = declarations
            .iter()
            .map(|(id, declaration)| {
                (
                    id.clone(),
                    CertificateMaterial {
                        certificate: declaration
                            .certificate_chain
                            .as_ref()
                            .map(|pem| pem.as_bytes().to_vec()),
                        private_key: declaration
                            .private_key
                            .as_ref()
                            .map(|pem| pem.as_bytes().to_vec()),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();

        if let Some(directory) = &self.config.certificate_dir {
            let entries =
                fs::read_dir(directory).map_err(|source| FileError::CertificateDirectory {
                    path: directory.clone(),
                    source,
                })?;
            for entry in entries {
                let entry = entry.map_err(|source| FileError::CertificateDirectory {
                    path: directory.clone(),
                    source,
                })?;
                let path = entry.path();
                if !entry
                    .file_type()
                    .map_err(|source| FileError::Io {
                        path: path.clone(),
                        source,
                    })?
                    .is_file()
                {
                    continue;
                }
                let Some(stem) = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .filter(|stem| !stem.is_empty())
                else {
                    continue;
                };
                let bundle_id = certificate_bundle_id(stem);
                let bytes = fs::read(&path).map_err(|source| FileError::Io {
                    path: path.clone(),
                    source,
                })?;
                let material = materials.entry(bundle_id).or_default();
                match classify_pem(&path, &bytes) {
                    PemKind::Certificate => material.certificate = Some(bytes),
                    PemKind::PrivateKey => material.private_key = Some(bytes),
                    PemKind::Both => {
                        material.certificate = Some(bytes.clone());
                        material.private_key = Some(bytes);
                    }
                    PemKind::Unknown => {
                        warn!(path = %path.display(), "ignoring unrecognized certificate directory file");
                    }
                }
            }
        }

        let mut bundles = BTreeMap::new();
        for (id, material) in materials {
            let (Some(certificate_chain), Some(private_key)) =
                (material.certificate, material.private_key)
            else {
                warn!(bundle = %id, "certificate and private key are not both available");
                continue;
            };
            let declaration = declarations.get(&id);
            let domains = declaration
                .map(|declaration| declaration.domains.clone())
                .unwrap_or_else(|| inferred_domains(&id));
            bundles.insert(
                id,
                TlsBundle {
                    certificate_chain: SecretBytes::new(certificate_chain),
                    private_key: SecretBytes::new(private_key),
                    ca_bundle: declaration
                        .and_then(|declaration| declaration.ca_bundle.as_ref())
                        .map(|pem| SecretBytes::new(pem.as_bytes())),
                    domains,
                    is_default: declaration.is_some_and(|declaration| declaration.is_default),
                },
            );
        }
        Ok(bundles)
    }
}

#[derive(Debug, Default, Deserialize)]
struct FileDocument {
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    listeners: Vec<Listener>,
    #[serde(default)]
    clusters: Vec<Cluster>,
    #[serde(default)]
    filters: Vec<Filter>,
    #[serde(default)]
    tls_bundles: BTreeMap<String, TlsDeclaration>,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
    #[serde(default)]
    metadata: Metadata,
}

#[derive(Debug, Default, Deserialize)]
struct TlsDeclaration {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    is_default: bool,
    #[serde(default)]
    certificate_chain: Option<String>,
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    ca_bundle: Option<String>,
}

#[derive(Debug, Default)]
struct CertificateMaterial {
    certificate: Option<Vec<u8>>,
    private_key: Option<Vec<u8>>,
}

enum PemKind {
    Certificate,
    PrivateKey,
    Both,
    Unknown,
}

fn classify_pem(path: &Path, bytes: &[u8]) -> PemKind {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let certificate = bytes
        .windows(b"BEGIN CERTIFICATE".len())
        .any(|window| window == b"BEGIN CERTIFICATE");
    let private_key = [
        b"BEGIN PRIVATE KEY".as_slice(),
        b"BEGIN RSA PRIVATE KEY".as_slice(),
        b"BEGIN EC PRIVATE KEY".as_slice(),
    ]
    .iter()
    .any(|marker| bytes.windows(marker.len()).any(|window| window == *marker));

    match (
        certificate || matches!(extension.as_str(), "crt" | "cert" | "cer"),
        private_key || extension == "key",
    ) {
        (true, true) => PemKind::Both,
        (true, false) => PemKind::Certificate,
        (false, true) => PemKind::PrivateKey,
        (false, false) => PemKind::Unknown,
    }
}

fn inferred_domains(id: &str) -> Vec<String> {
    if id.contains('.') && !id.contains('/') {
        vec![id.to_owned()]
    } else {
        Vec::new()
    }
}

fn certificate_bundle_id(stem: &str) -> String {
    ["cert", "crt", "cer", "key", "privkey"]
        .iter()
        .find_map(|suffix| stem.strip_suffix(&format!(".{suffix}")))
        .unwrap_or(stem)
        .to_owned()
}

fn snapshot_version() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("file-{nanos}")
}

async fn next_event_or_shutdown(
    event_rx: &mut mpsc::UnboundedReceiver<Result<notify::Event, notify::Error>>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Option<Result<notify::Event, notify::Error>>, FileError> {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(None);
                }
            }
            result = event_rx.recv() => {
                return result.map(Some).ok_or(FileError::WatcherClosed);
            }
        }
    }
}

fn log_watcher_result(result: Result<notify::Event, notify::Error>) {
    match result {
        Ok(_) => {}
        Err(error) => {
            warn!(%error, "filesystem watch error");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use roger_ir::{ListenerProtocol, MatchAST, RouteAction};
    use tempfile::tempdir;

    fn document(version: &str, address: &str) -> String {
        format!(
            r#"
version: {version}
listeners:
  - id: web
    address: {address}
    protocol: http
    routes:
      - id: api
        match:
          kind: and
          expressions:
            - kind: host
              value: api.example.com
            - kind: path_prefix
              value: /v1
        action:
          kind: forward
          cluster_id: api
        filter_ids:
          - auth
clusters:
  - id: api
    endpoints:
      - address: 10.0.0.8:8080
        weight: 3
filters:
  - id: auth
    kind: basic_auth
    config:
      realm: roger
tls_bundles:
  api.example.com:
    domains:
      - api.example.com
      - "*.api.example.com"
    is_default: true
"#
        )
    }

    fn write_certificate(directory: &Path, certificate: &str, key: &str) {
        fs::write(directory.join("api.example.com.crt"), certificate).unwrap();
        fs::write(directory.join("api.example.com.key"), key).unwrap();
    }

    #[tokio::test]
    async fn loads_complex_yaml_and_pairs_pem_files() {
        let temp = tempdir().unwrap();
        let config_path = temp.path().join("roger.yaml");
        let certificate_dir = temp.path().join("certs");
        fs::create_dir(&certificate_dir).unwrap();
        fs::write(&config_path, document("v1", "0.0.0.0:8080")).unwrap();
        write_certificate(
            &certificate_dir,
            "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
            "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
        );

        let provider = FileProvider::new(FileProviderConfig {
            certificate_dir: Some(certificate_dir),
            ..FileProviderConfig::new(&config_path)
        })
        .unwrap();
        let update = provider.load().await.unwrap();
        let partial = update.partial_ir;
        assert_eq!(partial.source, "file");
        assert_eq!(partial.version, "v1");
        assert_eq!(partial.listeners[0].protocol, ListenerProtocol::Http);
        let MatchAST::And { expressions } = &partial.listeners[0].routes[0].match_ast else {
            panic!("expected compound match");
        };
        assert_eq!(expressions.len(), 2);
        assert!(matches!(
            partial.listeners[0].routes[0].action,
            RouteAction::Forward { .. }
        ));
        assert_eq!(partial.filters[0].config["realm"], "roger");
        assert_eq!(partial.clusters[0].endpoints[0].weight, 3);
        let bundle = &partial.tls_bundles["api.example.com"];
        assert_eq!(bundle.domains, vec!["api.example.com", "*.api.example.com"]);
        assert!(bundle.is_default);
        assert!(
            bundle
                .certificate_chain
                .as_bytes()
                .windows(4)
                .any(|window| window == b"CERT")
        );
        assert!(
            bundle
                .private_key
                .as_bytes()
                .windows(3)
                .any(|window| window == b"KEY")
        );
    }

    #[tokio::test]
    async fn watch_reloads_yaml_and_certificates_and_survives_bad_files() {
        let temp = tempdir().unwrap();
        let config_path = temp.path().join("roger.yaml");
        let certificate_dir = temp.path().join("certs");
        fs::create_dir(&certificate_dir).unwrap();
        fs::write(&config_path, document("v1", "0.0.0.0:8080")).unwrap();
        write_certificate(
            &certificate_dir,
            "-----BEGIN CERTIFICATE-----\nCERT-ONE\n-----END CERTIFICATE-----",
            "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
        );

        let provider = FileProvider::new(FileProviderConfig {
            certificate_dir: Some(certificate_dir.clone()),
            debounce: Duration::from_millis(30),
            ..FileProviderConfig::new(&config_path)
        })
        .unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move { provider.watch(tx, shutdown_rx).await });

        let initial = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(initial.partial_ir.version, "v1");

        fs::write(&config_path, "listeners: [").unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!task.is_finished());

        write_certificate(
            &certificate_dir,
            "-----BEGIN CERTIFICATE-----\nCERT-TWO\n-----END CERTIFICATE-----",
            "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
        );
        fs::write(&config_path, document("v2", "127.0.0.1:9090")).unwrap();
        let update = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let update = rx.recv().await.expect("provider update");
                if update.partial_ir.version == "v2" {
                    break update;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(update.partial_ir.listeners[0].address, "127.0.0.1:9090");
        assert!(
            update.partial_ir.tls_bundles["api.example.com"]
                .certificate_chain
                .as_bytes()
                .windows(8)
                .any(|window| window == b"CERT-TWO")
        );
        assert!(!task.is_finished());
        shutdown_tx.send(true).unwrap();
        timeout_watch(task).await;
    }

    #[tokio::test]
    async fn certificate_only_provider_loads_and_watch_shuts_down_while_idle() {
        let temp = tempdir().unwrap();
        let certificate_dir = temp.path().join("certs");
        fs::create_dir(&certificate_dir).unwrap();
        write_certificate(
            &certificate_dir,
            "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
            "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
        );
        let provider = FileProvider::new(FileProviderConfig {
            debounce: Duration::from_millis(30),
            ..FileProviderConfig::certificate_only(&certificate_dir)
        })
        .unwrap();

        let update = provider.load().await.unwrap();
        assert!(update.partial_ir.listeners.is_empty());
        assert!(
            update
                .partial_ir
                .tls_bundles
                .contains_key("api.example.com")
        );

        let (tx, mut rx) = mpsc::channel(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move { provider.watch(tx, shutdown_rx).await });
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!task.is_finished());
        shutdown_tx.send(true).unwrap();
        timeout_watch(task).await;
    }

    #[test]
    fn provider_requires_at_least_one_input_source() {
        assert!(matches!(
            FileProvider::new(FileProviderConfig {
                provider_id: "file".to_owned(),
                config_path: None,
                certificate_dir: None,
                debounce: Duration::from_millis(10),
            }),
            Err(FileError::InvalidConfiguration(_))
        ));
    }

    async fn timeout_watch(task: tokio::task::JoinHandle<Result<(), FileError>>) {
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn invalid_yaml_returns_error_without_losing_previous_snapshot_contract() {
        let temp = tempdir().unwrap();
        let config_path = temp.path().join("roger.yaml");
        fs::write(&config_path, "not: [valid").unwrap();
        let provider = FileProvider::new(FileProviderConfig::new(&config_path)).unwrap();
        assert!(matches!(provider.load().await, Err(FileError::Yaml { .. })));

        fs::write(&config_path, document("v3", "127.0.0.1:8088")).unwrap();
        let update = provider.load().await.unwrap();
        assert_eq!(update.partial_ir.version, "v3");
    }
}
