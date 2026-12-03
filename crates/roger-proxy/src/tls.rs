//! Dynamic SNI certificate selection for the OpenSSL/BoringSSL Pingora backend.

use std::{collections::HashMap, sync::Arc};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::{
    listeners::TlsAccept,
    protocols::tls::TlsRef,
    tls::{
        ext,
        pkey::{PKey, Private},
        ssl::{NameType, SslRef},
        x509::X509,
    },
};

use crate::{BuildError, RuntimeState};

/// An SNI-to-certificate index with exact, one-label wildcard, and default
/// fallback lookup.
#[derive(Debug)]
pub struct SniIndex<T> {
    exact: HashMap<String, T>,
    wildcard: HashMap<String, T>,
    default: Option<T>,
}

impl<T> SniIndex<T> {
    /// Builds an immutable SNI index. Entries must contain exact or
    /// `*.example.com` domains.
    pub fn new(
        entries: impl IntoIterator<Item = (String, T)>,
        default: Option<T>,
    ) -> Result<Self, String> {
        let mut index = Self {
            exact: HashMap::new(),
            wildcard: HashMap::new(),
            default,
        };

        for (domain, value) in entries {
            let domain = normalize_domain(&domain);
            if let Some(suffix) = domain.strip_prefix("*.") {
                if index.wildcard.insert(suffix.to_owned(), value).is_some() {
                    return Err(format!("duplicate wildcard TLS domain `{domain}`"));
                }
            } else if index.exact.insert(domain.clone(), value).is_some() {
                return Err(format!("duplicate exact TLS domain `{domain}`"));
            }
        }

        Ok(index)
    }

    /// Resolves exact SNI first, then one-label wildcard, then the default.
    pub fn resolve(&self, sni: Option<&str>) -> Option<&T> {
        let normalized = sni.and_then(normalize_host);
        if let Some(host) = normalized.as_deref() {
            if let Some(certificate) = self.exact.get(host) {
                return Some(certificate);
            }
            if let Some((_, suffix)) = host.split_once('.') {
                if let Some(certificate) = self.wildcard.get(suffix) {
                    return Some(certificate);
                }
            }
        }
        self.default.as_ref()
    }
}

/// A certificate bundle parsed once while applying a snapshot.
#[derive(Debug)]
pub struct PreparsedCertificate {
    bundle_id: String,
    leaf: X509,
    intermediates: Vec<X509>,
    private_key: PKey<Private>,
}

impl PreparsedCertificate {
    /// Parses a PEM chain and key without touching the filesystem.
    pub fn from_pem(bundle_id: &str, chain: &[u8], private_key: &[u8]) -> Result<Self, BuildError> {
        let mut certificates = X509::stack_from_pem(chain).map_err(|error| BuildError::Tls {
            bundle: bundle_id.to_owned(),
            message: format!("certificate chain: {error}"),
        })?;
        if certificates.is_empty() {
            return Err(BuildError::Tls {
                bundle: bundle_id.to_owned(),
                message: "certificate chain contains no X509 certificates".to_owned(),
            });
        }
        let leaf = certificates.remove(0);
        let private_key =
            PKey::private_key_from_pem(private_key).map_err(|error| BuildError::Tls {
                bundle: bundle_id.to_owned(),
                message: format!("private key: {error}"),
            })?;

        if !certificate_matches_key(&leaf, &private_key) {
            return Err(BuildError::Tls {
                bundle: bundle_id.to_owned(),
                message: "leaf certificate does not match private key".to_owned(),
            });
        }

        Ok(Self {
            bundle_id: bundle_id.to_owned(),
            leaf,
            intermediates: certificates,
            private_key,
        })
    }

    /// Stable ID of the TLS bundle this certificate was parsed from.
    pub fn bundle_id(&self) -> &str {
        &self.bundle_id
    }

    fn install_on(&self, ssl: &mut SslRef) -> Result<(), String> {
        ext::ssl_use_certificate(ssl, &self.leaf).map_err(|error| error.to_string())?;
        for certificate in &self.intermediates {
            ext::ssl_add_chain_cert(ssl, certificate.as_ref())
                .map_err(|error| error.to_string())?;
        }
        ext::ssl_use_private_key(ssl, &self.private_key).map_err(|error| error.to_string())?;
        Ok(())
    }
}

fn certificate_matches_key(certificate: &X509, key: &PKey<Private>) -> bool {
    certificate
        .public_key()
        .ok()
        .is_some_and(|public_key| public_key.public_eq(key))
}

/// Pingora TLS callback backed by the currently published immutable runtime
/// snapshot.
#[derive(Clone)]
pub struct DynamicTls {
    listener_id: String,
    state: Arc<ArcSwap<RuntimeState>>,
}

impl DynamicTls {
    /// Creates a callback scoped to one TLS listener.
    pub fn new(listener_id: impl Into<String>, state: Arc<ArcSwap<RuntimeState>>) -> Self {
        Self {
            listener_id: listener_id.into(),
            state,
        }
    }

    /// Resolves the certificate for an SNI value from the active generation.
    pub fn resolve(&self, sni: Option<&str>) -> Option<Arc<PreparsedCertificate>> {
        let state = self.state.load();
        state
            .tls_for_listener(&self.listener_id)
            .and_then(|index| index.resolve(sni))
            .cloned()
    }
}

#[async_trait]
impl TlsAccept for DynamicTls {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let sni = ssl.servername(NameType::HOST_NAME).map(str::to_owned);
        let Some(certificate) = self.resolve(sni.as_deref()) else {
            log::warn!(
                "no TLS certificate for listener `{}` and SNI {:?}",
                self.listener_id,
                sni
            );
            return;
        };
        if let Err(error) = certificate.install_on(ssl) {
            log::error!(
                "failed to install TLS certificate for listener `{}` and SNI {:?}: {error}",
                self.listener_id,
                sni
            );
        }
    }
}

fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::SniIndex;

    #[test]
    fn resolves_exact_wildcard_then_default() {
        let index = SniIndex::new(
            [
                ("api.example.com".to_owned(), "exact"),
                ("*.example.com".to_owned(), "wildcard"),
                ("*.internal.example.com".to_owned(), "nested"),
            ],
            Some("default"),
        )
        .unwrap();

        assert_eq!(index.resolve(Some("API.example.com")), Some(&"exact"));
        assert_eq!(index.resolve(Some("www.example.com")), Some(&"wildcard"));
        assert_eq!(
            index.resolve(Some("deep.internal.example.com")),
            Some(&"nested")
        );
        assert_eq!(index.resolve(Some("example.net")), Some(&"default"));
        assert_eq!(index.resolve(None), Some(&"default"));
    }

    #[test]
    fn wildcard_matches_exactly_one_label() {
        let index =
            SniIndex::new([("*.example.com".to_owned(), "wildcard")], Some("default")).unwrap();

        assert_eq!(index.resolve(Some("a.example.com")), Some(&"wildcard"));
        assert_eq!(index.resolve(Some("a.b.example.com")), Some(&"default"));
    }

    #[test]
    fn default_is_used_when_sni_is_absent() {
        let index: SniIndex<&str> = SniIndex::new([], Some("fallback")).unwrap();
        assert_eq!(index.resolve(None), Some(&"fallback"));
    }
}
