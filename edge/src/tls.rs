use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::CertificateDer;

/// Returns the shared `ring` TLS crypto provider used by `deka-edge`.
#[allow(deprecated)]
#[must_use]
pub fn ring_crypto_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    Arc::new(tokio_rustls::rustls::crypto::ring::default_provider())
}

/// Hot-reloadable TLS acceptor for DNS-over-TLS (`:853`) connections.
/// Keeps serving the previous valid certificate if a reload attempt fails.
#[derive(Clone)]
pub struct DynamicTlsAcceptor {
    inner: Arc<ArcSwap<Option<TlsAcceptor>>>,
}

impl std::fmt::Debug for DynamicTlsAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicTlsAcceptor")
            .field("loaded", &self.is_loaded())
            .finish()
    }
}

impl Default for DynamicTlsAcceptor {
    fn default() -> Self {
        Self::new_empty()
    }
}

impl DynamicTlsAcceptor {
    /// Creates an empty acceptor without a certificate loaded yet (connections will close
    /// until [`DynamicTlsAcceptor::reload_from_pem_files`] succeeds).
    #[must_use]
    pub fn new_empty() -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(None)),
        }
    }

    /// Loads cert and key PEM files immediately during initialization.
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> Result<Self, String> {
        let acc = Self::new_empty();
        acc.reload_from_pem_files(cert_path, key_path)?;
        Ok(acc)
    }

    /// Validates `cert_path` and `key_path` and atomically swaps the active `TlsAcceptor`.
    pub fn reload_from_pem_files(&self, cert_path: &Path, key_path: &Path) -> Result<(), String> {
        let cert_file = File::open(cert_path)
            .map_err(|e| format!("open TLS cert {}: {e}", cert_path.display()))?;
        let mut cert_reader = BufReader::new(cert_file);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse TLS cert {}: {e}", cert_path.display()))?;
        if certs.is_empty() {
            return Err(format!(
                "no PEM certificates found in {}",
                cert_path.display()
            ));
        }

        let key_file = File::open(key_path)
            .map_err(|e| format!("open TLS key {}: {e}", key_path.display()))?;
        let mut key_reader = BufReader::new(key_file);
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| format!("parse TLS private key {}: {e}", key_path.display()))?
            .ok_or_else(|| format!("no private key found in {}", key_path.display()))?;

        let mut config = ServerConfig::builder_with_provider(ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("select TLS protocol versions: {e}"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("invalid TLS cert/key pair: {e}"))?;
        config.alpn_protocols = vec![b"dot".to_vec()];

        let acceptor = TlsAcceptor::from(Arc::new(config));
        self.inner.store(Arc::new(Some(acceptor)));
        Ok(())
    }

    /// Clears the loaded certificate.
    pub fn clear(&self) {
        self.inner.store(Arc::new(None));
    }

    /// Returns a cheap clone of the current `TlsAcceptor`, if loaded.
    #[must_use]
    pub fn current(&self) -> Option<TlsAcceptor> {
        self.inner.load_full().as_ref().clone()
    }

    /// Reports whether a valid TLS certificate is currently loaded.
    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.inner.load().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn write_test_cert_pair(
        dir: &Path,
        prefix: &str,
        domain: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let cert = rcgen::generate_simple_self_signed(vec![domain.to_string()]).unwrap();
        let cert_path = dir.join(format!("{prefix}.crt"));
        let key_path = dir.join(format!("{prefix}.key"));
        fs::write(&cert_path, cert.cert.pem()).unwrap();
        fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    #[test]
    fn load_reload_and_reject_invalid_pem_preserves_existing() {
        let dir = tempdir().unwrap();
        let (cert1, key1) = write_test_cert_pair(dir.path(), "one", "dns1.deka.test");
        let (cert2, key2) = write_test_cert_pair(dir.path(), "two", "dns2.deka.test");

        let acceptor = DynamicTlsAcceptor::new_empty();
        assert!(!acceptor.is_loaded());
        assert!(acceptor.current().is_none());

        acceptor.reload_from_pem_files(&cert1, &key1).unwrap();
        assert!(acceptor.is_loaded());
        assert!(acceptor.current().is_some());

        // Mismatched cert + key must fail AND keep existing valid cert intact.
        let err = acceptor.reload_from_pem_files(&cert1, &key2).unwrap_err();
        assert!(err.contains("invalid TLS cert/key pair"), "err: {err}");
        assert!(acceptor.is_loaded());

        // Invalid PEM content must fail cleanly.
        let bad_cert = dir.path().join("bad.crt");
        fs::write(&bad_cert, "not a pem").unwrap();
        assert!(acceptor.reload_from_pem_files(&bad_cert, &key1).is_err());
        assert!(acceptor.is_loaded());

        // Valid second cert replaces first atomically.
        acceptor.reload_from_pem_files(&cert2, &key2).unwrap();
        assert!(acceptor.is_loaded());
    }
}
