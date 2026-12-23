//! SPKI-pinned transport for ureq.
//!
//! ureq 3 builds its rustls `ClientConfig` internally and has no hook for a
//! custom `ServerCertVerifier`, so pinning has to be applied one layer down, in
//! a [`Connector`]. The chain is only `TCP → pinned TLS`: there is no proxy
//! connector in it, and a request that is not `https` is an error rather than a
//! plaintext connection.

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use ureq::config::RedirectAuthHeaders;
use ureq::unversioned::resolver::Resolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, TcpConnector, Transport,
    TransportAdapter,
};

const MAX_REDIRECTS: u32 = 5;

/// Build an agent whose every connection uses `tls` (and therefore its pinned
/// certificate verifier).
///
/// Three ureq 3 defaults are overridden on purpose:
///  * `proxy` is read from the environment by default, which would route pinned
///    traffic through whatever `HTTPS_PROXY` an earlier CI step exported.
///  * `Authorization` is dropped on *every* redirect by default. GitHub answers
///    301 for renamed repositories, so same-host redirects must keep it.
///    Cross-host redirects still lose it.
///  * Non-2xx statuses become errors that discard the response, but callers
///    need its headers and body to tell rate limiting from bad credentials.
pub(super) fn pinned_agent(
    tls: Arc<ClientConfig>,
    resolver: impl Resolver,
    timeout: Duration,
) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(MAX_REDIRECTS)
        .redirect_auth_headers(RedirectAuthHeaders::SameHost)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .max_idle_connections_per_host(super::parallel::WORKERS)
        .build();
    let connector = TcpConnector::default().chain(PinnedTlsConnector { tls });
    ureq::Agent::with_parts(config, connector, resolver)
}

struct PinnedTlsConnector {
    tls: Arc<ClientConfig>,
}

impl fmt::Debug for PinnedTlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedTlsConnector").finish_non_exhaustive()
    }
}

impl<In: Transport> Connector<In> for PinnedTlsConnector {
    type Out = PinnedTlsTransport;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if !details.needs_tls() {
            return Err(ureq::Error::RequireHttpsOnly(details.uri.to_string()));
        }
        let transport = chained.ok_or(ureq::Error::ConnectionFailed)?;

        let host = details.uri.host().unwrap_or_default();
        let name = ServerName::try_from(host.to_string())
            .map_err(|_| ureq::Error::Tls("invalid server name"))?;

        let mut conn = ClientConnection::new(Arc::clone(&self.tls), name)?;
        let mut sock = TransportAdapter::new(transport.boxed(), Arc::clone(&details.current_time));
        sock.set_timeout(details.timeout);
        // Finish the handshake here so a pin mismatch surfaces as a connection
        // error, before any request byte (and the token) is written.
        conn.complete_io(&mut sock)?;

        Ok(Some(PinnedTlsTransport {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream: StreamOwned { conn, sock },
        }))
    }
}

struct PinnedTlsTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl fmt::Debug for PinnedTlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedTlsTransport").finish_non_exhaustive()
    }
}

impl Transport for PinnedTlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        use std::io::Write as _;
        self.stream.get_mut().set_timeout(timeout);
        self.stream.write_all(&self.buffers.output()[..amount])?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        use std::io::Read as _;
        self.stream.get_mut().set_timeout(timeout);
        let amount = self.stream.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ureq::unversioned::resolver::DefaultResolver;

    fn agent() -> ureq::Agent {
        let tls = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        pinned_agent(
            Arc::new(tls),
            DefaultResolver::default(),
            Duration::from_secs(5),
        )
    }

    #[test]
    fn plaintext_requests_are_refused() {
        let err = agent().get("http://127.0.0.1:9/").call().unwrap_err();
        assert!(
            matches!(err, ureq::Error::RequireHttpsOnly(_)),
            "expected an https-only refusal, got {err:?}"
        );
    }

    #[test]
    fn overrides_unsafe_ureq_defaults() {
        let agent = agent();
        let config = agent.config();
        assert!(config.proxy().is_none(), "environment proxies must be off");
        assert!(
            matches!(
                config.redirect_auth_headers(),
                RedirectAuthHeaders::SameHost
            ),
            "renamed repositories redirect and still need the token"
        );
        assert!(config.https_only(), "plaintext must stay disabled");
    }
}
