//! The one place that picks a rustls crypto provider.

use rustls::crypto::CryptoProvider;
use std::sync::Arc;

/// *ring*, chosen explicitly.
///
/// rustls deprecated its *ring* provider because it has no post-quantum key
/// exchange. The supported alternative, `aws-lc-rs`, would add a second and much
/// larger C dependency to a binary that is deliberately down to one, so hasp
/// stays on *ring*. What these connections protect is short-lived CI tokens,
/// which are worthless long before recorded traffic could be decrypted.
#[expect(deprecated, reason = "aws-lc-rs would add a second C dependency")]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
