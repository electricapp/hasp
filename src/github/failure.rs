//! Why GitHub gave no usable answer.

use crate::error::Error;
use std::fmt;

/// The classes of failure a user can act on.
///
/// Each has one fixed message, used as the outermost layer of the [`Error`].
/// The proxy forwards only that message to the verifier; the detail below it,
/// which can quote upstream text, stays on the proxy's stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    Auth,
    Forbidden,
    RateLimited,
    Budget,
    Unavailable,
    TooLarge,
    BadResponse,
    InvalidName,
}

impl Failure {
    const ALL: [Self; 8] = [
        Self::Auth,
        Self::Forbidden,
        Self::RateLimited,
        Self::Budget,
        Self::Unavailable,
        Self::TooLarge,
        Self::BadResponse,
        Self::InvalidName,
    ];

    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Auth => "GitHub authentication failed (401) — check your GITHUB_TOKEN",
            Self::Forbidden => "GitHub refused access (403)",
            Self::RateLimited => "GitHub API rate limit exceeded — try again later",
            Self::Budget => "hasp's GitHub API call limit for this run was reached",
            Self::Unavailable => "the GitHub API request failed",
            Self::TooLarge => "the GitHub API response was too large",
            Self::BadResponse => "the GitHub API response could not be understood",
            Self::InvalidName => "the name is not one GitHub can be asked about",
        }
    }

    pub(crate) fn from_message(message: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.message() == message)
    }

    /// The failure class of `err`, if it has one.
    pub(crate) fn of(err: &Error) -> Option<Self> {
        Self::from_message(err.msg())
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}
