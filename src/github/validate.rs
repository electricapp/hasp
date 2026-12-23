//! Checks and URL-encoding for names that end up in GitHub API paths.
//!
//! This is the only place these rules live: [`super::client::Client`] applies
//! them to every call, which covers both direct use and the token proxy.

use super::failure::Failure;
use crate::error::{Context, Result};
use std::fmt::Write as _;

fn require(ok: bool, what: &str) -> Result<()> {
    ok.then_some(()).context(what).context(Failure::InvalidName)
}

/// An owner or repository name.
pub(super) fn component(value: &str) -> Result<()> {
    require(
        (1..=100).contains(&value.len())
            && !value.bytes().all(|b| b == b'.')
            && value.bytes().all(is_plain),
        "owner or repository name has unexpected characters or length",
    )
}

/// A full commit SHA in lowercase hex.
pub(super) fn sha(value: &str) -> Result<()> {
    require(
        value.len() == 40
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "commit SHA is not 40 lowercase hex characters",
    )
}

/// The directory of an action inside its repository.
pub(super) fn action_path(value: &str) -> Result<()> {
    require(
        (1..=200).contains(&value.len())
            && value
                .split('/')
                .all(|part| !part.is_empty() && !part.contains("..") && part.bytes().all(is_plain)),
        "action path has unexpected characters or length",
    )
}

/// A branch or tag name, by the rules of `git check-ref-format`.
///
/// Those rules already exclude everything that could change the meaning of a
/// URL path once [`encode_ref`] has run: no `..`, no component starting with a
/// dot, no empty component.
pub(super) fn git_ref(value: &str) -> Result<()> {
    require(
        (1..=255).contains(&value.len())
            && value != "@"
            && !value.contains("..")
            && !value.contains("@{")
            && !value.ends_with('.')
            && !value.bytes().any(|b| {
                b.is_ascii_control()
                    || matches!(b, b' ' | b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
            })
            && value.split('/').all(|part| {
                !part.is_empty() && !part.starts_with('.') && !part.as_bytes().ends_with(b".lock")
            }),
        "not a valid git ref name",
    )
}

/// Percent-encode a ref for a URL path, keeping `/` as a separator.
pub(super) fn encode_ref(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if is_plain(byte) || byte == b'/' {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

const fn is_plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn components_and_shas() {
        component("actions").unwrap();
        component(".github").unwrap();
        for bad in ["", ".", "..", "../evil", "a b", "a/b", "a%2Fb"] {
            component(bad).unwrap_err();
        }
        sha("0123456789abcdef0123456789abcdef01234567").unwrap();
        sha("0123456789ABCDEF0123456789abcdef01234567").unwrap_err();
        sha("0123456789abcdef").unwrap_err();
    }

    #[test]
    fn action_paths() {
        action_path("subdir/nested-action").unwrap();
        for bad in ["", "/a", "a/", "a//b", "../escape", "a\\b", "a?b"] {
            action_path(bad).unwrap_err();
        }
    }

    #[test]
    fn refs_follow_git_rules() {
        for good in [
            "v4.2.2",
            "unstable/v1",
            "v1.0.0+build.5",
            "@scope/pkg@1.2.3",
            "release#1",
            "100%",
        ] {
            git_ref(good).unwrap();
        }
        for bad in [
            "",
            "@",
            "/v1",
            "v1/",
            "a//b",
            "../../main",
            "a/../b",
            "a/.hidden",
            "a b",
            "a\tb",
            "a?b",
            "a:b",
            "a\\b",
            "v1.",
            "x.lock",
            "a@{1}",
        ] {
            assert!(git_ref(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn encoding_leaves_no_url_syntax() {
        assert_eq!(encode_ref("unstable/v1"), "unstable/v1");
        assert_eq!(encode_ref("v1+b"), "v1%2Bb");
        assert_eq!(encode_ref("a#b%c&é"), "a%23b%25c%26%C3%A9");
    }

    #[test]
    fn invalid_names_have_a_public_reason() {
        let err = git_ref("a b").unwrap_err();
        assert_eq!(err.msg(), Failure::InvalidName.message());
    }

    proptest! {
        #[test]
        fn accepted_refs_encode_to_safe_paths(s in "\\PC{0,64}") {
            if git_ref(&s).is_ok() {
                let encoded = encode_ref(&s);
                prop_assert!(encoded.bytes().all(|b| is_plain(b) || matches!(b, b'/' | b'%')));
                prop_assert!(encoded.split('/').all(|part| !part.is_empty() && !part.starts_with('.')));
            }
        }

        #[test]
        fn validators_never_panic(s in "\\PC{0,256}") {
            let _ = (component(&s), sha(&s), action_path(&s), git_ref(&s));
        }
    }
}
