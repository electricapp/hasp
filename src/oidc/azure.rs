//! Azure federated identity credential evaluation.
//!
//! Shape:
//! ```json
//! {
//!   "name": "gh-actions",
//!   "issuer": "https://token.actions.githubusercontent.com",
//!   "subject": "repo:my-org/my-repo:ref:refs/heads/main",
//!   "audiences": ["api://AzureADTokenExchange"]
//! }
//! ```
//!
//! Also accepted: a list of these, the Graph API's `{"value": [...]}`, and the
//! resource manager's `properties` wrapper. A flexible credential has a
//! `claimsMatchingExpression` instead of a `subject`, for example
//! `claims['sub'] matches 'repo:my-org/*' and claims['environment'] eq 'prod'`.

use super::identity::{Claim, Hints, Token, Verdict, has_wildcard, wildcard_match};
use super::{field, is_github_issuer, one_or_many, strings};
use yaml_rust2::Yaml;

#[derive(Debug)]
pub(super) struct Credential {
    /// Empty if the credential names none, so any audience is accepted.
    audiences: Vec<String>,
    /// All must hold.
    comparisons: Vec<Comparison>,
}

#[derive(Debug)]
enum Comparison {
    Claim {
        name: String,
        value: String,
        wildcards: bool,
        text: String,
    },
    Unsupported(String),
}

pub(super) fn parse(doc: &Yaml) -> Vec<(String, Credential)> {
    let entries = one_or_many(field(doc, "value").unwrap_or(doc));
    entries
        .iter()
        .enumerate()
        .filter_map(|(idx, entry)| {
            let entry = field(entry, "properties").unwrap_or(entry);
            let issuer = field(entry, "issuer").and_then(Yaml::as_str)?;
            if !is_github_issuer(issuer) {
                return None;
            }
            Some((
                format!("credential[{idx}]"),
                Credential {
                    audiences: field(entry, "audiences").map_or_default(strings),
                    comparisons: comparisons(entry),
                },
            ))
        })
        .collect()
}

/// What the credential requires of the token's claims.
fn comparisons(entry: &Yaml) -> Vec<Comparison> {
    if let Some(expression) = field(entry, "claimsMatchingExpression") {
        let text = field(expression, "value")
            .unwrap_or(expression)
            .as_str()
            .unwrap_or_default();
        return parse_expression(text);
    }
    let Some(subject) = field(entry, "subject").and_then(Yaml::as_str) else {
        return vec![Comparison::Unsupported(
            "the credential, which has no subject".to_string(),
        )];
    };
    vec![Comparison::Claim {
        name: "sub".to_string(),
        value: subject.to_string(),
        // Azure compares a plain subject literally, so one with a `*` accepts
        // nothing. Its author meant a wildcard; judge it as one.
        wildcards: has_wildcard(subject),
        text: subject.to_string(),
    }]
}

/// `claims['x'] eq 'y'` and `claims['x'] matches 'y*'`, joined by `and`.
fn parse_expression(expression: &str) -> Vec<Comparison> {
    let mut comparisons = Vec::new();
    let mut rest = expression.trim();
    loop {
        let Some((comparison, after)) = parse_comparison(rest) else {
            comparisons.push(Comparison::Unsupported(format!(
                "the expression `{expression}`"
            )));
            return comparisons;
        };
        comparisons.push(comparison);
        let after = after.trim_start();
        if after.is_empty() {
            return comparisons;
        }
        rest = after.strip_prefix("and ").unwrap_or_default();
    }
}

/// One comparison and the text after it.
fn parse_comparison(text: &str) -> Option<(Comparison, &str)> {
    let text = text.trim_start();
    let (name, after) = text.strip_prefix("claims['")?.split_once("']")?;
    let (operator, after) = after.trim_start().split_once(' ')?;
    let wildcards = match operator {
        "eq" => false,
        "matches" => true,
        _ => return None,
    };
    let (value, after) = after.trim_start().strip_prefix('\'')?.split_once('\'')?;
    let comparison = Comparison::Claim {
        name: name.to_string(),
        value: value.to_string(),
        wildcards,
        text: format!("`{}`", text[..text.len() - after.len()].trim_end()),
    };
    Some((comparison, after))
}

impl Credential {
    pub(super) fn accepts(&self, token: &Token) -> Verdict<'_> {
        let audience = self.audiences.is_empty()
            || match token.claim("aud") {
                Claim::Text(aud) => self
                    .audiences
                    .iter()
                    .any(|allowed| aud.matches(|aud| aud == allowed)),
                Claim::PinnedId | Claim::Missing | Claim::Unpredictable => false,
            };
        self.comparisons
            .iter()
            .fold(audience.into(), |verdict: Verdict<'_>, comparison| {
                verdict.and(comparison.holds(token))
            })
    }

    /// Adds the values the credential mentions and returns how many there are.
    pub(super) fn hints(&self, hints: &mut Hints) -> usize {
        for audience in &self.audiences {
            hints.add("aud", audience);
        }
        for comparison in &self.comparisons {
            if let Comparison::Claim { name, value, .. } = comparison {
                hints.add(name, value);
            }
        }
        self.audiences.len() + self.comparisons.len()
    }

    /// The claims and patterns through which the credential accepts more than
    /// it names.
    pub(super) fn open_patterns(&self) -> Vec<(&str, String)> {
        self.comparisons
            .iter()
            .filter_map(|comparison| match comparison {
                Comparison::Claim {
                    name,
                    value,
                    wildcards: true,
                    ..
                } if has_wildcard(value) => Some((name.as_str(), value.clone())),
                Comparison::Claim { .. } | Comparison::Unsupported(_) => None,
            })
            .collect()
    }
}

impl Comparison {
    fn holds(&self, token: &Token) -> Verdict<'_> {
        match self {
            Self::Unsupported(text) => Verdict::Unknown(text),
            Self::Claim {
                name,
                value,
                wildcards,
                text,
            } => match token.claim(name) {
                Claim::Text(claim) => claim
                    .matches(|claim| {
                        if *wildcards {
                            wildcard_match(value, claim)
                        } else {
                            value == claim
                        }
                    })
                    .into(),
                Claim::PinnedId => Verdict::Yes,
                Claim::Missing => Verdict::No,
                Claim::Unpredictable => Verdict::Unknown(text),
            },
        }
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::super::OidcProvider;
    use super::super::tests::{WHOLE_REPO, lets_in};

    const ISSUER: &str = r#""issuer": "https://token.actions.githubusercontent.com""#;
    const AUD: &str = r#""audiences": ["api://AzureADTokenExchange"]"#;

    fn credential(fields: &str) -> Option<Vec<String>> {
        lets_in(OidcProvider::Azure, &format!("{{{ISSUER}, {fields}}}"))
    }

    #[test]
    fn literal_subject_is_a_pin_in_every_wrapper() {
        let body = format!(r#"{{{ISSUER}, {AUD}, "subject": "repo:o/r:environment:prod"}}"#);
        for text in [
            body.clone(),
            format!("[{body}]"),
            format!(r#"{{"value": [{body}]}}"#),
            format!(r#"[{{"name": "x", "properties": {body}}}]"#),
        ] {
            assert_eq!(
                lets_in(OidcProvider::Azure, &text),
                Some(Vec::new()),
                "{text}"
            );
        }
    }

    #[test]
    fn missing_audience_and_wildcard_subject_are_open() {
        let found = credential(r#""subject": "repo:my-org/*:ref:refs/heads/main""#);
        assert_eq!(
            found.expect("a credential"),
            ["any audience", "other repos"]
        );
    }

    #[test]
    fn flexible_expression_is_evaluated() {
        for (expression, expected) in [
            (
                "claims['sub'] matches 'repo:my-org/*:ref:refs/heads/main'",
                vec!["other repos"],
            ),
            ("claims['sub'] matches 'repo:o/r:*'", WHOLE_REPO.to_vec()),
            ("claims['sub'] eq 'repo:o/r:ref:refs/heads/main'", vec![]),
            (
                "claims['sub'] matches 'repo:o/*' and claims['sub'] matches '*:pull_request'",
                vec!["other repos", "pull requests"],
            ),
            (
                "claims['sub'] matches 'repo:o/r:ref:refs/heads/main' and \
                 claims['job_workflow_ref'] matches 'o/shared/*'",
                vec!["?"],
            ),
            ("claims['sub'] startswith 'repo:o/'", vec!["?"]),
        ] {
            let found = credential(&format!(
                r#"{AUD}, "subject": null, "claimsMatchingExpression":
                   {{"value": "{expression}", "languageVersion": 1}}"#
            ));
            assert_eq!(found.expect("a credential"), expected, "{expression}");
        }
    }

    #[test]
    fn credential_without_a_subject_is_reported() {
        assert_eq!(credential(AUD).expect("a credential"), ["?"]);
    }

    #[test]
    fn other_issuers_are_skipped() {
        let text =
            r#"{"issuer": "https://gitlab.com", "subject": "project:a", "audiences": ["a"]}"#;
        assert_eq!(lets_in(OidcProvider::Azure, text), None);
    }
}
