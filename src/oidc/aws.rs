//! AWS IAM trust-policy evaluation for GitHub OIDC federation.
//!
//! Shape:
//! ```json
//! {
//!   "Version": "2012-10-17",
//!   "Statement": [
//!     {
//!       "Effect": "Allow",
//!       "Principal": { "Federated": "arn:aws:iam::...:oidc-provider/token.actions.githubusercontent.com" },
//!       "Action": "sts:AssumeRoleWithWebIdentity",
//!       "Condition": {
//!         "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
//!         "StringLike":   { "token.actions.githubusercontent.com:sub": "repo:org/*:*" }
//!       }
//!     }
//!   ]
//! }
//! ```
//!
//! `aws iam get-role` and `list-roles` output is accepted as well.

use super::identity::{Claim, Hints, Token, Verdict, has_wildcard, wildcard_match};
use super::{GH_ISSUER_HOST, field, is_github_issuer_path, one_or_many, strings};
use std::rc::Rc;
use yaml_rust2::Yaml;

/// Marker that separates the OIDC-provider component of the ARN from the
/// issuer. AWS ARNs are formatted `arn:aws:iam::<account>:oidc-provider/<issuer>`.
const OIDC_PROVIDER_MARKER: &str = ":oidc-provider/";
const ASSUME_ACTION: &str = "sts:AssumeRoleWithWebIdentity";

/// An `Allow` statement together with the `Deny` statements of its policy.
#[derive(Debug)]
pub(super) struct Grant {
    allow: Vec<Condition>,
    denies: Rc<[Vec<Condition>]>,
}

#[derive(Debug)]
struct Condition {
    key: Key,
    test: Test,
    negated: bool,
    /// Result when the token lacks the claim.
    when_missing: bool,
    values: Vec<String>,
    /// The operator and key as written, for messages.
    text: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Key {
    /// A claim of the GitHub token, lowercase.
    Claim(String),
    /// A claim of some other identity provider, which a GitHub token lacks.
    Foreign,
    /// Anything else: source IP, session name, tags.
    Request,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Test {
    Equals,
    EqualsIgnoreCase,
    Like,
    IsMissing,
    Unsupported,
}

pub(super) fn parse(doc: &Yaml) -> Vec<(String, Grant)> {
    let mut grants = Vec::new();
    for (prefix, policy) in policy_documents(doc) {
        // `Statement` may be an array or a single object.
        let Some(statements) = field(policy, "Statement").map(one_or_many) else {
            continue;
        };
        for issuer in trusted_issuers(statements) {
            let denies: Rc<[Vec<Condition>]> = statements
                .iter()
                .filter(|statement| applies(statement, "Deny", &issuer))
                .map(|statement| conditions(statement, &issuer))
                // A denial that depends on the request may not happen.
                .filter(|conditions| conditions.iter().all(|c| c.key != Key::Request))
                .collect();
            for (idx, statement) in statements.iter().enumerate() {
                if applies(statement, "Allow", &issuer) {
                    let mut allow = conditions(statement, &issuer);
                    // Assume the caller can satisfy conditions on the request:
                    // they say nothing about which repo is calling.
                    allow.retain(|condition| condition.key != Key::Request);
                    grants.push((
                        format!("{prefix}Statement[{idx}]"),
                        Grant {
                            allow,
                            denies: Rc::clone(&denies),
                        },
                    ));
                }
            }
        }
    }
    grants
}

/// The trust policies in `doc`, unwrapped from `aws iam` output if needed.
fn policy_documents(doc: &Yaml) -> Vec<(String, &Yaml)> {
    let role = |role: &Yaml| {
        field(role, "RoleName")
            .and_then(Yaml::as_str)
            .map_or_else(String::new, |name| format!("role {name}, "))
    };
    let unwrap =
        |value| field(value, "AssumeRolePolicyDocument").map(|policy| (role(value), policy));
    if field(doc, "Statement").is_some() {
        return vec![(String::new(), doc)];
    }
    if let Some(roles) = field(doc, "Roles").and_then(Yaml::as_vec) {
        return roles.iter().filter_map(unwrap).collect();
    }
    unwrap(field(doc, "Role").unwrap_or(doc))
        .into_iter()
        .collect()
}

// ─── Statement scope ─────────────────────────────────────────────────────────

/// The GitHub issuers the `Allow` statements federate.
fn trusted_issuers(statements: &[Yaml]) -> Vec<String> {
    let mut issuers: Vec<String> = Vec::new();
    for statement in statements {
        if field(statement, "Effect").and_then(Yaml::as_str) != Some("Allow") {
            continue;
        }
        let found = principals(field(statement, "Principal"))
            .into_iter()
            .filter_map(|principal| match principal {
                Principal::Everyone => Some(GH_ISSUER_HOST.to_string()),
                Principal::Issuer(issuer) => Some(issuer),
                Principal::Other => None,
            })
            .chain(field(statement, "NotPrincipal").map(|_| GH_ISSUER_HOST.to_string()));
        for issuer in found {
            if is_github_issuer_path(&issuer) && !issuers.contains(&issuer) {
                issuers.push(issuer);
            }
        }
    }
    issuers
}

/// True if the statement has this effect on a GitHub token from `issuer`.
fn applies(statement: &Yaml, effect: &str, issuer: &str) -> bool {
    let names_issuer = |key| {
        principals(field(statement, key))
            .iter()
            .any(|principal| match principal {
                Principal::Everyone => true,
                Principal::Issuer(name) => name == issuer,
                Principal::Other => false,
            })
    };
    let names_action = |key| {
        field(statement, key).is_some_and(|actions| {
            strings(actions).iter().any(|action| {
                wildcard_match(
                    &action.to_ascii_lowercase(),
                    &ASSUME_ACTION.to_ascii_lowercase(),
                )
            })
        })
    };
    let principal_matches = if field(statement, "NotPrincipal").is_some() {
        !names_issuer("NotPrincipal")
    } else {
        names_issuer("Principal")
    };
    let action_matches = if field(statement, "NotAction").is_some() {
        !names_action("NotAction")
    } else {
        field(statement, "Action").is_none() || names_action("Action")
    };
    field(statement, "Effect").and_then(Yaml::as_str) == Some(effect)
        && principal_matches
        && action_matches
}

enum Principal {
    Everyone,
    Issuer(String),
    Other,
}

/// `"*"`, `{"AWS": "*"}`, `{"Federated": arn}` or `{"Federated": [arn, …]}`.
fn principals(value: Option<&Yaml>) -> Vec<Principal> {
    let Some(value) = value else {
        return Vec::new();
    };
    let names: Vec<String> = value.as_hash().map_or_else(
        || strings(value),
        |map| map.values().flat_map(strings).collect(),
    );
    names
        .into_iter()
        .map(|name| {
            if name == "*" {
                return Principal::Everyone;
            }
            // Some templates give the bare issuer instead of an ARN.
            let issuer = name
                .split_once(OIDC_PROVIDER_MARKER)
                .map_or(name.as_str(), |(_, issuer)| issuer);
            if is_github_issuer_path(issuer) {
                Principal::Issuer(issuer.to_ascii_lowercase())
            } else {
                Principal::Other
            }
        })
        .collect()
}

// ─── Conditions ──────────────────────────────────────────────────────────────

fn conditions(statement: &Yaml, issuer: &str) -> Vec<Condition> {
    let mut found = Vec::new();
    let Some(operators) = field(statement, "Condition").and_then(Yaml::as_hash) else {
        return found;
    };
    for (operator, keys) in operators {
        let operator = operator.as_str().unwrap_or_default();
        let Some(keys) = keys.as_hash() else { continue };
        for (key, values) in keys {
            let key = key.as_str().unwrap_or_default();
            found.push(Condition::new(operator, key, strings(values), issuer));
        }
    }
    found
}

impl Condition {
    fn new(operator: &str, key: &str, values: Vec<String>, issuer: &str) -> Self {
        let name = operator.to_ascii_lowercase();
        let all_values = name.strip_prefix("forallvalues:");
        let any_value = name.strip_prefix("foranyvalue:");
        let base = all_values.or(any_value).unwrap_or(&name);
        let (base, if_exists) = base
            .strip_suffix("ifexists")
            .map_or((base, false), |base| (base, true));
        let (test, negated) = match base {
            "stringequals" => (Test::Equals, false),
            "stringnotequals" => (Test::Equals, true),
            "stringequalsignorecase" => (Test::EqualsIgnoreCase, false),
            "stringnotequalsignorecase" => (Test::EqualsIgnoreCase, true),
            "stringlike" => (Test::Like, false),
            "stringnotlike" => (Test::Like, true),
            "null" => (Test::IsMissing, false),
            _ => (Test::Unsupported, false),
        };

        // Condition keys are case-insensitive.
        let lower = key.to_ascii_lowercase();
        let (source, claim) = lower.split_once(':').unwrap_or((&lower, ""));
        let key_kind = if source == issuer {
            Key::Claim(claim.to_string())
        } else if source.contains('.') {
            Key::Foreign
        } else {
            Key::Request
        };
        Self {
            key: key_kind,
            test,
            negated,
            when_missing: all_values.is_some() || if_exists || (negated && any_value.is_none()),
            values,
            text: format!("{operator} on `{key}`"),
        }
    }

    fn holds(&self, token: &Token) -> Verdict<'_> {
        let claim = match &self.key {
            Key::Claim(name) => token.claim(name),
            Key::Foreign | Key::Request => Claim::Missing,
        };
        if self.test == Test::IsMissing {
            let missing = (claim == Claim::Missing).to_string();
            return self
                .values
                .iter()
                .any(|value| value.eq_ignore_ascii_case(&missing))
                .into();
        }
        let unknown = Verdict::Unknown(self.text.as_str());
        let matched = match claim {
            Claim::Missing => return self.when_missing.into(),
            Claim::Unpredictable => return unknown,
            _ if self.test == Test::Unsupported => return unknown,
            Claim::PinnedId => (!self.values.is_empty()).into(),
            Claim::Text(text) => self.values.iter().fold(Verdict::No, |matched, value| {
                matched.or(if value.contains("${") {
                    unknown // a policy variable
                } else {
                    text.matches(|spelling| self.value_matches(value, spelling))
                        .into()
                })
            }),
        };
        if self.negated { matched.not() } else { matched }
    }

    fn value_matches(&self, value: &str, text: &str) -> bool {
        match self.test {
            Test::Equals => value == text,
            Test::EqualsIgnoreCase => value.eq_ignore_ascii_case(text),
            Test::Like => wildcard_match(value, text),
            Test::IsMissing | Test::Unsupported => false,
        }
    }

    /// The values as [`Hints`] patterns.
    fn hint(&self, hints: &mut Hints) -> usize {
        if let Key::Claim(name) = &self.key {
            for value in &self.values {
                hints.add(name, value);
            }
        }
        self.values.len()
    }
}

/// True if every condition holds.
fn all_hold<'a>(conditions: &'a [Condition], token: &Token) -> Verdict<'a> {
    conditions.iter().fold(Verdict::Yes, |verdict, condition| {
        if verdict == Verdict::No {
            verdict
        } else {
            verdict.and(condition.holds(token))
        }
    })
}

impl Grant {
    pub(super) fn accepts(&self, token: &Token) -> Verdict<'_> {
        self.denies
            .iter()
            .fold(all_hold(&self.allow, token), |verdict, deny| {
                if verdict == Verdict::No {
                    verdict
                } else {
                    verdict.and(all_hold(deny, token).not())
                }
            })
    }

    /// Adds the values the statement mentions and returns how many there are.
    pub(super) fn hints(&self, hints: &mut Hints) -> usize {
        self.allow
            .iter()
            .chain(self.denies.iter().flatten())
            .map(|condition| condition.hint(hints))
            .sum()
    }

    /// The claims and patterns through which the statement accepts more than
    /// it names.
    pub(super) fn open_patterns(&self) -> Vec<(&str, String)> {
        let mut patterns = Vec::new();
        for condition in &self.allow {
            if let Key::Claim(claim) = &condition.key
                && condition.test == Test::Like
                && !condition.negated
            {
                let open = condition
                    .values
                    .iter()
                    .filter(|value| has_wildcard(value) && !value.contains("${"));
                patterns.extend(open.map(|value| (claim.as_str(), value.clone())));
            }
        }
        patterns
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::super::OidcProvider;
    use super::super::tests::{WHOLE_REPO, lets_in};

    const ARN: &str = "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com";
    const AUD: &str = r#""ForAnyValue:StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}"#;

    fn statement(effect: &str, principal: &str, conditions: &str) -> String {
        format!(
            r#"{{"Effect": "{effect}", "Principal": {principal},
                "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {{{conditions}}}}}"#
        )
    }

    fn policy(statements: &[String]) -> String {
        format!(r#"{{"Statement": [{}]}}"#, statements.join(","))
    }

    fn federated(conditions: &str) -> String {
        statement("Allow", &format!(r#"{{"Federated": "{ARN}"}}"#), conditions)
    }

    /// What an `Allow` with these conditions, and a pinned `aud`, lets in.
    /// `@` stands for the GitHub condition key prefix.
    fn allow(conditions: &str) -> Vec<String> {
        let conditions = conditions.replace('@', "token.actions.githubusercontent.com:");
        lets_in(
            OidcProvider::Aws,
            &policy(&[federated(&format!("{AUD}, {conditions}"))]),
        )
        .expect("a GitHub statement")
    }

    const NOTHING_WIDE: [&str; 0] = [];

    #[test]
    fn literal_subs_are_pins() {
        for sub in [
            "repo:o/r:ref:refs/heads/main",
            "repo:o/r:environment:prod",
            "repo:o@1/r@2:ref:refs/heads/main",
            "job_workflow_ref:o/shared/.github/workflows/deploy.yml@refs/heads/main",
            "repository_id:123:environment:production",
        ] {
            let found = allow(&format!(r#""StringLike": {{"@sub": "{sub}"}}"#));
            assert_eq!(found, NOTHING_WIDE, "{sub}");
        }
    }

    #[test]
    fn wildcards_are_matched_against_whole_subs() {
        let whole_org: Vec<&str> = std::iter::once("other repos").chain(WHOLE_REPO).collect();
        for (sub, expected) in [
            ("*", vec!["any repo"]),
            ("repo*", vec!["any repo"]),
            ("repo:*:ref:refs/heads/main", vec!["any repo"]),
            ("*:environment:prod", vec!["any repo"]),
            ("repo:my-org/*", whole_org.clone()),
            ("repo:my-org*", whole_org.clone()),
            ("*my-org/r*", whole_org),
            ("repo:my-org/*:ref:refs/heads/main", vec!["other repos"]),
            ("repo:o/app-?:ref:refs/heads/main", vec!["other repos"]),
            ("*/my-repo:ref:refs/heads/main", vec!["other repos"]),
            ("repo:o/r:*", WHOLE_REPO.to_vec()),
            ("repo:o/r:pull*", vec!["pull requests"]),
            ("repo:o/r:ref:refs/pull/*", vec!["pull requests"]),
            (
                "repo:o/r:ref:*",
                vec!["refs/heads/any-name", "refs/tags/any-name"],
            ),
            ("repo:o/r:ref:refs/tags/v*", vec!["refs/tags/vany-name"]),
            ("repo:o/r:environment:*", vec!["any-name"]),
            ("repository_owner:my-org:*", vec!["?"]),
        ] {
            let mut found = allow(&format!(r#""StringLike": {{"@sub": "{sub}"}}"#));
            // `ref:*` also accepts the bare text the wildcard stood for.
            found.retain(|name| !(sub.ends_with("ref:*") && name == "any-name"));
            assert_eq!(found, expected, "{sub}");
        }
    }

    #[test]
    fn one_open_value_in_a_list_opens_the_statement() {
        let found = allow(r#""StringLike": {"@sub": ["repo:o/r:ref:refs/heads/main", "*"]}"#);
        assert_eq!(found, ["any repo"]);
    }

    #[test]
    fn string_equals_takes_wildcards_literally() {
        let found = allow(r#""StringEquals": {"@sub": "repo:o/*"}"#);
        assert_eq!(found, NOTHING_WIDE);
    }

    #[test]
    fn negated_operators_are_not_pins() {
        for conditions in [
            r#""StringNotEquals": {"@sub": "repo:o/r:ref:refs/heads/dev"}"#,
            r#""StringNotLike": {"@sub": "repo:a*"}"#,
            r#""ForAnyValue:StringNotLike": {"@sub": "repo:o/*"}"#,
        ] {
            assert_eq!(allow(conditions), ["any repo"], "{conditions}");
        }
        // Next to a pin they do narrow it.
        let found = allow(
            r#""StringLike": {"@sub": "repo:o/r:*"},
               "StringNotLike": {"@sub": "*:pull_request"}"#,
        );
        assert_eq!(found, WHOLE_REPO[1..]);
    }

    #[test]
    fn operators_and_keys_are_all_required() {
        let found = allow(
            r#""StringLike": {"@sub": "repo:o/*"},
               "ForAllValues:StringLike": {"@sub": "*:ref:refs/heads/main"}"#,
        );
        assert_eq!(found, ["other repos"]);
        let found = allow(
            r#""StringLike": {"@sub": "repo:o/*"},
               "StringEqualsIgnoreCase": {"@sub": "REPO:o/r:ref:refs/heads/main"}"#,
        );
        assert_eq!(found, NOTHING_WIDE);
    }

    #[test]
    fn conditions_that_each_pin_one_half_are_combined() {
        // Together these name one repo, `acme/app`, on any `rel?` branch.
        let found = allow(
            r#""StringLike": {"@sub": "repo:acme/*:ref:refs/heads/rel?"},
               "ForAnyValue:StringLike": {"@sub": "*/app:*"}"#,
        );
        assert_eq!(found, ["refs/heads/relx"]);
        // No sample token fits both, but others would.
        let found = allow(
            r#""StringLike": {"@sub": "repo:o/r:ref:refs/heads/a*"},
               "ForAnyValue:StringLike": {"@sub": "repo:o/r:ref:refs/heads/*b"}"#,
        );
        assert_eq!(found, ["?"]);
    }

    #[test]
    fn if_exists_and_null_follow_the_presence_of_the_claim() {
        // Runs without an environment lack the claim, so `IfExists` lets them in.
        let found = allow(
            r#""StringEquals": {"@repository": "o/r"},
               "StringEqualsIfExists": {"@environment": "prod"}"#,
        );
        assert_eq!(found, WHOLE_REPO[..3]);
        let found = allow(r#""StringEquals": {"@repository": "o/r", "@environment": "prod"}"#);
        assert_eq!(found, NOTHING_WIDE);
        let found =
            allow(r#""StringEquals": {"@repository": "o/r"}, "Null": {"@environment": "false"}"#);
        assert_eq!(found, ["any-name"]);
    }

    #[test]
    fn repository_ids_are_pins() {
        assert_eq!(
            allow(r#""StringEquals": {"@repository_id": "123", "@ref": "refs/heads/main"}"#),
            NOTHING_WIDE
        );
        assert_eq!(
            allow(r#""StringEquals": {"@repository_owner_id": "9", "@ref": "refs/heads/main"}"#),
            ["other repos"]
        );
    }

    #[test]
    fn conditions_hasp_cannot_evaluate_are_reported() {
        for conditions in [
            r#""StringEquals": {"@sub": "repo:o/r:ref:refs/heads/main", "@actor": "bot"}"#,
            r#""StringLike": {"@sub": "repo:${aws:PrincipalTag/org}/r:*"}"#,
            r#""ArnLike": {"@sub": "repo:o/*"}"#,
        ] {
            assert_eq!(allow(conditions), ["?"], "{conditions}");
        }
    }

    #[test]
    fn conditions_on_the_request_do_not_hide_an_open_sub() {
        let found = allow(
            r#""StringLike": {"@sub": "repo:*", "sts:RoleSessionName": "ci"},
               "IpAddress": {"aws:SourceIp": "10.0.0.0/8"}"#,
        );
        assert_eq!(found, ["any repo"]);
    }

    #[test]
    fn audience_must_be_pinned() {
        for (conditions, any) in [
            (r#""Null": {"@sub": "false"}"#, true),
            (r#""StringLike": {"@aud": "*"}"#, true),
            (
                r#""StringLike": {"@aud": "sts.*", "@sub": "repo:o/r:*"}"#,
                true,
            ),
            (r#""StringNotEquals": {"@aud": "evil"}"#, true),
            (r#""StringEquals": {"@aud": ["a", "b"]}"#, false),
        ] {
            let conditions = conditions.replace('@', "token.actions.githubusercontent.com:");
            let found = lets_in(OidcProvider::Aws, &policy(&[federated(&conditions)]))
                .expect("a GitHub statement");
            assert_eq!(
                found.contains(&"any audience".to_string()),
                any,
                "{conditions}"
            );
            assert!(!found.contains(&"?".to_string()), "{conditions}: {found:?}");
        }
    }

    #[test]
    fn deny_statements_take_away() {
        let open = federated(&format!(
            r#"{AUD}, "StringLike": {{"token.actions.githubusercontent.com:sub": "repo:*"}}"#
        ));
        let deny = |conditions: &str| {
            statement(
                "Deny",
                r#""*""#,
                &conditions.replace('@', "token.actions.githubusercontent.com:"),
            )
        };
        let all_but_main = deny(r#""StringNotLike": {"@sub": "repo:o/r:ref:refs/heads/main"}"#);
        assert_eq!(
            lets_in(OidcProvider::Aws, &policy(&[open.clone(), all_but_main])),
            Some(Vec::new())
        );
        // A denial that depends on the caller's address may not happen.
        let elsewhere = deny(r#""NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}"#);
        assert_eq!(
            lets_in(OidcProvider::Aws, &policy(&[open, elsewhere])),
            Some(vec!["any repo".to_string()])
        );
    }

    #[test]
    fn statement_scope() {
        let conditions = r#""StringLike": {"token.actions.githubusercontent.com/acme:sub": "repo:*",
            "token.actions.githubusercontent.com:sub": "repo:*"}"#;
        for (principal, expected) in [
            (format!(r#"{{"Federated": "{ARN}"}}"#), false),
            (format!(r#"{{"Federated": ["x", "{ARN}/acme"]}}"#), false),
            (
                r#"{"Federated": "token.actions.githubusercontent.com"}"#.to_string(),
                false,
            ),
        ] {
            // The key for the other issuer is absent from the token, so a
            // statement that requires both accepts nothing.
            let found = lets_in(
                OidcProvider::Aws,
                &policy(&[statement("Allow", &principal, conditions)]),
            );
            assert_eq!(
                found
                    .expect("a GitHub statement")
                    .contains(&"any repo".to_string()),
                expected,
                "{principal}"
            );
        }
        for (principal, github) in [
            (r#""*""#.to_string(), true),
            (r#"{"AWS": "*"}"#.to_string(), true),
            (format!(r#"{{"Federated": "{ARN}/acme"}}"#), true),
            (format!(r#"{{"Federated": "{ARN}.attacker.com"}}"#), false),
            (
                r#"{"Federated": "arn:aws:iam::1:oidc-provider/gitlab.com"}"#.to_string(),
                false,
            ),
            (r#"{"AWS": "arn:aws:iam::1:root"}"#.to_string(), false),
        ] {
            let found = lets_in(
                OidcProvider::Aws,
                &policy(&[statement("Allow", &principal, "")]),
            );
            assert_eq!(found.is_some(), github, "{principal}");
        }
        let other_action = federated("").replace("AssumeRoleWithWebIdentity", "TagSession");
        assert_eq!(lets_in(OidcProvider::Aws, &policy(&[other_action])), None);
    }

    #[test]
    fn unwraps_single_statements_and_cli_output() {
        let statement = federated("");
        let document = format!(r#"{{"Statement": {statement}}}"#);
        let role = format!(r#"{{"RoleName": "ci", "AssumeRolePolicyDocument": {document}}}"#);
        for text in [
            format!(r#"{{"Role": {role}}}"#),
            format!(r#"{{"Roles": [{{"RoleName": "x"}}, {role}]}}"#),
            document,
        ] {
            assert!(lets_in(OidcProvider::Aws, &text).is_some(), "{text}");
        }
    }
}
