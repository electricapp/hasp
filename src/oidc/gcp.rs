//! GCP Workload Identity Federation provider evaluation.
//!
//! Reads `gcloud iam workload-identity-pools providers describe` or `list`
//! output (`--format=json`), and the same resource with Terraform's `snake_case`
//! names. The provider accepts a token if its `attributeCondition`, a CEL
//! expression over the token's claims, is true.
//!
//! hasp evaluates the part of CEL these conditions use: `==`, `!=`, `in`, `&&`,
//! `||`, `!`, parentheses and `startsWith`. Anything else makes the result
//! unknown, which is reported as such.

use super::identity::{Claim, Hints, Text, Token, Verdict};
use super::{field, is_github_issuer, one_or_many, strings};
use crate::error::{Context, Result};
use std::iter::Peekable;
use std::vec::IntoIter;
use yaml_rust2::Yaml;

/// Longest condition GCP accepts.
const MAX_CONDITION_CHARS: usize = 4096;
const MAX_DEPTH: usize = 64;

#[derive(Debug)]
pub(super) struct Provider {
    audiences: Vec<String>,
    condition: Option<Expr>,
}

pub(super) fn parse(doc: &Yaml) -> Result<Vec<(String, Provider)>> {
    let entries = one_or_many(field(doc, "workloadIdentityPoolProviders").unwrap_or(doc));
    let mut providers = Vec::new();
    for entry in entries {
        // Terraform wraps the nested block in a one-element list.
        let oidc = field(entry, "oidc").and_then(|oidc| one_or_many(oidc).first());
        let issuer = oidc
            .and_then(|oidc| either(oidc, "issuerUri", "issuer_uri"))
            .or_else(|| either(entry, "issuerUri", "issuer_uri"))
            .and_then(Yaml::as_str);
        let condition = either(entry, "attributeCondition", "attribute_condition");
        if issuer.is_some_and(|issuer| !is_github_issuer(issuer))
            || (oidc.is_none() && condition.is_none())
        {
            continue; // some other identity provider, or not a provider at all
        }

        let name = field(entry, "name").and_then(Yaml::as_str);
        let mut audiences = oidc
            .and_then(|oidc| either(oidc, "allowedAudiences", "allowed_audiences"))
            .map_or_default(strings);
        if audiences.is_empty() {
            // Without a list, GCP requires the provider's own resource name.
            audiences.push(name.unwrap_or("the provider's resource name").to_string());
        }
        let condition = condition
            .map(|condition| {
                condition
                    .as_str()
                    .context("`attributeCondition` must be a string")
            })
            .transpose()?
            .filter(|condition| !condition.trim().is_empty())
            .map(|condition| {
                parse_condition(
                    condition,
                    either(entry, "attributeMapping", "attribute_mapping"),
                )
            });
        providers.push((
            name.map_or_else(
                || "attributeCondition".to_string(),
                |name| format!("{name}, attributeCondition"),
            ),
            Provider {
                audiences,
                condition,
            },
        ));
    }
    Ok(providers)
}

fn either<'a>(value: &'a Yaml, camel: &str, snake: &str) -> Option<&'a Yaml> {
    field(value, camel).or_else(|| field(value, snake))
}

impl Provider {
    pub(super) fn accepts(&self, token: &Token) -> Verdict<'_> {
        let audience = match token.claim("aud") {
            Claim::Text(aud) => self
                .audiences
                .iter()
                .any(|allowed| aud.matches(|aud| aud == allowed)),
            Claim::PinnedId | Claim::Missing | Claim::Unpredictable => false,
        };
        if !audience {
            return Verdict::No;
        }
        match self.condition.as_ref().map(|expr| expr.eval(token)) {
            None => Verdict::Yes,
            Some(Value::Bool(result)) => result.into(),
            Some(Value::Unknown(why)) => Verdict::Unknown(why),
            // CEL rejects the token when the condition fails to evaluate.
            Some(Value::Text(_) | Value::PinnedId | Value::List(_) | Value::Error) => Verdict::No,
        }
    }

    /// Adds the values the condition mentions and returns how many there are.
    pub(super) fn hints(&self, hints: &mut Hints) -> usize {
        for audience in &self.audiences {
            hints.add("aud", audience);
        }
        let conditions = self.condition.as_ref().map_or(0, |expr| expr.hints(hints));
        self.audiences.len() + conditions
    }

    /// The claims and patterns through which the condition accepts more than
    /// it names.
    pub(super) fn open_patterns(&self) -> Vec<(&str, String)> {
        let mut patterns = Vec::new();
        if let Some(condition) = &self.condition {
            condition.open_patterns(&mut patterns);
        }
        patterns
    }
}

// ─── Expressions ─────────────────────────────────────────────────────────────

#[derive(Debug)]
enum Expr {
    /// A GitHub token claim.
    Claim(String),
    Text(String),
    Bool(bool),
    List(Vec<Self>),
    Not(Box<Self>),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
    Equals(Box<Self>, Box<Self>),
    In(Box<Self>, Box<Self>),
    StartsWith(Box<Self>, Box<Self>),
    /// Something hasp does not evaluate, with the text to show.
    Unsupported(String),
}

#[derive(Debug, Clone)]
enum Value<'a> {
    Bool(bool),
    Text(Text),
    PinnedId,
    List(Vec<Self>),
    /// The token lacks a claim the expression reads.
    Error,
    Unknown(&'a str),
}

impl Expr {
    fn eval(&self, token: &Token) -> Value<'_> {
        match self {
            Self::Claim(name) => match token.claim(name) {
                Claim::Text(text) => Value::Text(text),
                Claim::PinnedId => Value::PinnedId,
                Claim::Missing => Value::Error,
                Claim::Unpredictable => Value::Unknown(name),
            },
            Self::Text(text) => Value::Text(Text::literal(text)),
            Self::Bool(value) => Value::Bool(*value),
            Self::List(items) => Value::List(items.iter().map(|item| item.eval(token)).collect()),
            Self::Not(inner) => match inner.eval(token) {
                Value::Bool(value) => Value::Bool(!value),
                Value::Unknown(why) => Value::Unknown(why),
                Value::Text(_) | Value::PinnedId | Value::List(_) | Value::Error => Value::Error,
            },
            Self::And(left, right) => logic(left.eval(token), right.eval(token), false),
            Self::Or(left, right) => logic(left.eval(token), right.eval(token), true),
            Self::Equals(left, right) => equals(&left.eval(token), &right.eval(token)),
            Self::In(item, list) => match (item.eval(token), list.eval(token)) {
                (item, Value::List(values)) => values
                    .iter()
                    .map(|value| equals(&item, value))
                    .fold(Value::Bool(false), |found, equal| logic(found, equal, true)),
                (_, Value::Unknown(why)) => Value::Unknown(why),
                _ => Value::Error,
            },
            Self::StartsWith(text, prefix) => match (text.eval(token), prefix.eval(token)) {
                (Value::Unknown(why), _) | (_, Value::Unknown(why)) => Value::Unknown(why),
                (Value::Text(text), Value::Text(prefix)) => {
                    Value::Bool(prefix.matches(|prefix| text.matches(|t| t.starts_with(prefix))))
                }
                (Value::PinnedId, Value::Text(_)) => Value::Unknown("a prefix of a numeric ID"),
                _ => Value::Error,
            },
            Self::Unsupported(text) => Value::Unknown(text),
        }
    }

    /// Record which claim is compared with which text, so tokens that make the
    /// comparison true and false both get tried. Returns the number of values.
    fn hints(&self, hints: &mut Hints) -> usize {
        match self {
            Self::Equals(left, right) | Self::In(left, right) => {
                left.hint_values(right, "", hints)
                    + right.hint_values(left, "", hints)
                    + left.hints(hints)
                    + right.hints(hints)
            }
            Self::StartsWith(claim, prefix) => claim.hint_values(prefix, "*", hints),
            Self::Not(inner) => inner.hints(hints),
            Self::And(left, right) | Self::Or(left, right) => {
                left.hints(hints) + right.hints(hints)
            }
            Self::Claim(_)
            | Self::Text(_)
            | Self::Bool(_)
            | Self::List(_)
            | Self::Unsupported(_) => 0,
        }
    }

    fn open_patterns<'a>(&'a self, patterns: &mut Vec<(&'a str, String)>) {
        match self {
            Self::StartsWith(claim, prefix) => {
                if let (Self::Claim(claim), Self::Text(prefix)) = (&**claim, &**prefix) {
                    patterns.push((claim, format!("{prefix}*")));
                }
            }
            Self::And(left, right) | Self::Or(left, right) => {
                left.open_patterns(patterns);
                right.open_patterns(patterns);
            }
            // Under a negation a pattern takes tokens away.
            Self::Not(_)
            | Self::Equals(..)
            | Self::In(..)
            | Self::Claim(_)
            | Self::Text(_)
            | Self::Bool(_)
            | Self::List(_)
            | Self::Unsupported(_) => {}
        }
    }

    fn hint_values(&self, values: &Self, suffix: &str, hints: &mut Hints) -> usize {
        let Self::Claim(claim) = self else { return 0 };
        #[allow(clippy::wildcard_enum_match_arm)]
        match values {
            Self::Text(text) => {
                hints.add(claim, &format!("{text}{suffix}"));
                1
            }
            Self::List(items) => items
                .iter()
                .map(|item| self.hint_values(item, suffix, hints))
                .sum(),
            _ => 0,
        }
    }
}

/// CEL `&&` and `||`: one operand equal to `decisive` settles the result even
/// if the other one cannot be evaluated.
fn logic<'a>(left: Value<'a>, right: Value<'a>, decisive: bool) -> Value<'a> {
    let settles = |value: &Value<'_>| matches!(value, Value::Bool(b) if *b == decisive);
    if settles(&left) || settles(&right) {
        return Value::Bool(decisive);
    }
    match (left, right) {
        (Value::Bool(_), Value::Bool(_)) => Value::Bool(!decisive),
        (Value::Unknown(why), _) | (_, Value::Unknown(why)) => Value::Unknown(why),
        _ => Value::Error,
    }
}

fn equals<'a>(left: &Value<'a>, right: &Value<'a>) -> Value<'a> {
    match (left, right) {
        (Value::Unknown(why), _) | (_, Value::Unknown(why)) => Value::Unknown(why),
        (Value::Error, _) | (_, Value::Error) => Value::Error,
        (Value::Text(a), Value::Text(b)) => Value::Bool(a.matches(|a| b.matches(|b| a == b))),
        (Value::PinnedId, Value::Text(_)) | (Value::Text(_), Value::PinnedId) => Value::Bool(true),
        (Value::Bool(a), Value::Bool(b)) => Value::Bool(a == b),
        _ => Value::Unknown("a comparison of two different types"),
    }
}

// ─── Parsing ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
enum Lexeme {
    Name(String),
    Text(String),
    Symbol(&'static str),
}

const SYMBOLS: [&str; 11] = ["&&", "||", "==", "!=", "!", "(", ")", "[", "]", ",", "."];

fn parse_condition(condition: &str, mapping: Option<&Yaml>) -> Expr {
    let unsupported = || Expr::Unsupported(format!("the condition `{condition}`"));
    if condition.chars().count() > MAX_CONDITION_CHARS {
        return Expr::Unsupported(format!(
            "the condition, which is longer than {MAX_CONDITION_CHARS} characters"
        ));
    }
    let Some(lexemes) = lex(condition) else {
        return unsupported();
    };
    let mut parser = Parser {
        lexemes: lexemes.into_iter().peekable(),
        mapping,
        depth: 0,
    };
    match parser.or() {
        Some(expr) if parser.lexemes.peek().is_none() => expr,
        _ => unsupported(),
    }
}

fn lex(source: &str) -> Option<Vec<Lexeme>> {
    let mut lexemes = Vec::new();
    let mut rest = source.trim_start();
    while let Some(first) = rest.chars().next() {
        let length = if first == '\'' || first == '"' {
            let body = &rest[1..];
            let end = body.find(first)?;
            // Escapes and triple quotes are rare here; do not guess at them.
            if body[..end].contains('\\') || (end == 0 && body[1..].starts_with(first)) {
                return None;
            }
            lexemes.push(Lexeme::Text(body[..end].to_string()));
            end + 2
        } else if first.is_ascii_alphabetic() || first == '_' {
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            // `r'…'` and `b'…'` are raw strings and bytes.
            if rest[end..].starts_with(['\'', '"']) {
                return None;
            }
            lexemes.push(Lexeme::Name(rest[..end].to_string()));
            end
        } else {
            let symbol = SYMBOLS.iter().find(|symbol| rest.starts_with(**symbol))?;
            lexemes.push(Lexeme::Symbol(symbol));
            symbol.len()
        };
        rest = rest[length..].trim_start();
    }
    Some(lexemes)
}

struct Parser<'a> {
    lexemes: Peekable<IntoIter<Lexeme>>,
    mapping: Option<&'a Yaml>,
    depth: usize,
}

/// Recursive descent, loosest operator first. `None` means the text is not in
/// the subset.
impl Parser<'_> {
    fn eat(&mut self, symbol: &'static str) -> bool {
        self.lexemes.next_if_eq(&Lexeme::Symbol(symbol)).is_some()
    }

    fn or(&mut self) -> Option<Expr> {
        let mut left = self.and()?;
        while self.eat("||") {
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Some(left)
    }

    fn and(&mut self) -> Option<Expr> {
        let mut left = self.relation()?;
        while self.eat("&&") {
            left = Expr::And(Box::new(left), Box::new(self.relation()?));
        }
        Some(left)
    }

    fn relation(&mut self) -> Option<Expr> {
        let mut left = self.unary()?;
        loop {
            left = if self.eat("==") {
                Expr::Equals(Box::new(left), Box::new(self.unary()?))
            } else if self.eat("!=") {
                let equals = Expr::Equals(Box::new(left), Box::new(self.unary()?));
                Expr::Not(Box::new(equals))
            } else if self
                .lexemes
                .next_if_eq(&Lexeme::Name("in".to_string()))
                .is_some()
            {
                Expr::In(Box::new(left), Box::new(self.unary()?))
            } else {
                return Some(left);
            };
        }
    }

    fn unary(&mut self) -> Option<Expr> {
        // Every nested expression passes through here, so this bounds the
        // recursion of both the parser and the evaluator.
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return None;
        }
        let expr = if self.eat("!") {
            Expr::Not(Box::new(self.unary()?))
        } else {
            self.primary()?
        };
        self.depth -= 1;
        Some(expr)
    }

    fn primary(&mut self) -> Option<Expr> {
        match self.lexemes.next()? {
            Lexeme::Text(text) => Some(Expr::Text(text)),
            Lexeme::Symbol("(") => {
                let inner = self.or()?;
                self.eat(")").then_some(inner)
            }
            Lexeme::Symbol("[") => {
                let mut items = Vec::new();
                while !self.eat("]") {
                    items.push(self.or()?);
                    if !self.eat(",") {
                        return self.eat("]").then_some(Expr::List(items));
                    }
                }
                Some(Expr::List(items))
            }
            Lexeme::Symbol(_) => None,
            Lexeme::Name(name) if name == "true" => Some(Expr::Bool(true)),
            Lexeme::Name(name) if name == "false" => Some(Expr::Bool(false)),
            Lexeme::Name(root) => self.member(&root),
        }
    }

    /// `assertion.x`, `attribute.x`, `google.x`, each optionally followed by
    /// one `.startsWith(…)`.
    fn member(&mut self, root: &str) -> Option<Expr> {
        let mut names = Vec::new();
        while self.eat(".") {
            let Lexeme::Name(name) = self.lexemes.next()? else {
                return None;
            };
            names.push(name);
        }
        let method = if self.eat("(") { names.pop() } else { None };
        let [name] = names.as_slice() else {
            return None;
        };
        let value = self.resolve(root, name);
        let Some(method) = method else {
            return Some(value);
        };
        let argument = self.or()?;
        if !self.eat(")") {
            return None;
        }
        Some(if method == "startsWith" {
            Expr::StartsWith(Box::new(value), Box::new(argument))
        } else {
            Expr::Unsupported(format!("`{root}.{name}.{method}()`"))
        })
    }

    /// The token claim behind a CEL attribute. `attribute.*` and `google.*`
    /// are whatever the provider's `attributeMapping` says they are.
    fn resolve(&self, root: &str, name: &str) -> Expr {
        if root == "assertion" {
            return Expr::Claim(name.to_string());
        }
        let attribute = format!("{root}.{name}");
        self.mapping
            .and_then(|mapping| field(mapping, &attribute))
            .and_then(Yaml::as_str)
            .and_then(|source| source.trim().strip_prefix("assertion."))
            .filter(|claim| {
                claim
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
            .map_or_else(
                || {
                    Expr::Unsupported(format!(
                        "`{attribute}`, which `attributeMapping` does not map to one claim"
                    ))
                },
                |claim| Expr::Claim(claim.to_string()),
            )
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::super::OidcProvider;
    use super::super::tests::{WHOLE_REPO, lets_in};

    /// What a provider with this condition lets in.
    fn condition(condition: &str) -> Vec<String> {
        lets_in(
            OidcProvider::Gcp,
            &format!(
                r#"{{"oidc": {{"issuerUri": "https://token.actions.githubusercontent.com"}},
                    "attributeMapping": {{"google.subject": "assertion.sub",
                        "attribute.repository": "assertion.repository",
                        "attribute.odd": "assertion.repository + 'x'"}},
                    "attributeCondition": "{condition}"}}"#
            ),
        )
        .expect("a GitHub provider")
    }

    const NOTHING_WIDE: [&str; 0] = [];

    #[test]
    fn pinned_conditions_are_clean() {
        for text in [
            "assertion.repository=='o/r' && assertion.ref=='refs/heads/main'",
            "(assertion.repository == 'o/r' && (assertion.ref == 'refs/heads/main'))",
            "'o/r' == attribute.repository && assertion.ref in ['refs/heads/main', 'refs/heads/rel']",
            "assertion.repository=='o/r' && (assertion.ref=='refs/heads/main' || assertion.ref=='refs/heads/rel')",
            "google.subject == 'repo:o/r:ref:refs/heads/main'",
            "assertion.repository_id=='123' && assertion.ref=='refs/heads/main'",
            "assertion.repository=='o/r' && assertion.environment=='prod'",
            "!(assertion.repository != 'o/r') && assertion.ref == 'refs/heads/main'",
        ] {
            assert_eq!(condition(text), NOTHING_WIDE, "{text}");
        }
    }

    #[test]
    fn open_conditions_name_what_they_let_in() {
        let whole_org: Vec<&str> = std::iter::once("other repos").chain(WHOLE_REPO).collect();
        for (text, expected) in [
            ("assertion.repository=='o/r'", WHOLE_REPO.to_vec()),
            ("assertion.repository_owner=='o'", whole_org.clone()),
            ("assertion.repository.startsWith('o/')", whole_org.clone()),
            ("assertion.repository_owner_id=='9'", whole_org.clone()),
            (
                "assertion.repository=='o/r' || assertion.repository_owner=='o'",
                whole_org,
            ),
            (
                "assertion.repository=='o/r' && assertion.event_name != 'pull_request'",
                WHOLE_REPO[1..].to_vec(),
            ),
            (
                "assertion.repository=='o/r' && assertion.ref.startsWith('refs/tags/')",
                vec!["refs/tags/any-name", "any-name"],
            ),
            ("assertion.ref=='refs/heads/main'", vec!["any repo"]),
            ("assertion.repository != 'o/r'", vec!["any repo"]),
            ("assertion.repository=='o/r' == false", vec!["any repo"]),
            ("true", vec!["any repo"]),
            ("", vec!["any repo"]),
        ] {
            assert_eq!(condition(text), expected, "{text}");
        }
    }

    #[test]
    fn unsupported_conditions_are_never_read_as_open_or_clean() {
        for text in [
            "assertion.repository=='o/r' ? true : true",
            "assertion.repository.matches('o/.*')",
            "assertion.repository=='o/r' && assertion.workflow_ref=='o/r/x.yml@refs/heads/main'",
            "assertion.repository=='o/r' && assertion.ref=='refs/heads/main' && assertion.actor=='bot'",
            "attribute.unmapped=='o/r'",
            "attribute.odd=='o/r'",
            "assertion.repository=='o/r' &&",
            "assertion.repository=='o/r",
            "size(assertion.repository) > 3",
        ] {
            assert_eq!(condition(text), ["?"], "{text}");
        }
    }

    #[test]
    fn deep_nesting_is_unsupported() {
        for text in ["(".repeat(2000), "!".repeat(2000), "[".repeat(2000)] {
            assert_eq!(condition(&format!("{text}true")), ["?"]);
        }
        assert_eq!(condition(&"true && ".repeat(1000)), ["?"], "too long");
    }

    #[test]
    fn head_and_base_ref_are_not_ref_pins() {
        for claim in ["head_ref", "base_ref"] {
            let found = condition(&format!(
                "assertion.repository=='o/r' && assertion.{claim}=='main'"
            ));
            assert_eq!(found, ["?"], "{claim}: only a pull request can match");
        }
    }

    #[test]
    fn audience_defaults_to_the_provider_name() {
        let found = condition("assertion.repository=='o/r' && assertion.ref=='refs/heads/main'");
        assert!(!found.contains(&"any audience".to_string()), "{found:?}");
    }

    #[test]
    fn reads_lists_and_terraform_names() {
        let body = |issuer: &str| {
            format!(
                r#"{{"attribute_condition": "assertion.repository_owner=='o' && assertion.ref=='refs/heads/main'",
                    "oidc": [{{"issuer_uri": "https://{issuer}", "allowed_audiences": ["a"]}}]}}"#
            )
        };
        let github = body("token.actions.githubusercontent.com");
        let list = format!(
            r#"{{"workloadIdentityPoolProviders": [{}, {github}]}}"#,
            body("gitlab.com")
        );
        for text in [github, list] {
            assert_eq!(
                lets_in(OidcProvider::Gcp, &text).expect("a GitHub provider"),
                ["other repos"],
                "{text}"
            );
        }
        for issuer in [
            "gitlab.com",
            "token.actions.githubusercontent.com.attacker.com",
        ] {
            assert_eq!(lets_in(OidcProvider::Gcp, &body(issuer)), None, "{issuer}");
        }
        assert_eq!(lets_in(OidcProvider::Gcp, r#"{"Statement": []}"#), None);
    }
}
