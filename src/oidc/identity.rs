//! The GitHub Actions identities a trust policy is tried against.
//!
//! A policy is a set of conditions on the claims of a GitHub OIDC token. Rather
//! than reason about its patterns, hasp builds concrete tokens (one from an
//! unrelated repo, one from each repo the policy names, from a pull request,
//! from an arbitrary branch, and so on) and evaluates the policy on each.

use std::collections::BTreeSet;

// ─── Pattern matching ────────────────────────────────────────────────────────

/// AWS-style glob: `*` is any run of characters and `?` any one character.
/// Neither stops at `:` or `/`. Case-sensitive.
pub(super) fn wildcard_match(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut p, mut t) = (0, 0);
    // Position after the last `*`, and the text position it is matched up to.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            p += 1;
            star = Some((p, t));
        } else if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((after_star, matched)) = star {
            p = after_star;
            t = matched + 1;
            star = Some((after_star, t));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|byte| *byte == b'*')
}

pub(super) fn has_wildcard(pattern: &str) -> bool {
    pattern.contains(['*', '?'])
}

// ─── Claim values ────────────────────────────────────────────────────────────

/// Stands for a name nobody pinned: any owner, repo, branch or environment.
const ANY: char = '\u{1}';
/// Stands for one character nobody pinned, where a pattern has `?`.
const ANY_ONE: char = '\u{2}';

/// True if the template stands for more than one value.
fn is_wild(template: &str) -> bool {
    template.contains([ANY, ANY_ONE])
}

/// A claim value. One made from a wild template is spelled in two unrelated
/// ways, and only matches a pattern that matches both; otherwise `repo:a*`
/// would look as if it accepted every owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Text {
    first: String,
    second: Option<String>,
}

impl Text {
    fn new(template: &str) -> Self {
        let spell = |any: &str, one: &str| template.replace(ANY, any).replace(ANY_ONE, one);
        Self {
            first: spell("any-name", "x"),
            second: is_wild(template).then(|| spell("Z0", "7")),
        }
    }

    /// Text from the policy itself.
    pub(super) fn literal(text: &str) -> Self {
        Self {
            first: text.to_string(),
            second: None,
        }
    }

    pub(crate) fn matches(&self, test: impl Fn(&str) -> bool) -> bool {
        test(&self.first) && self.second.as_deref().is_none_or(test)
    }
}

impl std::fmt::Display for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.first)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Claim {
    Text(Text),
    /// The numeric ID of the repo or owner under test. hasp cannot look it up,
    /// so it equals whatever ID the policy pins.
    PinnedId,
    /// The token does not carry this claim.
    Missing,
    /// A claim whose value hasp cannot predict.
    Unpredictable,
}

// ─── Verdicts ────────────────────────────────────────────────────────────────

/// Whether a policy accepts a token. `Unknown` names the part of the policy
/// hasp could not evaluate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict<'a> {
    Yes,
    No,
    Unknown(&'a str),
}

impl From<bool> for Verdict<'_> {
    fn from(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }
}

impl Verdict<'_> {
    pub(super) const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Yes, Self::Yes) => Self::Yes,
            (Self::Unknown(why), _) | (_, Self::Unknown(why)) => Self::Unknown(why),
        }
    }

    pub(super) const fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::No, Self::No) => Self::No,
            (Self::Unknown(why), _) | (_, Self::Unknown(why)) => Self::Unknown(why),
        }
    }

    pub(super) const fn not(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::Unknown(why) => Self::Unknown(why),
        }
    }
}

// ─── Tokens ──────────────────────────────────────────────────────────────────

/// How a repo relates to the ones the policy names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Named by the policy, by name or by ID.
    Named,
    /// Not named, but covered by a wildcard or an owner-wide condition.
    Wildcard,
    /// Any repo on GitHub.
    Anyone,
}

#[derive(Debug)]
struct Repo {
    /// `owner/name` template.
    name: String,
    reach: Reach,
    owner_id_pinned: bool,
    id_pinned: bool,
}

/// One GitHub Actions token.
#[allow(clippy::struct_excessive_bools)] // each describes one claim
#[derive(Debug)]
pub(crate) struct Token {
    pub(crate) reach: Reach,
    pub(crate) sub: Text,
    /// `refs/heads/…`, `refs/tags/…` or `refs/pull/…`.
    pub(crate) git_ref: Text,
    pub(crate) wild_ref: bool,
    pub(crate) environment: Option<Text>,
    pub(crate) wild_environment: bool,
    pub(crate) pull_request: bool,
    owner: Text,
    repository: Text,
    owner_id_pinned: bool,
    id_pinned: bool,
    event: String,
    audience: Text,
}

impl Token {
    /// The value of a GitHub OIDC claim, by its lowercase name.
    pub(super) fn claim(&self, name: &str) -> Claim {
        let id = |pinned: bool| {
            if pinned {
                Claim::PinnedId
            } else {
                Claim::Text(Text::new(&ANY.to_string()))
            }
        };
        match name {
            "sub" => Claim::Text(self.sub.clone()),
            "aud" => Claim::Text(self.audience.clone()),
            "repository" => Claim::Text(self.repository.clone()),
            "repository_owner" => Claim::Text(self.owner.clone()),
            "repository_id" => id(self.id_pinned),
            "repository_owner_id" => id(self.owner_id_pinned),
            "ref" => Claim::Text(self.git_ref.clone()),
            "ref_type" => Claim::Text(Text::new(
                if self.git_ref.matches(|r| r.starts_with("refs/tags/")) {
                    "tag"
                } else {
                    "branch"
                },
            )),
            "environment" => self.environment.clone().map_or(Claim::Missing, Claim::Text),
            "event_name" => Claim::Text(Text::new(&self.event)),
            // Empty outside pull requests, chosen by the PR author inside them.
            "base_ref" | "head_ref" if !self.pull_request => Claim::Text(Text::new("")),
            _ => Claim::Unpredictable,
        }
    }

    pub(super) fn set_audience(&mut self, audience: &Audience) {
        self.audience = Text::new(&audience.0);
    }
}

/// An `aud` value to try.
#[derive(Debug)]
pub(super) struct Audience(String);

impl Audience {
    pub(super) fn is_wild(&self) -> bool {
        is_wild(&self.0)
    }
}

// ─── Building tokens from what a policy mentions ─────────────────────────────

/// The claim values a policy mentions, as templates. They decide which tokens
/// to try.
#[derive(Debug, Default)]
pub(super) struct Hints {
    owners: BTreeSet<String>,
    repo_names: BTreeSet<String>,
    refs: BTreeSet<String>,
    environments: BTreeSet<String>,
    audiences: BTreeSet<String>,
    events: BTreeSet<String>,
}

impl Hints {
    /// Record that the policy compares `claim` with `pattern` (AWS-style
    /// wildcards).
    pub(super) fn add(&mut self, claim: &str, pattern: &str) {
        let pattern = &pattern.replace([ANY, ANY_ONE], "");
        match claim {
            "sub" => self.add_sub(pattern),
            "repository" => self.add_repo(pattern),
            "repository_owner" => self.add_repo(&format!("{pattern}/*")),
            "ref" => self.refs.extend(expand(pattern)),
            "environment" => self.environments.extend(expand(pattern)),
            "aud" => self.audiences.extend(expand(pattern)),
            "event_name" => {
                self.events.insert(pattern.clone());
            }
            _ => {}
        }
    }

    fn add_sub(&mut self, pattern: &str) {
        // A leading `*` can swallow `repo:` and part of the owner.
        let body = if pattern.starts_with('*') {
            pattern
        } else {
            pattern.split_once(':').map_or("", |(_, body)| body)
        };
        self.add_repo(body.split(':').next().unwrap_or_default());
        for (marker, values) in [
            (":ref:", &mut self.refs),
            (":environment:", &mut self.environments),
        ] {
            if let Some(start) = pattern.rfind(marker) {
                values.extend(expand(&pattern[start + marker.len()..]));
            }
        }
    }

    fn add_repo(&mut self, pattern: &str) {
        let mut templates = expand(pattern);
        // `my-org*` and `*my-repo` cover a slash too, so let each `*` in turn
        // stand for "one name, a slash, another name".
        for (at, _) in pattern.match_indices('*') {
            let [head, tail] = [&pattern[..at], &pattern[at + 1..]].map(widest);
            templates.push(format!("{head}{ANY}/{ANY}{tail}"));
        }
        for template in templates {
            if let Some((owner, name)) = template.split_once('/')
                && !owner.is_empty()
                && !name.is_empty()
                && !name.contains('/')
                && !template.contains(':')
            {
                self.owners.insert(owner.to_string());
                self.repo_names.insert(name.to_string());
            }
        }
    }

    fn repos(&self) -> impl Iterator<Item = Repo> {
        let any = |reach, owner_id_pinned, id_pinned| Repo {
            name: format!("{ANY}/{ANY}"),
            reach,
            owner_id_pinned,
            id_pinned,
        };
        // Every owner with every name: two conditions can each pin one half.
        let named = self.owners.iter().flat_map(|owner| {
            self.repo_names.iter().flat_map(move |name| {
                let repo = |reach, owner_id_pinned, id_pinned| Repo {
                    name: format!("{owner}/{name}"),
                    reach,
                    owner_id_pinned,
                    id_pinned,
                };
                // A repo pinned by ID can have any name the pattern allows.
                let pinned = repo(Reach::Named, true, true);
                let wild = (is_wild(owner) || is_wild(name))
                    .then(|| repo(Reach::Wildcard, !is_wild(owner), false));
                std::iter::once(pinned).chain(wild)
            })
        });
        // Unrelated repos first: if one is accepted, nothing else matters.
        [
            any(Reach::Anyone, false, false),
            any(Reach::Wildcard, true, false),
            any(Reach::Named, true, true),
        ]
        .into_iter()
        .chain(named)
    }

    pub(super) fn audiences(&self) -> Vec<Audience> {
        let fixed = ["sts.amazonaws.com".to_string(), ANY.to_string()];
        let all = self.audiences.iter().cloned().chain(fixed);
        all.map(Audience).collect()
    }

    /// Number of tokens [`Hints::tokens`] yields, at most.
    pub(super) fn token_count(&self) -> usize {
        let repos = self.owners.len().saturating_mul(self.repo_names.len());
        repos
            .saturating_mul(2)
            .saturating_add(3)
            .saturating_mul(self.contexts().len())
    }

    pub(super) fn tokens(&self) -> impl Iterator<Item = Token> {
        let contexts = self.contexts();
        self.repos().flat_map(move |repo| {
            let tokens: Vec<Token> = contexts
                .iter()
                .map(|context| context.token(&repo))
                .collect();
            tokens
        })
    }

    fn contexts(&self) -> Vec<Context> {
        let mut refs = self.refs.clone();
        refs.extend([
            "refs/heads/main".to_string(),
            format!("refs/heads/{ANY}"),
            format!("refs/tags/{ANY}"),
        ]);
        let mut events = self.events.clone();
        events.insert("push".to_string());
        let mut environments: Vec<Option<&String>> = self.environments.iter().map(Some).collect();
        let any = ANY.to_string();
        environments.extend([None, Some(&any)]);

        let mut runs = vec![("refs/pull/1/merge", "pull_request")];
        for event in &events {
            // Of the PR events only `pull_request_target` runs on a branch.
            if event.starts_with("pull_request") && event != "pull_request_target" {
                continue;
            }
            runs.extend(
                refs.iter()
                    .map(|git_ref| (git_ref.as_str(), event.as_str())),
            );
        }
        environments
            .iter()
            .flat_map(|environment| {
                runs.iter().map(|(git_ref, event)| Context {
                    git_ref: (*git_ref).to_string(),
                    event: (*event).to_string(),
                    environment: environment.cloned(),
                })
            })
            .collect()
    }
}

/// What a run is doing: which ref, which event, which environment.
#[derive(Debug)]
struct Context {
    git_ref: String,
    event: String,
    environment: Option<String>,
}

impl Context {
    fn token(&self, repo: &Repo) -> Token {
        let context = match &self.environment {
            Some(environment) => format!("environment:{environment}"),
            None if self.event.starts_with("pull_request") => "pull_request".to_string(),
            None => format!("ref:{}", self.git_ref),
        };
        let owner = repo.name.split('/').next().unwrap_or_default();
        Token {
            reach: repo.reach,
            sub: Text::new(&format!("repo:{}:{context}", repo.name)),
            git_ref: Text::new(&self.git_ref),
            wild_ref: is_wild(&self.git_ref),
            environment: self.environment.as_deref().map(Text::new),
            wild_environment: self.environment.as_deref().is_some_and(is_wild),
            pull_request: self.event.starts_with("pull_request")
                || self.git_ref.starts_with("refs/pull/"),
            owner: Text::new(owner),
            repository: Text::new(&repo.name),
            owner_id_pinned: repo.owner_id_pinned,
            id_pinned: repo.id_pinned,
            event: self.event.clone(),
            audience: Text::new(""),
        }
    }
}

/// Templates for what a pattern accepts: with each `*` standing for nothing,
/// and with each one standing for a name nobody pinned.
fn expand(pattern: &str) -> Vec<String> {
    let mut templates = vec![pattern.replace('*', "").replace('?', &ANY_ONE.to_string())];
    if pattern.contains('*') {
        templates.push(widest(pattern));
    }
    templates
}

fn widest(pattern: &str) -> String {
    pattern
        .replace('*', &ANY.to_string())
        .replace('?', &ANY_ONE.to_string())
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_cross_separators() {
        for (pattern, text, expected) in [
            ("repo:o/*", "repo:o/r:ref:refs/heads/main", true),
            ("*", "", true),
            ("a*b*c", "a:b/b:c", true),
            ("a*b*c", "a:b/b:cd", false),
            ("r?", "r", false),
            ("r?", "r:", true),
            ("Repo", "repo", false),
            ("", "x", false),
        ] {
            assert_eq!(wildcard_match(pattern, text), expected, "{pattern} {text}");
        }
        // Many stars must not make a mismatch slow.
        let text = "a".repeat(10_000);
        assert!(!wildcard_match(&format!("{}b", "a*".repeat(200)), &text));
    }

    #[test]
    fn a_wild_value_matches_only_patterns_that_fit_every_spelling() {
        let any = Text::new(&ANY.to_string());
        assert!(any.matches(|value| wildcard_match("*", value)));
        assert!(!any.matches(|value| wildcard_match("a*", value)));
        assert!(!any.matches(|value| wildcard_match("Z*", value)));
    }
}
