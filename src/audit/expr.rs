//! GitHub Actions expressions: a small parser plus the questions the audits ask
//! of the result: which context values end up in the rendered text, which are
//! merely mentioned, and which upstream conclusions a condition allows.
//!
//! Text GitHub would reject is not dropped: every context mentioned in it counts
//! as rendered, so an expression this parser cannot follow is never "safe".

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;
use yaml_rust2::Yaml;

use super::{
    attacker_ref_patterns, attacker_repository_patterns, injectable_contexts,
    triggers::ATTACKER_CONTROLLED_CONTAINS_CONTEXTS,
};

/// GitHub's own limits are 50 levels and 21,000 characters.
const MAX_DEPTH: usize = 50;
const MAX_LEN: usize = 21_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Segment {
    Name(String),
    /// `*`, or an index whose value is only known at run time.
    Any,
}

impl Segment {
    fn matches(&self, name: &str) -> bool {
        match self {
            Self::Name(own) => own.eq_ignore_ascii_case(name),
            Self::Any => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Expr {
    Text(String),
    /// Number, boolean or null, lowercased.
    Constant(String),
    /// A context access, with the expressions used as computed indexes.
    Path(Vec<Segment>, Vec<Self>),
    /// A function call; the name is lowercase.
    Call(String, Vec<Self>),
    /// A property of a call or of a parenthesised value.
    Member(Box<Self>),
    Not(Box<Self>),
    And(Vec<Self>),
    Or(Vec<Self>),
    /// A comparison. `Some(true)` is `==`, `Some(false)` is `!=`.
    Compare(Option<bool>, Box<(Self, Self)>),
}

impl Expr {
    pub(super) fn parse(source: &str) -> Option<Self> {
        if source.len() > MAX_LEN {
            return None;
        }
        let mut parser = Parser {
            source,
            pos: 0,
            depth: 0,
        };
        let expr = parser.or()?;
        parser.skip_space();
        (parser.pos == source.len()).then_some(expr)
    }

    /// Parse an `if:` value, which may omit `${{ }}`. `None` when it cannot be
    /// parsed or only part of it is an expression: GitHub turns the latter into
    /// a non-empty string, which is always true.
    pub(super) fn parse_condition(text: &str) -> Option<Self> {
        let text = text.trim();
        if !text.contains("${{") {
            return Self::parse(text);
        }
        match super::find_expressions(text).as_slice() {
            [only] if only.len() + "${{}}".len() == text.len() => Self::parse(only),
            _ => None,
        }
    }

    /// Call `f` on this expression and everything inside it.
    pub(super) fn visit<'e>(&'e self, f: &mut impl FnMut(&'e Self)) {
        f(self);
        match self {
            Self::Text(_) | Self::Constant(_) => {}
            Self::Path(_, items) | Self::Call(_, items) | Self::And(items) | Self::Or(items) => {
                for item in items {
                    item.visit(f);
                }
            }
            Self::Member(inner) | Self::Not(inner) => inner.visit(f),
            Self::Compare(_, sides) => {
                sides.0.visit(f);
                sides.1.visit(f);
            }
        }
    }

    /// Context values this expression can evaluate to. Comparisons and boolean
    /// functions only ever produce `true` or `false`, and a falsy left side of
    /// `&&` carries no text.
    pub(super) fn rendered_values(&self) -> Vec<Value> {
        let mut out = Vec::new();
        self.rendered(false, &mut out);
        out
    }

    fn rendered(&self, whole: bool, out: &mut Vec<Value>) {
        match self {
            Self::Text(_) | Self::Constant(_) | Self::Not(_) | Self::Compare(..) => {}
            Self::Path(path, _) => out.push(Value {
                path: path.clone(),
                whole,
            }),
            Self::Call(name, args) => {
                if !matches!(
                    name.as_str(),
                    "contains"
                        | "startswith"
                        | "endswith"
                        | "hashfiles"
                        | "success"
                        | "always"
                        | "cancelled"
                        | "failure"
                ) {
                    for arg in args {
                        arg.rendered(whole || name == "tojson", out);
                    }
                }
            }
            Self::Member(inner) => inner.rendered(true, out),
            Self::And(items) => {
                if let Some(last) = items.last() {
                    last.rendered(whole, out);
                }
            }
            Self::Or(items) => {
                for item in items {
                    item.rendered(whole, out);
                }
            }
        }
    }

    /// Conclusions of the triggering run for which this evaluates to `truthy`,
    /// or `None` when it does not restrict them.
    pub(super) fn upstream_conclusions(&self, truthy: bool) -> Option<BTreeSet<String>> {
        match self {
            Self::Compare(Some(equal), sides) if *equal == truthy => {
                let ((Self::Path(path, _), Self::Text(text))
                | (Self::Text(text), Self::Path(path, _))) = (&sides.0, &sides.1)
                else {
                    return None;
                };
                let value = Value {
                    path: path.clone(),
                    whole: false,
                };
                value
                    .is("github.event.workflow_run.conclusion")
                    .then(|| BTreeSet::from([text.to_ascii_lowercase()]))
            }
            Self::Constant(value) => {
                let is_true = !matches!(value.as_str(), "false" | "null" | "0");
                (is_true != truthy).then(BTreeSet::new)
            }
            Self::Not(inner) => inner.upstream_conclusions(!truthy),
            Self::And(items) | Self::Or(items) => {
                let sets = items.iter().map(|item| item.upstream_conclusions(truthy));
                if matches!(self, Self::And(_)) == truthy {
                    // Every operand holds, so each one narrows the result.
                    sets.flatten().reduce(|a, b| &a & &b)
                } else {
                    // Any single operand is enough.
                    sets.reduce(|a, b| Some(&a? | &b?)).flatten()
                }
            }
            Self::Text(_)
            | Self::Path(..)
            | Self::Call(..)
            | Self::Member(_)
            | Self::Compare(..) => None,
        }
    }
}

/// A context value that an expression uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Value {
    pub(super) path: Vec<Segment>,
    /// The value is serialised, so everything below `path` is included too.
    whole: bool,
}

impl Value {
    /// True when this value is exactly `pattern`, a dotted lowercase path.
    pub(super) fn is(&self, pattern: &str) -> bool {
        let names: Vec<&str> = pattern.split('.').collect();
        names.len() == self.path.len()
            && self
                .path
                .iter()
                .zip(names)
                .all(|(segment, name)| *segment != Segment::Any && segment.matches(name))
    }

    /// True when this value is `pattern` (a dotted lowercase path), lies below
    /// it, or serialises something that contains it.
    pub(super) fn reaches(&self, pattern: &str) -> bool {
        let mut wanted = pattern.split('.');
        for segment in &self.path {
            let Some(name) = wanted.next() else {
                return true;
            };
            if !segment.matches(name) {
                return false;
            }
        }
        self.whole || wanted.next().is_none()
    }
}

/// Context values that end up in the text `source` renders to.
pub(super) fn rendered_values(source: &str) -> Vec<Value> {
    Expr::parse(source).map_or_else(|| mentioned_paths(source), |expr| expr.rendered_values())
}

/// Every context value `source` mentions, including ones only compared with.
pub(super) fn referenced_values(source: &str) -> Vec<Value> {
    let Some(expr) = Expr::parse(source) else {
        return mentioned_paths(source);
    };
    let mut out = Vec::new();
    expr.visit(&mut |inner| {
        if let Expr::Path(path, _) = inner {
            out.push(Value {
                path: path.clone(),
                whole: false,
            });
        }
        if matches!(inner, Expr::Call(name, _) if name == "tojson") {
            inner.rendered(true, &mut out);
        }
    });
    out
}

/// Fallback for text that is not a valid expression: every dotted path in it.
fn mentioned_paths(source: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut parser = Parser {
        source,
        pos: 0,
        depth: 0,
    };
    while let Some(ch) = parser.peek() {
        if !is_name_start(ch) {
            parser.pos += ch.len_utf8();
            continue;
        }
        let mut path = vec![Segment::Name(parser.name())];
        let after_name = parser.pos;
        let mut computed = Vec::new();
        if parser.accessors(&mut path, &mut computed).is_none() || !computed.is_empty() {
            // Scan the index as well instead of trusting what was read so far.
            path.truncate(1);
            parser.pos = after_name;
        }
        out.push(Value { path, whole: true });
    }
    out
}

const fn is_name_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_'
}

const fn is_name_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'
}

struct Parser<'s> {
    source: &'s str,
    pos: usize,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.source[self.pos..].chars().next()
    }

    fn skip_space(&mut self) {
        let rest = &self.source[self.pos..];
        self.pos += rest.len() - rest.trim_start().len();
    }

    fn eat(&mut self, token: &str) -> bool {
        self.skip_space();
        let found = self.source[self.pos..].starts_with(token);
        if found {
            self.pos += token.len();
        }
        found
    }

    /// Run `f` one nesting level deeper.
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let result = f(self);
        self.depth -= 1;
        result
    }

    fn or(&mut self) -> Option<Expr> {
        let mut items = vec![self.and()?];
        while self.eat("||") {
            items.push(self.and()?);
        }
        Some(if items.len() == 1 {
            items.remove(0)
        } else {
            Expr::Or(items)
        })
    }

    fn and(&mut self) -> Option<Expr> {
        let mut items = vec![self.compare()?];
        while self.eat("&&") {
            items.push(self.compare()?);
        }
        Some(if items.len() == 1 {
            items.remove(0)
        } else {
            Expr::And(items)
        })
    }

    fn compare(&mut self) -> Option<Expr> {
        let mut left = self.unary()?;
        let mut chained = 0;
        loop {
            let equal = if self.eat("==") {
                Some(true)
            } else if self.eat("!=") {
                Some(false)
            } else if self.eat("<=") || self.eat(">=") || self.eat("<") || self.eat(">") {
                None
            } else {
                return Some(left);
            };
            chained += 1;
            if chained > MAX_DEPTH {
                return None;
            }
            left = Expr::Compare(equal, Box::new((left, self.unary()?)));
        }
    }

    fn unary(&mut self) -> Option<Expr> {
        let mut bangs = 0_usize;
        loop {
            self.skip_space();
            let rest = &self.source[self.pos..];
            if !rest.starts_with('!') || rest.starts_with("!=") {
                break;
            }
            self.pos += 1;
            bangs += 1;
        }
        let mut expr = self.postfix()?;
        // `!!x` is still a boolean, so keep two; more only repeat the pattern.
        for _ in 0..(if bangs > 2 { 2 - bangs % 2 } else { bangs }) {
            expr = Expr::Not(Box::new(expr));
        }
        Some(expr)
    }

    fn postfix(&mut self) -> Option<Expr> {
        self.skip_space();
        let base = match self.peek()? {
            '(' => {
                self.pos += 1;
                let inner = self.nested(Self::or)?;
                if !self.eat(")") {
                    return None;
                }
                inner
            }
            // GitHub only accepts single quotes. Reading double quotes as well
            // keeps an invalid condition from looking like an unknown one.
            quote @ ('\'' | '"') => return self.text(quote).map(Expr::Text),
            ch if is_name_start(ch) => {
                let name = self.name();
                if self.eat("(") {
                    Expr::Call(name.to_ascii_lowercase(), self.nested(Self::arguments)?)
                } else {
                    let lower = name.to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "true" | "false" | "null" | "nan" | "infinity"
                    ) {
                        return Some(Expr::Constant(lower));
                    }
                    let mut path = vec![Segment::Name(name)];
                    let mut computed = Vec::new();
                    self.accessors(&mut path, &mut computed)?;
                    return Some(Expr::Path(path, computed));
                }
            }
            ch if ch.is_ascii_digit() || matches!(ch, '-' | '+' | '.') => {
                let rest = &self.source[self.pos..];
                let end = rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '+' | '.'))
                    .unwrap_or(rest.len());
                let number = rest[..end].to_ascii_lowercase();
                self.pos += end;
                return Some(Expr::Constant(number));
            }
            _ => return None,
        };
        let mut path = Vec::new();
        self.accessors(&mut path, &mut Vec::new())?;
        Some(if path.is_empty() {
            base
        } else {
            Expr::Member(Box::new(base))
        })
    }

    fn arguments(&mut self) -> Option<Vec<Expr>> {
        let mut args = Vec::new();
        if self.eat(")") {
            return Some(args);
        }
        loop {
            args.push(self.or()?);
            if self.eat(")") {
                return Some(args);
            }
            if !self.eat(",") {
                return None;
            }
        }
    }

    /// Read `.name`, `.*` and `[index]` accessors.
    fn accessors(&mut self, path: &mut Vec<Segment>, computed: &mut Vec<Expr>) -> Option<()> {
        loop {
            if self.eat(".") {
                self.skip_space();
                match self.peek()? {
                    '*' => {
                        self.pos += 1;
                        path.push(Segment::Any);
                    }
                    ch if is_name_start(ch) => path.push(Segment::Name(self.name())),
                    _ => return None,
                }
            } else if self.eat("[") {
                if self.eat("*") {
                    path.push(Segment::Any);
                } else {
                    let index = self.nested(Self::or)?;
                    if let Expr::Text(name) | Expr::Constant(name) = index {
                        path.push(Segment::Name(name));
                    } else {
                        path.push(Segment::Any);
                        computed.push(index);
                    }
                }
                if !self.eat("]") {
                    return None;
                }
            } else {
                return Some(());
            }
        }
    }

    fn name(&mut self) -> String {
        let rest = &self.source[self.pos..];
        let end = rest.find(|c: char| !is_name_char(c)).unwrap_or(rest.len());
        self.pos += end;
        rest[..end].to_string()
    }

    /// Read a quoted string; a doubled quote stands for one.
    fn text(&mut self, quote: char) -> Option<String> {
        let mut out = String::new();
        self.pos += 1;
        loop {
            let ch = self.peek()?;
            self.pos += ch.len_utf8();
            if ch != quote {
                out.push(ch);
            } else if self.peek() == Some(quote) {
                self.pos += 1;
                out.push(quote);
            } else {
                return Some(out);
            }
        }
    }
}

// ─── Attacker-controlled values ──────────────────────────────────────────────

/// Every context the audits treat as attacker-controlled, for any purpose.
fn attacker_contexts() -> &'static [&'static str] {
    static DATA: OnceLock<Vec<&str>> = OnceLock::new();
    DATA.get_or_init(|| {
        let mut all = [
            injectable_contexts(),
            attacker_ref_patterns(),
            attacker_repository_patterns(),
            ATTACKER_CONTROLLED_CONTAINS_CONTEXTS,
        ]
        .concat();
        all.sort_unstable();
        all.dedup();
        all
    })
}

/// The `env:` blocks visible at one point, and which attacker-controlled
/// contexts each variable carries. `${{ env.X }}` is expanded before the shell
/// runs, so it is as dangerous as the expression the variable was set from.
#[derive(Default)]
pub(super) struct EnvScope<'p> {
    outer: Option<&'p Self>,
    /// Lowercased variable name to the contexts its value carries.
    variables: HashMap<String, Vec<&'static str>>,
}

impl<'p> EnvScope<'p> {
    pub(super) fn new(outer: Option<&'p Self>, env: Option<&Yaml>) -> Self {
        let mut scope = Self {
            outer,
            variables: HashMap::new(),
        };
        // A variable cannot see others in its own block, only outer ones.
        let empty = Self::default();
        let visible = outer.unwrap_or(&empty);
        let block = env.and_then(Yaml::as_hash).into_iter().flatten();
        for (name, value) in block {
            if let (Some(name), Some(value)) = (name.as_str(), value.as_str()) {
                scope
                    .variables
                    .insert(name.to_lowercase(), visible.contexts_in_text(value));
            }
        }
        scope
    }

    /// Attacker-controlled contexts in the text `expression` renders to.
    pub(super) fn contexts(&self, expression: &str) -> Vec<&'static str> {
        self.resolve(rendered_values(expression))
    }

    pub(super) fn resolve(&self, values: Vec<Value>) -> Vec<&'static str> {
        let mut found = Vec::new();
        for value in values {
            found.extend(
                attacker_contexts()
                    .iter()
                    .copied()
                    .filter(|context| value.reaches(context)),
            );
            match value.path.as_slice() {
                [root, Segment::Name(name), ..] if root.matches("env") => {
                    found.extend_from_slice(self.variable(&name.to_lowercase()));
                }
                [root, ..] if root.matches("env") => self.all_variables(&mut found),
                _ => {}
            }
        }
        found.sort_unstable();
        found.dedup();
        found
    }

    fn contexts_in_text(&self, text: &str) -> Vec<&'static str> {
        let mut found: Vec<_> = super::find_expressions(text)
            .into_iter()
            .flat_map(|expression| self.contexts(expression))
            .collect();
        found.sort_unstable();
        found.dedup();
        found
    }

    fn variable(&self, name: &str) -> &[&'static str] {
        self.variables.get(name).map_or_else(
            || self.outer.map_or(&[][..], |outer| outer.variable(name)),
            Vec::as_slice,
        )
    }

    fn all_variables(&self, found: &mut Vec<&'static str>) {
        found.extend(self.variables.values().flatten());
        if let Some(outer) = self.outer {
            outer.all_variables(found);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn renders(source: &str, pattern: &str) -> bool {
        rendered_values(source).iter().any(|v| v.reaches(pattern))
    }

    #[test]
    fn equivalent_spellings_reach_the_same_context() {
        for source in [
            "github.event.issue.title",
            " github . event . issue . TITLE ",
            "github['event']['issue']['title']",
            "github.event.issue[ 'title' ]",
            "github.event.issue.*",
            "github.event.*.title",
            "github.event.issue[env.FIELD]",
            "toJSON(github.event.issue)",
            "toJson(github)",
            "fromJSON(toJSON(github.event)).issue.title",
            "format('{0}', github.event.issue.title)",
            "github.event.issue.title || 'none'",
            "github.actor && github.event.issue.title",
            // Not valid, so treated as if everything in it were rendered.
            "github.event.issue.title ==",
            "github.event.issue.title }",
            "x[github.event.issue.title",
            "x[github.event.issue.title] }",
        ] {
            assert!(renders(source, "github.event.issue.title"), "{source}");
        }
    }

    #[test]
    fn values_that_only_decide_a_boolean_are_not_rendered() {
        for source in [
            "contains(github.event.issue.title, 'x')",
            "startsWith(github.event.issue.title, 'x')",
            "github.event.issue.title == 'x'",
            "!github.event.issue.title",
            "github.event.issue.title && 'yes' || 'no'",
            "hashFiles('github.event.issue.title')",
            "'github.event.issue.title'",
            "github.event.issue",
            "github.event.issue.title_url",
            "xgithub.event.issue.title",
        ] {
            assert!(!renders(source, "github.event.issue.title"), "{source}");
        }
        assert!(
            referenced_values("github.event.issue.title == 'x'")
                .iter()
                .any(|v| v.reaches("github.event.issue.title"))
        );
    }

    #[test]
    fn deep_or_long_expressions_stay_tainted_and_do_not_overflow() {
        let nested = format!(
            "{}github.head_ref{}",
            "(".repeat(100_000),
            ")".repeat(100_000)
        );
        assert!(Expr::parse(&nested).is_none());
        assert!(renders(&nested, "github.head_ref"));
        let bangs = format!("{}github.head_ref", "!".repeat(20_001));
        assert!(matches!(Expr::parse(&bangs), Some(Expr::Not(_))));
        let chain = vec!["a"; 7_000].join("&&");
        assert!(matches!(Expr::parse(&chain), Some(Expr::And(_))));
    }

    #[test]
    fn env_scopes_shadow_and_chain() {
        let yaml = |src: &str| {
            yaml_rust2::YamlLoader::load_from_str(src)
                .unwrap()
                .remove(0)
        };
        let outer_env = yaml("A: ${{ github.event.issue.title }}\nB: safe\n");
        let inner_env = yaml("A: fixed\nC: 'x ${{ env.A }}'\n");
        let outer = EnvScope::new(None, Some(&outer_env));
        let inner = EnvScope::new(Some(&outer), Some(&inner_env));
        assert_eq!(outer.contexts("env.a"), ["github.event.issue.title"]);
        assert_eq!(inner.contexts("env.A"), Vec::<&str>::new());
        assert_eq!(inner.contexts("env['C']"), ["github.event.issue.title"]);
        assert_eq!(inner.contexts("toJSON(env)"), ["github.event.issue.title"]);
        assert_eq!(inner.contexts("env.B"), Vec::<&str>::new());
    }

    #[test]
    fn conditions_restrict_the_upstream_conclusion() {
        let allowed = |source: &str| {
            Expr::parse_condition(source)
                .and_then(|e| e.upstream_conclusions(true))
                .map(|set| set.into_iter().collect::<Vec<_>>().join(","))
        };
        let c = "github.event.workflow_run.conclusion";
        for (source, expected) in [
            (format!("{c} == 'success'"), Some("success")),
            (format!("${{{{ 'SUCCESS' == {c} }}}}"), Some("success")),
            (
                "github.event['workflow_run'].CONCLUSION == 'success'".to_string(),
                Some("success"),
            ),
            (format!("always() && ({c} == 'success')"), Some("success")),
            (format!("!!({c} == 'success')"), Some("success")),
            (format!("!({c} != 'success' || x)"), Some("success")),
            (
                format!("({c} == 'success' || {c} == 'failure')"),
                Some("failure,success"),
            ),
            (format!("({c} == 'success' || true)"), None),
            (format!("{c} == 'success' || x"), None),
            (format!("!({c} == 'success')"), None),
            (format!("!(a == 'x' && {c} == 'success')"), None),
            (format!("{c} != 'failure'"), None),
            (format!("${{{{ {c} == 'success' }}}} && true"), None),
            (format!("not({c} == 'success')"), None),
            ("false".to_string(), Some("")),
        ] {
            assert_eq!(allowed(&source).as_deref(), expected, "{source}");
        }
    }
}
