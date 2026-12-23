use crate::error::{Context, Result, bail};
use base64::Engine as _;
use std::borrow::Cow;
use std::sync::OnceLock;
use yaml_rust2::Yaml;

use super::client::{AnnotatedTagInfo, CompareResult, CompareStatus, GitObject, RepoInfo};

// ─── Cached YAML key accessors (avoid repeated heap allocation) ──────────────

macro_rules! yaml_key {
    ($fn_name:ident, $key:expr) => {
        pub(super) fn $fn_name() -> &'static Yaml {
            static K: OnceLock<Yaml> = OnceLock::new();
            K.get_or_init(|| Yaml::String($key.to_string()))
        }
    };
}

yaml_key!(key_sha, "sha");
yaml_key!(key_name, "name");
yaml_key!(key_object, "object");
yaml_key!(key_tagger, "tagger");
yaml_key!(key_date, "date");
yaml_key!(key_content, "content");
yaml_key!(key_encoding, "encoding");
yaml_key!(key_verification, "verification");
yaml_key!(key_verified, "verified");
yaml_key!(key_type, "type");
yaml_key!(key_default_branch, "default_branch");
yaml_key!(key_created_at, "created_at");
yaml_key!(key_stargazers_count, "stargazers_count");
yaml_key!(key_forks_count, "forks_count");
yaml_key!(key_forks, "forks");
yaml_key!(key_commit, "commit");
yaml_key!(key_author, "author");
yaml_key!(key_committer, "committer");
yaml_key!(key_status, "status");
yaml_key!(key_runs, "runs");
yaml_key!(key_pre, "pre");
yaml_key!(key_post, "post");
yaml_key!(key_pre_entrypoint, "pre-entrypoint");
yaml_key!(key_post_entrypoint, "post-entrypoint");
yaml_key!(key_image, "image");
yaml_key!(key_steps, "steps");
yaml_key!(key_run, "run");
yaml_key!(key_uses, "uses");

pub(super) fn yaml_field_cached<'a>(value: &'a Yaml, key: &Yaml) -> Option<&'a Yaml> {
    value.as_hash()?.get(key)
}

// ─── JSON / YAML parsing utilities ───────────────────────────────────────────

/// Parse JSON with the YAML parser, which accepts it except for one thing:
/// YAML has no `\uD83D\uDE80`-style surrogate pairs.
pub(super) fn parse_json_doc(body: &str) -> Result<Yaml> {
    let mut docs = crate::scanner::load_yaml_guarded(&join_surrogate_pairs(body))
        .context("Failed to parse JSON")?;
    docs.pop()
        .context("Response did not contain a JSON document")
}

/// Replace escaped surrogate pairs with the character they stand for. A lone
/// surrogate stands for nothing and becomes U+FFFD.
fn join_surrogate_pairs(json: &str) -> Cow<'_, str> {
    fn unit(rest: &str) -> Option<u32> {
        let hex = rest.strip_prefix("\\u")?.get(..4)?;
        hex.bytes()
            .all(|b| b.is_ascii_hexdigit())
            .then(|| u32::from_str_radix(hex, 16).ok())?
    }

    if !json.contains("\\ud") && !json.contains("\\uD") {
        return Cow::Borrowed(json);
    }
    let mut out = String::with_capacity(json.len());
    let mut rest = json;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let consumed = match (unit(rest), rest.get(6..).and_then(unit)) {
            (Some(high @ 0xD800..=0xDBFF), Some(low @ 0xDC00..=0xDFFF)) => {
                let code = 0x1_0000 + ((high - 0xD800) << 10) + (low - 0xDC00);
                out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                12
            }
            (Some(0xD800..=0xDFFF), _) => {
                out.push(char::REPLACEMENT_CHARACTER);
                6
            }
            _ => {
                // Copy the backslash together with the character it escapes, so
                // the second half of `\\` is not taken for a new escape.
                let len = 1 + rest[1..].chars().next().map_or(0, char::len_utf8);
                out.push_str(&rest[..len]);
                len
            }
        };
        rest = &rest[consumed..];
    }
    out.push_str(rest);
    Cow::Owned(out)
}

fn parse_git_object(doc: &Yaml) -> Result<GitObject> {
    let object = yaml_field_cached(doc, key_object()).context("Missing object in response")?;
    let field = |key| {
        yaml_field_cached(object, key)
            .and_then(Yaml::as_str)
            .map(str::to_string)
    };
    Ok(GitObject {
        kind: field(key_type()).context("Missing object.type in response")?,
        sha: field(key_sha()).context("Missing object.sha in response")?,
    })
}

pub(super) fn parse_git_ref_target(body: &str) -> Result<GitObject> {
    parse_git_object(&parse_json_doc(body)?)
}

pub(super) fn parse_git_tag_info(body: &str) -> Result<AnnotatedTagInfo> {
    let doc = parse_json_doc(body)?;
    Ok(AnnotatedTagInfo {
        object: parse_git_object(&doc)?,
        tagger_date: yaml_field_cached(&doc, key_tagger())
            .and_then(|t| yaml_field_cached(t, key_date()))
            .and_then(Yaml::as_str)
            .map(str::to_string),
    })
}

pub(super) fn parse_repo_info(body: &str) -> Result<RepoInfo> {
    let doc = parse_json_doc(body)?;
    Ok(RepoInfo {
        default_branch: yaml_field_cached(&doc, key_default_branch())
            .and_then(Yaml::as_str)
            .context("Missing default_branch in response")?
            .to_string(),
        created_at: yaml_field_cached(&doc, key_created_at())
            .and_then(Yaml::as_str)
            .map(str::to_string),
        stargazers_count: yaml_field_cached(&doc, key_stargazers_count())
            .and_then(Yaml::as_i64)
            .and_then(|v| u64::try_from(v).ok()),
        forks_count: yaml_field_cached(&doc, key_forks_count())
            .and_then(Yaml::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .or_else(|| {
                yaml_field_cached(&doc, key_forks())
                    .and_then(Yaml::as_i64)
                    .and_then(|v| u64::try_from(v).ok())
            }),
    })
}

pub(super) fn parse_contents_body(body: &str) -> Result<String> {
    let doc = parse_json_doc(body)?;
    let encoding = yaml_field_cached(&doc, key_encoding())
        .and_then(Yaml::as_str)
        .unwrap_or("");
    if encoding != "base64" {
        bail!("Unsupported GitHub contents encoding `{encoding}`");
    }

    let content = yaml_field_cached(&doc, key_content())
        .and_then(Yaml::as_str)
        .context("Missing content field in contents response")?;
    let cleaned: String = content
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .context("Failed to decode GitHub contents base64")?;
    String::from_utf8(decoded).context("GitHub contents were not valid UTF-8")
}

yaml_key!(key_ahead_by, "ahead_by");
yaml_key!(key_html_url, "html_url");
yaml_key!(key_commits, "commits");
yaml_key!(key_message, "message");
yaml_key!(key_files, "files");
yaml_key!(key_behind_by, "behind_by");

/// Keeps the first line of at most `max_summaries` commit messages, each cut to
/// `max_summary_bytes`. `owner`, `repo` and the SHAs are left for the caller.
pub(super) fn parse_compare_response(
    body: &str,
    max_summaries: usize,
    max_summary_bytes: usize,
) -> Result<CompareResult> {
    let doc = parse_json_doc(body)?;
    let count = |key| {
        yaml_field_cached(&doc, key)
            .and_then(Yaml::as_i64)
            .and_then(|n| u32::try_from(n).ok())
            .context("Missing commit count in comparison")
    };
    let status = yaml_field_cached(&doc, key_status())
        .and_then(Yaml::as_str)
        .and_then(CompareStatus::from_name)
        .context("Missing status in comparison")?;
    let files = yaml_field_cached(&doc, key_files())
        .and_then(Yaml::as_vec)
        .map_or(0, Vec::len);
    let commits = yaml_field_cached(&doc, key_commits())
        .and_then(Yaml::as_vec)
        .map_or(&[][..], Vec::as_slice);

    Ok(CompareResult {
        owner: String::new(),
        repo: String::new(),
        old_sha: String::new(),
        new_sha: String::new(),
        status,
        ahead_by: count(key_ahead_by())?,
        behind_by: count(key_behind_by())?,
        files_changed: u32::try_from(files).unwrap_or(u32::MAX),
        commit_summaries: commits
            .iter()
            .take(max_summaries)
            .map(|entry| {
                let message = yaml_field_cached(entry, key_commit())
                    .and_then(|c| yaml_field_cached(c, key_message()))
                    .and_then(Yaml::as_str)
                    .unwrap_or("");
                summarize(message, max_summary_bytes)
            })
            .collect(),
        html_url: yaml_field_cached(&doc, key_html_url())
            .and_then(Yaml::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

/// First line of a commit message, cut to `max_bytes` and safe to print: control
/// characters could otherwise drive the terminal the report is shown on.
fn summarize(message: &str, max_bytes: usize) -> String {
    let line = message.lines().next().unwrap_or("");
    let mut out = String::new();
    for c in line.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > max_bytes - '…'.len_utf8() {
            out.push('…');
            break;
        }
        out.push(c);
    }
    out
}

/// Search an already-parsed tags JSON array for a tag pointing to `target_sha`.
pub(super) fn find_tag_in_parsed_list(doc: &Yaml, target_sha: &str) -> Option<String> {
    let arr = doc.as_vec()?;
    for item in arr {
        let sha = yaml_field_cached(item, key_commit())
            .and_then(|c| yaml_field_cached(c, key_sha()))
            .and_then(Yaml::as_str);
        let Some(sha) = sha else {
            continue;
        };
        if sha == target_sha {
            return yaml_field_cached(item, key_name())
                .and_then(Yaml::as_str)
                .map(str::to_string);
        }
    }
    None
}

pub(super) fn api_url(path: &str) -> String {
    debug_assert!(
        !path.starts_with("http"),
        "api_url expects a relative path, not a full URL"
    );
    format!("https://api.github.com/{}", path.trim_start_matches('/'))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_git_ref_uses_nested_object_fields() {
        let body = r#"{
            "sha": "top-level-ref-sha",
            "type": "not-the-target",
            "object": {
                "type": "tag",
                "sha": "nested-tag-object-sha"
            }
        }"#;

        let object = parse_git_ref_target(body).unwrap();
        assert_eq!(object.kind, "tag");
        assert_eq!(object.sha, "nested-tag-object-sha");
    }

    #[test]
    fn parse_git_tag_ignores_message_text_that_mentions_object_sha() {
        let body = r#"{
            "sha": "annotated-tag-sha",
            "message": "attacker text with \\\"object\\\": {\\\"sha\\\":\\\"evil\\\"}",
            "object": {
                "type": "commit",
                "sha": "real-commit-sha"
            }
        }"#;

        let info = parse_git_tag_info(body).unwrap();
        assert_eq!(info.object.sha, "real-commit-sha");
        assert_eq!(info.object.kind, "commit");
    }

    #[test]
    fn parse_contents_body_decodes_base64_content() {
        let body = r#"{
            "encoding": "base64",
            "content": "bmFtZTogdGVzdAo=\n"
        }"#;

        assert_eq!(parse_contents_body(body).unwrap(), "name: test\n");
    }

    #[test]
    fn json_escapes_decode_as_json_defines_them() {
        for (json, expected) in [
            (r#""\ud83d\ude80 ship""#, "🚀 ship"),
            (r#""\uD83D\uDE80\ud83d\ude80""#, "🚀🚀"),
            // An escaped backslash followed by text that looks like an escape.
            (r#""\\ud83d\\ude80""#, r"\ud83d\ude80"),
            (r#""\\\ud83d\ude80""#, r"\🚀"),
            (r#""a\ud83d b\ude80""#, "a\u{FFFD} b\u{FFFD}"),
            (r#""caf\u00e9 \/ \"q\" \n""#, "café / \"q\" \n"),
        ] {
            let doc = parse_json_doc(&format!(r#"{{"m": {json}}}"#)).unwrap();
            let got = doc.as_hash().unwrap().values().next().unwrap().as_str();
            assert_eq!(got, Some(expected), "{json}");
        }
    }

    #[test]
    fn repo_info_needs_a_default_branch() {
        parse_repo_info(r#"{"stargazers_count": 1}"#).unwrap_err();
    }

    fn compare(json: &str) -> Result<CompareResult> {
        parse_compare_response(json, 10, 200)
    }

    #[test]
    fn comparison_keeps_direction_and_bounds_summaries() {
        let long = format!("bad\\u001b[2Jword {}", "é".repeat(5000));
        let commits = vec![format!(r#"{{"commit": {{"message": "{long}\nbody"}}}}"#); 50].join(",");
        let result = compare(&format!(
            r#"{{"status": "diverged", "ahead_by": 50, "behind_by": 7, "commits": [{commits}]}}"#
        ))
        .unwrap();
        assert_eq!(result.status, CompareStatus::Diverged);
        assert_eq!((result.ahead_by, result.behind_by), (50, 7));
        assert_eq!(result.commit_summaries.len(), 10);
        for summary in &result.commit_summaries {
            assert!(summary.len() <= 200, "{} bytes", summary.len());
            assert!(summary.starts_with("bad [2Jword é"), "{summary}");
            assert!(summary.ends_with('…'), "{summary}");
        }
    }

    #[test]
    fn incomplete_comparisons_are_errors() {
        for json in [
            r#"{"ahead_by": 1, "behind_by": 0}"#,
            r#"{"status": "new-kind", "ahead_by": 1, "behind_by": 0}"#,
            r#"{"status": "ahead", "behind_by": 0}"#,
        ] {
            assert!(compare(json).is_err(), "{json}");
        }
    }
}
