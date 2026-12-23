//! Making untrusted text safe to print.
//!
//! Almost everything hasp reports quotes the files it scans, and in CI those
//! come from whoever opened the pull request. Printed raw, a value could forge
//! report lines, drive the terminal, or issue GitHub Actions workflow commands.

use std::fmt::Write as _;

/// `text` as exactly one inert line of output.
pub(crate) fn line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe(c) {
            let _ = write!(out, "{}", c.escape_default());
        } else {
            out.push(c);
        }
    }
    // The Actions runner executes `::command::` at the start of a line, after
    // any indentation, and the legacy `##[command]` anywhere in one.
    let indent = out.len() - out.trim_start().len();
    if out[indent..].starts_with("::") {
        out.insert(indent + 1, ' ');
    }
    out.replace("##[", "## [")
}

/// Like [`line`], for text whose own line breaks are intended.
pub(crate) fn text(text: &str) -> String {
    text.split('\n').map(line).collect::<Vec<_>>().join("\n")
}

/// Control characters, plus the invisible ones that reorder or break lines.
const fn is_unsafe(c: char) -> bool {
    (c.is_control() && c != '\t') || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `println!` for a line that may contain untrusted text.
macro_rules! say {
    ($($arg:tt)*) => {
        println!("{}", $crate::output::line(&format!($($arg)*)))
    };
}
pub(crate) use say;

/// `text` as a Markdown code span. Nothing inside one is interpreted: no HTML,
/// links, images or @mentions.
pub(crate) fn md_code(text: &str) -> String {
    let text = line(text);
    let fence = "`".repeat(longest_backtick_run(&text) + 1);
    // One space each side is dropped by the renderer, and keeps a leading or
    // trailing backtick from joining the delimiter.
    let pad = if text.starts_with('`') || text.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{text}{pad}{fence}")
}

/// [`md_code`] for a table cell, where `|` ends the cell even in a code span.
pub(crate) fn md_code_cell(text: &str) -> String {
    md_code(text).replace('|', "\\|")
}

/// `body` in a fenced block that no line of `body` can close: a closing fence
/// must be at least as long as the opening one.
pub(crate) fn md_fenced(body: &str) -> String {
    let fence = "`".repeat((longest_backtick_run(body) + 1).max(3));
    format!("{fence}text\n{}\n{fence}\n", text(body))
}

fn longest_backtick_run(text: &str) -> usize {
    text.split(|c| c != '`').map(str::len).max().unwrap_or(0)
}

/// Rust ignores SIGPIPE, which turns `hasp | head` into a panic. While the
/// report is printed, let the signal end the process quietly instead. It must
/// stay ignored while hasp talks to its own children over pipes, so that a dead
/// child is an error to report and not a silent exit.
#[cfg(unix)]
pub(crate) fn die_on_closed_pipe(enabled: bool) {
    let action = if enabled {
        libc::SIG_DFL
    } else {
        libc::SIG_IGN
    };
    // SAFETY: sets the disposition of one signal to a predefined constant; no
    // handler code is installed.
    #[allow(unsafe_code)]
    unsafe {
        libc::signal(libc::SIGPIPE, action);
    }
}

#[cfg(not(unix))]
pub(crate) const fn die_on_closed_pipe(_enabled: bool) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_cannot_break_out_or_drive_the_terminal() {
        assert_eq!(line("a\nb\r\u{1b}[2J"), r"a\nb\r\u{1b}[2J");
        assert_eq!(
            line("x\u{202e}y\u{2028}z\u{85}"),
            r"x\u{202e}y\u{2028}z\u{85}"
        );
        assert_eq!(line("tab\tand é ✓ stay"), "tab\tand é ✓ stay");
    }

    #[test]
    fn workflow_commands_are_neutralised() {
        assert_eq!(line("::error::x"), ": :error::x");
        assert_eq!(line("   ::stop-commands::t"), "   : :stop-commands::t");
        assert_eq!(line("a ##[add-mask]b"), "a ## [add-mask]b");
        assert_eq!(line("std::fmt stays"), "std::fmt stays");
        assert_eq!(text("ok\n::warning::x"), "ok\n: :warning::x");
    }

    #[test]
    fn code_spans_outlast_their_content() {
        assert_eq!(md_code("plain"), "`plain`");
        assert_eq!(md_code("a `b` c"), "``a `b` c``");
        assert_eq!(md_code("``x"), "``` ``x ```");
        assert_eq!(md_code_cell("a|b"), r"`a\|b`");
    }

    #[test]
    fn a_fenced_block_cannot_be_closed_from_inside() {
        assert_eq!(md_fenced("x"), "```text\nx\n```\n");
        assert_eq!(
            md_fenced("a\n  ````\n# heading"),
            "`````text\na\n  ````\n# heading\n`````\n"
        );
    }
}
