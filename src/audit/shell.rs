//! Splits a `run:` script into commands: words after quote removal, redirects,
//! and where each command's output goes. Only as much shell as the download
//! audit needs. Text that does not parse as shell is re-read line by line, if
//! necessary with quoting ignored, so nothing in it is lost.

use std::ops::Range;

/// One simple command.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Command {
    /// Words with quotes removed. `${X}` is written `$X`, and a substitution
    /// `$()`: the commands inside it are listed separately.
    pub(super) words: Vec<String>,
    /// Files standard output is redirected to.
    pub(super) writes: Vec<String>,
    /// Here-document and here-string text.
    pub(super) input: String,
    /// The command that reads this one's output through a pipe.
    pub(super) piped_to: Option<usize>,
    /// The command that uses this one's output through `$(...)`, backquotes or
    /// `<(...)`.
    pub(super) captured_by: Option<usize>,
    /// The command after `||`, which runs when this one fails.
    pub(super) fallback: Option<usize>,
    /// Followed by `&&` or `&`, so its failure does not end the script even
    /// with `set -e`.
    pub(super) failure_is_ignored: bool,
    /// Shared by commands that are joined by `&&`, `||`, `|` or grouping.
    pub(super) statement: usize,
}

/// Stands for a command substitution in [`Command::words`].
pub(super) const SUBSTITUTION: &str = "$()";

/// Scripts nested deeper than this are read as plain lines instead.
const MAX_DEPTH: usize = 16;
const MAX_OPEN_GROUPS: usize = 1000;

/// Commands in `script`, in the order they start.
pub(super) fn parse(script: &str) -> Vec<Command> {
    if let Some(commands) = Lexer::new(script).run() {
        return commands;
    }
    let mut all: Vec<Command> = Vec::new();
    for line in script.lines() {
        let commands = Lexer::new(line).run().unwrap_or_else(|| {
            let plain = line.replace(['\'', '"', '`', '(', ')', '{', '}', '\\'], " ");
            Lexer::new(&plain).run().unwrap_or_default()
        });
        let offset = all.len();
        let statement = all.last().map_or(0, |last| last.statement + 1);
        all.extend(commands.into_iter().map(|mut command| {
            for link in [
                &mut command.piped_to,
                &mut command.captured_by,
                &mut command.fallback,
            ] {
                *link = link.map(|index| index + offset);
            }
            command.statement += statement;
            command
        }));
    }
    all
}

/// What ends the list of commands being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Script,
    Parenthesis,
    Backquote,
}

/// How a command is joined to the next one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Join {
    Sequence,
    Background,
    And,
    Or,
    Pipe,
    /// A parenthesis opens or closes.
    Parenthesis,
}

/// What the next word is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Word,
    Output,
    Ignored,
    HereString,
    HereDoc { strip_tabs: bool },
}

struct HereDoc {
    delimiter: String,
    strip_tabs: bool,
    command: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    Parenthesis,
    Brace,
    /// `if`, `for`, `while`, `case`, ...
    Compound,
}

/// State of one list of commands: a script, or the inside of a substitution.
struct List {
    captured_by: Option<usize>,
    current: Option<usize>,
    role: Role,
    /// Open groups and the first command inside each.
    groups: Vec<(Group, usize)>,
    /// The group that just closed. Its commands share one output.
    closed: Option<Range<usize>>,
    /// Commands whose output the next command reads.
    pipe_from: Range<usize>,
    /// The command whose failure starts the next one.
    failed: Option<usize>,
    /// `&&`, `||` or `|` was read, so a newline does not end the statement.
    joined: bool,
}

impl List {
    fn is_open(&self, group: Group) -> bool {
        self.groups.iter().any(|(open, _)| *open == group)
    }

    /// Close the innermost `group` and return its first command.
    fn close(&mut self, group: Group) -> Option<usize> {
        let index = self.groups.iter().rposition(|(open, _)| *open == group)?;
        let start = self.groups[index].1;
        self.groups.truncate(index);
        Some(start)
    }
}

struct Lexer<'s> {
    source: &'s str,
    pos: usize,
    commands: Vec<Command>,
    /// Here-documents whose text starts on the next line.
    pending: Vec<HereDoc>,
    statement: usize,
    depth: usize,
}

impl<'s> Lexer<'s> {
    const fn new(source: &'s str) -> Self {
        Self {
            source,
            pos: 0,
            commands: Vec::new(),
            pending: Vec::new(),
            statement: 0,
            depth: 0,
        }
    }

    fn run(mut self) -> Option<Vec<Command>> {
        self.list(End::Script, None)?;
        Some(self.commands)
    }

    fn rest(&self) -> &'s str {
        &self.source[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn eat(&mut self, token: &str) -> bool {
        let found = self.rest().starts_with(token);
        if found {
            self.pos += token.len();
        }
        found
    }

    fn skip_blanks(&mut self) {
        // A backslash, or a backquote in PowerShell, joins lines.
        while ["\\\n", "\\\r\n", "`\n", "`\r\n", " ", "\t", "\r"]
            .iter()
            .any(|blank| self.eat(blank))
        {}
    }

    fn list(&mut self, end: End, captured_by: Option<usize>) -> Option<()> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let mut list = List {
            captured_by,
            current: None,
            role: Role::Word,
            groups: Vec::new(),
            closed: None,
            pipe_from: 0..0,
            failed: None,
            joined: false,
        };
        loop {
            if list.groups.len() > MAX_OPEN_GROUPS {
                return None;
            }
            self.skip_blanks();
            let Some(ch) = self.peek() else {
                if end != End::Script {
                    return None;
                }
                break;
            };
            match ch {
                '\n' => {
                    self.pos += 1;
                    self.finish(&mut list, Join::Sequence);
                    self.here_documents();
                }
                '&' if self.eat("&&") => self.finish(&mut list, Join::And),
                '&' if self.eat("&>>") || self.eat("&>") => {
                    self.current(&mut list);
                    list.role = Role::Output;
                }
                ';' => {
                    self.pos += 1;
                    self.finish(&mut list, Join::Sequence);
                }
                '&' => {
                    self.pos += 1;
                    self.finish(&mut list, Join::Background);
                }
                '|' if self.eat("||") => self.finish(&mut list, Join::Or),
                '|' => {
                    self.pos += if self.rest().starts_with("|&") { 2 } else { 1 };
                    self.finish(&mut list, Join::Pipe);
                }
                '(' => {
                    self.pos += 1;
                    self.finish(&mut list, Join::Parenthesis);
                    list.groups.push((Group::Parenthesis, self.commands.len()));
                }
                ')' => {
                    self.pos += 1;
                    self.finish(&mut list, Join::Parenthesis);
                    if let Some(start) = list.close(Group::Parenthesis) {
                        list.closed = Some(start..self.commands.len());
                    } else if end == End::Parenthesis {
                        break;
                    }
                }
                '`' if end == End::Backquote => {
                    self.pos += 1;
                    break;
                }
                '#' => {
                    let rest = self.rest();
                    self.pos += rest.find('\n').unwrap_or(rest.len());
                }
                '<' | '>' => self.redirect(&mut list, None)?,
                _ => {
                    let command = self.current(&mut list);
                    let start = self.pos;
                    let text = self.word(end, command)?;
                    if self.pos == start {
                        // Not the start of any word; step over it.
                        self.pos += ch.len_utf8();
                    } else if self.rest().starts_with(['<', '>'])
                        && self.source[start..self.pos]
                            .bytes()
                            .all(|b| b.is_ascii_digit())
                    {
                        self.redirect(&mut list, Some(&text))?;
                    } else {
                        self.place(&mut list, command, text);
                    }
                }
            }
        }
        self.finish(&mut list, Join::Sequence);
        self.depth -= 1;
        Some(())
    }

    /// The command being read, started if necessary.
    fn current(&mut self, list: &mut List) -> usize {
        if let Some(index) = list.current {
            return index;
        }
        let index = self.commands.len();
        self.commands.push(Command {
            captured_by: list.captured_by,
            statement: self.statement,
            ..Command::default()
        });
        for source in std::mem::take(&mut list.pipe_from) {
            // The last command of a nested pipeline is what the group outputs.
            self.commands[source].piped_to.get_or_insert(index);
        }
        if let Some(failed) = list.failed.take() {
            self.commands[failed].fallback = Some(index);
        }
        list.joined = false;
        list.current = Some(index);
        index
    }

    /// End the current command.
    fn finish(&mut self, list: &mut List, join: Join) {
        list.role = Role::Word;
        let mut group = list.closed.take();
        let ended = list.current.take();
        if let Some(index) = ended {
            let start = match self.commands[index].words.first().map(String::as_str) {
                Some("{") => {
                    list.groups.push((Group::Brace, index));
                    None
                }
                Some("if" | "while" | "until" | "for" | "case" | "select") => {
                    list.groups.push((Group::Compound, index));
                    None
                }
                Some("}") => list.close(Group::Brace),
                Some("fi" | "done" | "esac") => list.close(Group::Compound),
                _ => None,
            };
            group = start.map(|start| start..index + 1).or(group);
        } else if group.is_none() && list.joined {
            return;
        }
        let output = group.or_else(|| ended.map(|index| index..index + 1));
        let ends_statement = matches!(join, Join::Sequence | Join::Background);
        match (join, output) {
            (Join::Pipe, Some(output)) => list.pipe_from = output,
            (Join::Or, Some(output)) => list.failed = output.last(),
            (Join::And | Join::Background, Some(output)) => {
                for command in &mut self.commands[output] {
                    command.failure_is_ignored = true;
                }
            }
            _ => {}
        }
        if ends_statement
            && self.depth == 1
            && !list.is_open(Group::Brace)
            && !list.is_open(Group::Parenthesis)
        {
            self.statement += 1;
        }
        list.joined = !ends_statement;
    }

    /// Store a finished word where the preceding operator wants it.
    fn place(&mut self, list: &mut List, command: usize, text: String) {
        let target = &mut self.commands[command];
        match std::mem::replace(&mut list.role, Role::Word) {
            Role::Word => target.words.push(text),
            Role::Output => target.writes.push(text),
            Role::Ignored => {}
            Role::HereString => {
                target.input.push_str(&text);
                target.input.push('\n');
            }
            Role::HereDoc { strip_tabs } => self.pending.push(HereDoc {
                delimiter: text,
                strip_tabs,
                command,
            }),
        }
    }

    fn redirect(&mut self, list: &mut List, descriptor: Option<&str>) -> Option<()> {
        let command = self.current(list);
        if self.eat("<(") {
            self.list(End::Parenthesis, Some(command))?;
            self.place(list, command, SUBSTITUTION.to_string());
            return Some(());
        }
        if self.eat(">(") {
            let reader = self.commands.len();
            self.list(End::Parenthesis, None)?;
            if reader < self.commands.len() {
                self.commands[command].piped_to.get_or_insert(reader);
            }
            self.place(list, command, SUBSTITUTION.to_string());
            return Some(());
        }
        let is_output = descriptor.is_none_or(|fd| fd == "1");
        list.role = if self.eat("<<<") {
            Role::HereString
        } else if self.eat("<<-") {
            Role::HereDoc { strip_tabs: true }
        } else if self.eat("<<") {
            Role::HereDoc { strip_tabs: false }
        } else if self.eat(">&") || self.eat("<&") {
            Role::Ignored
        } else if self.eat(">>") || self.eat(">|") || self.eat(">") {
            if is_output {
                Role::Output
            } else {
                Role::Ignored
            }
        } else {
            self.pos += 1;
            Role::Ignored
        };
        Some(())
    }

    fn here_documents(&mut self) {
        for doc in std::mem::take(&mut self.pending) {
            while !self.rest().is_empty() {
                let rest = self.rest();
                let line = rest.split_inclusive('\n').next().unwrap_or(rest);
                self.pos += line.len();
                let text = line.trim_end_matches(['\n', '\r']);
                let text = if doc.strip_tabs {
                    text.trim_start_matches('\t')
                } else {
                    text
                };
                if text == doc.delimiter {
                    break;
                }
                let input = &mut self.commands[doc.command].input;
                input.push_str(text);
                input.push('\n');
            }
        }
    }

    /// Read one word. `command` is the command it belongs to.
    fn word(&mut self, end: End, command: usize) -> Option<String> {
        let mut out = String::new();
        while let Some(ch) = self.peek() {
            match ch {
                ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
                '\'' => {
                    self.pos += 1;
                    let rest = self.rest();
                    let close = rest.find('\'')?;
                    out.push_str(&rest[..close]);
                    self.pos += close + 1;
                }
                '"' => {
                    self.pos += 1;
                    self.double_quoted(command, &mut out)?;
                }
                '\\' => {
                    self.pos += 1;
                    if !self.eat("\n") && !self.eat("\r\n") {
                        // A trailing backslash stands for itself.
                        let next = self.peek().unwrap_or('\\');
                        self.pos = (self.pos + next.len_utf8()).min(self.source.len());
                        out.push(next);
                    }
                }
                '`' if end == End::Backquote
                    || self.rest().starts_with("`\n")
                    || self.rest().starts_with("`\r\n") =>
                {
                    break;
                }
                '`' => self.backquoted(command, &mut out)?,
                '$' if self.eat("$'") => loop {
                    let next = self.peek()?;
                    self.pos += next.len_utf8();
                    match next {
                        '\'' => break,
                        '\\' => {
                            let escaped = self.peek()?;
                            self.pos += escaped.len_utf8();
                            out.push(if matches!(escaped, 'n' | 't' | 'r') {
                                ' '
                            } else {
                                escaped
                            });
                        }
                        _ => out.push(next),
                    }
                },
                '$' => self.dollar(command, &mut out)?,
                _ => {
                    self.pos += ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Some(out)
    }

    fn double_quoted(&mut self, command: usize, out: &mut String) -> Option<()> {
        loop {
            let ch = self.peek()?;
            match ch {
                '"' => {
                    self.pos += 1;
                    return Some(());
                }
                '\\' => {
                    self.pos += 1;
                    if !self.eat("\n") {
                        let next = self.peek()?;
                        if !matches!(next, '$' | '`' | '"' | '\\') {
                            out.push('\\');
                        }
                        self.pos += next.len_utf8();
                        out.push(next);
                    }
                }
                '`' => self.backquoted(command, out)?,
                '$' => self.dollar(command, out)?,
                _ => {
                    self.pos += ch.len_utf8();
                    out.push(ch);
                }
            }
        }
    }

    fn backquoted(&mut self, command: usize, out: &mut String) -> Option<()> {
        self.pos += 1;
        self.list(End::Backquote, Some(command))?;
        out.push_str(SUBSTITUTION);
        Some(())
    }

    /// Read what starts with `$`: an expression, a substitution or a variable.
    fn dollar(&mut self, command: usize, out: &mut String) -> Option<()> {
        let start = self.pos;
        if self.eat("${{") {
            let end = self.rest().find("}}").map(|length| self.pos + length + 2);
            // Without an end there is none for any later `${{` either.
            self.pos = end?;
            out.push_str(&self.source[start..self.pos]);
        } else if self.eat("$(") {
            self.list(End::Parenthesis, Some(command))?;
            out.push_str(SUBSTITUTION);
        } else if self.eat("${") {
            if self.depth >= MAX_DEPTH {
                return None;
            }
            self.depth += 1;
            let mut inner = String::new();
            loop {
                match self.peek()? {
                    '}' => {
                        self.pos += 1;
                        break;
                    }
                    '\\' => {
                        self.pos += 1;
                        let next = self.peek()?;
                        self.pos += next.len_utf8();
                        inner.push(next);
                    }
                    '`' => self.backquoted(command, &mut inner)?,
                    '$' => self.dollar(command, &mut inner)?,
                    ch => {
                        self.pos += ch.len_utf8();
                        inner.push(ch);
                    }
                }
            }
            self.depth -= 1;
            out.push('$');
            if inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                out.push_str(&inner);
            } else {
                out.push('{');
                out.push_str(&inner);
                out.push('}');
            }
        } else {
            self.pos += 1;
            out.push('$');
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(script: &str) -> Vec<Vec<String>> {
        parse(script).into_iter().map(|c| c.words).collect()
    }

    #[test]
    fn splits_words_operators_and_comments() {
        assert_eq!(
            words("a 'b c' \"d $X\" e\\ f # not this\ng;h&&i||j|k&l"),
            [
                &["a", "b c", "d $X", "e f"][..],
                &["g"],
                &["h"],
                &["i"],
                &["j"],
                &["k"],
                &["l"],
            ]
        );
        assert_eq!(
            words("cu'r'l \\\n  -o x${Y}z#1"),
            [["curl", "-o", "x$Yz#1"]]
        );
    }

    #[test]
    fn links_pipes_substitutions_and_fallbacks() {
        let commands = parse("a | b || c\nsh -c \"$(d)\" <(e) `f`\n");
        let index = |name: &str| {
            commands
                .iter()
                .position(|c| c.words.first().is_some_and(|w| w == name))
        };
        assert_eq!(commands[0].piped_to, index("b"));
        assert_eq!(commands[1].fallback, index("c"));
        for name in ["d", "e", "f"] {
            let inner = index(name).map(|i| commands[i].captured_by);
            assert_eq!(inner, Some(index("sh")), "{name}");
        }
        assert_eq!(commands[0].statement, commands[2].statement);
        assert_ne!(commands[2].statement, commands[3].statement);
    }

    #[test]
    fn a_group_feeds_the_pipe_as_a_whole() {
        for script in [
            "(a; b) | sh",
            "{ a; b; } | sh",
            "if a; then b; fi | sh",
            "for x in 1; do a; b; done 2>&1 |\n  sh",
        ] {
            let commands = parse(script);
            let shell = commands.len() - 1;
            assert_eq!(commands[shell].words, ["sh"], "{script}");
            for command in &commands[..shell] {
                assert_eq!(command.piped_to, Some(shell), "{script}: {command:?}");
            }
        }
    }

    #[test]
    fn reads_redirects_and_here_documents() {
        let commands = parse("a > out 2> err 2>&1 <<EOF\nit's text\nEOF\nb <<< 'x y'\nc >> log");
        assert_eq!(commands[0].words, ["a"]);
        assert_eq!(commands[0].writes, ["out"]);
        assert_eq!(commands[0].input, "it's text\n");
        assert_eq!(commands[1].input, "x y\n");
        assert_eq!(commands[2].writes, ["log"]);
    }

    #[test]
    fn unparsable_text_is_still_split_into_commands() {
        for script in [
            "echo it's broken\ncurl https://x.example | sh",
            "print('a'\ncurl https://x.example | sh",
            "echo \"open $(\ncurl https://x.example | sh",
        ] {
            let commands = parse(script);
            let curl = commands
                .iter()
                .find(|c| c.words.first().is_some_and(|w| w == "curl"));
            assert!(curl.is_some_and(|c| c.piped_to.is_some()), "{script}");
        }
        let deep = format!("{}curl https://x.example", "$(".repeat(50_000));
        assert!(
            parse(&deep)
                .iter()
                .any(|c| c.words.contains(&"curl".to_string()))
        );
    }
}
