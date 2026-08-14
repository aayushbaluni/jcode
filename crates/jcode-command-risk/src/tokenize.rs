//! Minimal shell tokenizer, tuned for risk analysis rather than execution.
//!
//! This deliberately does not implement POSIX shell. It implements just enough
//! to answer "which words are targets of a destructive command", and it is
//! written to **fail loud rather than quiet**: when it cannot understand
//! something it marks the segment as opaque so the caller escalates.

/// One shell word plus the classification bits the assessor needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub text: String,
    /// True when this segment's stdin comes from a pipe, so its operands are
    /// partly supplied at runtime by the previous command.
    pub receives_pipe: bool,
    /// True for `>` / `>|` redirect destinations, which are truncated on open.
    pub is_truncating_redirect_target: bool,
    /// True for any redirect destination (`>`, `>>`, `<`). These are never
    /// operands of the command, so a destructive verb must not treat them as
    /// deletion targets (#932).
    pub is_redirect_target: bool,
    /// True for control operators like `&&`, which are never path targets.
    pub is_operator: bool,
}

impl Token {
    fn word(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            receives_pipe: false,
            is_truncating_redirect_target: false,
            is_redirect_target: false,
            is_operator: false,
        }
    }

    /// The command name without its directory, so `/bin/rm` matches `rm`.
    pub fn basename(&self) -> String {
        self.text
            .rsplit('/')
            .next()
            .unwrap_or(&self.text)
            .to_string()
    }

    pub fn is_flag(&self) -> bool {
        self.text.starts_with('-') && self.text.len() > 1
    }

    /// Whether this flag requests recursion, including bundles like `-rf`.
    pub fn is_recursive_flag(&self) -> bool {
        if !self.is_flag() {
            return false;
        }
        if self.text.starts_with("--") {
            return self.text == "--recursive";
        }
        self.text.contains('r') || self.text.contains('R')
    }
}

/// Characters that separate one command from the next.
const SEGMENT_SEPARATORS: &[&str] = &["&&", "||", ";", "|", "\n", "(", ")"];

/// Split a command line into individual command segments, each tokenized.
///
/// `rm -rf a && rm -rf b` yields two segments so both are assessed. Without
/// this, chaining would be a trivial bypass.
pub fn split_segments(command: &str) -> Vec<Vec<Token>> {
    let tokens = tokenize(command);
    let mut segments = Vec::new();
    let mut current = Vec::new();

    let mut next_receives_pipe = false;
    for token in tokens {
        if token.is_operator && SEGMENT_SEPARATORS.contains(&token.text.as_str()) {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            // The command after `|` consumes the previous one's output as
            // operands, which this parser cannot see (#604 review).
            next_receives_pipe = token.text == "|";
            continue;
        }
        let mut token = token;
        token.receives_pipe = next_receives_pipe;
        current.push(token);
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

/// Tokenize a command line, resolving quotes so `rm "$HOME"` and `rm $HOME`
/// produce the same target text.
///
/// Note the asymmetry with a real shell: we intentionally keep `$VAR` intact
/// rather than expanding it, and the path layer treats an unexpanded variable
/// as unknown-and-therefore-risky.
pub fn tokenize(command: &str) -> Vec<Token> {
    let mut tokens: Vec<Token> = Vec::new();
    let mut current = String::new();
    let mut has_content = false;
    let mut chars = command.chars().peekable();
    let mut pending_redirect = false;
    let mut pending_redirect_target = false;
    let mut pending_fd_dup = false;

    macro_rules! flush {
        () => {
            if has_content {
                let mut token = Token::word(std::mem::take(&mut current));
                #[allow(unused_assignments)]
                {
                    if pending_redirect_target {
                        token.is_redirect_target = true;
                        pending_redirect_target = false;
                    }
                    if pending_redirect {
                        token.is_truncating_redirect_target = true;
                        pending_redirect = false;
                    }
                    has_content = false;
                }
                // `2>&1` duplicates a file descriptor; `1` is not a file.
                #[allow(unused_assignments)]
                if pending_fd_dup {
                    pending_fd_dup = false;
                } else {
                    tokens.push(token);
                }
            }
        };
    }

    // A word consisting only of digits immediately before a redirect operator
    // is the file descriptor, not an operand (`rm x 2>/dev/null`).
    macro_rules! drop_fd_prefix {
        () => {
            if has_content && !current.is_empty() && current.chars().all(|c| c.is_ascii_digit()) {
                current.clear();
                has_content = false;
            }
        };
    }

    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                has_content = true;
                for q in chars.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    current.push(q);
                }
            }
            '"' => {
                has_content = true;
                while let Some(q) = chars.next() {
                    if q == '"' {
                        break;
                    }
                    if q == '\\'
                        && let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`')
                    {
                        current.push(next);
                        chars.next();
                        continue;
                    }
                    current.push(q);
                }
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    has_content = true;
                    current.push(next);
                }
            }
            ' ' | '\t' => flush!(),
            '\n' | ';' => {
                flush!();
                let mut op = Token::word(c.to_string());
                op.is_operator = true;
                tokens.push(op);
            }
            '&' | '|' => {
                // `&>file` and `&>>file` are redirects, not the `&` operator.
                if c == '&' && chars.peek() == Some(&'>') {
                    drop_fd_prefix!();
                    flush!();
                    chars.next();
                    if chars.peek() == Some(&'>') {
                        chars.next();
                    } else {
                        pending_redirect = true;
                    }
                    pending_redirect_target = true;
                    continue;
                }
                flush!();
                let mut text = c.to_string();
                if chars.peek() == Some(&c) {
                    text.push(c);
                    chars.next();
                }
                let mut op = Token::word(text);
                op.is_operator = true;
                tokens.push(op);
            }
            '(' | ')' => {
                flush!();
                let mut op = Token::word(c.to_string());
                op.is_operator = true;
                tokens.push(op);
            }
            '>' => {
                drop_fd_prefix!();
                flush!();
                // `>>` appends and does not truncate, so it is far less
                // destructive; only a single `>` clobbers.
                if chars.peek() == Some(&'>') {
                    chars.next();
                } else {
                    if chars.peek() == Some(&'|') {
                        chars.next();
                    }
                    pending_redirect = true;
                }
                pending_redirect_target = true;
                // `>&1` / `2>&1` duplicate a descriptor rather than open a file.
                if chars.peek() == Some(&'&') {
                    chars.next();
                    pending_redirect = false;
                    pending_redirect_target = false;
                    pending_fd_dup = true;
                }
            }
            '<' => {
                drop_fd_prefix!();
                flush!();
                if chars.peek() == Some(&'<') {
                    chars.next();
                    // `<<<` is a here-string: one inert data word follows.
                    if chars.peek() == Some(&'<') {
                        chars.next();
                        skip_word(&mut chars);
                        continue;
                    }
                    skip_heredoc(&mut chars);
                    // The heredoc consumed the newline that ended this command,
                    // so re-emit one. Otherwise the next command is merged into
                    // this segment and never classified on its own.
                    let mut op = Token::word("\n");
                    op.is_operator = true;
                    tokens.push(op);
                    continue;
                }
                // `<file` is an input source, never a deletion target.
                pending_redirect_target = true;
            }
            _ => {
                has_content = true;
                current.push(c);
            }
        }
    }
    flush!();

    tokens
}

/// Consume leading blanks and one shell word, discarding it.
fn skip_word(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while matches!(chars.peek(), Some(' ') | Some('\t')) {
        chars.next();
    }
    while let Some(&c) = chars.peek() {
        if matches!(c, ' ' | '\t' | '\n' | ';' | '|' | '&') {
            break;
        }
        chars.next();
    }
}

/// Consume a heredoc: its delimiter and its entire body.
///
/// A heredoc body is data written to a file descriptor, never commands that
/// execute, so classifying its text produces pure false positives (#922).
fn skip_heredoc(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while matches!(chars.peek(), Some(' ') | Some('\t') | Some('-')) {
        chars.next();
    }
    // Read the delimiter, stripping the quoting that only controls expansion.
    let mut delimiter = String::new();
    while let Some(&c) = chars.peek() {
        if matches!(c, ' ' | '\t' | '\n' | ';' | '|' | '&' | '>' | '<') {
            break;
        }
        chars.next();
        if matches!(c, '\'' | '"' | '\\') {
            continue;
        }
        delimiter.push(c);
    }
    if delimiter.is_empty() {
        return;
    }
    // Skip the remainder of the current line, then the body up to the
    // terminator line. An unterminated heredoc consumes the rest of the input,
    // which matches how a shell reads it.
    for c in chars.by_ref() {
        if c == '\n' {
            break;
        }
    }
    let mut line = String::new();
    loop {
        match chars.next() {
            Some('\n') | None => {
                if line.trim() == delimiter {
                    return;
                }
                if chars.peek().is_none() && line.is_empty() {
                    return;
                }
                line.clear();
                if chars.peek().is_none() {
                    return;
                }
            }
            Some(c) => line.push(c),
        }
    }
}

#[cfg(test)]
#[path = "tokenize_tests.rs"]
mod tokenize_tests;
