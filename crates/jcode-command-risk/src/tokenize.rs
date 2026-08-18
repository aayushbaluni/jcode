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
    /// True for any redirect destination or source (`>`, `>>`, `>|`, `<`).
    /// These are syntax, never operands of the command itself (#932).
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

/// Whether a partially built word is only the digits of a redirect's file
/// descriptor, as in the `2` of `2>/dev/null`.
fn is_fd_number(word: &str) -> bool {
    !word.is_empty() && word.chars().all(|c| c.is_ascii_digit())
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
    let mut pending_any_redirect = false;
    // Delimiters of heredocs opened on the line being tokenized. Their bodies
    // are consumed when the line ends, so the rest of the line stays visible.
    let mut pending_heredocs: Vec<String> = Vec::new();

    macro_rules! flush {
        () => {
            if has_content {
                let mut token = Token::word(std::mem::take(&mut current));
                #[allow(unused_assignments)]
                {
                    if pending_redirect {
                        token.is_truncating_redirect_target = true;
                        pending_redirect = false;
                    }
                    if pending_any_redirect {
                        token.is_redirect_target = true;
                        pending_any_redirect = false;
                    }
                    has_content = false;
                }
                tokens.push(token);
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
                // The line is over, so any heredocs opened on it now consume
                // their bodies. The separator above is already emitted, so the
                // command after the terminator still starts its own segment.
                if c == '\n' {
                    for delimiter in pending_heredocs.drain(..) {
                        skip_heredoc_body(&mut chars, &delimiter);
                    }
                }
            }
            '&' | '|' => {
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
                // A bare file descriptor immediately before the operator is part
                // of the redirect (`2>file`), not a path operand (#932).
                if is_fd_number(&current) {
                    current.clear();
                    has_content = false;
                }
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
                // `>&1` duplicates a descriptor rather than naming a file, and
                // the digits that follow are not a path either.
                if chars.peek() == Some(&'&') {
                    chars.next();
                    while chars.peek().is_some_and(|c| c.is_ascii_digit()) {
                        chars.next();
                    }
                    if chars.peek() == Some(&'-') {
                        chars.next();
                    }
                    pending_redirect = false;
                } else {
                    pending_any_redirect = true;
                }
            }
            '<' => {
                if is_fd_number(&current) {
                    current.clear();
                    has_content = false;
                }
                flush!();
                if chars.peek() == Some(&'<') {
                    chars.next();
                    // `<<<` is a here-string: one inert data word follows.
                    if chars.peek() == Some(&'<') {
                        chars.next();
                        skip_word(&mut chars);
                        continue;
                    }
                    // A heredoc body is data written to a descriptor, never
                    // commands that run, so classifying it produces pure
                    // false positives (#922).
                    // The body starts after the *line* ends, not after the
                    // operator, so only the delimiter is consumed here and the
                    // rest of the line keeps tokenizing normally. Anything
                    // sharing the line stays visible to the assessor:
                    // `cat <<EOF > /etc/passwd` still redirects, and
                    // `cat <<EOF; rm -rf ~` still chains.
                    if let Some(delimiter) = read_heredoc_delimiter(&mut chars) {
                        pending_heredocs.push(delimiter);
                    }
                    continue;
                }
                pending_any_redirect = true;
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

/// Consume a heredoc's delimiter, returning it so the body can be skipped when
/// the line ends.
///
/// Only the delimiter is consumed here. The body does not begin until after the
/// current *line*, so consuming further would swallow anything else on that
/// line -- `cat <<EOF > /etc/passwd` redirects and `cat <<EOF; rm -rf ~` chains,
/// and both must stay visible to the assessor.
///
/// Returns `None` when no delimiter follows, which is a malformed heredoc that
/// opens no body.
fn read_heredoc_delimiter(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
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
        return None;
    }
    Some(delimiter)
}

/// Consume a heredoc body up to its terminator line.
///
/// The body is data written to a file descriptor, never commands that execute,
/// so classifying its text produces pure false positives. Writing a cleanup
/// script that contains an `rm` line is an ordinary task the gate otherwise
/// blocks outright (#922).
///
/// An unterminated heredoc consumes the remaining input, which matches how a
/// shell reads it.
fn skip_heredoc_body(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, delimiter: &str) {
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
