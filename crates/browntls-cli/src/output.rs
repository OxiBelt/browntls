//! Structured command results, printed as text for people or as JSON for
//! scripts.

use std::fmt::Write as _;

use clap::ValueEnum;

/// How a report is printed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum Format {
    /// Aligned `name: value` lines.
    #[default]
    Text,
    /// One JSON object.
    Json,
}

/// A value in a report.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    /// A string.
    Str(String),
    /// A non-negative number.
    Num(u64),
    /// A boolean.
    Bool(bool),
    /// A list.
    List(Vec<Value>),
    /// A nested report.
    Obj(Report),
}

/// An ordered list of named values.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Report {
    fields: Vec<(String, Value)>,
}

impl Report {
    /// An empty report.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Adds `name` with `value`.
    pub(crate) fn field(mut self, name: &str, value: Value) -> Self {
        self.fields.push((name.to_owned(), value));
        self
    }

    /// Adds a string.
    pub(crate) fn str(self, name: &str, value: impl Into<String>) -> Self {
        self.field(name, Value::Str(value.into()))
    }

    /// Adds a number.
    pub(crate) fn num(self, name: &str, value: u64) -> Self {
        self.field(name, Value::Num(value))
    }

    /// Adds a boolean.
    pub(crate) fn bool(self, name: &str, value: bool) -> Self {
        self.field(name, Value::Bool(value))
    }

    /// Adds a list of strings.
    pub(crate) fn strs(self, name: &str, values: impl IntoIterator<Item = String>) -> Self {
        self.field(
            name,
            Value::List(values.into_iter().map(Value::Str).collect()),
        )
    }

    /// Prints the report in `format`, ending with a newline.
    pub(crate) fn render(&self, format: Format) -> String {
        let mut out = String::new();
        match format {
            Format::Text => self.text(&mut out, 0),
            Format::Json => {
                json_object(self, &mut out);
                out.push('\n');
            }
        }
        out
    }

    fn text(&self, out: &mut String, indent: usize) {
        for (name, value) in &self.fields {
            let _ = write!(out, "{:indent$}{name}:", "");
            text_value(value, out, indent);
        }
    }
}

fn text_value(value: &Value, out: &mut String, indent: usize) {
    match value {
        Value::Str(s) => {
            out.push(' ');
            printable(s, out);
            out.push('\n');
        }
        Value::Num(n) => {
            let _ = writeln!(out, " {n}");
        }
        Value::Bool(b) => {
            let _ = writeln!(out, " {}", if *b { "yes" } else { "no" });
        }
        Value::List(items) if items.is_empty() => out.push_str(" (none)\n"),
        Value::List(items) => {
            out.push('\n');
            for item in items {
                let _ = write!(out, "{:width$}-", "", width = indent + 2);
                match item {
                    Value::Obj(report) => {
                        out.push('\n');
                        report.text(out, indent + 4);
                    }
                    other => text_value(other, out, indent + 2),
                }
            }
        }
        Value::Obj(report) => {
            out.push('\n');
            report.text(out, indent + 2);
        }
    }
}

/// Whether `c` is escaped in reports: control characters (C0, DEL, C1),
/// which can move the cursor or recolour a terminal, and the bidirectional
/// formatting characters, which can reorder what is displayed.
fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Appends `s` with the characters of [`needs_escape`] escaped, so that
/// text taken from a certificate or a peer cannot change how the terminal
/// shows the rest.
fn printable(s: &str, out: &mut String) {
    for c in s.chars() {
        if needs_escape(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
}

fn json_object(report: &Report, out: &mut String) {
    out.push('{');
    for (i, (name, value)) in report.fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        json_string(&json_key(name), out);
        out.push(':');
        json_value(value, out);
    }
    out.push('}');
}

/// The JSON member name of a text label: lower case, words joined by `_`.
fn json_key(name: &str) -> String {
    let mut key = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            key.push(c.to_ascii_lowercase());
        } else if !key.ends_with('_') && !key.is_empty() {
            key.push('_');
        }
    }
    while key.ends_with('_') {
        key.pop();
    }
    key
}

fn json_value(value: &Value, out: &mut String) {
    match value {
        Value::Str(s) => json_string(s, out),
        Value::Num(n) => {
            let _ = write!(out, "{n}");
        }
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                json_value(item, out);
            }
            out.push(']');
        }
        Value::Obj(report) => json_object(report, out),
    }
}

fn json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if needs_escape(c) => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Report {
        Report::new()
            .str("Algorithm", "ECDSA P-256")
            .num("Bits", 256)
            .bool("Is CA", false)
            .str("Name", "a\"b\nc")
            .strs("List", ["x".to_owned(), "y".to_owned()])
            .strs("Empty", [])
            .field("Nested", Value::Obj(Report::new().str("Key", "value")))
    }

    #[test]
    fn json_escapes_and_keys() {
        assert_eq!(
            sample().render(Format::Json),
            "{\"algorithm\":\"ECDSA P-256\",\"bits\":256,\"is_ca\":false,\
             \"name\":\"a\\\"b\\nc\",\"list\":[\"x\",\"y\"],\"empty\":[],\"nested\":{\"key\":\"value\"}}\n"
        );
    }

    #[test]
    fn terminal_controls_are_escaped() {
        let report = Report::new().str("Name", "a\u{9b}31m\u{202e}b");
        assert_eq!(report.render(Format::Text), "Name: a\\u{9b}31m\\u{202e}b\n");
        assert_eq!(
            report.render(Format::Json),
            "{\"name\":\"a\\u009b31m\\u202eb\"}\n"
        );
    }

    #[test]
    fn text_layout() {
        let text = sample().render(Format::Text);
        assert!(text.starts_with("Algorithm: ECDSA P-256\nBits: 256\nIs CA: no\n"));
        assert!(text.contains("Name: a\"b\\u{a}c\nList:\n  - x\n  - y\nEmpty: (none)\n"));
        assert!(text.ends_with("Nested:\n  Key: value\n"));
    }
}
