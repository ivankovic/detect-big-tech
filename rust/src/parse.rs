//! Parsers for the text sources (docs/spec.md §3). Whitespace is ASCII only and lines are split
//! on `\n`, so every language agrees.

const ASCII_WS: &[char] = &[' ', '\t', '\n', '\r', '\u{b}', '\u{c}'];
const TRIM: &[char] = &[' ', '\t', '\n', '\r', '\u{b}', '\u{c}', '\0'];

pub(crate) fn trim_ws(s: &str) -> &str {
    s.trim_matches(ASCII_WS)
}

pub(crate) fn trim_file(s: &str) -> &str {
    s.trim_matches(TRIM)
}

pub(crate) fn norm_domain(s: &str) -> String {
    let d = trim_file(s).to_ascii_lowercase();
    match d.strip_suffix('.') {
        Some(stripped) => stripped.to_string(),
        None => d,
    }
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n').map(trim_ws)
}

fn is_comment(line: &str) -> bool {
    line.starts_with('#') || line.starts_with(';')
}

pub(crate) fn parse_resolv_conf(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in lines(text) {
        if line.is_empty() || is_comment(line) {
            continue;
        }
        let mut tokens = line.split(ASCII_WS).filter(|t| !t.is_empty());
        if !matches!(tokens.next(), Some("search" | "domain")) {
            continue;
        }
        out.extend(tokens.map(norm_domain).filter(|d| !d.is_empty()));
    }
    out
}

pub(crate) fn parse_krb5_default_realm(text: &str) -> Option<String> {
    let mut section: Option<&str> = None;
    for line in lines(text) {
        if line.is_empty() || is_comment(line) {
            continue;
        }
        if line.len() >= 2 && line.starts_with('[') && line.ends_with(']') {
            section = Some(trim_ws(&line[1..line.len() - 1]));
            continue;
        }
        if section != Some("libdefaults") {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        if trim_ws(key) == "default_realm" {
            let value = trim_ws(value);
            if !value.is_empty() {
                return Some(value.to_string()); // krb5 uses the first definition
            }
        }
    }
    None
}

pub(crate) fn parse_git_user_email(text: &str) -> Option<String> {
    let mut in_user = false;
    let mut email = None;
    for line in lines(text) {
        if line.is_empty() || is_comment(line) {
            continue;
        }
        let mut line = line;
        if line.starts_with('[') {
            let Some(end) = line.find(']') else {
                in_user = false;
                continue;
            };
            let header = trim_ws(&line[1..end]);
            // [user] or [user "sub"]: only the plain [user] section holds user.email.
            in_user = !header.contains(['"', ' ']) && header.eq_ignore_ascii_case("user");
            line = trim_ws(&line[end + 1..]);
            if line.is_empty() || is_comment(line) {
                continue;
            }
        }
        if !in_user {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        if !trim_ws(key).eq_ignore_ascii_case("email") {
            continue;
        }
        let mut value = trim_ws(value);
        if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
            value = &value[1..value.len() - 1];
        }
        email = Some(trim_ws(value).to_string()); // later definitions override earlier ones
    }
    email
}

pub(crate) fn email_domain(email: &str) -> Option<String> {
    let (_, domain) = email.rsplit_once('@')?;
    Some(norm_domain(domain)).filter(|d| !d.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::matches;
    use crate::MatchKind;
    use serde_json::Value;

    fn vectors() -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/parsers.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn rows<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
        v[key].as_array().unwrap()
    }

    fn opt(v: Option<String>) -> Value {
        v.map_or(Value::Null, Value::String)
    }

    #[test]
    fn shared_parser_vectors() {
        let v = vectors();
        for row in rows(&v, "resolv_conf") {
            let got: Vec<Value> = parse_resolv_conf(row[0].as_str().unwrap()).into_iter().map(Value::String).collect();
            assert_eq!(Value::Array(got), row[1], "resolv_conf {:?}", row[0]);
        }
        for row in rows(&v, "krb5_default_realm") {
            assert_eq!(opt(parse_krb5_default_realm(row[0].as_str().unwrap())), row[1], "krb5 {:?}", row[0]);
        }
        for row in rows(&v, "git_user_email") {
            assert_eq!(opt(parse_git_user_email(row[0].as_str().unwrap())), row[1], "git {:?}", row[0]);
        }
        for row in rows(&v, "email_domain") {
            let got = row[0].as_str().and_then(email_domain);
            assert_eq!(opt(got), row[1], "email_domain {:?}", row[0]);
        }
    }

    #[test]
    fn shared_matcher_vectors() {
        let v = vectors();
        for row in rows(&v, "match") {
            let kind = match row[0].as_str().unwrap() {
                "domain" => MatchKind::Domain,
                "equals" => MatchKind::Equals,
                "prefix" => MatchKind::Prefix,
                "suffix" => MatchKind::Suffix,
                "contains" => MatchKind::Contains,
                other => panic!("unknown matcher {other}"),
            };
            let ci = row[1].as_bool().unwrap() || kind == MatchKind::Domain;
            let (value, pattern) = (row[2].as_str().unwrap(), row[3].as_str().unwrap());
            let pattern = if ci { pattern.to_ascii_lowercase() } else { pattern.to_string() };
            assert_eq!(matches(kind, ci, value, &pattern), row[4].as_bool().unwrap(), "{row}");
        }
    }
}
