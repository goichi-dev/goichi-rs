//! What a log may keep of a body: the values of secret names are taken out before it is cut.

use std::collections::HashSet;
use std::sync::Arc;

use serde::de::IgnoredAny;

use crate::context::decode_form;

const MASK: &str = "***";

/// The names whose values a log never keeps, as `plain` writes them: these, all that contain one
/// of `WORDS`, and all that end in "token". goichi in Go has the same.
const NAMES: [&str; 19] = [
    "pwd",
    "passcode",
    "authorization",
    "cookie",
    "setcookie",
    "session",
    "sessionid",
    "jwt",
    "otp",
    "totp",
    "pin",
    "codeverifier",
    "clientassertion",
    "assertion",
    "signature",
    "sig",
    "cvv",
    "cvc",
    "cardnumber",
];
const WORDS: [&str; 7] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "apikey",
    "privatekey",
    "credential",
];

/// A body as `RequestLog` keeps it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeptBody {
    /// The text, with `***` for the values of secret names.
    pub text: String,
    /// Whether something is missing at the end, so that `text` may not be valid JSON. Of a body that is
    /// not valid JSON itself nothing is kept.
    pub cut: bool,
}

#[derive(Clone, Default)]
pub(crate) struct SecretNames(Arc<HashSet<String>>);

fn plain(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

impl SecretNames {
    pub(crate) fn new<I, S>(own: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let own = own.into_iter().map(|n| plain(n.as_ref()));
        Self(Arc::new(own.filter(|n| !n.is_empty()).collect()))
    }

    fn one(&self, name: &str) -> bool {
        let name = plain(name);
        NAMES.contains(&name.as_str())
            || name.ends_with("token")
            || WORDS.iter().any(|w| name.contains(w))
            || self.0.contains(&name)
    }

    /// Whether `name`, or a part of it such as in `user[password]` or `user.password`, is secret.
    pub(crate) fn has(&self, name: &str) -> bool {
        self.one(name)
            || name.contains(['[', ']', '.'])
                && name
                    .split(['[', ']', '.'])
                    .any(|p| !p.is_empty() && self.one(p))
    }

    /// The path with the segments masked that a route takes as a parameter with a secret name.
    pub(crate) fn path(&self, path: &str, route: Option<&str>) -> String {
        let secret = |p: &str| p.strip_prefix(':').is_some_and(|name| self.one(name));
        match route {
            Some(route) if route.split('/').any(secret) => {
                let mut pattern = route.split('/');
                path.split('/')
                    .map(|segment| match pattern.next() {
                        Some(p) if secret(p) && !segment.is_empty() => MASK,
                        _ => segment,
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            }
            _ => path.to_owned(),
        }
    }

    /// What may be kept of a body: nothing for a type whose secrets cannot be told apart.
    pub(crate) fn body(&self, content_type: &str, body: &[u8], limit: usize) -> Option<KeptBody> {
        if body.is_empty() {
            return None;
        }
        let mime = content_type.split(';').next().unwrap_or("").trim();
        let mime = mime.to_ascii_lowercase();
        if mime == "application/json" || mime.ends_with("+json") {
            return Some(self.json(body, limit));
        }
        if mime == "application/x-www-form-urlencoded" {
            return Some(self.form(&String::from_utf8_lossy(body), limit));
        }
        None
    }

    fn json(&self, body: &[u8], limit: usize) -> KeptBody {
        // The scan below holds only for valid JSON.
        let valid = std::str::from_utf8(body)
            .ok()
            .filter(|text| serde_json::from_str::<IgnoredAny>(text).is_ok());
        match valid {
            Some(text) => self.valid_json(text, limit),
            None => KeptBody {
                text: String::new(),
                cut: true,
            },
        }
    }

    fn valid_json(&self, body: &str, limit: usize) -> KeptBody {
        let bytes = body.as_bytes();
        let mut out = Vec::with_capacity(body.len().min(limit) + 16);
        let mut objects = Vec::new();
        let mut name_next = false;
        let mut i = 0;
        while i < bytes.len() && out.len() <= limit {
            match bytes[i] {
                b' ' | b'\t' | b'\r' | b'\n' => i += 1,
                b'"' => {
                    let end = after_string(bytes, i);
                    out.extend_from_slice(&bytes[i..end.min(i + limit + 1)]);
                    let is_name = std::mem::take(&mut name_next);
                    let token = &body[i..end];
                    i = end;
                    if is_name && serde_json::from_str::<String>(token).is_ok_and(|n| self.has(&n))
                    {
                        i = after_value(bytes, i);
                        out.extend_from_slice(b":\"");
                        out.extend_from_slice(MASK.as_bytes());
                        out.push(b'"');
                    }
                }
                c => {
                    match c {
                        b'{' | b'[' => {
                            objects.push(c == b'{');
                            name_next = c == b'{';
                        }
                        b'}' | b']' => {
                            objects.pop();
                            name_next = false;
                        }
                        b',' => name_next = objects.last() == Some(&true),
                        _ => {}
                    }
                    out.push(c);
                    i += 1;
                }
            }
        }
        let rest = !bytes[i..].iter().all(u8::is_ascii_whitespace);
        cut(out, limit, rest)
    }

    /// Masks a query string or a URL-encoded form. There `code` is that of a login with OAuth; in
    /// JSON it mostly is the code of an error.
    pub(crate) fn form(&self, raw: &str, limit: usize) -> KeptBody {
        let mut out = String::new();
        for pair in raw.split('&').filter(|p| !p.is_empty()) {
            if out.len() > limit {
                break;
            }
            if !out.is_empty() {
                out.push('&');
            }
            let Some((name, value)) = pair.split_once('=') else {
                out.push_str(pair);
                continue;
            };
            out.push_str(name);
            out.push('=');
            let name = decode_form(name);
            let secret = name == "code" || self.has(&name);
            out.push_str(if secret { MASK } else { value });
        }
        cut(out.into_bytes(), limit, false)
    }
}

/// Where the string that starts at `i` has ended.
fn after_string(json: &[u8], i: usize) -> usize {
    let mut i = i + 1;
    while i < json.len() {
        match json[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    json.len()
}

/// Where the value has ended that follows a name which ends at `i`.
fn after_value(json: &[u8], mut i: usize) -> usize {
    while i < json.len() && (json[i].is_ascii_whitespace() || json[i] == b':') {
        i += 1;
    }
    let mut depth = 0;
    while i < json.len() {
        match json[i] {
            b'"' => {
                i = after_string(json, i);
                if depth == 0 {
                    return i;
                }
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' if depth == 0 => return i,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            b',' if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    i
}

fn cut(mut text: Vec<u8>, limit: usize, mut cut: bool) -> KeptBody {
    if text.len() > limit {
        text.truncate(limit);
        cut = true;
        if let Err(e) = std::str::from_utf8(&text)
            && e.error_len().is_none()
        {
            text.truncate(e.valid_up_to());
        }
    }
    KeptBody {
        text: String::from_utf8_lossy(&text).into_owned(),
        cut,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_values_of_secret_names_out_of_json() {
        let s = SecretNames::new(["National-ID"]);
        for (body, want, limit, cut) in [
            (
                r#"{"a":1,"password":"x","b":[1,"y",{"accessToken":{"q":["}",1]}}],"c":null}"#,
                r#"{"a":1,"password":"***","b":[1,"y",{"accessToken":"***"}],"c":null}"#,
                999,
                false,
            ),
            (" [ 1 , 2 ] ", "[1,2]", 999, false),
            (
                r#"{"pass\u0077ord" : 12 , "x\"y" : "\\" }"#,
                r#"{"pass\u0077ord":"***","x\"y":"\\"}"#,
                999,
                false,
            ),
            (
                r#"{"nationalId":1,"code":5,"otp":true}"#,
                r#"{"nationalId":"***","code":5,"otp":"***"}"#,
                999,
                false,
            ),
            (
                r#"["password","hunter2"]"#,
                r#"["password","hunter2"]"#,
                999,
                false,
            ),
            (
                r#"{"a":"password","b":"x"}"#,
                r#"{"a":"password","b":"x"}"#,
                999,
                false,
            ),
            (r#"{"password":"hunter2"#, "", 999, true),
            (r#"{"a":1} hunter2"#, "", 999, true),
            (r#"{"password":"hunter2"}"#, r#"{"password""#, 11, true),
            (r#""ภาษาไทย""#, r#""ภา"#, 8, true),
            ("1E700", "1E700", 999, false),
            ("{}", "{}", 2, false),
        ] {
            let got = s.json(body.as_bytes(), limit);
            assert_eq!((got.text.as_str(), got.cut), (want, cut), "{body}");
        }
    }

    #[test]
    fn takes_the_values_of_secret_names_out_of_forms_and_paths() {
        let s = SecretNames::default();
        assert_eq!(
            s.form(
                "a=1&pass%77ord=x&user%5Bpassword%5D=y&code=z&b&client+secret=q",
                999
            )
            .text,
            "a=1&pass%77ord=***&user%5Bpassword%5D=***&code=***&b&client+secret=***"
        );
        assert_eq!(
            s.path("/reset/x/y", Some("/reset/:token/:id")),
            "/reset/***/y"
        );
        assert_eq!(s.path("/reset/x", Some("/reset/:id")), "/reset/x");
        assert_eq!(s.path("/reset/x", None), "/reset/x");
    }
}
