use std::borrow::Cow;

use super::{Error, MAX_BYTES, Result};

const MAX_SAFE: i128 = (1 << 53) - 1;

/// A value of a statement: a number, a `bool`, text, bytes, or an `Option` of one, where
/// `None` is `NULL`.
#[derive(Clone, Debug, PartialEq)]
pub struct Value(pub(super) Kind);

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Kind {
    Null,
    Integer(i128),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
    Refused(&'static str),
}

impl Kind {
    /// Refuses what D1 would store as something else without a word.
    pub(super) fn check(&self) -> std::result::Result<(), &'static str> {
        match self {
            Self::Integer(n) if !is_safe(*n) => {
                Err("is an integer above 2^53, which D1 rounds: keep it as text")
            }
            Self::Real(n) if !n.is_finite() => {
                Err("is not a finite number, which D1 stores as NULL")
            }
            Self::Text(s) if s.len() > MAX_BYTES => Err("is over the 2 MB that D1 takes"),
            Self::Blob(b) if b.len() > MAX_BYTES => Err("is over the 2 MB that D1 takes"),
            Self::Refused(why) => Err(why),
            _ => Ok(()),
        }
    }
}

pub(super) fn is_safe(n: i128) -> bool {
    (-MAX_SAFE..=MAX_SAFE).contains(&n)
}

macro_rules! values {
    ($($t:ty, $v:ident => $kind:expr;)*) => {$(
        impl From<$t> for Value {
            fn from($v: $t) -> Self {
                Self($kind)
            }
        }
    )*};
}

values! {
    i8, v => Kind::Integer(v.into());
    i16, v => Kind::Integer(v.into());
    i32, v => Kind::Integer(v.into());
    i64, v => Kind::Integer(v.into());
    u8, v => Kind::Integer(v.into());
    u16, v => Kind::Integer(v.into());
    u32, v => Kind::Integer(v.into());
    u64, v => Kind::Integer(v.into());
    isize, v => Kind::Integer(v as i128);
    usize, v => Kind::Integer(v as i128);
    f32, v => Kind::Real(v.into());
    f64, v => Kind::Real(v);
    bool, v => Kind::Integer(v.into());
    String, v => Kind::Text(v);
    &str, v => Kind::Text(v.to_owned());
    &String, v => Kind::Text(v.clone());
    Cow<'_, str>, v => Kind::Text(v.into_owned());
    Vec<u8>, v => Kind::Blob(v);
    &[u8], v => Kind::Blob(v.to_vec());
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self(Kind::Null), Into::into)
    }
}

/// A list as one value, for a condition such as `id IN (SELECT value FROM json_each(?))`. A
/// statement takes 100 values and a list written this way counts as one of them.
pub fn list<T: Into<Value>>(items: impl IntoIterator<Item = T>) -> Value {
    let kinds: Vec<Kind> = items.into_iter().map(|item| item.into().0).collect();
    Value(match json(&kinds) {
        Ok(text) => Kind::Text(text),
        Err(why) => Kind::Refused(why),
    })
}

/// The pattern that finds `text` anywhere, for `name LIKE ? ESCAPE '\'`: `%` and `_` in it
/// stand for themselves.
pub fn contains(text: &str) -> Value {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('%');
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    Value(Kind::Text(out))
}

fn json(kinds: &[Kind]) -> std::result::Result<String, &'static str> {
    let mut out = String::from("[");
    for (i, kind) in kinds.iter().enumerate() {
        kind.check()?;
        if i > 0 {
            out.push(',');
        }
        match kind {
            Kind::Null => out.push_str("null"),
            Kind::Integer(n) => out.push_str(&n.to_string()),
            Kind::Real(n) => out.push_str(&serde_json::json!(n).to_string()),
            Kind::Text(s) if s.contains('\0') => {
                return Err("holds a NUL character, at which SQLite cuts a text of a list");
            }
            Kind::Text(s) => out.push_str(&serde_json::json!(s).to_string()),
            Kind::Blob(_) => return Err("is bytes, which a list cannot hold"),
            Kind::Refused(why) => return Err(why),
        }
    }
    out.push(']');
    Ok(out)
}

pub(super) fn json_rows(rows: &[Vec<Kind>], columns: &[&str]) -> Result<String> {
    let mut out = String::from("[");
    for (i, row) in rows.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json(row).map_err(|why| {
            let bad = row
                .iter()
                .position(|k| json(std::slice::from_ref(k)).is_err());
            let column = bad.and_then(|at| columns.get(at)).unwrap_or(&"?");
            Error::misuse(format!("row {i}: column {column} {why}"))
        })?);
    }
    out.push(']');
    Ok(out)
}
