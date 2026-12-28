use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use serde::de::value::{CowStrDeserializer, MapDeserializer, SeqDeserializer};
use serde::de::{self, DeserializeOwned, IntoDeserializer, Visitor};
use serde::forward_to_deserialize_any;

use crate::{Error, Result};

const LONGEST_NAME: usize = 64;

type Text<'a> = Cow<'a, str>;
type Read<T> = std::result::Result<T, Fault>;

/// Reads the fields of a form or a query into `T`. The answer to a bad one names the field but
/// not what the client sent.
pub(crate) fn read<'a, T: DeserializeOwned>(
    pairs: impl Iterator<Item = (Text<'a>, Text<'a>)>,
) -> Result<T> {
    read_values(pairs, false)
}

/// Reads headers into `T`: a list takes the elements of every line, which are separated by commas.
pub(crate) fn read_headers<'a, T: DeserializeOwned>(
    pairs: impl Iterator<Item = (Text<'a>, Text<'a>)>,
) -> Result<T> {
    read_values(pairs, true)
}

fn read_values<'a, T: DeserializeOwned>(
    pairs: impl Iterator<Item = (Text<'a>, Text<'a>)>,
    commas: bool,
) -> Result<T> {
    let mut fields: Vec<Values<'a>> = Vec::new();
    let mut seen: BTreeMap<Text<'a>, usize> = BTreeMap::new();
    for (name, value) in pairs {
        if let Some(&i) = seen.get(&name) {
            fields[i].values.push(value);
        } else {
            seen.insert(name.clone(), fields.len());
            fields.push(Values {
                name,
                values: vec![value],
                commas,
            });
        }
    }
    let fields = fields.into_iter().map(|v| (One(v.name.clone()), v));
    T::deserialize(MapDeserializer::new(fields)).map_err(|fault| Error::bad_request(fault.0))
}

#[derive(Debug)]
pub(crate) struct Fault(String);

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fault {}

impl de::Error for Fault {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self("invalid value".into())
    }

    fn missing_field(field: &'static str) -> Self {
        Self(format!("missing field {field}"))
    }
}

/// One text, read as whatever the field is.
struct One<'a>(Text<'a>);

/// Every value sent for one field, in order.
struct Values<'a> {
    name: Text<'a>,
    values: Vec<Text<'a>>,
    commas: bool,
}

impl<'a> Values<'a> {
    fn named<T>(self, read: impl FnOnce(Vec<Text<'a>>) -> Read<T>) -> Read<T> {
        read(self.values).map_err(|fault| {
            if self.name.len() > LONGEST_NAME || self.name.chars().any(char::is_control) {
                return fault;
            }
            Fault(format!("invalid value for field {}", self.name))
        })
    }
}

fn elements<'a>(lines: &[Text<'a>]) -> Vec<Text<'a>> {
    lines
        .iter()
        .flat_map(|line| line.split(','))
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| Cow::Owned(item.to_owned()))
        .collect()
}

/// JSON has no `NaN` and no infinity, so a form has none either.
fn finite(ok: bool) -> Read<()> {
    if ok {
        return Ok(());
    }
    Err(de::Error::custom("not finite"))
}

fn first(values: Vec<Text<'_>>) -> One<'_> {
    One(values.into_iter().next().unwrap_or_default())
}

impl<'de> IntoDeserializer<'de, Fault> for One<'de> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> IntoDeserializer<'de, Fault> for Values<'de> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

macro_rules! parsed {
    ($($method:ident $visit:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
            visitor.$visit(self.0.parse().map_err(de::Error::custom)?)
        }
    )*};
}

macro_rules! first_of {
    ($($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
            self.named(|values| first(values).$method(visitor))
        }
    )*};
}

impl<'de> de::Deserializer<'de> for One<'de> {
    type Error = Fault;

    parsed! {
        deserialize_i8 visit_i8
        deserialize_i16 visit_i16
        deserialize_i32 visit_i32
        deserialize_i64 visit_i64
        deserialize_i128 visit_i128
        deserialize_u8 visit_u8
        deserialize_u16 visit_u16
        deserialize_u32 visit_u32
        deserialize_u64 visit_u64
        deserialize_u128 visit_u128
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        let n: f32 = self.0.parse().map_err(de::Error::custom)?;
        finite(n.is_finite())?;
        visitor.visit_f32(n)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        let n: f64 = self.0.parse().map_err(de::Error::custom)?;
        finite(n.is_finite())?;
        visitor.visit_f64(n)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match &*self.0 {
            "1" | "t" | "T" | "true" | "TRUE" | "True" => visitor.visit_bool(true),
            "0" | "f" | "F" | "false" | "FALSE" | "False" => visitor.visit_bool(false),
            _ => Err(de::Error::custom("bool")),
        }
    }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
            Cow::Owned(s) => visitor.visit_string(s),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        if self.0.is_empty() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Read<V::Value> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Read<V::Value> {
        let text: CowStrDeserializer<'de, Fault> = self.0.into_deserializer();
        text.deserialize_enum(name, variants, visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        visitor.visit_unit()
    }

    forward_to_deserialize_any! {
        char str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier
    }
}

impl<'de> de::Deserializer<'de> for Values<'de> {
    type Error = Fault;

    first_of! {
        deserialize_str deserialize_string deserialize_char deserialize_bytes deserialize_byte_buf
        deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64
        deserialize_i128 deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_u128
        deserialize_f32 deserialize_f64
    }

    /// Without a type to read, as in a field with `#[serde(flatten)]`, one value is a text and
    /// several are a list, so that none is dropped.
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        if self.values.len() > 1 {
            return self.deserialize_seq(visitor);
        }
        self.named(|values| first(values).deserialize_any(visitor))
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        let commas = self.commas;
        self.named(|mut values| {
            if commas {
                values = elements(&values);
            }
            let mut items = SeqDeserializer::new(values.into_iter().map(One));
            let value = visitor.visit_seq(&mut items)?;
            items.end()?;
            Ok(value)
        })
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, visitor: V) -> Read<V::Value> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        if self.values.iter().all(|v| v.is_empty()) {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Read<V::Value> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Read<V::Value> {
        self.named(|values| first(values).deserialize_enum(name, variants, visitor))
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        visitor.visit_unit()
    }

    forward_to_deserialize_any! {
        unit unit_struct tuple_struct map struct identifier
    }
}
