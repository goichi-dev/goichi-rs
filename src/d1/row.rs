use std::fmt;

use serde::de::value::{SeqDeserializer, StrDeserializer};
use serde::de::{
    self, Deserialize, DeserializeOwned, DeserializeSeed, Deserializer, IntoDeserializer,
    MapAccess, SeqAccess, Unexpected, Visitor,
};
use serde::forward_to_deserialize_any;

use super::value::{Kind, is_safe};
use super::{Error, Result};

const ROUNDED: &str =
    "is a number above 2^53, which D1 may have rounded: read it as text with CAST(... AS TEXT)";

type Read<T> = std::result::Result<T, Fault>;

/// Reads the rows of an answer. A struct takes the columns by name, a tuple by place, and
/// anything else needs a query with one column.
pub(super) fn read<T: DeserializeOwned>(names: &[String], rows: Vec<Vec<Kind>>) -> Result<Vec<T>> {
    for (i, name) in names.iter().enumerate() {
        if names[..i].contains(name) {
            return Err(Error::misuse(format!(
                "two columns are named {name}: name them apart with AS"
            )));
        }
    }
    rows.into_iter()
        .map(|cells| {
            if cells.len() != names.len() {
                return Err(Error::misuse("a row without a value for each column"));
            }
            T::deserialize(Row { names, cells }).map_err(|fault| Error::misuse(fault.0))
        })
        .collect()
}

/// One value as D1 gives it.
pub(super) struct Cell(pub(super) Kind);

impl<'de> Deserialize<'de> for Cell {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Kind;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a value of SQLite")
            }

            fn visit_unit<E>(self) -> std::result::Result<Kind, E> {
                Ok(Kind::Null)
            }

            fn visit_bool<E>(self, v: bool) -> std::result::Result<Kind, E> {
                Ok(Kind::Integer(v.into()))
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Kind, E> {
                Ok(Kind::Integer(v.into()))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Kind, E> {
                Ok(Kind::Integer(v.into()))
            }

            fn visit_f64<E>(self, v: f64) -> std::result::Result<Kind, E> {
                Ok(Kind::Real(v))
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Kind, E> {
                Ok(Kind::Text(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> std::result::Result<Kind, E> {
                Ok(Kind::Text(v))
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> std::result::Result<Kind, E> {
                Ok(Kind::Blob(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Kind, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = seq.next_element()? {
                    bytes.push(byte);
                }
                Ok(Kind::Blob(bytes))
            }
        }
        deserializer.deserialize_any(Any).map(Self)
    }
}

/// Why a row does not fit. It names the column and the types, never what the row holds.
#[derive(Debug)]
pub(super) struct Fault(String);

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fault {}

impl de::Error for Fault {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self(message.to_string())
    }

    fn invalid_type(found: Unexpected<'_>, wanted: &dyn de::Expected) -> Self {
        Self(format!(
            "is {}, and the field takes {wanted}",
            kind_of(found)
        ))
    }

    fn invalid_value(_: Unexpected<'_>, wanted: &dyn de::Expected) -> Self {
        Self(format!("does not fit the field, which takes {wanted}"))
    }

    fn unknown_variant(_: &str, variants: &'static [&'static str]) -> Self {
        Self(format!("is none of {}", variants.join(", ")))
    }

    fn missing_field(name: &'static str) -> Self {
        Self(format!("the query has no column {name}"))
    }
}

fn kind_of(found: Unexpected<'_>) -> &'static str {
    match found {
        Unexpected::Unit | Unexpected::Option => "NULL",
        Unexpected::Bool(_) => "a bool",
        Unexpected::Signed(_) | Unexpected::Unsigned(_) => "an integer",
        Unexpected::Float(_) => "a number with a fraction",
        Unexpected::Str(_) | Unexpected::Char(_) => "text",
        Unexpected::Bytes(_) | Unexpected::Seq => "bytes",
        _ => "another type",
    }
}

struct Row<'a> {
    names: &'a [String],
    cells: Vec<Kind>,
}

impl Row<'_> {
    fn only(mut self) -> Read<Cell> {
        match (self.cells.pop(), self.cells.is_empty()) {
            (Some(cell), true) => Ok(Cell(cell)),
            _ => Err(Fault(format!(
                "the query has {} columns, and what it is read into takes one",
                self.names.len()
            ))),
        }
    }
}

struct Named<'a> {
    names: std::slice::Iter<'a, String>,
    cells: std::vec::IntoIter<Kind>,
    now: &'a str,
}

impl<'de> MapAccess<'de> for Named<'_> {
    type Error = Fault;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Read<Option<K::Value>> {
        let Some(name) = self.names.next() else {
            return Ok(None);
        };
        self.now = name;
        let name: StrDeserializer<'_, Fault> = name.as_str().into_deserializer();
        seed.deserialize(name).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Read<V::Value> {
        let cell = Cell(self.cells.next().unwrap_or(Kind::Null));
        seed.deserialize(cell)
            .map_err(|fault| Fault(format!("column {} {fault}", self.now)))
    }
}

macro_rules! from_the_only_one {
    ($($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
            self.only()?.$method(visitor)
        }
    )*};
}

impl<'de> Deserializer<'de> for Row<'_> {
    type Error = Fault;

    from_the_only_one! {
        deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64 deserialize_i128
        deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_u128 deserialize_f32
        deserialize_f64 deserialize_char deserialize_str deserialize_string deserialize_bytes
        deserialize_byte_buf deserialize_unit deserialize_identifier
    }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        visitor.visit_map(Named {
            names: self.names.iter(),
            cells: self.cells.into_iter(),
            now: "",
        })
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        if self.cells == [Kind::Null] {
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

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        let columns = self.cells.len();
        let mut cells = SeqDeserializer::new(self.cells.into_iter().map(Cell));
        let value = visitor.visit_seq(&mut cells)?;
        cells.end().map_err(|_: Fault| {
            Fault(format!(
                "the query has {columns} columns, and the tuple fewer"
            ))
        })?;
        Ok(value)
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, visitor: V) -> Read<V::Value> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        visitor: V,
    ) -> Read<V::Value> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Read<V::Value> {
        self.only()?.deserialize_enum(name, variants, visitor)
    }

    forward_to_deserialize_any! { map struct unit_struct ignored_any }
}

impl<'de> IntoDeserializer<'de, Fault> for Cell {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl Cell {
    fn wrong<T>(&self, wanted: &dyn de::Expected) -> Read<T> {
        let found = match &self.0 {
            Kind::Null => Unexpected::Unit,
            Kind::Integer(_) => Unexpected::Signed(0),
            Kind::Real(_) => Unexpected::Float(0.0),
            Kind::Text(_) => Unexpected::Str(""),
            Kind::Blob(_) | Kind::Refused(_) => Unexpected::Bytes(b""),
        };
        Err(de::Error::invalid_type(found, wanted))
    }

    fn integer<'de, V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Kind::Integer(n) if is_safe(n) => visitor.visit_i64(n as i64),
            Kind::Integer(_) => Err(Fault(ROUNDED.into())),
            Kind::Real(n) if n.fract() == 0.0 => Err(Fault(ROUNDED.into())),
            _ => self.wrong(&visitor),
        }
    }

    fn real<'de, V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Kind::Integer(n) => visitor.visit_f64(n as f64),
            Kind::Real(n) => visitor.visit_f64(n),
            _ => self.wrong(&visitor),
        }
    }

    fn text<'de, V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Kind::Text(s) => visitor.visit_string(s),
            _ => self.wrong(&visitor),
        }
    }
}

macro_rules! cell {
    ($read:ident: $($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
            self.$read(visitor)
        }
    )*};
}

impl<'de> Deserializer<'de> for Cell {
    type Error = Fault;

    cell! { integer:
        deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64 deserialize_i128
        deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_u128
    }
    cell! { real: deserialize_f32 deserialize_f64 }
    cell! { text: deserialize_char deserialize_str deserialize_string deserialize_identifier }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Kind::Null => visitor.visit_unit(),
            Kind::Integer(_) => self.integer(visitor),
            Kind::Real(n) if n.fract() == 0.0 => Err(Fault(ROUNDED.into())),
            Kind::Real(n) => visitor.visit_f64(n),
            Kind::Text(s) => visitor.visit_string(s),
            Kind::Blob(b) => visitor.visit_byte_buf(b),
            Kind::Refused(why) => Err(Fault(why.into())),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Kind::Integer(0) => visitor.visit_bool(false),
            Kind::Integer(1) => visitor.visit_bool(true),
            Kind::Integer(_) => Err(Fault(
                "is neither 0 nor 1, and the field takes a bool".into(),
            )),
            _ => self.wrong(&visitor),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Kind::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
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
        match self.0 {
            Kind::Text(s) => {
                let text: de::value::StringDeserializer<Fault> = s.into_deserializer();
                text.deserialize_enum(name, variants, visitor)
            }
            _ => self.wrong(&visitor),
        }
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Kind::Blob(b) => visitor.visit_byte_buf(b),
            _ => self.wrong(&visitor),
        }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Kind::Blob(b) => visitor.visit_seq(SeqDeserializer::new(b.into_iter())),
            _ => self.wrong(&visitor),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, visitor: V) -> Read<V::Value> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        visitor.visit_unit()
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Read<V::Value> {
        match self.0 {
            Kind::Null => visitor.visit_unit(),
            _ => self.wrong(&visitor),
        }
    }

    forward_to_deserialize_any! { unit_struct tuple_struct map struct }
}
