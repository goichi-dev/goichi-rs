use serde::ser::{self, Impossible, Serialize, SerializeStruct};

use super::value::Kind;
use super::{Error, Result};

const NOT_A_STRUCT: &str =
    "a row is written from a struct with named fields, and without #[serde(flatten)]";
const NOT_ONE_VALUE: &str = "holds more than one value: store it as text, such as JSON";

type None<T> = Impossible<T, Error>;

/// The columns of a struct and what it holds for them. The names are the ones serde writes.
pub(super) fn of<T: Serialize + ?Sized>(row: &T) -> Result<Vec<(&'static str, Kind)>> {
    row.serialize(Row)
}

impl ser::Error for Error {
    fn custom<T: std::fmt::Display>(message: T) -> Self {
        Self::misuse(message.to_string())
    }
}

struct Row;

struct Columns(Vec<(&'static str, Kind)>);

struct Column;

impl SerializeStruct for Columns {
    type Ok = Vec<(&'static str, Kind)>;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        name: &'static str,
        value: &T,
    ) -> Result<()> {
        let kind = value
            .serialize(Column)
            .map_err(|err| Error::misuse(format!("column {name} {}", err.message())))?;
        self.0.push((name, kind));
        Ok(())
    }

    fn end(self) -> Result<Self::Ok> {
        Ok(self.0)
    }
}

macro_rules! refuse {
    ($why:expr => $($method:ident($($t:ty),*) -> $out:ty;)*) => {$(
        fn $method(self, $(_: $t),*) -> Result<$out> {
            Err(Error::misuse($why))
        }
    )*};
}

macro_rules! keep {
    ($($method:ident($t:ty) $v:ident => $kind:expr;)*) => {$(
        fn $method(self, $v: $t) -> Result<Kind> {
            Ok($kind)
        }
    )*};
}

macro_rules! refuse_compound {
    ($why:expr, $ok:ty) => {
        type SerializeSeq = None<$ok>;
        type SerializeTuple = None<$ok>;
        type SerializeTupleStruct = None<$ok>;
        type SerializeTupleVariant = None<$ok>;
        type SerializeMap = None<$ok>;
        type SerializeStructVariant = None<$ok>;

        refuse! { $why =>
            serialize_seq(Option<usize>) -> Self::SerializeSeq;
            serialize_tuple(usize) -> Self::SerializeTuple;
            serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct;
            serialize_tuple_variant(&'static str, u32, &'static str, usize) -> Self::SerializeTupleVariant;
            serialize_map(Option<usize>) -> Self::SerializeMap;
            serialize_struct_variant(&'static str, u32, &'static str, usize) -> Self::SerializeStructVariant;
        }

        fn serialize_newtype_variant<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> Result<$ok> {
            Err(Error::misuse($why))
        }

        fn serialize_newtype_struct<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            value: &T,
        ) -> Result<$ok> {
            value.serialize(self)
        }
    };
}

impl ser::Serializer for Row {
    type Ok = Vec<(&'static str, Kind)>;
    type Error = Error;
    type SerializeStruct = Columns;

    refuse_compound!(NOT_A_STRUCT, Self::Ok);

    refuse! { NOT_A_STRUCT =>
        serialize_bool(bool) -> Self::Ok;
        serialize_i8(i8) -> Self::Ok;
        serialize_i16(i16) -> Self::Ok;
        serialize_i32(i32) -> Self::Ok;
        serialize_i64(i64) -> Self::Ok;
        serialize_u8(u8) -> Self::Ok;
        serialize_u16(u16) -> Self::Ok;
        serialize_u32(u32) -> Self::Ok;
        serialize_u64(u64) -> Self::Ok;
        serialize_f32(f32) -> Self::Ok;
        serialize_f64(f64) -> Self::Ok;
        serialize_char(char) -> Self::Ok;
        serialize_str(&str) -> Self::Ok;
        serialize_bytes(&[u8]) -> Self::Ok;
        serialize_none() -> Self::Ok;
        serialize_unit() -> Self::Ok;
        serialize_unit_struct(&'static str) -> Self::Ok;
        serialize_unit_variant(&'static str, u32, &'static str) -> Self::Ok;
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Self::Ok> {
        value.serialize(self)
    }

    fn serialize_struct(self, _: &'static str, len: usize) -> Result<Columns> {
        Ok(Columns(Vec::with_capacity(len)))
    }
}

impl ser::Serializer for Column {
    type Ok = Kind;
    type Error = Error;
    type SerializeStruct = None<Kind>;

    refuse_compound!(NOT_ONE_VALUE, Kind);

    keep! {
        serialize_bool(bool) v => Kind::Integer(v.into());
        serialize_i8(i8) v => Kind::Integer(v.into());
        serialize_i16(i16) v => Kind::Integer(v.into());
        serialize_i32(i32) v => Kind::Integer(v.into());
        serialize_i64(i64) v => Kind::Integer(v.into());
        serialize_i128(i128) v => Kind::Integer(v);
        serialize_u8(u8) v => Kind::Integer(v.into());
        serialize_u16(u16) v => Kind::Integer(v.into());
        serialize_u32(u32) v => Kind::Integer(v.into());
        serialize_u64(u64) v => Kind::Integer(v.into());
        serialize_f32(f32) v => Kind::Real(v.into());
        serialize_f64(f64) v => Kind::Real(v);
        serialize_char(char) v => Kind::Text(v.into());
        serialize_str(&str) v => Kind::Text(v.to_owned());
        serialize_bytes(&[u8]) v => Kind::Blob(v.to_vec());
    }

    fn serialize_none(self) -> Result<Kind> {
        Ok(Kind::Null)
    }

    fn serialize_unit(self) -> Result<Kind> {
        Ok(Kind::Null)
    }

    fn serialize_unit_struct(self, _: &'static str) -> Result<Kind> {
        Ok(Kind::Null)
    }

    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<Kind> {
        Ok(Kind::Text(variant.to_owned()))
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Kind> {
        value.serialize(self)
    }

    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct> {
        Err(Error::misuse(NOT_ONE_VALUE))
    }
}
