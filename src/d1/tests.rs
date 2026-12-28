use serde::{Deserialize, Serialize};

use super::row::{Cell, read};
use super::value::Kind::{self, Blob, Integer, Null, Real, Text};
use super::{Db, Error, ErrorKind, Query, contains, guard, list};

fn text(s: &str) -> Kind {
    Text(s.into())
}

fn row<T: serde::de::DeserializeOwned>(columns: &[(&str, Kind)]) -> Result<T, String> {
    let names: Vec<String> = columns.iter().map(|(n, _)| (*n).to_owned()).collect();
    let cells = columns.iter().map(|(_, k)| k.clone()).collect();
    read::<T>(&names, vec![cells])
        .map(|mut rows| rows.remove(0))
        .map_err(|err| err.message().to_owned())
}

fn why(query: Query<'_>) -> String {
    query.check().unwrap_err().message().to_owned()
}

#[derive(Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Open,
    Paid,
}

#[derive(Debug, PartialEq, Deserialize, Serialize)]
struct Id(i64);

#[derive(Debug, PartialEq, Deserialize, Serialize)]
struct Order {
    id: Id,
    #[serde(rename = "customer_name")]
    customer: String,
    total: f64,
    paid: bool,
    status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

fn order() -> Order {
    Order {
        id: Id(7),
        customer: "ก'; DROP".into(),
        total: 2.5,
        paid: true,
        status: Status::Open,
        note: None,
    }
}

#[test]
fn a_struct_is_written_and_read_by_its_names() {
    let db = Db(());
    let query = db.insert("orders", &order());
    query.check().unwrap();
    assert_eq!(
        query.sql,
        r#"INSERT INTO "orders" ("id", "customer_name", "total", "paid", "status") VALUES (?, ?, ?, ?, ?)"#
    );
    let kinds = [
        Integer(7),
        text("ก'; DROP"),
        Real(2.5),
        Integer(1),
        text("open"),
    ];
    assert_eq!(query.values, kinds);

    let names = [
        "id",
        "customer_name",
        "total",
        "paid",
        "status",
        "note",
        "x",
    ];
    let cells = kinds.into_iter().chain([Null, Integer(1)]);
    let columns: Vec<_> = names.into_iter().zip(cells).collect();
    assert_eq!(row::<Order>(&columns), Ok(order()));

    let query = db.update("a\"b", &order(), "id = ?").bind(7);
    assert!(
        query
            .sql
            .starts_with(r#"UPDATE "a""b" SET "id" = ?, "customer_name" = ?"#)
    );
    assert!(query.sql.ends_with(r#""status" = ? WHERE id = ?"#));
    assert_eq!(query.values.len(), 6);
}

#[test]
fn rows_go_in_one_statement() {
    let db = Db(());
    let query = db.insert_all("t", &[order(), order()]);
    query.check().unwrap();
    assert_eq!(
        query.sql,
        r#"INSERT INTO "t" ("id", "customer_name", "total", "paid", "status") SELECT value ->> 0, value ->> 1, value ->> 2, value ->> 3, value ->> 4 FROM json_each(?) WHERE true"#
    );
    let one = r#"[7,"ก'; DROP",2.5,1,"open"]"#;
    assert_eq!(query.values, [text(&format!("[{one},{one}]"))]);

    let mut other = order();
    other.note = Some("n".into());
    assert!(why(db.insert_all("t", &[order(), other])).starts_with("row 1 has other columns"));
    let none: [Order; 0] = [];
    assert!(why(db.insert_all("t", &none)).starts_with("there are no rows"));
    let mut nan = order();
    nan.total = f64::NAN;
    assert!(
        why(db.insert_all("t", &[order(), nan])).starts_with("row 1: column total is not a finite")
    );
    let mut nul = order();
    nul.customer = "a\0b".into();
    assert!(why(db.insert_all("t", &[nul])).starts_with("row 0: column customer_name holds a NUL"));
}

#[test]
fn only_a_struct_of_single_values_is_a_row() {
    #[derive(Serialize)]
    struct Holds<T> {
        v: T,
    }
    #[derive(Serialize)]
    struct Flat {
        #[serde(flatten)]
        inner: Holds<i32>,
    }
    #[derive(Serialize)]
    struct Nothing {}
    let db = Db(());
    let map = std::collections::BTreeMap::from([("is_admin", true)]);
    assert!(why(db.insert("t", &map)).starts_with("a row is written from a struct"));
    assert!(why(db.insert("t", &serde_json::json!({"a": 1}))).starts_with("a row is written"));
    assert!(
        why(db.insert(
            "t",
            &Flat {
                inner: Holds { v: 1 }
            }
        ))
        .starts_with("a row is written")
    );
    assert!(why(db.insert("t", &[Holds { v: 1 }])).starts_with("a row is written"));
    assert!(why(db.insert("t", &Holds { v: vec![1] })).starts_with("column v holds more than one"));
    assert!(why(db.insert("t", &Holds { v: order() })).starts_with("column v holds more than one"));
    assert!(why(db.insert("t", &Nothing {})).starts_with("the row has no columns"));
    assert!(why(db.update("t", &Nothing {}, "id = 1")).starts_with("the patch has no columns"));
    assert!(why(db.update("t", &Holds { v: 1 }, " ")).starts_with("an update needs a condition"));
    assert_eq!(
        why(db.insert("t", &Holds { v: 1_i64 << 53 })),
        "value 1 is an integer above 2^53, which D1 rounds: keep it as text"
    );
}

#[test]
fn values_that_d1_would_change_are_refused() {
    let db = Db(());
    let bound = |v: super::Value| db.query("SELECT ?").bind(v);
    for good in [
        9007199254740991_i64.into(),
        (-9007199254740991_i64).into(),
        0.1.into(),
        "".into(),
        None::<i64>.into(),
        Some("a").into(),
        vec![0_u8, 255].into(),
        list([1, 2]),
        list(["a\"b", "ก"]),
        list(Vec::<i64>::new()),
    ] {
        bound(good).check().unwrap();
    }
    for bad in [
        9007199254740992_i64.into(),
        i64::MIN.into(),
        u64::MAX.into(),
        f64::NAN.into(),
        f64::INFINITY.into(),
        "x".repeat(2_000_001).into(),
        list([1_i64 << 60]),
        list([f64::NAN]),
        list([vec![1_u8]]),
        list(["a\0"]),
    ] {
        assert!(why(bound(bad)).starts_with("value 1 "));
    }
    assert_eq!(list([Some(1), None]).0, text("[1,null]"));
    assert_eq!(list(["a\"b", "ก"]).0, text(r#"["a\"b","ก"]"#));
    assert_eq!(contains(r"50%_\").0, text(r"%50\%\_\\%"));

    let many = (0..101).fold(db.query("SELECT 1"), |q, i| q.bind(i));
    assert!(why(many).starts_with("the statement has 101 values"));
}

#[test]
fn parts_are_added_with_their_values() {
    let db = Db(());
    let query = db
        .query("SELECT id FROM t WHERE a = ?")
        .bind(1)
        .push_if(Some("x"), " AND b = ?")
        .push_if(None::<i64>, " AND c = ?")
        .push(" ORDER BY id")
        .page(3, 20);
    query.check_read().unwrap();
    assert_eq!(
        query.sql,
        "SELECT id FROM t WHERE a = ? AND b = ? ORDER BY id LIMIT ? OFFSET ?"
    );
    assert_eq!(
        query.values,
        [Integer(1), text("x"), Integer(20), Integer(40)]
    );
    let last = db.query("").page(u32::MAX, u32::MAX);
    assert!(
        last.check()
            .unwrap_err()
            .message()
            .starts_with("value 2 is an integer above")
    );
    assert!(why(db.query("").page(0, 1)).starts_with("pages are counted from 1"));
    assert!(why(db.query("").page(1, 0)).starts_with("pages are counted from 1"));

    assert!(why(db.query("SELECT 1").must_change()).starts_with("must_change is for a statement"));
    let delete = db.query("\n delete FROM t").must_change();
    delete.check().unwrap();
    assert!(delete.check_read().is_err());
}

#[test]
fn a_row_that_does_not_fit_names_the_column_and_not_the_value() {
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct V<T> {
        v: T,
    }
    fn bad<T: serde::de::DeserializeOwned + std::fmt::Debug>(v: Kind) -> String {
        row::<V<T>>(&[("v", v)]).unwrap_err()
    }
    assert_eq!(
        bad::<i64>(Null),
        "column v is NULL, and the field takes i64"
    );
    assert_eq!(
        bad::<i64>(text("secret")),
        "column v is text, and the field takes i64"
    );
    assert_eq!(
        bad::<i64>(Real(1.5)),
        "column v is a number with a fraction, and the field takes i64"
    );
    assert_eq!(
        bad::<u8>(Integer(256)),
        "column v does not fit the field, which takes u8"
    );
    assert_eq!(
        bad::<String>(Integer(5)),
        "column v is an integer, and the field takes a string"
    );
    assert_eq!(
        bad::<bool>(Integer(2)),
        "column v is neither 0 nor 1, and the field takes a bool"
    );
    assert_eq!(
        bad::<Status>(text("secret")),
        "column v is none of open, paid"
    );
    assert!(bad::<Vec<String>>(text("[]")).starts_with("column v is text, and the field takes"));
    for rounded in [Integer(1 << 53), Real(9007199254740992.0), Real(1e300)] {
        assert!(bad::<i64>(rounded.clone()).starts_with("column v is a number above 2^53"));
        assert!(bad::<serde_json::Value>(rounded).starts_with("column v is a number above 2^53"));
    }
    assert_eq!(row::<V<f64>>(&[("v", Real(1e300))]).unwrap().v, 1e300);
    assert_eq!(row::<V<f64>>(&[("v", Integer(5))]).unwrap().v, 5.0);
    assert_eq!(
        row::<V<Vec<u8>>>(&[("v", Blob(vec![0, 255]))]).unwrap().v,
        [0, 255]
    );
    assert_eq!(row::<V<Option<u8>>>(&[("v", Null)]).unwrap().v, None);
    assert_eq!(
        row::<V<i64>>(&[("w", Integer(1))]).unwrap_err(),
        "the query has no column v"
    );
    assert_eq!(row::<V<Option<i64>>>(&[("w", Integer(1))]).unwrap().v, None);
    assert_eq!(
        row::<V<i64>>(&[("v", Integer(1)), ("v", Integer(2))]).unwrap_err(),
        "two columns are named v: name them apart with AS"
    );
}

#[test]
fn a_row_can_be_one_value_or_a_tuple() {
    let one = [("n", Integer(3))];
    assert_eq!(row::<i64>(&one), Ok(3));
    assert_eq!(row::<Option<i64>>(&one), Ok(Some(3)));
    assert_eq!(row::<Option<i64>>(&[("n", Null)]), Ok(None));
    assert_eq!(row::<Id>(&one), Ok(Id(3)));
    assert_eq!(row::<String>(&[("s", text("a"))]), Ok("a".into()));
    assert_eq!(row::<Status>(&[("s", text("paid"))]), Ok(Status::Paid));
    let two = [("n", Integer(3)), ("s", text("a"))];
    assert_eq!(row::<(i64, String)>(&two), Ok((3, "a".into())));
    assert_eq!(
        row::<i64>(&two).unwrap_err(),
        "the query has 2 columns, and what it is read into takes one"
    );
    assert_eq!(
        row::<(i64,)>(&two).unwrap_err(),
        "the query has 2 columns, and the tuple fewer"
    );
    assert!(row::<(i64, String, i64)>(&two).is_err());
    assert_eq!(
        row::<serde_json::Value>(&two),
        Ok(serde_json::json!({"n": 3, "s": "a"}))
    );
}

#[test]
fn a_cell_is_read_from_what_d1_answers() {
    let cells: Vec<Cell> =
        serde_json::from_str(r#"[null, true, 5, -5, 2.5, "a", [0, 255]]"#).unwrap();
    let kinds: Vec<Kind> = cells.into_iter().map(|c| c.0).collect();
    assert_eq!(
        kinds,
        [
            Null,
            Integer(1),
            Integer(5),
            Integer(-5),
            Real(2.5),
            text("a"),
            Blob(vec![0, 255])
        ]
    );
}

#[test]
fn errors_have_a_kind() {
    let kind = |text: &str| Error::of_d1(text.into()).kind();
    assert_eq!(
        kind("D1_ERROR: UNIQUE constraint failed: users.email: SQLITE_CONSTRAINT"),
        ErrorKind::Duplicate
    );
    assert_eq!(
        kind("D1_ERROR: FOREIGN KEY constraint failed: SQLITE_CONSTRAINT"),
        ErrorKind::ForeignKey
    );
    assert_eq!(
        kind("D1_ERROR: NOT NULL constraint failed: users.email"),
        ErrorKind::Refused
    );
    assert_eq!(kind("D1_ERROR: no such table: UNIQUE"), ErrorKind::Other);
    assert_eq!(kind("UNIQUE constraint failed"), ErrorKind::Other);
    let undone = Error::of_d1("D1_ERROR: bad JSON path: 'goichi_d1_row_12': SQLITE_ERROR".into());
    assert_eq!(undone.kind(), ErrorKind::Unchanged);
    assert_eq!(undone.message(), "statement 12 of the batch changed no row");
    assert!(guard(12).contains("'goichi_d1_row_12'"));
    assert_eq!(crate::Error::from(undone).status(), 500);
}
