//! Queries to Cloudflare D1 from a Worker: SQL you write, values apart from it, and rows
//! read into your own types.
//!
//! ```ignore
//! use goichi::d1::Db;
//!
//! #[derive(serde::Deserialize, serde::Serialize)]
//! struct Order {
//!     id: i64,
//!     customer: String,
//!     note: Option<String>,
//! }
//!
//! async fn order(c: Context) -> Result<Response> {
//!     let db = Db::of(&c, "DB")?;
//!     let id: i64 = c.param("id").and_then(|id| id.parse().ok()).unwrap_or(0);
//!     let order: Option<Order> = db
//!         .query("SELECT id, customer, note FROM orders WHERE id = ?")
//!         .bind(id)
//!         .one()
//!         .await?;
//!     match order {
//!         Some(order) => c.json(&order),
//!         None => Err(goichi::Error::not_found("order")),
//!     }
//! }
//! ```
//!
//! The text of a statement is `&'static str`, so nothing a client sent can become part of it.
//! What D1 would change without a word is an error, on the way in and on the way out: an
//! integer above 2^53, a number that is not finite, `NULL` or no column at all for a field that is no
//! `Option`, and two columns of one name.
//!
//! D1 knows one type of number, that of JavaScript, so `5` arrives as `5.0`. `insert` and `update` make it
//! whole again. In SQL of your own it matters in three places: where it is divided, joined to a text, or
//! compared with a column of type `TEXT`. Write `CAST(? AS INTEGER)` there, or bind it as text.

mod columns;
mod row;
mod value;

use std::fmt;

use serde::Serialize;

use value::Kind;
pub use value::{Value, list};

const MAX_VALUES: usize = 100;
const MAX_BYTES: usize = 2_000_000;
const TAG: &str = "goichi_d1_row_";

/// The result of a query.
pub type Result<T> = std::result::Result<T, Error>;

/// What went wrong with a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A row with this key or this unique value is there already.
    Duplicate,
    /// A foreign key points at nothing, or something still points at the row.
    ForeignKey,
    /// A column does not take the value: `CHECK`, `NOT NULL` or its type.
    Refused,
    /// A statement marked with `must_change` changed no row.
    Unchanged,
    /// Anything else, such as wrong SQL or a row that does not fit the type it is read into.
    Other,
}

/// Why a query failed. A handler that returns it with `?` answers `500`, and the message goes to
/// the log only; look at `kind` first where a client can cause it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    /// The kind of the error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The message, for a log. It can name tables and columns.
    pub fn message(&self) -> &str {
        &self.message
    }

    fn misuse(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Other,
            message: message.into(),
        }
    }

    /// The kind of an error of D1, which has only its text.
    fn of_d1(message: String) -> Self {
        let text = message.split_once("D1_ERROR: ").map_or("", |(_, t)| t);
        let kind = if text.contains(TAG) {
            ErrorKind::Unchanged
        } else if text.starts_with("UNIQUE constraint failed") {
            ErrorKind::Duplicate
        } else if text.starts_with("FOREIGN KEY constraint failed") {
            ErrorKind::ForeignKey
        } else if [
            "CHECK constraint failed",
            "NOT NULL constraint failed",
            "cannot store ",
            "datatype mismatch",
            "string or blob too big",
        ]
        .iter()
        .any(|start| text.starts_with(start))
        {
            ErrorKind::Refused
        } else {
            ErrorKind::Other
        };
        if kind != ErrorKind::Unchanged {
            return Self { kind, message };
        }
        let at = text.split_once(TAG).map_or("", |(_, rest)| rest);
        let at = at.split(|c: char| !c.is_ascii_digit()).next();
        Self::unchanged(at.and_then(|n| n.parse().ok()))
    }

    fn unchanged(at: Option<usize>) -> Self {
        let which = at.map_or(String::new(), |n| format!(" {n} of the batch"));
        Self {
            kind: ErrorKind::Unchanged,
            message: format!("statement{which} changed no row"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "d1: {}", self.message)
    }
}

impl std::error::Error for Error {}

impl From<Error> for crate::Error {
    fn from(err: Error) -> Self {
        Self::internal(err.to_string())
    }
}

/// What a statement that writes did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Done {
    /// How many rows it wrote or deleted.
    pub changes: u64,
    /// The `rowid` of the last row that was inserted into the database. A statement that inserts none leaves
    /// the one of an earlier statement here: read a new id with `RETURNING id` instead.
    pub last_row_id: i64,
}

/// A database of the Worker, by the name of its binding.
#[derive(Debug)]
pub struct Db(
    #[cfg(target_family = "wasm")] worker::D1Database,
    #[cfg(not(target_family = "wasm"))] (),
);

impl Db {
    /// Starts a statement. Its text is fixed; values go in with `bind`, one for each `?`.
    pub fn query(&self, sql: &'static str) -> Query<'_> {
        self.start(sql.to_owned())
    }

    /// An `INSERT` of one row, whose columns are the fields of the struct `row` by the names serde
    /// writes. A field left out with `#[serde(skip_serializing_if = "...")]` gets the default of its column. Go on with `push`
    /// for `ON CONFLICT` or `RETURNING`:
    ///
    /// ```ignore
    /// let id: Option<i64> = db.insert("orders", &new).push(" RETURNING id").one().await?;
    /// ```
    pub fn insert<T: Serialize + ?Sized>(&self, table: &'static str, row: &T) -> Query<'_> {
        let mut query = self.start(String::new());
        match columns::of(row) {
            Ok(columns) if columns.is_empty() => query.fail("the row has no columns to write"),
            Ok(columns) => {
                let names: Vec<_> = columns.iter().map(|(name, _)| *name).collect();
                let places: Vec<_> = columns.iter().map(|(_, kind)| kind.place()).collect();
                query.sql = format!(
                    "INSERT INTO {} ({}) VALUES ({})",
                    quoted(table),
                    names_of(&names),
                    places.join(", ")
                );
                query.values = columns.into_iter().map(|(_, kind)| kind).collect();
            }
            Err(err) => query.fail(err.message),
        }
        query
    }

    /// An `INSERT` of any number of rows in one statement, up to 2 MB: all of them are written or
    /// none. Every row must have the same columns. No rows at all is an error, and so is a field that
    /// holds bytes.
    pub fn insert_all<'r, T: Serialize + 'r>(
        &self,
        table: &'static str,
        rows: impl IntoIterator<Item = &'r T>,
    ) -> Query<'_> {
        let mut query = self.start(String::new());
        match insert_all(table, rows.into_iter().map(columns::of)) {
            Ok((sql, rows)) => {
                query.sql = sql;
                query.values = vec![Kind::Text(rows)];
            }
            Err(err) => query.fail(err.message),
        }
        query
    }

    /// An `UPDATE` that writes the fields of the struct `patch` to the rows that `condition`
    /// finds, whose values follow with `bind`. A field that is `None` writes `NULL`; leave it out
    /// with `#[serde(skip_serializing_if = "Option::is_none")]` to keep what the row has.
    ///
    /// ```ignore
    /// db.update("orders", &patch, "id = ? AND shop = ?").bind(id).bind(shop).run().await?;
    /// ```
    pub fn update<T: Serialize + ?Sized>(
        &self,
        table: &'static str,
        patch: &T,
        condition: &'static str,
    ) -> Query<'_> {
        let mut query = self.start(String::new());
        match columns::of(patch) {
            Ok(columns) if columns.is_empty() => query.fail("the patch has no columns to write"),
            Ok(_) if condition.trim().is_empty() => query.fail("an update needs a condition"),
            Ok(columns) => {
                let set: Vec<_> = columns
                    .iter()
                    .map(|(name, kind)| format!("{} = {}", quoted(name), kind.place()))
                    .collect();
                query.sql = format!(
                    "UPDATE {} SET {} WHERE {condition}",
                    quoted(table),
                    set.join(", ")
                );
                query.values = columns.into_iter().map(|(_, kind)| kind).collect();
            }
            Err(err) => query.fail(err.message),
        }
        query
    }

    fn start(&self, sql: String) -> Query<'_> {
        Query {
            db: self,
            sql,
            values: Vec::new(),
            must_change: false,
            fault: None,
        }
    }
}

fn insert_all(
    table: &str,
    rows: impl Iterator<Item = Result<Vec<(&'static str, Kind)>>>,
) -> Result<(String, String)> {
    let mut names: Vec<&'static str> = Vec::new();
    let mut lines = Vec::new();
    for (i, row) in rows.enumerate() {
        let (columns, kinds): (Vec<_>, Vec<_>) = row?.into_iter().unzip();
        if i == 0 {
            names = columns;
        } else if names != columns {
            return Err(Error::misuse(format!(
                "row {i} has other columns than row 0: write them in two statements"
            )));
        }
        lines.push(kinds);
    }
    if names.is_empty() {
        return Err(Error::misuse("there are no rows, or no columns, to write"));
    }
    let values: Vec<_> = (0..names.len()).map(|i| format!("value ->> {i}")).collect();
    let sql = format!(
        "INSERT INTO {} ({}) SELECT {} FROM json_each(?) WHERE true",
        quoted(table),
        names_of(&names),
        values.join(", ")
    );
    Ok((sql, value::json_rows(&lines, &names)?))
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn names_of(names: &[&str]) -> String {
    let names: Vec<_> = names.iter().map(|name| quoted(name)).collect();
    names.join(", ")
}

/// A statement and its values. Nothing is sent before `one`, `all`, `run` or `Db::batch`.
#[derive(Clone, Debug)]
#[must_use = "a query does nothing until it is run"]
pub struct Query<'a> {
    #[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
    db: &'a Db,
    sql: String,
    values: Vec<Kind>,
    must_change: bool,
    fault: Option<String>,
}

impl Query<'_> {
    /// The value of the next `?`. D1 takes a whole number as `5.0`: write `CAST(? AS INTEGER)` to divide with it or
    /// to compare it with text.
    pub fn bind(mut self, value: impl Into<Value>) -> Self {
        self.values.push(value.into().0);
        self
    }

    /// Adds to the statement, as written: start with a space.
    pub fn push(mut self, sql: &'static str) -> Self {
        self.sql.push_str(sql);
        self
    }

    /// Adds `sql`, which has one `?`, and its value, when there is a value:
    ///
    /// ```ignore
    /// db.query("SELECT id, customer FROM orders WHERE shop = ?")
    ///     .bind(shop)
    ///     .push_if(search.status, " AND status = ?")
    ///     .push_if(search.text, " AND instr(lower(customer), lower(?)) > 0")
    ///     .push(" ORDER BY id DESC")
    ///     .page(search.page, 20)
    /// ```
    pub fn push_if(self, value: Option<impl Into<Value>>, sql: &'static str) -> Self {
        match value {
            Some(value) => self.push(sql).bind(value),
            None => self,
        }
    }

    /// Adds `LIMIT` and `OFFSET` for page `number`, from 1, of `size` rows. Order the rows by
    /// something unique before it, or a row can be on two pages.
    pub fn page(mut self, number: u32, size: u32) -> Self {
        if number == 0 || size == 0 {
            self.fail("pages are counted from 1 and have at least one row");
            return self;
        }
        self.push(" LIMIT ? OFFSET ?")
            .bind(size)
            .bind(u64::from(number - 1) * u64::from(size))
    }

    /// Makes it an error, of the kind `Unchanged`, when this `INSERT`, `UPDATE`, `DELETE` or `REPLACE`
    /// changes no row. In a batch nothing of the batch is written then.
    pub fn must_change(mut self) -> Self {
        self.must_change = true;
        self
    }

    fn fail(&mut self, why: impl Into<String>) {
        self.fault.get_or_insert(why.into());
    }

    fn check(&self) -> Result<()> {
        if let Some(why) = &self.fault {
            return Err(Error::misuse(why));
        }
        if self.values.len() > MAX_VALUES {
            return Err(Error::misuse(format!(
                "the statement has {} values and D1 takes {MAX_VALUES}: write a list as IN (SELECT value FROM json_each(?)) with d1::list",
                self.values.len()
            )));
        }
        for (i, value) in self.values.iter().enumerate() {
            value
                .check()
                .map_err(|why| Error::misuse(format!("value {} {why}", i + 1)))?;
        }
        let word = self.sql.split_whitespace().next().unwrap_or("");
        let writes = ["INSERT", "UPDATE", "DELETE", "REPLACE"];
        if self.must_change && !writes.iter().any(|w| word.eq_ignore_ascii_case(w)) {
            return Err(Error::misuse(
                "must_change is for a statement that starts with INSERT, UPDATE, DELETE or REPLACE",
            ));
        }
        Ok(())
    }

    #[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
    fn check_read(&self) -> Result<()> {
        if self.must_change {
            return Err(Error::misuse(
                "must_change is for run and batch: with RETURNING look at the rows",
            ));
        }
        self.check()
    }
}

/// The statement that fails when the one before it, number `at` of a batch, changed no row. The
/// failure makes D1 undo the batch.
#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
fn guard(at: usize) -> String {
    format!("SELECT CASE WHEN changes() = 0 THEN json_extract('{{}}', '{TAG}{at}') END")
}

#[cfg(target_family = "wasm")]
mod run {
    use serde::de::DeserializeOwned;
    use worker::send::SendFuture;
    use worker::wasm_bindgen::JsValue;
    use worker::{D1Database, D1PreparedStatement, D1Result, D1Type, Env};

    use super::row::{self, Cell};
    use super::value::Kind;
    use super::{Db, Done, Error, Query, Result, guard};
    use crate::Context;

    impl From<worker::Error> for Error {
        fn from(err: worker::Error) -> Self {
            Self::of_d1(match &err {
                worker::Error::D1(err) => {
                    let err: &worker::js_sys::Error = err.as_ref();
                    err.message().into()
                }
                other => other.to_string(),
            })
        }
    }

    impl Db {
        /// The database that `wrangler.toml` binds to `binding`, for the request of `c`.
        pub fn of(c: &Context, binding: &str) -> Result<Self> {
            let env = c
                .get::<Env>()
                .ok_or_else(|| Error::misuse("the request did not come through a Worker"))?;
            env.d1(binding)
                .map(Self)
                .map_err(|err| Error::misuse(format!("binding {binding}: {err}")))
        }

        /// A database outside of a request, such as in a scheduled event.
        pub fn new(database: D1Database) -> Self {
            Self(database)
        }

        /// Runs statements that write in one request: all of them count or none. The answer has
        /// one entry for each. Rows of a `SELECT` or `RETURNING` are not given back, and a query of another
        /// database is an error.
        ///
        /// ```ignore
        /// let done = db
        ///     .batch([
        ///         db.query("UPDATE stock SET left = left - ?1 WHERE code = ?2 AND left >= ?1")
        ///             .bind(amount)
        ///             .bind(code)
        ///             .must_change(),
        ///         db.insert("orders", &order),
        ///     ])
        ///     .await;
        /// ```
        pub async fn batch(
            &self,
            queries: impl IntoIterator<Item = Query<'_>>,
        ) -> Result<Vec<Done>> {
            let mut statements = Vec::new();
            let mut guards = Vec::new();
            for (i, query) in queries.into_iter().enumerate() {
                let which = |err: Error| Error {
                    message: format!("statement {} of the batch: {}", i + 1, err.message),
                    ..err
                };
                query.check().map_err(which)?;
                let (own, other): (&JsValue, &JsValue) = (self.0.as_ref(), query.db.0.as_ref());
                if own != other {
                    return Err(which(Error::misuse("it belongs to another database")));
                }
                statements.push(self.prepare(&query).map_err(which)?);
                guards.push(false);
                if query.must_change {
                    statements.push(self.0.prepare(guard(i + 1)));
                    guards.push(true);
                }
            }
            if statements.is_empty() {
                return Ok(Vec::new());
            }
            let results = SendFuture::new(self.0.batch(statements)).await?;
            if results.len() != guards.len() {
                return Err(Error::misuse("D1 answered another number of statements"));
            }
            results
                .iter()
                .zip(guards)
                .filter(|(_, is_guard)| !is_guard)
                .map(|(result, _)| done(result))
                .collect()
        }

        fn prepare(&self, query: &Query<'_>) -> Result<D1PreparedStatement> {
            let values: Vec<D1Type<'_>> = query
                .values
                .iter()
                .map(|value| match value {
                    Kind::Null | Kind::Refused(_) => D1Type::Null,
                    Kind::Integer(n) => D1Type::Real(*n as f64),
                    Kind::Real(n) => D1Type::Real(*n),
                    Kind::Text(s) => D1Type::Text(s),
                    Kind::Blob(b) => D1Type::Blob(b),
                })
                .collect();
            let statement = self.0.prepare(query.sql.as_str());
            if values.is_empty() {
                return Ok(statement);
            }
            Ok(statement.bind_refs(&values)?)
        }
    }

    impl Query<'_> {
        /// Reads every row. A struct takes the columns by name, a tuple by place, and a single
        /// value, such as `i64`, needs a query with one column.
        pub async fn all<T: DeserializeOwned>(self) -> Result<Vec<T>> {
            self.check_read()?;
            let (names, rows) = SendFuture::new(async {
                let statement = self.db.prepare(&self)?;
                let answer = statement.raw_with_column_names::<Cell>().await?;
                Ok::<_, Error>(answer)
            })
            .await?;
            let rows = rows
                .into_iter()
                .map(|cells| cells.into_iter().map(|cell| cell.0).collect())
                .collect();
            row::read(&names, rows)
        }

        /// Reads the row there is, `None` when there is none. More than one is an error: write
        /// `LIMIT 1` where the first of several is meant.
        pub async fn one<T: DeserializeOwned>(self) -> Result<Option<T>> {
            let mut rows = self.all().await?;
            if rows.len() > 1 {
                return Err(Error::misuse(format!(
                    "one row was expected and the query found {}",
                    rows.len()
                )));
            }
            Ok(rows.pop())
        }

        /// Runs a statement that writes.
        pub async fn run(self) -> Result<Done> {
            self.check()?;
            let done = SendFuture::new(async {
                let result = self.db.prepare(&self)?.run().await?;
                done(&result)
            })
            .await?;
            if self.must_change && done.changes == 0 {
                return Err(Error::unchanged(None));
            }
            Ok(done)
        }
    }

    fn done(result: &D1Result) -> Result<Done> {
        let meta = result
            .meta()?
            .ok_or_else(|| Error::misuse("D1 did not say what the statement changed"))?;
        Ok(Done {
            changes: meta.changes.unwrap_or(0) as u64,
            last_row_id: meta.last_row_id.unwrap_or(0),
        })
    }
}

#[cfg(test)]
mod tests;
