//! Rules for the fields of a request.
//!
//! ```
//! use goichi::Validate;
//!
//! #[derive(serde::Deserialize, Validate)]
//! struct NewOrder {
//!     #[validate(required, max = 100)]
//!     customer: String,
//!     #[validate(email)]
//!     contact: Option<String>,
//!     #[validate(min = 1, max = 50)]
//!     items: Vec<Item>,
//! }
//!
//! #[derive(serde::Deserialize, Validate)]
//! struct Item {
//!     #[validate(required)]
//!     sku: String,
//!     #[validate(gte = 1, lte = 99)]
//!     quantity: u32,
//! }
//!
//! let order = NewOrder {
//!     customer: String::new(),
//!     contact: None,
//!     items: vec![Item { sku: "A1".into(), quantity: 0 }],
//! };
//! assert_eq!(
//!     order.validate().unwrap_err().to_string(),
//!     "validation failed: customer is required; items[0].quantity must be >= 1",
//! );
//! ```
//!
//! `Context::bind` reads a request and checks it, and answers a failed check with `422`.
//!
//! | rule | passes |
//! |---|---|
//! | `required` | anything but `None`, an empty string or list, `0` and `false`; the other rules of the field are not looked at when it fails |
//! | `omitempty` | always, and skips the rules after it for the values `required` refuses |
//! | `email`, `url` (`http` and `https`), `uuid` | text of that form |
//! | `numeric`, `alpha`, `alphanum` | ASCII digits, letters, or both |
//! | `min = n`, `max = n`, `len = n` | that many characters (not bytes) of a string, that many items of a list, or that number |
//! | `gt = n`, `gte = n`, `lt = n`, `lte = n` | a number above, from, below or up to `n`; `NaN` never |
//! | `one_of = ["a", "b"]`, `one_of = [1, 2]` | one of these |
//!
//! `None` passes every rule but `required`, and so does an empty string with `email`, `url`, `uuid`, `numeric`,
//! `alpha` and `alphanum`: add `required` when there has to be a value. `Some` passes `required`
//! whatever it holds.
//!
//! The fields of a struct that has rules itself are checked too, also in an `Option`, `Box`, `Rc`, `Arc`, list, set or
//! map, but not in a tuple, a variant of an enum or a type of another crate: implement `Validate` for those. Names in messages are the ones serde reads.
//!
//! The check stops after 100 failures and ends the list with `and more`, so that a long list of
//! bad items does not make a long answer.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::Ipv6Addr;
use std::rc::Rc;
use std::sync::Arc;

use hyper::StatusCode;

use crate::Error;

const MAX_FAILURES: usize = 100;

/// A value with rules. Derive it for a struct, or implement it for a rule of your own:
///
/// ```
/// use goichi::Validate;
/// use goichi::validate::Checker;
///
/// struct Stay {
///     from: u32,
///     to: u32,
/// }
///
/// impl Validate for Stay {
///     fn check(&self, checker: &mut Checker) {
///         checker.field("to", |checker| {
///             if self.to <= self.from {
///                 checker.fail("must be after from");
///             }
///         });
///     }
/// }
///
/// let failures = Stay { from: 5, to: 5 }.validate().unwrap_err();
/// assert_eq!(failures.fields(), ["to must be after from"]);
/// ```
pub trait Validate {
    /// Reports what is wrong with this value to `checker`.
    fn check(&self, checker: &mut Checker);

    /// Checks this value. The error converts to a `422` answer, so a handler can use `?`.
    fn validate(&self) -> Result<(), Failures> {
        let mut checker = Checker::default();
        self.check(&mut checker);
        if checker.failures.is_empty() {
            return Ok(());
        }
        if checker.full() {
            checker.failures.truncate(MAX_FAILURES);
            checker.failures.push("and more".into());
        }
        Err(Failures(checker.failures))
    }
}

/// The checks a value failed, each as `items[0].name is required`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failures(Vec<String>);

impl Failures {
    /// One entry for each failed check, at most 100 and then `and more`.
    pub fn fields(&self) -> &[String] {
        &self.0
    }
}

impl fmt::Display for Failures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "validation failed: {}", self.0.join("; "))
    }
}

impl std::error::Error for Failures {}

impl From<Failures> for Error {
    fn from(failures: Failures) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, failures.to_string())
    }
}

#[derive(Debug)]
enum Step {
    Field(&'static str),
    Item(usize),
    Entry,
}

/// Collects the failures of a value and knows the field that is being checked.
#[derive(Debug, Default)]
pub struct Checker {
    path: Vec<Step>,
    failures: Vec<String>,
}

impl Checker {
    /// Checks the field `name`: what `check` reports is reported for it.
    pub fn field(&mut self, name: &'static str, check: impl FnOnce(&mut Self)) {
        self.step(Step::Field(name), check);
    }

    /// Runs `rules` and tells whether all of them passed.
    pub fn passes(&mut self, rules: impl FnOnce(&mut Self)) -> bool {
        let before = self.failures.len();
        rules(self);
        self.failures.len() == before
    }

    /// Reports that the value that is being checked is wrong. The message goes to the client
    /// after the name of the field, as in `to must be after from`.
    pub fn fail(&mut self, message: impl fmt::Display) {
        if self.full() {
            return;
        }
        let mut text = String::new();
        for step in &self.path {
            match step {
                Step::Field(name) => {
                    if !text.is_empty() {
                        text.push('.');
                    }
                    text.push_str(name);
                }
                Step::Item(i) => text.push_str(&format!("[{i}]")),
                Step::Entry => text.push_str("[*]"),
            }
        }
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(&message.to_string());
        self.failures.push(text);
    }

    fn full(&self) -> bool {
        self.failures.len() > MAX_FAILURES
    }

    fn step(&mut self, step: Step, check: impl FnOnce(&mut Self)) {
        if self.full() {
            return;
        }
        self.path.push(step);
        check(self);
        self.path.pop();
    }

    fn items<'a, T: Validate + 'a>(&mut self, items: impl IntoIterator<Item = &'a T>) {
        for (i, item) in items.into_iter().enumerate() {
            if self.full() {
                return;
            }
            self.step(Step::Item(i), |checker| item.check(checker));
        }
    }

    fn entries<'a, T: Validate + 'a>(&mut self, values: impl IntoIterator<Item = &'a T>) {
        for value in values {
            if self.full() {
                return;
            }
            self.step(Step::Entry, |checker| value.check(checker));
        }
    }

    /// The rule `required`. Returns whether there is a value.
    pub fn required<T: Empty + ?Sized>(&mut self, value: &T) -> bool {
        let empty = value.is_empty_value();
        if empty {
            self.fail("is required");
        }
        !empty
    }

    /// The rule `email`.
    pub fn email<T: Text + ?Sized>(&mut self, value: &T) {
        self.text(value, is_email, "must be a valid email");
    }

    /// The rule `numeric`.
    pub fn numeric<T: Text + ?Sized>(&mut self, value: &T) {
        self.text(
            value,
            |s| s.bytes().all(|b| b.is_ascii_digit()),
            "must be numeric",
        );
    }

    /// The rule `alpha`.
    pub fn alpha<T: Text + ?Sized>(&mut self, value: &T) {
        self.text(
            value,
            |s| s.bytes().all(|b| b.is_ascii_alphabetic()),
            "must contain only letters",
        );
    }

    /// The rule `alphanum`.
    pub fn alphanum<T: Text + ?Sized>(&mut self, value: &T) {
        self.text(
            value,
            |s| s.bytes().all(|b| b.is_ascii_alphanumeric()),
            "must contain only letters and digits",
        );
    }

    /// The rule `url`.
    pub fn url<T: Text + ?Sized>(&mut self, value: &T) {
        self.text(value, is_http_url, "must be a valid http or https URL");
    }

    /// The rule `uuid`.
    pub fn uuid<T: Text + ?Sized>(&mut self, value: &T) {
        self.text(value, is_uuid, "must be a valid UUID");
    }

    fn text<T: Text + ?Sized>(&mut self, value: &T, ok: fn(&str) -> bool, message: &str) {
        if value.text().is_some_and(|s| !s.is_empty() && !ok(s)) {
            self.fail(message);
        }
    }

    /// The rule `min`.
    pub fn min<T: Measure + ?Sized>(&mut self, value: &T, limit: Limit) {
        let Some(size) = value.measure() else { return };
        if matches!(
            size.number().compare(limit.number),
            Some(Ordering::Greater | Ordering::Equal)
        ) {
            return;
        }
        match size {
            Size::Characters(_) => self.fail(format_args!("must be at least {limit} characters")),
            Size::Items(_) => self.fail(format_args!("must have at least {limit} items")),
            Size::Number(_) => self.fail(format_args!("must be >= {limit}")),
        }
    }

    /// The rule `max`.
    pub fn max<T: Measure + ?Sized>(&mut self, value: &T, limit: Limit) {
        let Some(size) = value.measure() else { return };
        if matches!(
            size.number().compare(limit.number),
            Some(Ordering::Less | Ordering::Equal)
        ) {
            return;
        }
        match size {
            Size::Characters(_) => self.fail(format_args!("must be at most {limit} characters")),
            Size::Items(_) => self.fail(format_args!("must have at most {limit} items")),
            Size::Number(_) => self.fail(format_args!("must be <= {limit}")),
        }
    }

    /// The rule `len`.
    pub fn len<T: Measure + ?Sized>(&mut self, value: &T, limit: Limit) {
        let Some(size) = value.measure() else { return };
        if size.number().compare(limit.number) == Some(Ordering::Equal) {
            return;
        }
        match size {
            Size::Characters(_) => self.fail(format_args!("must be exactly {limit} characters")),
            Size::Items(_) => self.fail(format_args!("must be exactly {limit} items")),
            Size::Number(_) => self.fail(format_args!("must be {limit}")),
        }
    }

    /// The rule `gt`.
    pub fn gt<T: Numeric + ?Sized>(&mut self, value: &T, limit: Limit) {
        self.compare(value, limit, ">", Ordering::is_gt);
    }

    /// The rule `gte`.
    pub fn gte<T: Numeric + ?Sized>(&mut self, value: &T, limit: Limit) {
        self.compare(value, limit, ">=", Ordering::is_ge);
    }

    /// The rule `lt`.
    pub fn lt<T: Numeric + ?Sized>(&mut self, value: &T, limit: Limit) {
        self.compare(value, limit, "<", Ordering::is_lt);
    }

    /// The rule `lte`.
    pub fn lte<T: Numeric + ?Sized>(&mut self, value: &T, limit: Limit) {
        self.compare(value, limit, "<=", Ordering::is_le);
    }

    fn compare<T: Numeric + ?Sized>(
        &mut self,
        value: &T,
        limit: Limit,
        sign: &str,
        ok: fn(Ordering) -> bool,
    ) {
        let Some(number) = value.number() else { return };
        if !number.compare(limit.number).is_some_and(ok) {
            self.fail(format_args!("must be {sign} {limit}"));
        }
    }

    /// The rule `one_of` with strings.
    pub fn one_of<T: Text + ?Sized>(&mut self, value: &T, set: &[&str]) {
        if value.text().is_some_and(|s| !set.contains(&s)) {
            self.fail(format_args!("must be one of [{}]", set.join(" ")));
        }
    }

    /// The rule `one_of` with whole numbers.
    pub fn one_of_numbers<T: Numeric + ?Sized>(&mut self, value: &T, set: &[i128]) {
        let Some(number) = value.number() else { return };
        if !set
            .iter()
            .any(|n| number.compare(Number::Whole(*n)) == Some(Ordering::Equal))
        {
            let set: Vec<String> = set.iter().map(ToString::to_string).collect();
            self.fail(format_args!("must be one of [{}]", set.join(" ")));
        }
    }
}

/// A number of a field or a rule.
#[derive(Clone, Copy, Debug)]
pub enum Number {
    /// A whole number.
    Whole(i128),
    /// A number with a fraction.
    Real(f64),
}

impl Number {
    fn compare(self, other: Self) -> Option<Ordering> {
        match (self, other) {
            (Self::Whole(a), Self::Whole(b)) => Some(a.cmp(&b)),
            (a, b) => a.real().partial_cmp(&b.real()),
        }
    }

    fn real(self) -> f64 {
        match self {
            Self::Whole(n) => n as f64,
            Self::Real(n) => n,
        }
    }
}

/// The number of a rule and how it is written in the message.
#[derive(Clone, Copy, Debug)]
pub struct Limit {
    number: Number,
    text: &'static str,
}

impl Limit {
    /// The limit `number`, shown as `text`.
    pub const fn new(number: Number, text: &'static str) -> Self {
        Self { number, text }
    }
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text)
    }
}

/// What `min`, `max` and `len` look at.
#[derive(Clone, Copy, Debug)]
pub enum Size {
    /// The length of a string.
    Characters(usize),
    /// The length of a list.
    Items(usize),
    /// The number itself.
    Number(Number),
}

impl Size {
    fn number(self) -> Number {
        match self {
            Self::Characters(n) | Self::Items(n) => Number::Whole(n as i128),
            Self::Number(n) => n,
        }
    }
}

/// A type the rules `required` and `omitempty` work on.
#[diagnostic::on_unimplemented(
    message = "the rules `required` and `omitempty` do not work on `{Self}`",
    note = "they work on strings, numbers, bool, lists and `Option`"
)]
pub trait Empty {
    /// Whether `required` looks only at whether there is a value, as with `Option`.
    #[doc(hidden)]
    const OPTIONAL: bool = false;

    /// Whether this counts as no value.
    fn is_empty_value(&self) -> bool;
}

/// A type the rules for text work on.
#[diagnostic::on_unimplemented(
    message = "this rule needs text, and `{Self}` is none",
    note = "it works on strings and an `Option` of one"
)]
pub trait Text {
    /// The text, if there is one.
    fn text(&self) -> Option<&str>;
}

/// A type the rules for numbers work on.
#[diagnostic::on_unimplemented(
    message = "this rule needs a number, and `{Self}` is none",
    note = "it works on integers, floats and an `Option` of one; the size of a string or list is checked with `min`, `max` and `len`"
)]
pub trait Numeric {
    /// The number, if there is one.
    fn number(&self) -> Option<Number>;
}

/// A type the rules `min`, `max` and `len` work on.
#[diagnostic::on_unimplemented(
    message = "the rules `min`, `max` and `len` do not work on `{Self}`",
    note = "they work on strings, numbers, lists and an `Option` of one"
)]
pub trait Measure {
    /// The size, if there is a value.
    fn measure(&self) -> Option<Size>;
}

macro_rules! numbers {
    ($kind:ident, $zero:literal, $convert:expr => $($t:ty)*) => {$(
        impl Empty for $t {
            fn is_empty_value(&self) -> bool {
                *self == $zero
            }
        }
        impl Numeric for $t {
            fn number(&self) -> Option<Number> {
                Some(Number::$kind($convert(*self)))
            }
        }
        impl Measure for $t {
            fn measure(&self) -> Option<Size> {
                self.number().map(Size::Number)
            }
        }
    )*};
}

numbers!(Whole, 0, i128::from => i8 i16 i32 i64 i128 u8 u16 u32 u64);
numbers!(Whole, 0, |n| n as i128 => isize usize);
numbers!(Whole, 0, |n| i128::try_from(n).unwrap_or(i128::MAX) => u128);
numbers!(Real, 0.0, f64::from => f64);
numbers!(Real, 0.0, as_written => f32);

/// The `f64` with the digits of `n`: `f64::from(0.1_f32)` is above `0.1`.
fn as_written(n: f32) -> f64 {
    n.to_string().parse().unwrap_or_else(|_| f64::from(n))
}

macro_rules! strings {
    ($($t:ty)*) => {$(
        impl Empty for $t {
            fn is_empty_value(&self) -> bool {
                self.is_empty()
            }
        }
        impl Text for $t {
            fn text(&self) -> Option<&str> {
                Some(self)
            }
        }
        impl Measure for $t {
            fn measure(&self) -> Option<Size> {
                Some(Size::Characters(self.chars().count()))
            }
        }
    )*};
}

strings!(str String Cow<'_, str>);

macro_rules! lists {
    ($([$($p:ident)*] $t:ty)*) => {$(
        impl<$($p),*> Empty for $t {
            fn is_empty_value(&self) -> bool {
                self.is_empty()
            }
        }
        impl<$($p),*> Measure for $t {
            fn measure(&self) -> Option<Size> {
                Some(Size::Items(self.len()))
            }
        }
    )*};
}

lists!([T] [T] [T] Vec<T> [T] VecDeque<T> [T] BTreeSet<T> [T S] HashSet<T, S> [K V] BTreeMap<K, V> [K V S] HashMap<K, V, S>);

impl<T, const N: usize> Measure for [T; N] {
    fn measure(&self) -> Option<Size> {
        Some(Size::Items(N))
    }
}

impl Empty for bool {
    fn is_empty_value(&self) -> bool {
        !self
    }
}

impl<T> Empty for Option<T> {
    const OPTIONAL: bool = true;

    fn is_empty_value(&self) -> bool {
        self.is_none()
    }
}

impl<T: Text> Text for Option<T> {
    fn text(&self) -> Option<&str> {
        self.as_ref()?.text()
    }
}

impl<T: Numeric> Numeric for Option<T> {
    fn number(&self) -> Option<Number> {
        self.as_ref()?.number()
    }
}

impl<T: Measure> Measure for Option<T> {
    fn measure(&self) -> Option<Size> {
        self.as_ref()?.measure()
    }
}

impl Validate for () {
    fn check(&self, _: &mut Checker) {}
}

impl<T: Validate> Validate for Option<T> {
    fn check(&self, checker: &mut Checker) {
        if let Some(value) = self {
            value.check(checker);
        }
    }
}

macro_rules! pointers {
    ($($t:ty)*) => {$(
        impl<T: Empty + ?Sized> Empty for $t {
            const OPTIONAL: bool = T::OPTIONAL;

            fn is_empty_value(&self) -> bool {
                (**self).is_empty_value()
            }
        }
        impl<T: Text + ?Sized> Text for $t {
            fn text(&self) -> Option<&str> {
                (**self).text()
            }
        }
        impl<T: Numeric + ?Sized> Numeric for $t {
            fn number(&self) -> Option<Number> {
                (**self).number()
            }
        }
        impl<T: Measure + ?Sized> Measure for $t {
            fn measure(&self) -> Option<Size> {
                (**self).measure()
            }
        }
        impl<T: Validate + ?Sized> Validate for $t {
            fn check(&self, checker: &mut Checker) {
                (**self).check(checker);
            }
        }
    )*};
}

pointers!(&T Box<T> Rc<T> Arc<T>);

impl<T: Validate> Validate for [T] {
    fn check(&self, checker: &mut Checker) {
        checker.items(self);
    }
}

impl<T: Validate, const N: usize> Validate for [T; N] {
    fn check(&self, checker: &mut Checker) {
        checker.items(self);
    }
}

impl<T: Validate> Validate for Vec<T> {
    fn check(&self, checker: &mut Checker) {
        checker.items(self);
    }
}

impl<T: Validate> Validate for VecDeque<T> {
    fn check(&self, checker: &mut Checker) {
        checker.items(self);
    }
}

impl<T: Validate> Validate for BTreeSet<T> {
    fn check(&self, checker: &mut Checker) {
        checker.entries(self);
    }
}

impl<T: Validate, S> Validate for HashSet<T, S> {
    fn check(&self, checker: &mut Checker) {
        checker.entries(self);
    }
}

impl<K, V: Validate> Validate for BTreeMap<K, V> {
    fn check(&self, checker: &mut Checker) {
        checker.entries(self.values());
    }
}

impl<K, V: Validate, S> Validate for HashMap<K, V, S> {
    fn check(&self, checker: &mut Checker) {
        checker.entries(self.values());
    }
}

fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    s.len() <= 254
        && !local.is_empty()
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&b))
        && domain.contains('.')
        && domain.split('.').all(label)
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn is_http_url(s: &str) -> bool {
    if s.bytes().any(|b| b < b' ' || b == 0x7f) {
        return false;
    }
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (rest, _) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (user, host) = authority.rsplit_once('@').unwrap_or(("", authority));
    let user_ok = user
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b));
    user_ok
        && escapes_are_whole(user)
        && escapes_are_whole(path)
        && escapes_are_whole(fragment)
        && is_host_and_port(host)
}

fn is_host_and_port(s: &str) -> bool {
    let (host_ok, port) = match s.strip_prefix('[') {
        Some(rest) => {
            let Some((ip, port)) = rest.split_once(']') else {
                return false;
            };
            (ip.parse::<Ipv6Addr>().is_ok(), port)
        }
        None => {
            let (host, port) = s.split_at(s.find(':').unwrap_or(s.len()));
            let ok = host
                .chars()
                .all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || "-_.~".contains(c));
            (ok && !host.is_empty(), port)
        }
    };
    host_ok
        && (port.is_empty()
            || port
                .strip_prefix(':')
                .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit())))
}

fn escapes_are_whole(s: &str) -> bool {
    s.split('%').skip(1).all(|part| {
        let b = part.as_bytes();
        b.len() >= 2 && b[0].is_ascii_hexdigit() && b[1].is_ascii_hexdigit()
    })
}

/// An unknown rule:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(emial)] v: String }
/// ```
/// A rule for text on a number:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(email)] v: i64 }
/// ```
/// A rule for numbers on text:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(gte = 1)] v: String }
/// ```
/// A rule without its number:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(min)] v: String }
/// ```
/// A number a rule does not take:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(required = 1)] v: String }
/// ```
/// No rules:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate()] v: String }
/// ```
/// A text as a limit:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(max = "5")] v: String }
/// ```
/// Numbers on text:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(one_of = [1, 2])] v: String }
/// ```
/// Mixed values:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(one_of = [1, "a"])] v: String }
/// ```
/// No values:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(one_of = [])] v: String }
/// ```
/// `required` on a struct:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[validate(required)] v: std::time::Duration }
/// ```
/// Rules on a flattened field:
/// ```compile_fail
/// #[derive(serde::Deserialize)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T { #[serde(flatten)] #[validate(required)] v: Option<Inner> }
/// ```
/// A generic type, whose rules could not be found:
/// ```compile_fail
/// #[derive(goichi::Validate)] struct T<V> { v: Vec<V> }
/// ```
/// An enum:
/// ```compile_fail
/// #[derive(goichi::Validate)] enum T { A }
/// ```
/// Rules without the derive:
/// ```compile_fail
/// struct T { #[validate(required)] v: String }
/// ```
/// The same shape without a mistake:
/// ```
/// #[derive(serde::Deserialize, goichi::Validate)] struct Inner {}
/// #[derive(serde::Deserialize, goichi::Validate)] struct T<'a> { #[validate(email)] v: String, #[serde(flatten)] i: Inner, #[validate(max = 5)] s: std::borrow::Cow<'a, str> }
/// ```
#[cfg(doctest)]
struct DoesNotCompile;

/// A place that does not exist:
/// ```compile_fail
/// #[derive(goichi::Input, goichi::Validate)] struct T { #[input(cookie)] v: String }
/// ```
/// Two places:
/// ```compile_fail
/// #[derive(goichi::Input, goichi::Validate)] struct T { #[input(path)] #[input(query)] v: String }
/// ```
/// One name twice:
/// ```compile_fail
/// #[derive(goichi::Input, goichi::Validate)] struct T { #[input(header = "X-A")] v: String, #[input(header = "x-a")] w: String }
/// ```
/// A place for a flattened field:
/// ```compile_fail
/// #[derive(serde::Deserialize, goichi::schemars::JsonSchema)] #[schemars(crate = "goichi::schemars")] struct Inner {}
/// #[derive(goichi::Input, goichi::Validate)] struct T { #[input(query)] #[serde(flatten)] v: Inner }
/// ```
/// A default for the whole struct:
/// ```compile_fail
/// #[derive(Default, goichi::Input, goichi::Validate)] #[serde(default)] struct T { v: String }
/// ```
/// Rules that are never checked:
/// ```compile_fail
/// #[derive(goichi::Input)] struct T { #[validate(required)] v: String }
/// ```
/// A place without the derive:
/// ```compile_fail
/// #[derive(goichi::Validate)] struct T { #[input(path)] v: String }
/// ```
/// An enum:
/// ```compile_fail
/// #[derive(goichi::Input)] enum T { A }
/// ```
/// An answer that cannot be sent:
/// ```compile_fail
/// struct Order;
/// goichi::App::new().get_typed("/", |_, (): ()| async { Ok(Order) });
/// ```
/// The same shapes without a mistake:
/// ```
/// #[derive(serde::Deserialize, goichi::schemars::JsonSchema)] #[schemars(crate = "goichi::schemars")] struct Inner {}
/// #[derive(goichi::Input, goichi::Validate)] struct T { #[input(header = "X-A")] v: String, #[input(query = "X-A")] w: String, #[serde(flatten)] i: Inner, #[serde(default)] #[validate(required)] n: String }
/// goichi::App::new().post_typed("/", |_, _: T| async { Ok(1) });
/// ```
#[cfg(doctest)]
struct DoesNotCompileEither;

#[doc(hidden)]
pub mod __private {
    use super::{Checker, Empty, Validate};

    pub struct Probe<'a, T: ?Sized>(pub &'a T);

    pub trait Rules {
        fn nested(&self, checker: &mut Checker);
    }

    pub trait NoRules {
        fn nested(&self, checker: &mut Checker);
    }

    impl<T: Validate + ?Sized> Rules for Probe<'_, T> {
        fn nested(&self, checker: &mut Checker) {
            self.0.check(checker);
        }
    }

    impl<T: ?Sized> NoRules for &Probe<'_, T> {
        fn nested(&self, _: &mut Checker) {}
    }

    pub fn is_empty<T: Empty + ?Sized>(value: &T) -> bool {
        value.is_empty_value()
    }
}
