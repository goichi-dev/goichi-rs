use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::Arc;

use schemars::JsonSchema;
use serde_json::{Map, Value, json};

use crate::docs::{SchemaFn, inline_schema_of, schema_of};
use crate::validate::Number;

const MOST_STEPS: usize = 16;

/// What the API reference needs to know about an `Input`.
#[derive(Clone, Copy, Debug, Default)]
pub struct InputDocs {
    pub path: Option<Part>,
    pub query: Option<Part>,
    pub header: Option<Part>,
    pub body: Option<Part>,
}

impl InputDocs {
    pub(crate) fn is_empty(&self) -> bool {
        self.path.is_none() && self.query.is_none() && self.header.is_none() && self.body.is_none()
    }
}

/// The fields of an `Input` that come from one place.
#[derive(Clone, Copy, Debug)]
pub struct Part {
    pub(crate) names: &'static [&'static str],
    pub(crate) schema: SchemaFn,
    pub(crate) inline: SchemaFn,
    pub(crate) describe: fn(&mut Describer<'_>),
}

impl Part {
    pub fn new<T: JsonSchema>(
        names: &'static [&'static str],
        describe: fn(&mut Describer<'_>),
    ) -> Self {
        Self {
            names,
            schema: schema_of::<T>(),
            inline: inline_schema_of::<T>(),
            describe,
        }
    }
}

/// What a rule of `Validate` says about a schema.
#[derive(Clone, Copy, Debug)]
pub enum Fact {
    Required { optional: bool, defaults: bool },
    OmitEmpty { optional: bool },
    Text(&'static str),
    Limit(&'static str, Number),
    OneOf(&'static [&'static str]),
    OneOfNumbers(&'static [i128]),
}

/// Adds the rules of a type to its schema in an OpenAPI document. `at` is the JSON pointer of the schema at hand.
pub struct Describer<'a> {
    doc: &'a mut Value,
    at: String,
    seen: &'a mut HashSet<(String, &'static str)>,
}

impl<'a> Describer<'a> {
    pub(crate) fn new(
        doc: &'a mut Value,
        at: String,
        seen: &'a mut HashSet<(String, &'static str)>,
    ) -> Self {
        Self { doc, at, seen }
    }

    /// Runs `describe` for the schema at hand, once for each type: a type may hold itself.
    pub fn object(&mut self, name: &'static str, describe: impl FnOnce(&mut Describer<'_>)) {
        let at = resolve(self.doc, &self.at);
        if self.seen.insert((at.clone(), name)) {
            self.step(at, describe);
        }
    }

    pub fn field(&mut self, name: &str, facts: &[Fact], nested: impl FnOnce(&mut Describer<'_>)) {
        let parent = resolve(self.doc, &self.at);
        let at = format!("{parent}/properties/{}", escape(name));
        if self.doc.pointer(&at).is_none() {
            return;
        }
        if facts
            .iter()
            .any(|f| matches!(f, Fact::Required { defaults, .. } if !defaults))
            && let Some(parent) = self.doc.pointer_mut(&parent)
        {
            require(parent, name);
        }
        let kind = self
            .doc
            .pointer(&resolve(self.doc, &at))
            .and_then(|s| s["type"].as_str())
            .unwrap_or_default()
            .to_owned();
        if !facts.is_empty()
            && let Some(node) = self.doc.pointer_mut(&at)
        {
            apply(node, &kind, facts);
        }
        self.step(at, nested);
    }

    fn below(&mut self, key: &str, describe: impl FnOnce(&mut Describer<'_>)) {
        let at = format!("{}/{key}", resolve(self.doc, &self.at));
        if self.doc.pointer(&at).is_some_and(Value::is_object) {
            self.step(at, describe);
        }
    }

    fn step(&mut self, at: String, describe: impl FnOnce(&mut Describer<'_>)) {
        describe(&mut Describer {
            doc: &mut *self.doc,
            at,
            seen: &mut *self.seen,
        });
    }
}

/// Follows references, and an `Option` or a described field to the one schema it stands for.
pub(crate) fn resolve(doc: &Value, at: &str) -> String {
    let mut at = at.to_owned();
    for _ in 0..MOST_STEPS {
        let Some(node) = doc.pointer(&at) else { break };
        if let Some(to) = node["$ref"].as_str().and_then(|r| r.strip_prefix('#')) {
            if doc.pointer(to).is_none() {
                break;
            }
            at = to.to_owned();
            continue;
        }
        if node.get("type").is_some() {
            break;
        }
        let one = ["allOf", "anyOf", "oneOf"].into_iter().find_map(|key| {
            let list = node[key].as_array()?;
            (list.len() == 1).then(|| format!("{at}/{key}/0"))
        });
        match one {
            Some(next) => at = next,
            None => break,
        }
    }
    at
}

pub(crate) fn escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn require(object: &mut Value, name: &str) {
    let Some(object) = object.as_object_mut() else {
        return;
    };
    let list = object.entry("required").or_insert_with(|| json!([]));
    if let Some(list) = list.as_array_mut()
        && !list.iter().any(|n| n == name)
    {
        list.push(name.into());
    }
}

fn apply(node: &mut Value, kind: &str, facts: &[Fact]) {
    if node.get("$ref").is_some() {
        let inner = node.take();
        *node = json!({ "allOf": [inner] });
    }
    let Some(node) = node.as_object_mut() else {
        return;
    };
    let mut after: Option<Map<String, Value>> = None;
    for fact in facts {
        let to = after.as_mut().unwrap_or(node);
        match *fact {
            Fact::Required { optional: true, .. } => {
                to.remove("nullable");
            }
            Fact::Required { .. } => not_empty(to, kind),
            Fact::OmitEmpty { optional } => {
                if !optional && empty_of(kind).is_some() && !node.contains_key("anyOf") {
                    after = Some(Map::new());
                }
            }
            Fact::Text(name) if kind == "string" => text(to, name),
            Fact::Text(_) => {}
            Fact::Limit(name, n) => limit(to, kind, name, n),
            Fact::OneOf(set) => one_of(to, set.iter().map(|s| json!(s)).collect()),
            Fact::OneOfNumbers(set) => one_of(
                to,
                set.iter()
                    .filter_map(|n| number(Number::Whole(*n)))
                    .collect(),
            ),
        }
    }
    if let Some(after) = after.filter(|a| !a.is_empty())
        && let Some(empty) = empty_of(kind)
    {
        node.insert("anyOf".into(), json!([empty, after]));
    }
}

fn empty_of(kind: &str) -> Option<Value> {
    Some(match kind {
        "string" => json!({ "enum": [""] }),
        "integer" | "number" => json!({ "enum": [0] }),
        "array" => json!({ "maxItems": 0 }),
        _ => return None,
    })
}

fn not_empty(to: &mut Map<String, Value>, kind: &str) {
    match kind {
        "string" | "array" | "object" => limit(to, kind, "min", Number::Whole(1)),
        "boolean" => {
            to.insert("enum".into(), json!([true]));
        }
        "integer" | "number" => {
            to.insert("not".into(), json!({ "enum": [0] }));
        }
        _ => {}
    }
}

fn text(to: &mut Map<String, Value>, name: &str) {
    let (key, value) = match name {
        "email" => ("format", "email"),
        "url" => ("format", "uri"),
        "uuid" => ("format", "uuid"),
        "numeric" => ("pattern", "^[0-9]*$"),
        "alpha" => ("pattern", "^[A-Za-z]*$"),
        "alphanum" => ("pattern", "^[A-Za-z0-9]*$"),
        _ => return,
    };
    to.insert(key.into(), value.into());
}

fn one_of(to: &mut Map<String, Value>, mut set: Vec<Value>) {
    if to.get("nullable") == Some(&Value::Bool(true)) {
        set.push(Value::Null);
    }
    to.insert("enum".into(), Value::Array(set));
}

fn limit(to: &mut Map<String, Value>, kind: &str, name: &str, n: Number) {
    let sizes = match kind {
        "string" => ("minLength", "maxLength"),
        "array" => ("minItems", "maxItems"),
        "object" => ("minProperties", "maxProperties"),
        "integer" | "number" => {
            if matches!(name, "min" | "len" | "gte" | "gt") {
                bound(
                    to,
                    "minimum",
                    "exclusiveMinimum",
                    n,
                    name == "gt",
                    |a, b| a > b,
                );
            }
            if matches!(name, "max" | "len" | "lte" | "lt") {
                bound(
                    to,
                    "maximum",
                    "exclusiveMaximum",
                    n,
                    name == "lt",
                    |a, b| a < b,
                );
            }
            return;
        }
        _ => return,
    };
    if matches!(name, "min" | "len")
        && let Some(n) = size(n, f64::ceil)
        && to
            .get(sizes.0)
            .and_then(Value::as_u64)
            .is_none_or(|have| n > have)
    {
        to.insert(sizes.0.into(), n.into());
    }
    if matches!(name, "max" | "len")
        && let Some(n) = size(n, f64::floor)
        && to
            .get(sizes.1)
            .and_then(Value::as_u64)
            .is_none_or(|have| n < have)
    {
        to.insert(sizes.1.into(), n.into());
    }
}

fn bound(
    to: &mut Map<String, Value>,
    key: &str,
    open: &str,
    n: Number,
    exclusive: bool,
    tighter: fn(f64, f64) -> bool,
) {
    let Some(value) = number(n) else { return };
    let new = value.as_f64().unwrap_or_default();
    if let Some(have) = to.get(key).and_then(Value::as_f64)
        && !(tighter(new, have) || exclusive && new == have)
    {
        return;
    }
    to.insert(key.into(), value);
    if exclusive {
        to.insert(open.into(), Value::Bool(true));
    } else {
        to.remove(open);
    }
}

fn size(n: Number, round: fn(f64) -> f64) -> Option<u64> {
    match n {
        Number::Whole(n) => u64::try_from(n).ok(),
        Number::Real(n) => {
            let n = round(n);
            (0.0..9e18).contains(&n).then_some(n as u64)
        }
    }
}

fn number(n: Number) -> Option<Value> {
    match n {
        Number::Whole(n) => i64::try_from(n)
            .map(Value::from)
            .or_else(|_| u64::try_from(n).map(Value::from))
            .ok(),
        Number::Real(n) => serde_json::Number::from_f64(n).map(Value::Number),
    }
}

/// A type whose rules are known: one with a derived `Validate`, or a list, a map or a pointer of one.
pub trait Describe {
    fn describe(describer: &mut Describer<'_>);
}

macro_rules! same {
    ($($t:ty)*) => {$(
        impl<T: Describe> Describe for $t {
            fn describe(describer: &mut Describer<'_>) {
                T::describe(describer);
            }
        }
    )*};
}

macro_rules! below {
    ($key:literal: $([$($p:tt)*] $t:ty)*) => {$(
        impl<T: Describe, $($p)*> Describe for $t {
            fn describe(describer: &mut Describer<'_>) {
                describer.below($key, T::describe);
            }
        }
    )*};
}

same!(Option<T> Box<T> Rc<T> Arc<T>);
below!("items": [] Vec<T> [] VecDeque<T> [] BTreeSet<T> [S] HashSet<T, S> [const N: usize] [T; N]);
below!("additionalProperties": [K] BTreeMap<K, T> [K, S] HashMap<K, T, S>);

pub struct Type<T: ?Sized>(pub PhantomData<T>);

/// The identity of the schema of a type: its own when it has one, or else `other`.
pub trait OwnSchema {
    fn schema_id(&self, other: &'static str) -> Cow<'static, str>;
}

pub trait NoSchema {
    fn schema_id(&self, other: &'static str) -> Cow<'static, str>;
}

impl<T: JsonSchema> OwnSchema for Type<T> {
    fn schema_id(&self, _: &'static str) -> Cow<'static, str> {
        T::schema_id()
    }
}

impl<T> NoSchema for &Type<T> {
    fn schema_id(&self, other: &'static str) -> Cow<'static, str> {
        Cow::Borrowed(other)
    }
}

pub trait Facts {
    fn describe(&self, describer: &mut Describer<'_>);
}

pub trait NoFacts {
    fn describe(&self, describer: &mut Describer<'_>);
}

impl<T: Describe> Facts for Type<T> {
    fn describe(&self, describer: &mut Describer<'_>) {
        T::describe(describer);
    }
}

impl<T: ?Sized> NoFacts for &Type<T> {
    fn describe(&self, _: &mut Describer<'_>) {}
}
