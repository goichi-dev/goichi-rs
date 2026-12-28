use std::collections::{HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hyper::Method;
use hyper::header::HeaderName;
use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::describe::{Describer, InputDocs, Part, escape as pointer, resolve};
use crate::input::Content;
use crate::route::{RouteEntry, RouteInfo, TypedDocs};

const WORK: &str = "x-goichi";
const SCHEMAS: &str = "#/components/schemas/";
const SCALAR_JS: &str =
    "https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.86.2/dist/browser/standalone.js";
const SCALAR_JS_HASH: &str =
    "sha384-YuOZ5jIbldSgSuttNfyeouw1g/AT8JOEM2ghjtTg9JAozxF7Ut4FOSqfQXp3LU33";
/// Scalar's own services, which take a copy of the API document, stay off.
const SCALAR_CONFIG: &str = r#"{"showDeveloperTools":"never","agent":{"disabled":true},"hideClientButton":true,"telemetry":false}"#;
const SWAGGER_CSS: &str = "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.36.0/swagger-ui.css";
const SWAGGER_CSS_HASH: &str =
    "sha384-z/AtSaOHGn5MJ5auAHXUypohywlIWLBZo1jeGmhdpVIbCnFhxAH92cwdV41oyINc";
const SWAGGER_JS: &str = "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.36.0/swagger-ui-bundle.js";
const SWAGGER_JS_HASH: &str =
    "sha384-fUpRgC19yPykTqzdrUbdAg8NTiu16NEKf9U12J+IJWCg8/1mEI8f2+PEIz60Wyd+";
/// OpenAPI describes these another way and ignores them as parameters.
const NOT_PARAMETERS: [&str; 3] = ["accept", "content-type", "authorization"];

pub(crate) type SchemaFn = fn(&mut SchemaGenerator) -> Schema;

pub(crate) fn schema_of<T: JsonSchema + ?Sized>() -> SchemaFn {
    |generator| {
        let mut schema = generator.subschema_for::<T>();
        transform(generator, &mut schema);
        schema
    }
}

/// The schema of `T` itself, where `schema_of` gives a reference to it.
pub(crate) fn inline_schema_of<T: JsonSchema + ?Sized>() -> SchemaFn {
    |generator| {
        let mut schema = T::json_schema(generator);
        transform(generator, &mut schema);
        schema
    }
}

fn transform(generator: &mut SchemaGenerator, schema: &mut Schema) {
    for transform in generator.transforms_mut() {
        transform.transform(schema);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ui {
    Scalar,
    SwaggerUi,
}

/// A generated API reference: an OpenAPI 3 document built from the app's
/// routes, served at `<path>/openapi.json`, and a page that renders it at
/// `<path>`. Register it with `App::docs`.
///
/// Both URLs are exempt from authentication middleware. Routes marked
/// `hide_doc` are left out.
#[derive(Clone, Debug)]
pub struct Docs {
    pub(crate) path: String,
    title: String,
    version: String,
    description: Option<String>,
    bearer: bool,
    ui: Ui,
}

impl Docs {
    /// A reference titled `title`, served at `/docs`, rendered with Scalar.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            path: "/docs".into(),
            title: title.into(),
            version: "1.0.0".into(),
            description: None,
            bearer: false,
            ui: Ui::Scalar,
        }
    }

    /// Serves the page at `path` instead of `/docs`.
    pub fn path(mut self, path: impl Into<String>) -> Self {
        let path = path.into();
        self.path = format!("/{}", path.trim_matches('/'));
        self
    }

    /// The API version shown in the document. Defaults to `1.0.0`.
    pub fn version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    /// A longer description shown at the top of the page.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Declares bearer-token (JWT) authentication on every route except
    /// those marked `no_auth`, so the page offers a place to paste a token.
    pub fn bearer_auth(mut self) -> Self {
        self.bearer = true;
        self
    }

    /// Renders the page with Swagger UI instead of Scalar.
    pub fn swagger_ui(mut self) -> Self {
        self.ui = Ui::SwaggerUi;
        self
    }

    pub(crate) fn spec_path(&self) -> String {
        format!("{}/openapi.json", self.path.trim_end_matches('/'))
    }

    /// `own_errors` says that errors are answered with goichi's `{"error": "..."}`.
    pub(crate) fn spec(&self, routes: &[RouteEntry], own_errors: bool) -> Value {
        let mut generator = SchemaSettings::openapi3().into_generator();
        let mut answers = SchemaSettings::openapi3().for_serialize().into_generator();
        let mut paths = Map::new();
        let mut typed = Vec::new();

        for route in routes.iter().filter(|r| !r.info.hidden) {
            let info = &route.info;
            let Some(method) = &info.method else {
                continue;
            };
            let mut op = Map::new();
            if !info.tags.is_empty() {
                op.insert("tags".into(), json!(info.tags));
            }
            if let Some(summary) = &info.summary {
                op.insert("summary".into(), json!(summary));
            }
            if let Some(description) = &info.description {
                op.insert("description".into(), json!(description));
            }

            let params: Vec<Value> = info
                .path
                .split('/')
                .filter_map(parameter)
                .map(|name| json!({ "name": name, "in": "path", "required": true, "schema": { "type": "string" } }))
                .collect();
            if !params.is_empty() {
                op.insert("parameters".into(), Value::Array(params));
            }

            if let Some(request) = info.request {
                op.insert(
                    "requestBody".into(),
                    json!({ "required": true, "content": { "application/json": { "schema": request(&mut generator) } } }),
                );
            }

            let mut responses = Map::new();
            if let Some(docs) = &info.typed {
                typed_responses(docs, &mut answers, own_errors, &mut responses);
                typed.push((operation_pointer(info, method), docs.input));
                if info.request.is_none()
                    && let Some(body) = &docs.input.body
                {
                    op.insert(
                        "requestBody".into(),
                        json!({ "required": true, "content": { "application/json": { "schema": (body.schema)(&mut generator) } } }),
                    );
                }
            }
            for (status, schema) in &info.responses {
                let mut response = Map::new();
                response.insert(
                    "description".into(),
                    json!(status.canonical_reason().unwrap_or("Response")),
                );
                if let Some(schema) = schema {
                    response.insert(
                        "content".into(),
                        json!({ "application/json": { "schema": schema(&mut answers) } }),
                    );
                }
                responses.insert(status.as_str().into(), Value::Object(response));
            }
            if responses.is_empty() {
                responses.insert("200".into(), json!({ "description": "OK" }));
            }
            if self.bearer {
                if info.no_auth {
                    op.insert("security".into(), json!([]));
                } else {
                    responses
                        .entry("401")
                        .or_insert_with(|| json!({ "description": "Unauthorized" }));
                }
            }
            op.insert("responses".into(), Value::Object(responses));

            let item = paths
                .entry(openapi_path(&info.path))
                .or_insert_with(|| Value::Object(Map::new()));
            item[method.as_str().to_ascii_lowercase()] = Value::Object(op);
        }

        let mut info = json!({ "title": self.title, "version": self.version });
        if let Some(description) = &self.description {
            info["description"] = json!(description);
        }
        let mut components = Map::new();
        let parts: Vec<[Value; 3]> = typed
            .iter()
            .map(|(_, input)| {
                [input.path, input.query, input.header]
                    .map(|part| part.map_or(Value::Null, |p| (p.inline)(&mut generator).into()))
            })
            .collect();
        let mut schemas = generator.take_definitions(true);
        add_answers(&mut schemas, answers.take_definitions(true), &mut paths);
        let mut spec = json!({ "openapi": "3.0.3", "info": info, "paths": paths });
        if !schemas.is_empty() {
            components.insert("schemas".into(), Value::Object(schemas));
        }
        if self.bearer {
            components.insert(
                "securitySchemes".into(),
                json!({ "bearer": { "type": "http", "scheme": "bearer", "bearerFormat": "JWT" } }),
            );
            spec["security"] = json!([{ "bearer": [] }]);
        }
        if !components.is_empty() {
            spec["components"] = Value::Object(components);
        }
        let mut seen = HashSet::new();
        for ((op, input), parts) in typed.iter().zip(parts) {
            describe_input(&mut spec, op, input, parts, &mut seen);
        }
        spec
    }

    /// The `Content-Security-Policy` of the page: its scripts and styles come
    /// from the app and from where the page loads them.
    pub(crate) fn policy(&self) -> String {
        const CDN: &str = "https://cdn.jsdelivr.net";
        match self.ui {
            Ui::Scalar => format!(
                "default-src 'self'; script-src 'self' {CDN}; style-src 'self' {CDN} 'unsafe-inline';"
            ),
            Ui::SwaggerUi => {
                let hash = STANDARD.encode(Sha256::digest(self.swagger_script()));
                format!(
                    "default-src 'self'; script-src 'self' {CDN} 'sha256-{hash}'; style-src 'self' {CDN} 'unsafe-inline'; img-src 'self' data:;"
                )
            }
        }
    }

    fn swagger_script(&self) -> String {
        let spec = serde_json::Value::from(self.spec_path())
            .to_string()
            .replace('<', "\\u003c");
        format!(r##"window.ui = SwaggerUIBundle({{ url: {spec}, dom_id: "#swagger-ui" }});"##)
    }

    pub(crate) fn page(&self) -> String {
        let title = escape(&self.title);
        let spec = escape(&self.spec_path());
        match self.ui {
            Ui::Scalar => format!(
                r#"<!doctype html>
<html>
  <head>
    <title>{title}</title>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
  </head>
  <body>
    <script id="api-reference" data-url="{spec}" data-configuration='{SCALAR_CONFIG}'></script>
    <script src="{SCALAR_JS}" integrity="{SCALAR_JS_HASH}" crossorigin="anonymous"></script>
  </body>
</html>"#
            ),
            Ui::SwaggerUi => {
                let script = self.swagger_script();
                format!(
                    r##"<!doctype html>
<html>
  <head>
    <title>{title}</title>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <link rel="stylesheet" href="{SWAGGER_CSS}" integrity="{SWAGGER_CSS_HASH}" crossorigin="anonymous" />
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="{SWAGGER_JS}" integrity="{SWAGGER_JS_HASH}" crossorigin="anonymous"></script>
    <script>{script}</script>
  </body>
</html>"##
                )
            }
        }
    }
}

/// The name of a parameter in the document: OpenAPI has none for the unnamed catch-all.
fn shown(name: &str) -> &str {
    if name == "*" { "wildcard" } else { name }
}

/// The name of a path segment that is a parameter.
fn parameter(segment: &str) -> Option<&str> {
    match segment.strip_prefix(':') {
        Some(name) => Some(name),
        None => segment
            .strip_prefix('*')
            .map(|name| if name.is_empty() { "wildcard" } else { name }),
    }
}

fn operation_pointer(info: &RouteInfo, method: &Method) -> String {
    let path = pointer(&openapi_path(&info.path));
    format!("/paths/{path}/{}", method.as_str().to_ascii_lowercase())
}

/// Adds the schemas of the answers to those of the requests. A type is not always the same in both: a field may
/// be read or written only, or have another name. The one of the answers is called `<name>Output` then.
fn add_answers(
    schemas: &mut Map<String, Value>,
    answers: Map<String, Value>,
    paths: &mut Map<String, Value>,
) {
    let mut endings: HashMap<String, String> = HashMap::new();
    loop {
        let differ: Vec<&String> = answers
            .iter()
            .filter(|(name, schema)| {
                !endings.contains_key(*name)
                    && schemas
                        .get(*name)
                        .is_some_and(|s| s != *schema || refers(schema, &endings))
            })
            .map(|(name, _)| name)
            .collect();
        if differ.is_empty() {
            break;
        }
        for name in differ {
            let mut ending = "Output".to_owned();
            while [&*schemas, &answers]
                .iter()
                .any(|all| all.contains_key(&format!("{name}{ending}")))
            {
                ending.push('_');
            }
            endings.insert(name.clone(), ending);
        }
    }
    for (name, mut schema) in answers {
        rename(&mut schema, &endings);
        let ending = endings.get(&name).map_or("", String::as_str);
        schemas.insert(format!("{name}{ending}"), schema);
    }
    let operations = paths
        .values_mut()
        .filter_map(Value::as_object_mut)
        .flat_map(Map::values_mut);
    for op in operations {
        if let Some(responses) = op.get_mut("responses") {
            rename(responses, &endings);
        }
    }
}

fn refers(schema: &Value, endings: &HashMap<String, String>) -> bool {
    match schema {
        Value::Object(members) => members.iter().any(|(key, value)| match value {
            Value::String(to) if key == "$ref" => ending(to, endings).is_some(),
            value => refers(value, endings),
        }),
        Value::Array(items) => items.iter().any(|item| refers(item, endings)),
        _ => false,
    }
}

fn rename(schema: &mut Value, endings: &HashMap<String, String>) {
    match schema {
        Value::Object(members) => {
            for (key, value) in members {
                match value {
                    Value::String(to) if key == "$ref" => {
                        if let Some(ending) = ending(to, endings) {
                            to.push_str(ending);
                        }
                    }
                    value => rename(value, endings),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| rename(item, endings)),
        _ => {}
    }
}

fn ending<'a>(reference: &str, endings: &'a HashMap<String, String>) -> Option<&'a str> {
    let name = crate::router::decode(reference.strip_prefix(SCHEMAS)?);
    let name = name.replace("~1", "/").replace("~0", "~");
    endings.get(&name).map(String::as_str)
}

fn typed_responses(
    docs: &TypedDocs,
    generator: &mut SchemaGenerator,
    own_errors: bool,
    responses: &mut Map<String, Value>,
) {
    let mut ok = json!({ "description": docs.status.canonical_reason().unwrap_or("Response") });
    match docs.content {
        Content::Json(schema) => {
            ok["content"] = json!({ "application/json": { "schema": schema(generator) } });
        }
        Content::Text => {
            ok["content"] = json!({ "text/plain": { "schema": { "type": "string" } } });
        }
        Content::Bytes => {
            ok["content"] = json!({
                "application/octet-stream": { "schema": { "type": "string", "format": "binary" } }
            });
        }
        Content::Empty => {}
    }
    responses.insert(docs.status.as_str().into(), ok);
    if docs.input.is_empty() {
        return;
    }
    for (status, reason) in [("400", "Bad Request"), ("422", "Unprocessable Entity")] {
        let mut answer = json!({ "description": reason });
        if own_errors {
            answer["content"] = json!({ "application/json": { "schema": {
                "type": "object",
                "properties": { "error": { "type": "string" } },
                "required": ["error"],
            } } });
        }
        responses.insert(status.into(), answer);
    }
}

/// Adds the parameters of a typed route to its operation at `op`, and the rules of its input to their schemas and
/// that of the body. `parts` holds the schemas of the path, the query and the headers.
fn describe_input(
    spec: &mut Value,
    op: &str,
    input: &InputDocs,
    parts: [Value; 3],
    seen: &mut HashSet<(String, &'static str)>,
) {
    let mut params = spec
        .pointer_mut(op)
        .and_then(|op| op["parameters"].as_array_mut().map(std::mem::take))
        .unwrap_or_default();
    for ((kind, part), schema) in [
        ("path", input.path),
        ("query", input.query),
        ("header", input.header),
    ]
    .into_iter()
    .zip(parts)
    {
        let Some(part) = part else { continue };
        for param in part_params(spec, kind, &part, schema, seen) {
            match params
                .iter_mut()
                .find(|p| p["in"] == kind && p["name"] == param["name"])
            {
                Some(known) => *known = param,
                None => params.push(param),
            }
        }
    }
    if let Some(op) = spec.pointer_mut(op)
        && !params.is_empty()
    {
        op["parameters"] = Value::Array(params);
    }
    if let Some(body) = &input.body {
        let request = format!("{op}/requestBody");
        let at = format!("{request}/content/application~1json/schema");
        (body.describe)(&mut Describer::new(spec, at.clone(), seen));
        let schema = resolve(spec, &at);
        let required = spec
            .pointer(&schema)
            .is_some_and(|s| s["required"].as_array().is_some_and(|r| !r.is_empty()));
        if let Some(request) = spec.pointer_mut(&request) {
            request["required"] = Value::Bool(required);
        }
    }
}

fn part_params(
    spec: &mut Value,
    kind: &str,
    part: &Part,
    schema: Value,
    seen: &mut HashSet<(String, &'static str)>,
) -> Vec<Value> {
    spec[WORK] = schema;
    (part.describe)(&mut Describer::new(spec, format!("/{WORK}"), seen));
    seen.retain(|(at, _)| !at.starts_with(&format!("/{WORK}")));
    let mut schema = spec
        .as_object_mut()
        .and_then(|spec| spec.remove(WORK))
        .unwrap_or_default();
    let required = schema["required"].take();
    let mut params = Vec::new();
    for name in part.names {
        let mut schema = schema["properties"][*name].take();
        if schema.is_null()
            || kind == "header" && NOT_PARAMETERS.iter().any(|n| name.eq_ignore_ascii_case(n))
        {
            continue;
        }
        let described = schema.as_object_mut().and_then(|s| s.remove("description"));
        let required = kind == "path"
            || required
                .as_array()
                .is_some_and(|r| r.iter().any(|n| n == name));
        let mut param = json!({ "name": shown(name), "in": kind, "required": required });
        if let Some(text) = described {
            param["description"] = text;
        }
        param["schema"] = schema;
        params.push(param);
    }
    params
}

/// Panics when a request to the route can never fill the input.
pub(crate) fn check_input(info: &RouteInfo, input: &InputDocs) {
    let method = info.method.as_ref().map_or("ANY", Method::as_str);
    let route = format!("{method} {}", info.path);
    assert!(
        input.body.is_none() || !matches!(method, "GET" | "HEAD"),
        "route {route}: a {method} request has no body, so mark every field with #[input(query)], #[input(path)] or #[input(header)]"
    );
    if let Some(part) = &input.path {
        for name in part.names {
            assert!(
                info.path
                    .split('/')
                    .filter_map(parameter)
                    .any(|known| known == shown(name)),
                "route {route}: the input reads the path parameter `{name}`, which the path does not have"
            );
        }
    }
    if let Some(part) = &input.header {
        for name in part.names {
            assert!(
                HeaderName::from_bytes(name.as_bytes()).is_ok(),
                "route {route}: the input reads the header `{name}`, which is not a valid name"
            );
        }
    }
    for (kind, part) in [
        ("path", input.path),
        ("query", input.query),
        ("header", input.header),
    ] {
        let Some(part) = part else { continue };
        let mut generator = SchemaSettings::openapi3().into_generator();
        let schema: Value = (part.inline)(&mut generator).into();
        let doc = json!({
            WORK: schema,
            "components": { "schemas": generator.take_definitions(true) },
        });
        for name in part.names {
            let at = resolve(&doc, &format!("/{WORK}/properties/{}", pointer(name)));
            let of = |at: &str| {
                doc.pointer(at)
                    .map(|s| s["type"].clone())
                    .unwrap_or_default()
            };
            let ty = of(&at);
            let item = of(&resolve(&doc, &format!("{at}/items")));
            assert!(
                ty != "object"
                    && !(ty == "array" && (kind == "path" || item == "object" || item == "array")),
                "route {route}: the {kind} `{name}` is text, which cannot fill its field"
            );
        }
    }
}

fn openapi_path(pattern: &str) -> String {
    pattern
        .split('/')
        .map(|s| match parameter(s) {
            Some(name) => format!("{{{name}}}"),
            None => s.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_patterns_to_openapi_paths() {
        assert_eq!(
            openapi_path("/users/:id/posts/:post"),
            "/users/{id}/posts/{post}"
        );
        assert_eq!(openapi_path("/files/*rest"), "/files/{rest}");
        assert_eq!(openapi_path("/"), "/");
    }

    #[test]
    fn escapes_the_page() {
        let page = Docs::new("<b>\"x\"</b>").page();
        assert!(page.contains("<title>&lt;b&gt;&quot;x&quot;&lt;/b&gt;</title>"));
    }
}
