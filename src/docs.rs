use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde_json::{Map, Value, json};

use crate::route::RouteEntry;

pub(crate) type SchemaFn = fn(&mut SchemaGenerator) -> Schema;

pub(crate) fn schema_of<T: JsonSchema + ?Sized>() -> SchemaFn {
    |generator| generator.subschema_for::<T>()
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

    pub(crate) fn spec(&self, routes: &[RouteEntry]) -> Value {
        let mut generator = SchemaSettings::openapi3().into_generator();
        let mut paths = Map::new();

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
                .filter_map(|s| s.strip_prefix(':').or_else(|| s.strip_prefix('*')))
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
            for (status, schema) in &info.responses {
                let mut response = Map::new();
                response.insert(
                    "description".into(),
                    json!(status.canonical_reason().unwrap_or("Response")),
                );
                if let Some(schema) = schema {
                    response.insert(
                        "content".into(),
                        json!({ "application/json": { "schema": schema(&mut generator) } }),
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
        let mut spec = json!({ "openapi": "3.0.3", "info": info, "paths": paths });
        let mut components = Map::new();
        let schemas = generator.take_definitions(true);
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
        spec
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
    <script id="api-reference" data-url="{spec}"></script>
    <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
  </body>
</html>"#
            ),
            Ui::SwaggerUi => format!(
                r##"<!doctype html>
<html>
  <head>
    <title>{title}</title>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css" />
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
    <script>window.ui = SwaggerUIBundle({{ url: "{spec}", dom_id: "#swagger-ui" }});</script>
  </body>
</html>"##
            ),
        }
    }
}

fn openapi_path(pattern: &str) -> String {
    pattern
        .split('/')
        .map(
            |s| match s.strip_prefix(':').or_else(|| s.strip_prefix('*')) {
                Some(name) => format!("{{{name}}}"),
                None => s.to_owned(),
            },
        )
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
