use std::ops::{Deref, DerefMut, RangeInclusive};
use std::sync::Arc;

use hyper::{Method, StatusCode};
use schemars::JsonSchema;

use crate::chain::BoxMiddleware;
use crate::describe::InputDocs;
use crate::docs::{SchemaFn, schema_of};
use crate::input::Content;
use crate::{App, Group, Middleware};

/// What the app knows about a registered route. Middleware reads it through
/// `Context::route`.
#[derive(Clone, Debug)]
pub struct RouteInfo {
    pub(crate) method: Option<Method>,
    pub(crate) path: String,
    pub(crate) no_auth: bool,
    pub(crate) hidden: bool,
    pub(crate) summary: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) tags: Vec<String>,
    pub(crate) request: Option<SchemaFn>,
    pub(crate) responses: Vec<(StatusCode, Option<SchemaFn>)>,
    pub(crate) typed: Option<TypedDocs>,
}

/// What a typed handler reads and answers.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TypedDocs {
    pub input: InputDocs,
    pub status: StatusCode,
    pub content: Content,
}

impl RouteInfo {
    /// The method the route was registered for, or `None` for a route that
    /// takes every method (`any`, `mount`).
    pub fn method(&self) -> Option<&Method> {
        self.method.as_ref()
    }

    /// The full path pattern, such as `/api/users/:id`.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether the route was marked with `no_auth`.
    pub fn no_auth(&self) -> bool {
        self.no_auth
    }

    /// The summary set with `Route::summary`.
    pub fn summary(&self) -> Option<&str> {
        self.summary.as_deref()
    }

    /// The tags set with `Route::tags`.
    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    pub(crate) fn new(method: Option<Method>, path: String) -> Self {
        Self {
            method,
            path,
            no_auth: false,
            hidden: false,
            summary: None,
            description: None,
            tags: Vec::new(),
            request: None,
            responses: Vec::new(),
            typed: None,
        }
    }
}

pub(crate) struct RouteEntry {
    pub info: RouteInfo,
    pub handler: crate::chain::BoxHandler,
    pub middleware: Vec<BoxMiddleware>,
    pub group: Option<usize>,
}

pub(crate) struct GroupEntry {
    pub parent: Option<usize>,
    pub middleware: Vec<BoxMiddleware>,
}

/// A route that was just registered. Use it to set per-route options; it
/// also derefs to the app or group it came from, so registration can go on
/// in the same chain.
pub struct Route<'a, P> {
    parent: &'a mut P,
    ids: RangeInclusive<usize>,
}

impl<'a, P> Route<'a, P> {
    pub(crate) fn new(parent: &'a mut P, id: usize) -> Self {
        Self::span(parent, id, id)
    }

    /// The routes `first` to `last` of one registration: every option set
    /// on it, such as a middleware, applies to all of them.
    pub(crate) fn span(parent: &'a mut P, first: usize, last: usize) -> Self {
        Self {
            parent,
            ids: first..=last,
        }
    }
}

impl<P> Deref for Route<'_, P> {
    type Target = P;

    fn deref(&self) -> &P {
        self.parent
    }
}

impl<P> DerefMut for Route<'_, P> {
    fn deref_mut(&mut self) -> &mut P {
        self.parent
    }
}

macro_rules! route_options {
    ($parent:ty, $app:ident => $get:expr) => {
        impl Route<'_, $parent> {
            /// Lets requests without a token through `middleware::Jwt` on this route. `KeyAuth` and
            /// `BasicAuth` guard it all the same, so that it can ask for one of them instead.
            pub fn no_auth(self) -> Self {
                let $app = &mut *self.parent;
                for route in &mut $get.routes[self.ids.clone()] {
                    route.info.no_auth = true;
                }
                self
            }

            /// Adds middleware that runs only for this route, inside any app
            /// and group middleware.
            pub fn wrap(self, middleware: impl Middleware) -> Self {
                let $app = &mut *self.parent;
                let middleware: BoxMiddleware = Arc::new(middleware);
                for route in &mut $get.routes[self.ids.clone()] {
                    route.middleware.push(middleware.clone());
                }
                self
            }

            /// The origins whose pages may open this WebSocket route, such as
            /// `https://app.example.com`; `"*"` allows every site. Without it
            /// only pages of the host in the request's `Host` header may, so
            /// list your origin when a proxy in front changes `Host`. Clients
            /// that send no `Origin`, as those outside a browser, are not
            /// affected, nor are routes that are not a WebSocket, those of
            /// `App::proxy` included.
            #[cfg(not(target_family = "wasm"))]
            pub fn ws_origins<I, S>(self, origins: I) -> Self
            where
                I: IntoIterator<Item = S>,
                S: Into<String>,
            {
                self.ws_setting(crate::ws::Origins(
                    origins.into_iter().map(Into::into).collect(),
                ))
            }

            /// The most sockets this WebSocket route keeps open at once, 10 000
            /// by default. Over it the upgrade gets `503`. They are not part of
            /// `Config::max_connections`, so open sockets never keep the app from
            /// answering other requests. Sockets that `App::proxy` passes on are
            /// not counted.
            ///
            /// # Panics
            ///
            /// Panics if `n` is zero.
            #[cfg(not(target_family = "wasm"))]
            pub fn ws_max_connections(self, n: usize) -> Self {
                assert!(n > 0, "ws_max_connections must be greater than zero");
                self.ws_setting(crate::ws::MaxConnections(n))
            }

            /// How long the client of this WebSocket route may stay silent
            /// before `WebSocket::recv` takes it for gone and returns `None`, 60
            /// seconds by default. A client is pinged every half of it, and any
            /// that is still there answers by itself, browsers included.
            ///
            /// # Panics
            ///
            /// Panics if `wait` is shorter than two milliseconds.
            #[cfg(not(target_family = "wasm"))]
            pub fn ws_pong_wait(self, wait: std::time::Duration) -> Self {
                assert!(
                    wait >= std::time::Duration::from_millis(2),
                    "ws_pong_wait must be at least two milliseconds"
                );
                self.ws_setting(crate::ws::PongWait(wait))
            }

            #[cfg(not(target_family = "wasm"))]
            fn ws_setting<T: Clone + Send + Sync + 'static>(self, setting: T) -> Self {
                self.wrap(move |mut c: crate::Context, next: crate::Next| {
                    c.set(setting.clone());
                    let answer = next.run(c);
                    async move { Ok(answer.await) }
                })
            }

            /// A one-line summary for the API reference.
            pub fn summary(self, summary: impl Into<String>) -> Self {
                let $app = &mut *self.parent;
                let summary = summary.into();
                for route in &mut $get.routes[self.ids.clone()] {
                    route.info.summary = Some(summary.clone());
                }
                self
            }

            /// A longer description for the API reference.
            pub fn description(self, description: impl Into<String>) -> Self {
                let $app = &mut *self.parent;
                let description = description.into();
                for route in &mut $get.routes[self.ids.clone()] {
                    route.info.description = Some(description.clone());
                }
                self
            }

            /// Tags that group this route in the API reference.
            pub fn tags<I, S>(self, tags: I) -> Self
            where
                I: IntoIterator<Item = S>,
                S: Into<String>,
            {
                let $app = &mut *self.parent;
                let tags: Vec<String> = tags.into_iter().map(Into::into).collect();
                for route in &mut $get.routes[self.ids.clone()] {
                    route.info.tags.extend_from_slice(&tags);
                }
                self
            }

            /// Documents the JSON request body as `T`.
            pub fn request<T: JsonSchema + ?Sized>(self) -> Self {
                let $app = &mut *self.parent;
                for route in &mut $get.routes[self.ids.clone()] {
                    route.info.request = Some(schema_of::<T>());
                }
                self
            }

            /// Documents a `200 OK` JSON response of type `T`.
            pub fn response<T: JsonSchema + ?Sized>(self) -> Self {
                self.response_at::<T>(StatusCode::OK)
            }

            /// Documents a JSON response of type `T` with the given status.
            pub fn response_at<T: JsonSchema + ?Sized>(self, status: StatusCode) -> Self {
                let $app = &mut *self.parent;
                for route in &mut $get.routes[self.ids.clone()] {
                    route.info.responses.push((status, Some(schema_of::<T>())));
                }
                self
            }

            /// Documents a response with the given status and no body.
            pub fn response_empty(self, status: StatusCode) -> Self {
                let $app = &mut *self.parent;
                for route in &mut $get.routes[self.ids.clone()] {
                    route.info.responses.push((status, None));
                }
                self
            }

            pub(crate) fn typed_docs(self, docs: TypedDocs) -> Self {
                let $app = &mut *self.parent;
                for route in &mut $get.routes[self.ids.clone()] {
                    crate::docs::check_input(&route.info, &docs.input);
                    route.info.typed = Some(docs);
                }
                self
            }

            /// Leaves this route out of the API reference.
            pub fn hide_doc(self) -> Self {
                let $app = &mut *self.parent;
                for route in &mut $get.routes[self.ids.clone()] {
                    route.info.hidden = true;
                }
                self
            }
        }
    };
}

route_options!(App, app => app);
route_options!(Group<'_>, group => group.app);
