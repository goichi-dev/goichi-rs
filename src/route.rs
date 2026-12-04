use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use hyper::Method;

use crate::chain::BoxMiddleware;
use crate::{App, Group, Middleware};

/// What the app knows about a registered route. Middleware reads it through
/// `Context::route`.
#[derive(Clone, Debug)]
pub struct RouteInfo {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) no_auth: bool,
}

impl RouteInfo {
    /// The method the route was registered for.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The full path pattern, such as `/api/users/:id`.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether the route was marked with `no_auth`.
    pub fn no_auth(&self) -> bool {
        self.no_auth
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
    pub(crate) parent: &'a mut P,
    pub(crate) id: usize,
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
            /// Exempts this route from authentication middleware such as
            /// `middleware::Jwt`.
            pub fn no_auth(self) -> Self {
                let $app = &mut *self.parent;
                $get.routes[self.id].info.no_auth = true;
                self
            }

            /// Adds middleware that runs only for this route, inside any app
            /// and group middleware.
            pub fn wrap(self, middleware: impl Middleware) -> Self {
                let $app = &mut *self.parent;
                $get.routes[self.id]
                    .middleware
                    .push(Arc::new(middleware) as BoxMiddleware);
                self
            }
        }
    };
}

route_options!(App, app => app);
route_options!(Group<'_>, group => group.app);
