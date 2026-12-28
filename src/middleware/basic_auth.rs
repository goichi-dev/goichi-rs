use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hyper::StatusCode;
use hyper::header::{AUTHORIZATION, HeaderMap, HeaderValue, WWW_AUTHENTICATE};

use super::Private;
use super::secret::Secret;
use crate::context::json_error;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

type Check = dyn Fn(&str, &str) -> bool + Send + Sync;

/// The user [`BasicAuth`] let in, for a handler: `c.get::<BasicUser>()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicUser(pub String);

/// Asks for a user name and password with HTTP Basic, for which browsers show a login window,
/// and answers `401` without valid ones.
///
/// Passwords are compared in constant time, for unknown users too, so timing does not reveal
/// which names exist. They travel in clear text: serve it over HTTPS only. The name of the user
/// is on the context as [`BasicUser`].
///
/// It guards routes marked `no_auth` too, which is about [`Jwt`](super::Jwt). A CORS preflight carries no
/// password; put [`Cors`](super::Cors) first so that it answers.
///
/// ```
/// use goichi::App;
/// use goichi::middleware::BasicAuth;
///
/// let mut app = App::new();
/// let password = std::env::var("ADMIN_PASSWORD").unwrap_or_default();
/// app.group("/admin").wrap(BasicAuth::new([("ichi", password)]));
/// ```
#[derive(Clone)]
pub struct BasicAuth {
    users: Arc<HashMap<String, Secret>>,
    nobody: Secret,
    check: Option<Arc<Check>>,
    challenge: HeaderValue,
}

impl std::fmt::Debug for BasicAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasicAuth")
            .field("users", &self.users.len())
            .field("challenge", &self.challenge)
            .finish_non_exhaustive()
    }
}

impl BasicAuth {
    /// Accepts `users`, each a name and a password. A user with an empty password, as from an
    /// environment variable that is not set, cannot log in, and without users every request is
    /// refused.
    pub fn new<U: Into<String>, P: AsRef<str>>(users: impl IntoIterator<Item = (U, P)>) -> Self {
        let users = users
            .into_iter()
            .filter(|(_, password)| !password.as_ref().is_empty())
            .map(|(user, password)| (user.into(), Secret::new(password.as_ref())))
            .collect();
        Self {
            users: Arc::new(users),
            nobody: Secret::new("goichi-basicauth-no-such-user"),
            check: None,
            challenge: challenge("Restricted"),
        }
    }

    /// Accepts the users `check` returns `true` for, given the name and the password. It has to
    /// compare secrets in constant time itself. To look a user up in a database write a middleware of
    /// your own, which can wait.
    pub fn check(check: impl Fn(&str, &str) -> bool + Send + Sync + 'static) -> Self {
        Self {
            check: Some(Arc::new(check)),
            ..Self::new([("", ""); 0])
        }
    }

    /// The name of what is guarded, which some browsers show. It is `Restricted` by default.
    ///
    /// # Panics
    ///
    /// When `realm` holds a quote, a backslash or a control character.
    pub fn realm(mut self, realm: &str) -> Self {
        assert!(
            !realm.contains(|c: char| c.is_control() || matches!(c, '"' | '\\')),
            "BasicAuth: a realm must not hold quotes, backslashes or control characters"
        );
        self.challenge = challenge(realm);
        self
    }

    pub(crate) fn user(&self, headers: &HeaderMap) -> Option<String> {
        let sent = headers.get(AUTHORIZATION)?.as_bytes();
        let (scheme, sent) = sent.split_at_checked(6)?;
        if !scheme.eq_ignore_ascii_case(b"basic ") {
            return None;
        }
        let sent = String::from_utf8(STANDARD.decode(sent.trim_ascii()).ok()?).ok()?;
        let (user, password) = sent.split_once(':')?;
        let ok = match &self.check {
            Some(check) => check(user, password),
            None => {
                let known = self.users.get(user);
                let same = known.unwrap_or(&self.nobody).is(&Secret::new(password));
                same && known.is_some()
            }
        };
        ok.then(|| user.to_owned())
    }
}

fn challenge(realm: &str) -> HeaderValue {
    HeaderValue::try_from(format!("Basic realm=\"{realm}\", charset=\"UTF-8\"").into_bytes())
        .expect("a realm without control characters fits a header")
}

impl Middleware for BasicAuth {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let user = self.user(c.headers());
        let challenge = self.challenge.clone();
        Box::pin(async move {
            let Some(user) = user else {
                let mut res = json_error(StatusCode::UNAUTHORIZED, "unauthorized");
                res.headers_mut().insert(WWW_AUTHENTICATE, challenge);
                return Ok(res);
            };
            c.set(Private);
            c.set(BasicUser(user));
            let mut res = next.run(c).await;
            res.extensions_mut().insert(Private);
            Ok(res)
        })
    }
}
