use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use hyper::Method;

use crate::{Context, Response, Result};

pub(crate) type HandlerFuture = Pin<Box<dyn Future<Output = Result<Response>> + Send>>;
pub(crate) type BoxHandler = Arc<dyn Fn(Context) -> HandlerFuture + Send + Sync>;

#[derive(Default)]
struct Node {
    statics: Vec<(String, Node)>,
    param: Option<(String, Box<Node>)>,
    catch_all: Option<(String, Box<Node>)>,
    handlers: Vec<(Method, BoxHandler)>,
}

pub(crate) struct Match<'a> {
    pub handlers: &'a [(Method, BoxHandler)],
    pub params: Vec<(String, String)>,
}

pub(crate) struct Router {
    root: Node,
    strict_slash: bool,
    case_sensitive: bool,
}

impl Router {
    pub fn new(strict_slash: bool, case_sensitive: bool) -> Self {
        Self {
            root: Node::default(),
            strict_slash,
            case_sensitive,
        }
    }

    fn segments<'p>(&self, path: &'p str) -> Vec<&'p str> {
        let trimmed = path.strip_prefix('/').unwrap_or(path);
        if trimmed.is_empty() {
            return Vec::new();
        }
        if self.strict_slash {
            trimmed.split('/').collect()
        } else {
            trimmed.split('/').filter(|s| !s.is_empty()).collect()
        }
    }

    pub fn insert(&mut self, method: Method, path: &str, handler: BoxHandler) {
        let segments = self.segments(path);
        let cs = self.case_sensitive;
        let mut node = &mut self.root;
        for (i, segment) in segments.iter().enumerate() {
            if let Some(name) = segment.strip_prefix(':') {
                assert!(!name.is_empty(), "route {path}: parameter needs a name");
                let (existing, child) = node
                    .param
                    .get_or_insert_with(|| (name.to_owned(), Box::default()));
                assert!(
                    existing == name,
                    "route {path}: parameter :{name} conflicts with :{existing} at the same position"
                );
                node = child;
            } else if let Some(name) = segment.strip_prefix('*') {
                assert!(
                    i == segments.len() - 1,
                    "route {path}: catch-all *{name} must be the last segment"
                );
                let (existing, child) = node
                    .catch_all
                    .get_or_insert_with(|| (name.to_owned(), Box::default()));
                assert!(
                    existing == name,
                    "route {path}: catch-all *{name} conflicts with *{existing}"
                );
                node = child;
            } else {
                let pos = match node.statics.iter().position(|(k, _)| same(cs, k, segment)) {
                    Some(pos) => pos,
                    None => {
                        node.statics.push(((*segment).to_owned(), Node::default()));
                        node.statics.len() - 1
                    }
                };
                node = &mut node.statics[pos].1;
            }
        }
        assert!(
            !node.handlers.iter().any(|(m, _)| *m == method),
            "route {method} {path} is registered twice"
        );
        node.handlers.push((method, handler));
    }

    pub fn find(&self, path: &str) -> Option<Match<'_>> {
        let segments = self.segments(path);
        let mut params = Vec::new();
        let node = self.walk(&self.root, &segments, &mut params)?;
        Some(Match {
            handlers: &node.handlers,
            params,
        })
    }

    fn walk<'n>(
        &self,
        node: &'n Node,
        segments: &[&str],
        params: &mut Vec<(String, String)>,
    ) -> Option<&'n Node> {
        let Some((first, rest)) = segments.split_first() else {
            return (!node.handlers.is_empty()).then_some(node);
        };

        if let Some((_, child)) = node
            .statics
            .iter()
            .find(|(k, _)| same(self.case_sensitive, k, first))
            && let Some(found) = self.walk(child, rest, params)
        {
            return Some(found);
        }

        if !first.is_empty()
            && let Some((name, child)) = &node.param
        {
            params.push((name.clone(), decode(first)));
            if let Some(found) = self.walk(child, rest, params) {
                return Some(found);
            }
            params.pop();
        }

        if let Some((name, child)) = &node.catch_all
            && !child.handlers.is_empty()
        {
            params.push((name.clone(), decode(&segments.join("/"))));
            return Some(child);
        }

        None
    }
}

fn same(case_sensitive: bool, a: &str, b: &str) -> bool {
    if case_sensitive {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

fn decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handler() -> BoxHandler {
        Arc::new(|c: Context| Box::pin(async move { c.no_content() }))
    }

    fn router(strict_slash: bool, case_sensitive: bool) -> Router {
        let mut r = Router::new(strict_slash, case_sensitive);
        for path in [
            "/",
            "/users",
            "/users/me",
            "/users/:id",
            "/users/:id/posts/:post",
            "/files/*rest",
        ] {
            r.insert(Method::GET, path, handler());
        }
        r
    }

    fn params(r: &Router, path: &str) -> Option<Vec<(String, String)>> {
        r.find(path).map(|m| m.params)
    }

    fn p(pairs: &[(&str, &str)]) -> Option<Vec<(String, String)>> {
        Some(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    #[test]
    fn static_beats_param_beats_catch_all() {
        let r = router(false, false);
        assert_eq!(params(&r, "/users/me"), p(&[]));
        assert_eq!(params(&r, "/users/42"), p(&[("id", "42")]));
        assert_eq!(
            params(&r, "/users/42/posts/7"),
            p(&[("id", "42"), ("post", "7")])
        );
        assert_eq!(params(&r, "/files/a/b.txt"), p(&[("rest", "a/b.txt")]));
        assert_eq!(params(&r, "/"), p(&[]));
        assert!(r.find("/nope").is_none());
        assert!(r.find("/files").is_none());
    }

    #[test]
    fn default_ignores_case_and_trailing_slash_but_keeps_param_case() {
        let r = router(false, false);
        assert_eq!(params(&r, "/USERS/WorlD/"), p(&[("id", "WorlD")]));
        assert_eq!(params(&r, "/Users/"), p(&[]));
    }

    #[test]
    fn strict_and_case_sensitive() {
        let r = router(true, true);
        assert!(r.find("/USERS/42").is_none());
        assert!(r.find("/users/42/").is_none());
        assert_eq!(params(&r, "/users/42"), p(&[("id", "42")]));
    }

    #[test]
    fn params_are_percent_decoded() {
        let r = router(false, false);
        assert_eq!(params(&r, "/users/a%20b"), p(&[("id", "a b")]));
        assert_eq!(params(&r, "/users/100%"), p(&[("id", "100%")]));
    }

    #[test]
    #[should_panic(expected = "registered twice")]
    fn duplicate_route_panics() {
        let mut r = router(false, false);
        r.insert(Method::GET, "/users/:id", handler());
    }

    #[test]
    #[should_panic(expected = "conflicts")]
    fn conflicting_param_names_panic() {
        let mut r = router(false, false);
        r.insert(Method::POST, "/users/:user", handler());
    }
}
