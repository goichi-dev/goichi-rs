use std::cmp::Ordering;
use std::sync::Arc;

use hyper::Method;

pub(crate) type Params = Vec<(Arc<str>, String)>;

#[derive(Default)]
struct Node {
    statics: Vec<(String, Node)>,
    param: Option<(Arc<str>, Box<Node>)>,
    catch_all: Option<(Arc<str>, Box<Node>)>,
    handlers: Vec<(Option<Method>, usize)>,
}

pub(crate) struct Match<'a> {
    pub handlers: &'a [(Option<Method>, usize)],
    pub params: Params,
}

pub(crate) struct Router {
    root: Node,
    strict_slash: bool,
    case_sensitive: bool,
}

struct Segment<'p> {
    value: &'p str,
    tail: &'p str,
    rest: Option<&'p str>,
}

impl Router {
    pub fn new(strict_slash: bool, case_sensitive: bool) -> Self {
        Self {
            root: Node::default(),
            strict_slash,
            case_sensitive,
        }
    }

    /// An empty router that matches paths the same way.
    pub fn like(&self) -> Self {
        Self::new(self.strict_slash, self.case_sensitive)
    }

    fn start<'p>(&self, path: &'p str) -> Option<&'p str> {
        let trimmed = path.strip_prefix('/').unwrap_or(path);
        (!trimmed.is_empty()).then_some(trimmed)
    }

    fn next<'p>(&self, mut remaining: &'p str) -> Option<Segment<'p>> {
        loop {
            let (value, rest) = match remaining.split_once('/') {
                Some((value, rest)) => (value, Some(rest)),
                None => (remaining, None),
            };
            if self.strict_slash || !value.is_empty() {
                return Some(Segment {
                    value,
                    tail: remaining,
                    rest,
                });
            }
            remaining = rest?;
        }
    }

    fn segments<'p>(&self, path: &'p str) -> Vec<&'p str> {
        let mut out = Vec::new();
        let mut remaining = self.start(path);
        while let Some(segment) = remaining.and_then(|r| self.next(r)) {
            out.push(segment.value);
            remaining = segment.rest;
        }
        out
    }

    pub fn insert(&mut self, method: Option<Method>, path: &str, id: usize) {
        let segments = self.segments(path);
        let cs = self.case_sensitive;
        let mut node = &mut self.root;
        for (i, segment) in segments.iter().enumerate() {
            if let Some(name) = segment.strip_prefix(':') {
                assert!(!name.is_empty(), "route {path}: parameter needs a name");
                check_param_name(path, name);
                let (existing, child) = node
                    .param
                    .get_or_insert_with(|| (name.into(), Box::default()));
                assert!(
                    &**existing == name,
                    "route {path}: parameter :{name} conflicts with :{existing} at the same position"
                );
                node = child;
            } else if let Some(name) = segment.strip_prefix('*') {
                let name = if name.is_empty() { "*" } else { name };
                assert!(
                    i == segments.len() - 1,
                    "route {path}: catch-all *{name} must be the last segment"
                );
                let (existing, child) = node
                    .catch_all
                    .get_or_insert_with(|| (name.into(), Box::default()));
                assert!(
                    &**existing == name,
                    "route {path}: catch-all *{name} conflicts with *{existing}"
                );
                node = child;
            } else {
                let pos = match node
                    .statics
                    .binary_search_by(|(k, _)| compare(cs, k, segment))
                {
                    Ok(pos) => pos,
                    Err(pos) => {
                        node.statics
                            .insert(pos, ((*segment).to_owned(), Node::default()));
                        pos
                    }
                };
                node = &mut node.statics[pos].1;
            }
        }
        assert!(
            !node.handlers.iter().any(|(m, _)| *m == method),
            "route {} {path} is registered twice",
            method.as_ref().map_or("ANY", Method::as_str)
        );
        node.handlers.push((method, id));
    }

    pub fn find(&self, path: &str) -> Option<Match<'_>> {
        let mut params = Vec::new();
        let node = self.walk(&self.root, self.start(path), &mut params)?;
        Some(Match {
            handlers: &node.handlers,
            params,
        })
    }

    fn walk<'n>(
        &self,
        node: &'n Node,
        remaining: Option<&str>,
        params: &mut Params,
    ) -> Option<&'n Node> {
        let Some(segment) = remaining.and_then(|r| self.next(r)) else {
            if !node.handlers.is_empty() {
                return Some(node);
            }
            if (!self.strict_slash || std::ptr::eq(node, &self.root))
                && let Some((name, child)) = &node.catch_all
                && !child.handlers.is_empty()
            {
                params.push((name.clone(), String::new()));
                return Some(child);
            }
            return None;
        };

        if let Ok(pos) = node
            .statics
            .binary_search_by(|(k, _)| compare(self.case_sensitive, k, segment.value))
            && let Some(found) = self.walk(&node.statics[pos].1, segment.rest, params)
        {
            return Some(found);
        }

        if !segment.value.is_empty()
            && let Some((name, child)) = &node.param
        {
            params.push((name.clone(), decode(segment.value)));
            if let Some(found) = self.walk(child, segment.rest, params) {
                return Some(found);
            }
            params.pop();
        }

        if let Some((name, child)) = &node.catch_all
            && !child.handlers.is_empty()
        {
            params.push((name.clone(), decode(&self.catch_all_value(segment.tail))));
            return Some(child);
        }

        None
    }

    fn catch_all_value<'p>(&self, tail: &'p str) -> std::borrow::Cow<'p, str> {
        if self.strict_slash || !(tail.contains("//") || tail.ends_with('/')) {
            return tail.into();
        }
        self.segments(tail).join("/").into()
    }
}

/// Refuses the route syntax of other routers in a parameter: taken as part of
/// the name, it would leave `param("id")` empty for `:id?` and the check in
/// `:id<int>` undone.
fn check_param_name(path: &str, name: &str) {
    let Some(found) = name.chars().find(|c| "?+*:<>(){}".contains(*c)) else {
        return;
    };
    let hint = match found {
        '?' => {
            "there are no optional parameters: register one route with the parameter and one without"
        }
        ':' => "a parameter takes its whole segment: use one, and split its value in the handler",
        '+' | '*' => {
            "a parameter takes one segment: for the rest of the path, end the route with a catch-all such as *rest"
        }
        _ => {
            "a parameter has no type or pattern: use the name alone, and check the value in the handler"
        }
    };
    panic!("route {path}: parameter :{name} has a {found:?} in its name; {hint}");
}

fn compare(case_sensitive: bool, a: &str, b: &str) -> Ordering {
    if case_sensitive {
        a.cmp(b)
    } else {
        let lower = |c: &u8| c.to_ascii_lowercase();
        a.as_bytes()
            .iter()
            .map(lower)
            .cmp(b.as_bytes().iter().map(lower))
    }
}

pub(crate) fn decode(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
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
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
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
            r.insert(Some(Method::GET), path, 0);
        }
        r
    }

    fn params(r: &Router, path: &str) -> Option<Vec<(String, String)>> {
        r.find(path).map(|m| {
            m.params
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect()
        })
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
    }

    #[test]
    fn catch_all_matches_an_empty_rest() {
        let r = router(false, false);
        assert_eq!(params(&r, "/files"), p(&[("rest", "")]));
        assert_eq!(params(&r, "/files/"), p(&[("rest", "")]));
        assert_eq!(params(&r, "/FILES//"), p(&[("rest", "")]));
        let strict = router(true, false);
        assert!(strict.find("/files").is_none());
        assert_eq!(params(&strict, "/files/"), p(&[("rest", "")]));

        for strict_slash in [false, true] {
            let mut r = Router::new(strict_slash, false);
            r.insert(Some(Method::GET), "/*", 0);
            assert_eq!(params(&r, "/"), p(&[("*", "")]));
            assert_eq!(params(&r, "/a/b"), p(&[("*", "a/b")]));
            r.insert(Some(Method::GET), "/", 1);
            assert_eq!(r.find("/").unwrap().handlers[0].1, 1);
        }

        let mut beside = Router::new(false, false);
        beside.insert(Some(Method::GET), "/:name", 0);
        beside.insert(Some(Method::GET), "/files/*path", 1);
        beside.insert(Some(Method::GET), "/a/:x/*rest", 2);
        assert_eq!(beside.find("/files").unwrap().handlers[0].1, 1);
        assert_eq!(beside.find("/other").unwrap().handlers[0].1, 0);
        assert_eq!(params(&beside, "/a/q"), p(&[("x", "q"), ("rest", "")]));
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
        r.insert(Some(Method::GET), "/users/:id", 1);
    }

    #[test]
    #[should_panic(expected = "conflicts")]
    fn conflicting_param_names_panic() {
        let mut r = router(false, false);
        r.insert(Some(Method::POST), "/users/:user", 1);
    }

    #[test]
    fn syntax_of_other_routers_panics() {
        for path in [
            "/o/:id?",
            "/o/:id<int>",
            "/o/:id(\\d+)",
            "/o/:id{x}",
            "/o/:a-:b",
            "/o/:id:cancel",
            "/o/:x*y/b",
            "/o/:path+",
        ] {
            let result = std::panic::catch_unwind(|| {
                Router::new(false, false).insert(Some(Method::GET), path, 0);
            });
            let message = *result.expect_err(path).downcast::<String>().unwrap();
            assert!(message.contains("in its name"), "{path}: {message}");
        }
        for path in [
            "/o/:id",
            "/o/:user-id",
            "/o/:user_id",
            "/o?/:id",
            "/f/*rest",
        ] {
            Router::new(false, false).insert(Some(Method::GET), path, 0);
        }
    }

    #[test]
    fn many_static_siblings() {
        let mut r = Router::new(false, false);
        for i in (0..60).rev() {
            r.insert(Some(Method::GET), &format!("/api/Segment{i}/:id"), i);
            r.insert(Some(Method::GET), &format!("/api/static{i}/leaf"), 100 + i);
        }
        for i in 0..60 {
            let m = r.find(&format!("/API/segment{i}/7")).unwrap();
            assert_eq!(m.handlers[0].1, i);
            assert_eq!(&*m.params[0].0, "id");
            assert_eq!(
                r.find(&format!("/api/STATIC{i}/leaf")).unwrap().handlers[0].1,
                100 + i
            );
        }
        assert!(r.find("/api/segment60/7").is_none());
        let mut strict = Router::new(true, true);
        strict.insert(Some(Method::GET), "/a/B", 1);
        strict.insert(Some(Method::GET), "/a/b", 2);
        assert_eq!(strict.find("/a/b").unwrap().handlers[0].1, 2);
        assert_eq!(strict.find("/a/B").unwrap().handlers[0].1, 1);
    }

    #[test]
    fn catch_all_skips_empty_segments_unless_strict() {
        let r = router(false, false);
        assert_eq!(params(&r, "/files//a//b/"), p(&[("rest", "a/b")]));
        let mut strict = Router::new(true, false);
        strict.insert(Some(Method::GET), "/files/*rest", 0);
        assert_eq!(params(&strict, "/files/a//b/"), p(&[("rest", "a//b/")]));
    }
}
