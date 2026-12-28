use std::sync::Arc;

use async_graphql::http::GraphiQLSource;
use async_graphql::parser::types::{Selection, SelectionSet};
use async_graphql::{Executor, ServerError};
use hyper::StatusCode;
use hyper::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderValue};

use crate::chain::BoxHandler;
use crate::middleware::{Claims, RequestIdValue};
use crate::{BoxFuture, Context, Error, Response, Result};

const MAX_TOKENS: usize = 10_000;
const MAX_FIELDS: usize = 1000;

pub(crate) fn execute<E: Executor>(executor: E) -> BoxHandler {
    Arc::new(move |mut c: Context| {
        let executor = executor.clone();
        Box::pin(async move {
            let json = c
                .header(CONTENT_TYPE.as_str())
                .is_some_and(|v| v.starts_with("application/json"));
            if !json {
                return Err(Error::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "content-type must be application/json",
                ));
            }
            let mut request: async_graphql::Request = c.bind_json().await?;
            if let Some(message) = too_large(&request.query) {
                let response =
                    async_graphql::Response::from_errors(vec![ServerError::new(message, None)]);
                return c.json(&response);
            }
            if let Some(claims) = c.get::<Claims>() {
                request = request.data(claims.clone());
            }
            if let Some(id) = c.get::<RequestIdValue>() {
                request = request.data(id.clone());
            }
            let response = executor.execute(request).await;
            c.json(&response)
        }) as BoxFuture<Result<Response>>
    })
}

pub(crate) fn page(endpoint: &str) -> BoxHandler {
    let html = GraphiQLSource::build().endpoint(endpoint).finish();
    Arc::new(move |c: Context| {
        let html = html.clone();
        Box::pin(async move {
            let mut res = c
                .status(StatusCode::OK)
                .body("text/html; charset=utf-8", html)?;
            res.headers_mut().insert(
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("frame-ancestors 'none'; object-src 'none'"),
            );
            Ok(res)
        }) as BoxFuture<Result<Response>>
    })
}

/// Refuses a query that would take long to parse or validate before either
/// starts: at most 10 000 tokens and 1000 fields as written. Validation
/// compares fields with each other, and parsing a few megabytes takes seconds
/// of a worker thread.
fn too_large(query: &str) -> Option<String> {
    if query.len() <= 2 * MAX_FIELDS {
        return None;
    }
    let tokens = count_tokens(query, MAX_TOKENS);
    if tokens > MAX_TOKENS {
        return Some(format!("query has more than {MAX_TOKENS} tokens"));
    }
    let doc = async_graphql::parser::parse_query(query).ok()?;
    let mut fields = 0;
    for (_, op) in doc.operations.iter() {
        fields += selections(&op.node.selection_set.node);
    }
    for fragment in doc.fragments.values() {
        fields += selections(&fragment.node.selection_set.node);
    }
    (fields > MAX_FIELDS).then(|| format!("query has {fields} fields, the limit is {MAX_FIELDS}"))
}

fn selections(set: &SelectionSet) -> usize {
    set.items
        .iter()
        .map(|item| {
            1 + match &item.node {
                Selection::Field(f) => selections(&f.node.selection_set.node),
                Selection::InlineFragment(f) => selections(&f.node.selection_set.node),
                Selection::FragmentSpread(_) => 0,
            }
        })
        .sum()
}

/// Counts the GraphQL tokens of `query`, stopping once past `limit`.
fn count_tokens(query: &str, limit: usize) -> usize {
    let b = query.as_bytes();
    let mut i = 0;
    let mut n = 0;
    while i < b.len() && n <= limit {
        match b[i] {
            b' ' | b'\t' | b'\n' | b'\r' | b',' | 0xEF | 0xBB | 0xBF => i += 1,
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' if b[i..].starts_with(b"\"\"\"") => {
                i += 3;
                while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                    i += if b[i..].starts_with(b"\\\"\"\"") {
                        4
                    } else {
                        1
                    };
                }
                i += 3;
                n += 1;
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                n += 1;
            }
            c if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' => {
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'-' | b'.' | b'+'))
                {
                    i += 1;
                }
                n += 1;
            }
            b'.' if b[i..].starts_with(b"...") => {
                i += 3;
                n += 1;
            }
            _ => {
                i += 1;
                n += 1;
            }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_tokens_outside_strings_and_comments() {
        assert_eq!(count_tokens("{ a(x: \"a b c\") # d e f\n b }", 100), 9);
        assert_eq!(count_tokens("query Q($v: Int = 1.5e3) { ...F }", 100), 14);
        assert_eq!(count_tokens("\"\"\"a \\\"\"\" b\"\"\" c", 100), 2);
    }

    #[test]
    fn refuses_queries_over_the_limits() {
        assert!(too_large("{ a b c }").is_none());
        let many = format!("{{ {} }}", vec!["a"; MAX_FIELDS + 1].join(" "));
        assert_eq!(
            too_large(&many).unwrap(),
            "query has 1001 fields, the limit is 1000"
        );
        let ok = format!("{{ {} }}", vec!["a"; MAX_FIELDS].join(" "));
        assert!(too_large(&ok).is_none());
        let nested = format!("{{ {} }}", vec!["a { b }"; 501].join(" "));
        assert!(too_large(&nested).is_some());
        let huge = format!("{{ {} }}", vec!["a"; 2_000_000].join(" "));
        let start = std::time::Instant::now();
        assert_eq!(
            too_large(&huge).unwrap(),
            "query has more than 10000 tokens"
        );
        assert!(start.elapsed() < std::time::Duration::from_millis(100));
    }
}
