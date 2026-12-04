use std::sync::Arc;

use async_graphql::Executor;
use async_graphql::http::GraphiQLSource;
use hyper::StatusCode;
use hyper::header::CONTENT_TYPE;

use crate::chain::BoxHandler;
use crate::middleware::{Claims, RequestIdValue};
use crate::{BoxFuture, Context, Error, Response, Result};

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
            c.status(StatusCode::OK)
                .body("text/html; charset=utf-8", html)
        }) as BoxFuture<Result<Response>>
    })
}
