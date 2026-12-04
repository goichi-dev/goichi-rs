use std::sync::Arc;

use bytes::Bytes;
use hyper::body::Incoming;
use hyper::{Request, Response as HttpResponse};
use tower_service::Service;

use crate::chain::BoxHandler;
use crate::{Body, BoxError, BoxFuture, Context, Error, Response, Result};

pub(crate) fn handler<S, B>(service: S) -> BoxHandler
where
    S: Service<Request<Incoming>, Response = HttpResponse<B>> + Clone + Send + Sync + 'static,
    S::Future: Send + 'static,
    S::Error: Into<BoxError>,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    Arc::new(move |c: Context| {
        let mut service = service.clone();
        Box::pin(async move {
            let req = c.into_request()?;
            std::future::poll_fn(|cx| service.poll_ready(cx))
                .await
                .map_err(|e| Error::internal(e.into().to_string()))?;
            let res = service
                .call(req)
                .await
                .map_err(|e| Error::internal(e.into().to_string()))?;
            Ok(res.map(Body::new))
        }) as BoxFuture<Result<Response>>
    })
}
