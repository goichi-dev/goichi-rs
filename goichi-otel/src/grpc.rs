use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;
use goichi::http::header::{CONTENT_TYPE, HeaderMap};
use goichi::{Body, BoxError, Context, Response, StatusCode};
use http_body::{Frame, SizeHint};
use opentelemetry::KeyValue;
use opentelemetry::trace::{Status, TraceContextExt};

use crate::Running;

const STATUS: &str = "grpc-status";
const UNKNOWN: usize = 2;
const UNIMPLEMENTED: usize = 12;
const CODES: [&str; 17] = [
    "OK",
    "CANCELLED",
    "UNKNOWN",
    "INVALID_ARGUMENT",
    "DEADLINE_EXCEEDED",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "RESOURCE_EXHAUSTED",
    "FAILED_PRECONDITION",
    "ABORTED",
    "OUT_OF_RANGE",
    "UNIMPLEMENTED",
    "INTERNAL",
    "UNAVAILABLE",
    "DATA_LOSS",
    "UNAUTHENTICATED",
];

/// A gRPC call, by the path the client asked for.
pub(crate) struct Call {
    method: String,
}

impl Call {
    pub(crate) fn of(c: &Context) -> Option<Self> {
        let kind = c.headers().get(CONTENT_TYPE)?.as_bytes();
        let rest = kind.strip_prefix(b"application/grpc")?;
        if !matches!(rest.first(), None | Some(b'+' | b';')) || c.route().is_none() {
            return None;
        }
        let method = c.path().trim_start_matches('/');
        Some(Self {
            method: crate::truncate(method, crate::MAX_PATH).to_owned(),
        })
    }

    /// Ends the span with the status of the call, which comes after the last
    /// message unless there is none.
    pub(crate) fn follow(self, res: Response, running: Running) -> Response {
        if res.status() != StatusCode::OK {
            running.end();
            return res;
        }
        if let Some(code) = code(res.headers()) {
            self.finish(running, code);
            return res;
        }
        res.map(|body| {
            Body::new(Followed {
                body,
                call: Some((self, running)),
            })
        })
    }

    fn finish(self, running: Running, code: usize) {
        let span = running.0.span();
        if span.is_recording() {
            span.set_attribute(KeyValue::new("rpc.system.name", "grpc"));
            span.set_attribute(KeyValue::new("rpc.status_code", CODES[code]));
            if code != UNIMPLEMENTED {
                span.update_name(self.method.clone());
                span.set_attribute(KeyValue::new("rpc.method", self.method));
            }
            if matches!(code, 2 | 4 | 12..=15) {
                span.set_attribute(KeyValue::new("error.type", CODES[code]));
                span.set_status(Status::error(""));
            }
        }
        running.end();
    }
}

fn code(headers: &HeaderMap) -> Option<usize> {
    let code = headers.get(STATUS)?.to_str().ok();
    let code = code.and_then(|v| v.parse().ok());
    Some(code.filter(|c| *c < CODES.len()).unwrap_or(UNKNOWN))
}

struct Followed {
    body: Body,
    call: Option<(Call, Running)>,
}

impl Followed {
    fn finish(&mut self, code: usize) {
        if let Some((call, running)) = self.call.take() {
            call.finish(running, code);
        }
    }
}

impl http_body::Body for Followed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        task: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = {
            let _active = self.call.as_ref().map(|(_, r)| r.0.clone().attach());
            Pin::new(&mut self.body).poll_frame(task)
        };
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(trailers) = frame.trailers_ref() {
                    self.finish(code(trailers).unwrap_or(UNKNOWN));
                }
            }
            Poll::Ready(Some(Err(_)) | None) => self.finish(UNKNOWN),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
