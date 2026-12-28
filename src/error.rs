use std::fmt;

use hyper::StatusCode;

use crate::Response;
use crate::chain::{Answered, Refusal};

/// The result type handlers return.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// An error a handler returns.
///
/// Errors with a `4xx` status are sent to the client with their message.
/// Any other error is logged on the server, and the client only receives a
/// generic message, so internal details never leak.
#[derive(Debug)]
pub struct Error {
    status: StatusCode,
    message: String,
}

impl Error {
    /// Creates an error with the given status and message.
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    /// A `400 Bad Request` error.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    /// A `401 Unauthorized` error.
    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized")
    }

    /// A `403 Forbidden` error.
    pub fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden")
    }

    /// A `404 Not Found` error for the named entity.
    pub fn not_found(entity: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, format!("{entity} not found"))
    }

    /// A `500 Internal Server Error` carrying a message for the server log.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }

    /// The error a response was made from, with the message the client does not get to see. Middleware
    /// reads it after `Next::run`, to log or trace why a request failed.
    pub fn of(res: &Response) -> Option<&Self> {
        let ext = res.extensions();
        ext.get::<Refusal>()
            .map(|r| &*r.0)
            .or_else(|| ext.get::<Answered>().map(|a| &*a.0))
    }

    /// The HTTP status of this error.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The message of this error.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The message a client may see: that of a `4xx` error, and the name of the status for any
    /// other, such as `internal server error`.
    pub fn client_message(&self) -> String {
        if self.status.is_client_error() {
            self.message.clone()
        } else {
            self.status
                .canonical_reason()
                .unwrap_or("internal server error")
                .to_ascii_lowercase()
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.status, self.message)
    }
}

impl std::error::Error for Error {}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Self::internal(err.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::internal(err.to_string())
    }
}
