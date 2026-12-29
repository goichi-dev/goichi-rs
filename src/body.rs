use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;

/// The body of a request that came in.
#[cfg(not(target_family = "wasm"))]
pub type Inbound = hyper::body::Incoming;
/// The body of a request that came in. The mutex is never locked: it makes
/// the type `Sync`, as the body of a server is, so that a handler can hold
/// `&Context` while it waits.
#[cfg(target_family = "wasm")]
pub struct Inbound(std::sync::Mutex<Body>);

#[cfg(target_family = "wasm")]
impl Inbound {
    pub(crate) fn new(body: Body) -> Self {
        Self(std::sync::Mutex::new(body))
    }

    fn inner(&mut self) -> &mut Body {
        self.0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(all(feature = "workers", target_family = "wasm"))]
impl From<Inbound> for Body {
    fn from(body: Inbound) -> Self {
        body.0
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(target_family = "wasm")]
impl http_body::Body for Inbound {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(self.inner()).poll_frame(cx)
    }
}

#[cfg(target_family = "wasm")]
impl std::fmt::Debug for Inbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inbound")
    }
}

/// The error type a streaming body may fail with.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The body of a response: a complete buffer, or a stream of frames
/// (including trailers, as gRPC needs).
pub struct Body(Kind);

enum Kind {
    Full(Option<Bytes>),
    Stream(UnsyncBoxBody<Bytes, BoxError>),
    File(UnsyncBoxBody<Bytes, BoxError>),
    #[cfg(all(feature = "workers", target_family = "wasm"))]
    Native(Native),
}

/// A stream of the runtime. Unless something reads it here, it goes out without its bytes
/// ever entering the program: taking them in chunk by chunk costs some 50 ms of CPU for a megabyte.
#[cfg(all(feature = "workers", target_family = "wasm"))]
struct Native {
    stream: worker::send::SendWrapper<worker::web_sys::ReadableStream>,
    /// What somebody announced, not what comes.
    len: Option<u64>,
}

/// Why a body could not be read as a whole.
pub(crate) enum ReadError {
    TooLarge,
    Broken,
}

/// Reads a body of at most `limit` bytes.
#[cfg(not(all(feature = "workers", target_family = "wasm")))]
pub(crate) async fn whole<B>(body: B, limit: usize) -> Result<Bytes, ReadError>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    match http_body_util::Limited::new(body, limit).collect().await {
        Ok(all) => Ok(all.to_bytes()),
        Err(err) if err.is::<http_body_util::LengthLimitError>() => Err(ReadError::TooLarge),
        Err(_) => Err(ReadError::Broken),
    }
}

/// Reads a body of at most `limit` bytes.
#[cfg(all(feature = "workers", target_family = "wasm"))]
pub(crate) async fn whole(body: impl Into<Body>, limit: usize) -> Result<Bytes, ReadError> {
    match body.into().0 {
        Kind::Native(native) => worker::send::SendFuture::new(native.whole(limit)).await,
        body => match http_body_util::Limited::new(Body(body), limit)
            .collect()
            .await
        {
            Ok(all) => Ok(all.to_bytes()),
            Err(err) if err.is::<http_body_util::LengthLimitError>() => Err(ReadError::TooLarge),
            Err(_) => Err(ReadError::Broken),
        },
    }
}

#[cfg(all(feature = "workers", target_family = "wasm"))]
mod byob {
    use worker::js_sys::{Object, Promise, Uint8Array};
    use worker::wasm_bindgen::{self, JsValue, prelude::wasm_bindgen};

    #[wasm_bindgen]
    extern "C" {
        pub type Stream;
        #[wasm_bindgen(method, catch, js_name = getReader)]
        pub fn reader(this: &Stream, options: &Object) -> Result<Reader, JsValue>;

        pub type Reader;
        #[wasm_bindgen(method, catch, js_name = readAtLeast)]
        pub fn read_at_least(
            this: &Reader,
            bytes: u32,
            into: &Uint8Array,
        ) -> Result<Promise, JsValue>;

        pub type Piece;
        #[wasm_bindgen(method, getter)]
        pub fn value(this: &Piece) -> Option<Uint8Array>;
    }
}

#[cfg(all(feature = "workers", target_family = "wasm"))]
impl Native {
    /// Asks for large pieces, as each one costs CPU, once a small one was full: the memory for a
    /// piece is taken before anything arrives.
    async fn whole(self, limit: usize) -> Result<Bytes, ReadError> {
        use worker::js_sys::{Object, Reflect, Uint8Array, futures::JsFuture};
        use worker::wasm_bindgen::JsCast;
        const FIRST: u32 = 16 << 10;
        const PIECE: u32 = 256 << 10;
        if self.len.is_some_and(|len| len > limit as u64) {
            return Err(ReadError::TooLarge);
        }
        let broken = |_| ReadError::Broken;
        let options = Object::new();
        Reflect::set(&options, &"mode".into(), &"byob".into()).map_err(broken)?;
        let stream = self.stream.0.unchecked_ref::<byob::Stream>();
        let reader = stream.reader(&options).map_err(broken)?;
        let mut all = Vec::new();
        let mut want = match self.len {
            Some(len) if len < u64::from(FIRST) => len as u32 + 1,
            _ => FIRST,
        };
        loop {
            let piece = reader.read_at_least(want, &Uint8Array::new_with_length(want));
            let piece = JsFuture::from(piece.map_err(broken)?)
                .await
                .map_err(broken)?;
            let Some(piece) = piece.unchecked_ref::<byob::Piece>().value() else {
                break;
            };
            let (at, got) = (all.len(), piece.length());
            if at + got as usize > limit {
                return Err(ReadError::TooLarge);
            }
            all.resize(at + got as usize, 0);
            piece.copy_to(&mut all[at..]);
            if got < want {
                break;
            }
            want = (want.max(FIRST) * 4).min(PIECE);
        }
        Ok(all.into())
    }
}

impl Body {
    /// Wraps any body whose data is `Bytes`, such as a proxied response or
    /// a gRPC service's output.
    pub fn new<B>(body: B) -> Self
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        Self(Kind::Stream(body.map_err(Into::into).boxed_unsync()))
    }

    /// An empty body.
    pub fn empty() -> Self {
        Self(Kind::Full(None))
    }

    pub(crate) fn file<B>(body: B) -> Self
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        Self(Kind::File(body.map_err(Into::into).boxed_unsync()))
    }

    pub(crate) fn buffered(&self) -> Option<Bytes> {
        match &self.0 {
            Kind::Full(bytes) => Some(bytes.clone().unwrap_or_default()),
            _ => None,
        }
    }

    #[cfg(all(feature = "workers", target_family = "wasm"))]
    pub(crate) fn native(stream: worker::web_sys::ReadableStream, len: Option<u64>) -> Self {
        let stream = worker::send::SendWrapper::new(stream);
        Self(Kind::Native(Native { stream, len }))
    }

    /// What the runtime sends as this body.
    #[cfg(all(feature = "workers", target_family = "wasm"))]
    pub(crate) fn into_native(self) -> worker::Result<worker::ResponseBody> {
        use worker::ResponseBody;
        Ok(match self.0 {
            Kind::Full(None) => ResponseBody::Empty,
            Kind::Full(Some(bytes)) => ResponseBody::Body(bytes.into()),
            Kind::Native(native) => ResponseBody::Stream(native.stream.0),
            Kind::Stream(body) | Kind::File(body) => {
                use futures_util::TryStreamExt;
                let stream = http_body_util::BodyDataStream::new(body)
                    .map_err(|err| worker::Error::from(err.to_string()));
                worker::Response::from_stream(stream)?.into_parts().1
            }
        })
    }

    pub(crate) fn is_file(&self) -> bool {
        matches!(self.0, Kind::File(_))
    }
}

impl Default for Body {
    fn default() -> Self {
        Self::empty()
    }
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Body").finish_non_exhaustive()
    }
}

impl From<Bytes> for Body {
    fn from(bytes: Bytes) -> Self {
        Self(Kind::Full((!bytes.is_empty()).then_some(bytes)))
    }
}

impl From<String> for Body {
    fn from(text: String) -> Self {
        Bytes::from(text).into()
    }
}

impl From<Vec<u8>> for Body {
    fn from(bytes: Vec<u8>) -> Self {
        Bytes::from(bytes).into()
    }
}

impl From<&'static str> for Body {
    fn from(text: &'static str) -> Self {
        Bytes::from_static(text.as_bytes()).into()
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        #[cfg(all(feature = "workers", target_family = "wasm"))]
        if let Kind::Native(native) = &self.0 {
            *self = Self::new(worker::Body::new(native.stream.0.clone()));
        }
        match &mut self.0 {
            #[cfg(all(feature = "workers", target_family = "wasm"))]
            Kind::Native(_) => Poll::Ready(None),
            Kind::Full(bytes) => Poll::Ready(bytes.take().map(|b| Ok(Frame::data(b)))),
            Kind::Stream(body) | Kind::File(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.0 {
            Kind::Full(bytes) => bytes.is_none(),
            #[cfg(all(feature = "workers", target_family = "wasm"))]
            Kind::Native(_) => false,
            Kind::Stream(body) | Kind::File(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.0 {
            Kind::Full(bytes) => SizeHint::with_exact(bytes.as_ref().map_or(0, |b| b.len() as u64)),
            #[cfg(all(feature = "workers", target_family = "wasm"))]
            Kind::Native(_) => SizeHint::default(),
            Kind::Stream(body) | Kind::File(body) => body.size_hint(),
        }
    }
}
