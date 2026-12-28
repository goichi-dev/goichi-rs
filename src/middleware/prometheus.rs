use std::collections::HashMap;
use std::fmt::{self, Write};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use hyper::{Method, StatusCode};

use crate::rt::Instant;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

const UNMATCHED: &str = "unmatched";
const OTHER: usize = 0;
const CODES: usize = 600;
const BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

type Methods = HashMap<&'static str, Arc<Series>>;

/// Counts requests for a Prometheus server to scrape: requests by method, route and status, a
/// histogram of the time to the answer by method and route, and the requests in flight.
///
/// The label is the route (`/users/:id`), not the path, and a method outside the standard ones
/// is `OTHER`, so that clients cannot make new series at will. A request that no route took has
/// the route `unmatched`, and one whose client left before the answer the status `other`. The
/// names are those of goichi in Go.
///
/// Clones count together: wrap the app with one and answer with another. The answer shows every
/// route and how much traffic it gets, so guard it.
///
/// ```
/// use goichi::{App, Context};
/// use goichi::middleware::{KeyAuth, Prometheus};
///
/// let metrics = Prometheus::new();
/// let mut app = App::new();
/// app.wrap(metrics.clone());
/// app.get("/metrics", move |c: Context| {
///     let metrics = metrics.clone();
///     async move { metrics.answer(c) }
/// })
/// .wrap(KeyAuth::new(["a key of at least 32 characters.."]));
/// ```
#[derive(Clone)]
pub struct Prometheus {
    counts: Arc<Counts>,
}

struct Counts {
    buckets: Vec<f64>,
    in_flight: AtomicI64,
    routes: RwLock<HashMap<String, Methods>>,
}

struct Series {
    buckets: Vec<AtomicU64>,
    count: AtomicU64,
    nanos: AtomicU64,
    codes: Vec<AtomicU64>,
}

struct Running {
    counts: Arc<Counts>,
    method: &'static str,
    route: Option<String>,
    start: Instant,
    code: usize,
}

impl fmt::Debug for Prometheus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prometheus")
            .field("buckets", &self.counts.buckets)
            .finish_non_exhaustive()
    }
}

impl Default for Prometheus {
    fn default() -> Self {
        Self::new()
    }
}

impl Prometheus {
    /// Creates a collector with the buckets Prometheus itself uses, 5 ms to 10 s.
    pub fn new() -> Self {
        Self::with_buckets(BUCKETS)
    }

    /// Creates a collector with upper bounds of your own for the histogram, in seconds. The bucket
    /// for everything above the last one is always there.
    ///
    /// # Panics
    ///
    /// When the bounds are not finite numbers in increasing order.
    pub fn with_buckets(bounds: impl IntoIterator<Item = f64>) -> Self {
        let buckets: Vec<f64> = bounds.into_iter().collect();
        assert!(
            buckets.iter().all(|b| b.is_finite()) && buckets.windows(2).all(|w| w[0] < w[1]),
            "Prometheus: the buckets must be finite and in increasing order"
        );
        Self {
            counts: Arc::new(Counts {
                buckets,
                in_flight: AtomicI64::new(0),
                routes: RwLock::default(),
            }),
        }
    }

    /// Answers with the metrics in the text format of Prometheus.
    pub fn answer(&self, c: Context) -> Result<Response> {
        c.status(StatusCode::OK)
            .body("text/plain; version=0.0.4; charset=utf-8", self.render())
    }

    /// The requests answered so far.
    pub fn total(&self) -> u64 {
        let routes = self.counts.routes.read();
        let routes = routes.unwrap_or_else(PoisonError::into_inner);
        let all = routes.values().flat_map(HashMap::values);
        all.map(|s| s.count.load(Relaxed)).sum()
    }

    /// The requests that wait for their answer now.
    pub fn in_flight(&self) -> u64 {
        self.counts.in_flight.load(Relaxed).max(0) as u64
    }

    /// The metrics in the text format of Prometheus.
    pub fn render(&self) -> String {
        let mut series: Vec<(String, &'static str, Arc<Series>)> = {
            let routes = self.counts.routes.read();
            let routes = routes.unwrap_or_else(PoisonError::into_inner);
            let one = |(route, methods): (&String, &Methods)| {
                let route = escape(route);
                let of = methods.iter();
                of.map(|(m, s)| (route.clone(), *m, s.clone()))
                    .collect::<Vec<_>>()
            };
            routes.iter().flat_map(one).collect()
        };
        series.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));

        let mut w = String::new();
        self.write(&mut w, &series)
            .expect("writing to a String does not fail");
        w
    }

    fn write(&self, w: &mut String, series: &[(String, &str, Arc<Series>)]) -> fmt::Result {
        let name = "http_requests_total";
        writeln!(
            w,
            "# HELP {name} Requests served, by method, route and status."
        )?;
        writeln!(w, "# TYPE {name} counter")?;
        for (route, method, s) in series {
            for (code, n) in s.codes.iter().enumerate() {
                let n = n.load(Relaxed);
                if n == 0 {
                    continue;
                }
                write!(w, "{name}{{method=\"{method}\",route=\"{route}\",status=\"")?;
                match code {
                    OTHER => w.write_str("other")?,
                    code => write!(w, "{code}")?,
                }
                writeln!(w, "\"}} {n}")?;
            }
        }

        let name = "http_request_duration_seconds";
        writeln!(
            w,
            "# HELP {name} Time to serve a request, by method and route."
        )?;
        writeln!(w, "# TYPE {name} histogram")?;
        for (route, method, s) in series {
            let labels = format!("method=\"{method}\",route=\"{route}\"");
            let mut sum = 0;
            for (bound, n) in self.counts.buckets.iter().zip(&s.buckets) {
                sum += n.load(Relaxed);
                writeln!(w, "{name}_bucket{{{labels},le=\"{bound}\"}} {sum}")?;
            }
            let count = s.count.load(Relaxed).max(sum);
            let seconds = Duration::from_nanos(s.nanos.load(Relaxed)).as_secs_f64();
            writeln!(w, "{name}_bucket{{{labels},le=\"+Inf\"}} {count}")?;
            writeln!(w, "{name}_sum{{{labels}}} {seconds}")?;
            writeln!(w, "{name}_count{{{labels}}} {count}")?;
        }

        let name = "http_requests_in_flight";
        writeln!(w, "# HELP {name} Requests being served.")?;
        writeln!(w, "# TYPE {name} gauge")?;
        writeln!(w, "{name} {}", self.in_flight())
    }
}

impl Counts {
    fn series(&self, route: &str, method: &'static str) -> Arc<Series> {
        let routes = self.routes.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = routes.get(route).and_then(|m| m.get(method)) {
            return s.clone();
        }
        drop(routes);
        let mut routes = self.routes.write().unwrap_or_else(PoisonError::into_inner);
        let methods = routes.entry(route.to_owned()).or_default();
        let new = || {
            Arc::new(Series {
                buckets: zeros(self.buckets.len()),
                count: AtomicU64::new(0),
                nanos: AtomicU64::new(0),
                codes: zeros(CODES),
            })
        };
        methods.entry(method).or_insert_with(new).clone()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let took = self.start.elapsed();
        self.counts.in_flight.fetch_sub(1, Relaxed);
        let route = self.route.as_deref().unwrap_or(UNMATCHED);
        let s = self.counts.series(route, self.method);
        s.count.fetch_add(1, Relaxed);
        let nanos = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
        s.nanos.fetch_add(nanos, Relaxed);
        let secs = took.as_secs_f64();
        if let Some(i) = self.counts.buckets.iter().position(|b| secs <= *b) {
            s.buckets[i].fetch_add(1, Relaxed);
        }
        s.codes[self.code].fetch_add(1, Relaxed);
    }
}

impl Middleware for Prometheus {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let counts = self.counts.clone();
        Box::pin(async move {
            counts.in_flight.fetch_add(1, Relaxed);
            let mut running = Running {
                counts,
                method: label(c.method()),
                route: c.route().map(|r| r.path().to_owned()),
                start: Instant::now(),
                code: OTHER,
            };
            let res = next.run(c).await;
            let code = usize::from(res.status().as_u16());
            running.code = if code < CODES { code } else { OTHER };
            Ok(res)
        })
    }
}

fn zeros(n: usize) -> Vec<AtomicU64> {
    (0..n).map(|_| AtomicU64::new(0)).collect()
}

fn label(method: &Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        "CONNECT" => "CONNECT",
        "TRACE" => "TRACE",
        _ => "OTHER",
    }
}

fn escape(route: &str) -> String {
    route
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
