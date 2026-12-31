# Changelog

Changes to the `goichi-otel` crate. It is versioned on its own; goichi's own
changes are in [its changelog](https://github.com/goichi-dev/goichi-rs/blob/master/CHANGELOG.md). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.0.6] - 2026-12-31

### Changed

- Needs goichi 0.0.25.

## [0.0.5] - 2026-12-30

### Changed

- Needs goichi 0.0.24.

## [0.0.4] - 2026-12-29

### Changed

- Needs goichi 0.0.23.

## [0.0.3] - 2026-12-29

### Changed

- Needs goichi 0.0.22.

## [0.0.2] - 2026-12-29

### Changed

- Needs goichi 0.0.21.

## [0.0.1] - 2026-12-29

Needs goichi 0.0.20.

### Added

- `Tracing`, a middleware that records an OpenTelemetry server span for each request, with the names and attributes of
  the module `otel` of goichi in Go. `public_endpoint` keeps clients from joining your traces, `skip` and `skip_paths`
  leave requests out, and `trusted_proxies` finds the address of the client behind a reverse proxy.
- The span of a gRPC call has the name of its method and the status of the call, and lasts until its last message.
- `Tracing::proxy_headers` passes the trace on to the upstreams of `goichi::proxy::Proxy`.
- `context` gives a handler the trace of its request, for spans of its own and for requests to other services.
