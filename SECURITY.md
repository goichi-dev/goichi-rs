# Security Policy

## Supported versions

goichi-rs is experimental (`0.0.x`) and not meant for production. Only the
latest commit on `master` receives fixes.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/goichi-dev/goichi-rs/security/advisories/new)
on this repository. Include:

- the affected version or commit,
- a description of the impact,
- the smallest program or request sequence that reproduces it.

You can expect an acknowledgement within seven days, and an assessment with a
planned fix or an explanation within thirty days. Please give us a chance to
release a fix before disclosing publicly.

## Scope

goichi-rs terminates HTTP connections in front of application code, so the
following are in scope:

- routing confusion that sends a request to an unintended handler,
- a panic that is not recovered, or that stops the server from serving,
- unbounded memory use reachable from a request, such as a body read that
  ignores the configured limit,
- leaking internal details (error messages of `5xx` errors, panic payloads,
  configuration) in a response.

Bugs in hyper or tokio themselves belong to those projects; report them there.

## Defaults worth knowing

- A panicking handler is caught and answered with a generic `500`.
- `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and
  `X-XSS-Protection` are set on every response unless the handler set them, and
  HTML gets a `Content-Security-Policy` that permits the app's own files only.
- The pages of the API reference load their scripts from a CDN by version and hash.
- Request bodies read through `Context` are capped at 4 MiB by default
  (`Config::body_limit`).
- Errors without a `4xx` status are logged on the server and returned to the
  client as the generic reason for their status.
- A WebSocket route refuses a page of another site until `Route::ws_origins` lists it.
