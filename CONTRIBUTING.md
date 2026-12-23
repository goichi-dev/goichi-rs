# Contributing to goichi-rs

Thanks for taking the time to contribute. The project is experimental, so
please open an issue to discuss anything larger than a bug fix before you
write it.

## Getting started

```bash
git clone https://github.com/goichi-dev/goichi-rs.git
cd goichi-rs
cargo build --all-targets
```

goichi-rs requires Rust 1.89 or later. CI builds on 1.89 and on stable.

## Quality gate

Run all of these before opening a pull request. CI runs the same checks.

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

The gRPC test uses code generated from `tests/grpc/echo.proto` and committed
as `tests/grpc/echo.rs`, so neither CI nor contributors need `protoc`. After
changing the proto, regenerate it with `tonic-prost-build` (0.14). The ConnectRPC
code in `tests/connect/` comes from `connectrpc-build` (0.10). `--all-features` needs a
C compiler, for aws-lc-sys, and the Redis tests are skipped unless `GOICHI_REDIS_URL`
is set.

## A green build is not a passing test

The tests in `tests/` send requests through a real server, but not through every path.
**Before claiming a change to routing, dispatch or the server works, run
`cargo run --example hello` and send it real traffic with curl.** Describe what
you observed in the pull request.

## Commit messages

Short, imperative, capitalised, no prefix:

```
Fix catch-all matching an empty tail
Add automatic OPTIONS handling
```

## Pull requests

- Keep changes focused; unrelated refactors make review harder.
- Explain the behaviour before and after, not just the diff.
- Note any breaking change explicitly — the project is on `0.0.x`, so breaking
  changes are allowed, but they must be called out for the changelog.
- New public items need a doc comment. They become the reference on docs.rs.

## Comments and language

Code, comments, documentation and commit messages are written in English so that
every contributor can read them.

## Reporting bugs

Open an issue with the Rust version, the operating system, a minimal program that
reproduces the problem, and what you expected instead. For anything with security
impact, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
