# Changelog

Changes to the `goichi-redis` crate. It is versioned on its own; goichi's own
changes are in [../CHANGELOG.md](../CHANGELOG.md). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Redis implementations of goichi's store traits, needing goichi 0.0.10:
  `ratelimit::Store` (`RateLimitStore`), `session::Store`, `cache::Store`
  (`CacheStore`), `idempotency::Store` (`IdempotencyStore`) and
  `pubsub::Broker`. Keys, Lua scripts and the pub/sub message header are those
  of goichi (Go)'s `redislimit`, `redisstore`, `rediscache`,
  `redisidempotency` and `redisbroker` modules, so Go and Rust apps share one
  Redis. Each store takes a cloneable async connection (`ConnectionManager`,
  `MultiplexedConnection` or a cluster connection) and a `prefix`.
- `pubsub::Broker` skips its own messages, delivers messages without its
  header as they are, matches its prefix literally and ends `run` with an
  error when the connection drops or a ping goes unanswered, so the hub
  subscribes again.
