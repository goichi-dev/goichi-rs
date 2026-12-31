# Changelog

Changes to the `goichi-redis` crate. It is versioned on its own; goichi's own
changes are in [its changelog](https://github.com/goichi-dev/goichi-rs/blob/master/CHANGELOG.md). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.0.17] - 2026-12-31

### Changed

- Needs goichi 0.0.25.

## [0.0.16] - 2026-12-30

### Added

- Feature `tls` for `rediss://` addresses and for Redis Sentinel over TLS. Before, an app had to find the feature of the
  `redis` crate and a crypto provider for it by itself.

### Changed

- Needs goichi 0.0.24.

## [0.0.15] - 2026-12-29

### Added

- Feature `sentinel`: `sentinel::Connection` for the stores and `pubsub::Broker::sentinel` find the master through Redis
  Sentinel and move to the new one after a failover, also when the old one stays up.

### Changed

- Needs Redis 7.0 or later, the oldest version the tests run on.

### Fixed

- `idempotency::Store`: a request whose `reserve` was sent twice, because the answer of Redis was lost, was told that its
  own key was busy.

## [0.0.14] - 2026-12-29

### Changed

- Needs goichi 0.0.23.

## [0.0.13] - 2026-12-29

### Changed

- Needs goichi 0.0.22.

## [0.0.12] - 2026-12-29

### Changed

- Needs goichi 0.0.21.

## [0.0.11] - 2026-12-29

### Changed

- Needs goichi 0.0.20.

## [0.0.10] - 2026-12-28

### Changed

- Needs goichi 0.0.19.

## [0.0.9] - 2026-12-27

### Changed

- Needs goichi 0.0.18.

## [0.0.8] - 2026-12-26

### Changed

- Needs goichi 0.0.17.

## [0.0.7] - 2026-12-24

### Changed

- Needs goichi 0.0.16, which stops `Cache` and `Idempotency` from giving an answer to another client.

## [0.0.6] - 2026-12-24

### Changed

- Needs goichi 0.0.15.

## [0.0.5] - 2026-12-24

### Changed

- Needs goichi 0.0.14, which closes a hole in `App::proxy(...).wrap(...)`.

## [0.0.4] - 2026-12-23

### Changed

- Needs goichi 0.0.13.

## [0.0.3] - 2026-12-22

### Changed

- Needs goichi 0.0.12.

## [0.0.2] - 2026-12-21

### Changed

- Needs goichi 0.0.11.

## [0.0.1] - 2026-12-14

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
  error when connecting or subscribing takes over five seconds, the
  connection drops or a ping goes unanswered, so the hub subscribes again.
  A publish waits at most five seconds.
