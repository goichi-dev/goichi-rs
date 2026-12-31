# Changelog

Changes to the `goichi-mongo` crate. It is versioned on its own; goichi's own
changes are in [its changelog](https://github.com/goichi-dev/goichi-rs/blob/master/CHANGELOG.md). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.0.2] - 2026-12-31

### Changed

- Needs goichi 0.0.25.

## [0.0.1] - 2026-12-30

### Added

- `Writer`: `goichi::middleware::RequestLog` in MongoDB 4.4 or later, once each also when a batch is sent again after a
  failover. `Writer::keep_for` has old records deleted.
