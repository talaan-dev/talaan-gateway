# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-11-30

### Changed
- Depends on talaan-core 0.4.0. With the server's `[schema] nested_groups` on, `?group=` policies also
  match members of nested groups (core computes `memberOf` transitively).

## [0.3.0] - 2026-11-30

### Added
- Forward-auth endpoint for API gateways: `/gateway/auth` (policy from the query) and
  `/gateway/auth/*` (ext_authz, login only), with identity headers on 200 and 401/403/429.
- Cache of successful logins, cleared by directory events; trusted-proxy `X-Forwarded-For`.

### Known limits
- Direct groups only (no nested groups) until core offers transitive membership.
- On a replica, a cached login survives an account lock for up to one TTL when the lock
  is not an entry change (core v0.2); core v0.3's replicated `talaanLockedUntil` fixes this.
