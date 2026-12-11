# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Requires talaan-store-redb 0.4.4 and talaan-core 0.4.23 (index keys follow the matching rules).

## [0.7.1] - 2026-12-05

### Security

- A user or DN that a header can't carry (a control character or DEL) is now refused (403) instead of being
  answered 200 without that header. Every identity header is always sent, so a proxy replaces a copy the
  client sent: a group name or group DN that a header can't carry is left out on its own (the default
  semicolon form used to drop the whole `X-Talaan-Group-Dns` header), and the JSON form escapes DEL.

## [0.7.0] - 2026-12-05

### Added
- `GatewayConfig::group_dns_header` (`GroupDnsHeader`, `#[non_exhaustive]`): how `X-Talaan-Group-Dns` lists the
  user's group DNs. `Semicolon` (the default, unchanged: one header, DNs joined by `;`), `Json` (one header holding a
  JSON array of strings, `[]` for no group, which needs no splitting even when a DN has a `;` or `,`), or `Repeated`
  (one header per DN; one empty header for a user in no group, as `Semicolon` gives). The README documents the forms.
- A bare policy group name (`?group=admins`) is cached for the cache TTL, so a subtree search isn't repeated on every
  lookup. The cache is dropped whenever a group is added, changed, deleted or renamed (a look-alike can appear
  anywhere). A user or other non-group event drops names that matched nobody; a name is dropped when an event names
  the DN it resolved to. Bounded to 1,024 names: when full, expired names go first, then the one expiring soonest. Names longer
  than 255 bytes are not cached.

### Changed
- A bare group name that matches several groups is logged as a warning (with the count, not the DNs) rather than an
  error. Behaviour is unchanged: it still matches nobody. A name matching none is still an error. Both are logged
  when a name is looked up rather than served from the cache (normally once per cache TTL per name; also after any
  event that drops it from the cache (a group change clears them all; a user or other non-group event clears names
  that matched nobody), after an eviction, after an event that lands during a lookup, and on every lookup of a name
  longer than 255 bytes).
- `GatewayConfig` gained a public field, `group_dns_header`. Build it with `..Default::default()`, as the 0.6.0
  change already requires.

## [0.6.1] - 2026-12-04

### Changed
- crates.io metadata: homepage and categories; the README's install line says the minor version, so it can't go
  stale.
- talaan-core 0.4.17.

### Fixed
- A cached decision now honours a lock kept only in memory: on every cache hit the gateway asks the login guards
  (`Directory::check_login_guards`) and answers 429 while the address or the account is locked. Before, such a
  lock evicted nothing, so a replica or follower that can't reach the writer, or the configured admin (never locked
  by a write), kept passing on a cached decision until its TTL ran out. API-token decisions aren't guard-checked:
  the token never binds, so failed binds against its actor name can't lock it out.

## [0.6.0] - 2026-12-04

### Added
- **Must change at next login** (talaan-core 0.4.11, when the server enforces it; Talaan 0.6.0 does by default): a
  user whose password was reset with "ask for a new password at the next login" no longer passes forward-auth until
  they've changed it. The answer is 403 with `X-Talaan-Reason: password-change-required` (and no `X-Talaan-*`
  identity), or, with `GatewayConfig::change_password_url` set, a 303 to that URL (e.g. the web UI's
  `/ui/change-password`; Traefik and Caddy pass it through, but nginx `auth_request` turns it into a 500: with
  nginx, leave it unset and redirect only the 403s carrying that reason; see the README). It's checked on every
  request, outside the decision cache, so the user's own change ends it at once. `allow_pending_password_change`
  lets such users through for apps that can't send them anywhere. Without enforcement, nothing changes (`pwdReset`
  stays an ordinary attribute).

### Changed
- **Breaking:** `GatewayConfig` has two new fields; build it with `..Default::default()`.
- talaan-core 0.4.11.

## [0.5.1] - 2026-12-01

Versioned with Talaan 0.5.1; there is no 0.5.0.

### Security
- **A bare group name in a policy matched any group with that name, anywhere** (found by Patrick). With
  `?group=admins`, a user allowed to create entries in some branch could create `cn=admins` there, add
  themselves, and pass a policy meant for `cn=admins,ou=groups,…`. Now policies compare DNs only. A bare name is
  looked up as the `cn` of a group (groupOfNames, groupOfUniqueNames, posixGroup) and must match exactly one; when none
  or several do, it matches nobody and an error is logged naming the policy group. Use DNs in policies. A bare name
  is looked up on each request, so a misconfigured one logs an error on every request: check the log after
  deploying a policy.
- **`X-Talaan-Group-Dns`**: the user's group DNs (separated by `;`), the header to authorize on in the gateway.
  `X-Talaan-Groups` (names) stays for compatibility but can't tell two groups with the same name apart.

### Fixed
- An IPv4-mapped IPv6 range in `trusted_proxies` (`::ffff:10.0.0.0/104`) matched nothing; it now means the IPv4 range
  (`10.0.0.0/8`). A mapped range wider than the IPv4 space (prefix under 96) is refused.

### Changed
- talaan-core and talaan-store-redb come from crates.io by version (core 0.4.3), not git tags, like the server.
- `sha2` 0.11.2 → 0.11.3 in Cargo.lock (patch release, picked up when the lock was regenerated).
- README: `talaan-gateway = "0.5.1"`, policies by DN, the new header.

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
