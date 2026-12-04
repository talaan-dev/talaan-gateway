# talaan-gateway

Talaan as the login backend for any API gateway.

**Docs:** [API gateways](https://talaan-dev.github.io/docs/guides/api-gateways.html). Built into the `talaan` server (module `gateway`, off by
default); this crate is for embedding it in your own axum app.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. The gateway sends each request's `Authorization` header (Basic login, or the API token as Bearer)
to Talaan, and lets the request through when Talaan answers 200.

| Endpoint | For | Policy |
|---|---|---|
| `/gateway/auth?group=admins&group=ops&mode=any` | Traefik, nginx, Caddy, APISIX, Kong (forward auth) | groups from the query; `mode=all` needs every group |
| `/gateway/auth/<original path>` | Envoy, Emissary, Istio `ext_authz` (HTTP) | login only; check `X-Talaan-Group-Dns` in the gateway |

Name groups by DN: `?group=cn=admins,ou=groups,dc=example,dc=org`. A bare name (`?group=admins`) must be the `cn` of
exactly one group in the directory. If none match, it matches nobody and Talaan logs an error; if several do, it
matches nobody and Talaan logs a warning (with the count, not the DNs), so a user who may create groups somewhere
can't pass a policy with a look-alike group of the same name. The warning is logged when a name is looked up rather
than served from the cache: normally once per cache TTL per name, and also after any event that drops it from the cache (a group change
clears them all; a user or other non-group event clears names that matched nobody), after an eviction, after an
event that lands during a lookup, and on every lookup of a name longer than 255 bytes. A bare name's result is cached for the
cache TTL (at most 1,024 names; the one expiring soonest is dropped when full). The cache is dropped when a group is
added, changed, deleted or renamed; a user or other non-group event drops names that matched nobody; and a name is
dropped when an event names the DN it resolved to.

- **200** with `X-Talaan-User`, `X-Talaan-Dn`, `X-Talaan-Group-Dns` (the user's group DNs: authorize on these) and
  `X-Talaan-Groups` (comma-separated group names, kept for compatibility; two groups in different branches can share
  a name, so don't authorize on it). Direct groups, plus groups inside groups when
  `[schema] nested_groups` is on.
- `X-Talaan-Group-Dns` has three forms, chosen by `GatewayConfig::group_dns_header` (default: `Semicolon`, as before).
  A DN can contain a `,` or an escaped `\;`, so split the default only on a `;` not preceded by an unescaped
  backslash:
  - `Semicolon` (default): one header, the DNs joined by `;`.
  - `Json`: one header holding a JSON array of strings, e.g. `["cn=ops\\,team\\;x,ou=groups,dc=example,dc=org"]`;
    needs no splitting.
  - `Repeated`: the header once per DN; a user in no group gets one empty header, as `Semicolon` does.
- **401** with `WWW-Authenticate: Basic`, **403** (not in a required group), **429** with `Retry-After`.
- Lockout and rate limits are the same as for LDAP binds. Successful logins are cached (default 30 s) and dropped as
  soon as the user, their password or one of their groups changes. Since 0.6.1 a lockout refuses a cached login too.
- `X-Forwarded-For` is trusted only from `trusted_proxies`, so set it to your gateway's addresses.
- Gateways that speak LDAP themselves (Kong `ldap-auth`, APISIX `ldap-auth`, nginx-ldap-auth) need none of this:
  point them at Talaan's LDAP port.

## Examples

Traefik:
```yaml
http:
  middlewares:
    talaan:
      forwardAuth:
        address: "http://talaan:8080/gateway/auth?group=admins"
        authResponseHeaders: ["X-Talaan-User", "X-Talaan-Groups"]
```

nginx:
```nginx
location = /_auth { internal; proxy_pass http://talaan:8080/gateway/auth?group=admins;
                    proxy_pass_request_body off; proxy_set_header Content-Length ""; }
location / { auth_request /_auth; auth_request_set $user $upstream_http_x_talaan_user;
             proxy_set_header X-User $user; proxy_pass http://app; }
```

Caddy:
```caddy
forward_auth talaan:8080 { uri /gateway/auth?group=admins
                           copy_headers X-Talaan-User X-Talaan-Groups }
```

Emissary:
```yaml
apiVersion: getambassador.io/v3alpha1
kind: AuthService
metadata: { name: talaan }
spec:
  auth_service: "talaan:8080"
  path_prefix: "/gateway/auth"
  allowed_request_headers: ["authorization"]
  allowed_authorization_headers: ["x-talaan-user", "x-talaan-groups"]
```

## Use

```toml
[dependencies]
talaan-gateway = "0.6"
```

```rust
let cache = Arc::new(talaan_gateway::Cache::new(Duration::from_secs(30)));
// register `cache` as an event sink when building the Directory, then:
let app = app.merge(talaan_gateway::router(dir, cache, GatewayConfig {
    trusted_proxies,
    // Must change at next login: send such users to the web UI's form (unset: a 403).
    change_password_url: Some("https://id.example.org/ui/change-password".into()),
    // Optional: `Json` or `Repeated` instead of the default `;`-joined header.
    group_dns_header: talaan_gateway::GroupDnsHeader::Json,
    ..Default::default()
}));
```

The 303 reaches the user with Traefik `forwardAuth` and Caddy `forward_auth`, which pass the auth answer through.
nginx `auth_request` accepts only 2xx, 401 and 403 from the auth endpoint and turns anything else into a 500. With
nginx, leave `change_password_url` unset and redirect only the 403s that carry `X-Talaan-Reason:
password-change-required` (a 403 for a missing group must stay a 403):

```nginx
location / {
    auth_request /_auth;
    auth_request_set $talaan_reason $upstream_http_x_talaan_reason;
    error_page 403 = @talaan_denied;
    proxy_pass http://app;   # the app must be proxied: a `return` here would skip auth_request
}
location @talaan_denied {
    if ($talaan_reason = "password-change-required") { return 303 https://id.example.org/ui/change-password; }
    return 403;
}
```

License: Apache-2.0
