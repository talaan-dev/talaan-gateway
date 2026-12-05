//! Talaan as the login backend for any API gateway, through "forward auth": the gateway
//! sends each request's `Authorization` header here and lets the request through on 200.
//!
//! - `/gateway/auth?group=<group>&mode=all|any` — Traefik ForwardAuth, nginx `auth_request`,
//!   Caddy `forward_auth`, APISIX and Kong forward-auth: the URL is fixed by the operator, so
//!   the query carries the policy.
//! - `/gateway/auth/<anything>` — Envoy, Emissary and Istio `ext_authz` (HTTP), which append
//!   the original path and query. Authentication only: the query is ignored, so a client can't
//!   pick its own policy. Check groups in the gateway with `X-Talaan-Groups`.
//!
//! 200 carries `X-Talaan-User`, `X-Talaan-Dn`, `X-Talaan-Group-Dns` (the user's group DNs: the
//! authority; by default one `;`-separated header, see `GatewayConfig::group_dns_header`) and
//! `X-Talaan-Groups` (comma-separated group names, kept for
//! compatibility: two groups in different branches can share a name, so don't authorize on it).
//! Otherwise 401 (with `WWW-Authenticate`), 403, or 429 (with `Retry-After`). A user whose
//! password must change at the next login (talaan-core 0.4.11, when the server enforces it) gets
//! 403 with `X-Talaan-Reason: password-change-required`, or a 303 to `change_password_url`.
//! The policy never comes from request headers: some gateways forward every client header.

mod authorize;

pub use authorize::{Cache, Identity, Policy, authorize, resolve_group};

use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use talaan_core::{Client, DirError, Directory, domain::dn};

/// An address range like `10.0.0.0/8` or `fd00::/8`; a bare address is a single host.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid address range {s:?}");
        let (ip, bits) = s.split_once('/').unwrap_or((s, ""));
        let net: IpAddr = ip.trim().parse().map_err(|_| bad())?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = match bits.trim() {
            "" => max,
            b => b.parse().ok().filter(|b| *b <= max).ok_or_else(bad)?,
        };
        // `::ffff:10.0.0.0/104` means 10.0.0.0/8; addresses are compared in their canonical
        // (IPv4) form, so keep the range in that form too, or it never matches.
        if let IpAddr::V6(v6) = net
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            if bits < 96 {
                return Err(bad());
            }
            return Ok(Cidr {
                net: IpAddr::V4(v4),
                bits: bits - 96,
            });
        }
        Ok(Cidr { net, bits })
    }
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (a, b, width) = match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(i)) => (u32::from(n) as u128, u32::from(i) as u128, 32),
            (IpAddr::V6(n), IpAddr::V6(i)) => (u128::from(n), u128::from(i), 128),
            _ => return false,
        };
        let shift = width - self.bits as u32;
        shift >= width || (a >> shift) == (b >> shift)
    }
}

#[derive(Debug, Clone, Default)]
pub struct GatewayConfig {
    /// Gateways allowed to state the client address in `X-Forwarded-For`. Requests from
    /// anywhere else are throttled by their own address.
    pub trusted_proxies: Vec<Cidr>,
    /// Where to send a user whose password must change at the next login (a 303 with
    /// `Location`, e.g. the web UI's change form). Unset: a 403.
    pub change_password_url: Option<String>,
    /// Let users with a pending password change through anyway (for apps that can't send them
    /// anywhere to change it). Default: refused, whenever the server enforces must-change.
    pub allow_pending_password_change: bool,
    /// How `X-Talaan-Group-Dns` lists the user's group DNs.
    pub group_dns_header: GroupDnsHeader,
}

/// The form of `X-Talaan-Group-Dns`. A DN can contain an escaped `\;`, so a gateway splitting
/// the default form must split only on a `;` not preceded by `\`; the others need no splitting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupDnsHeader {
    /// One header, DNs separated by `;` (the default, as before).
    #[default]
    Semicolon,
    /// One header holding a JSON array of strings: `["cn=a,dc=x","cn=b,dc=x"]`.
    Json,
    /// The header repeated, one DN each. A user in no group gets one empty header, as the default
    /// does, so a copy the client sent is always replaced.
    Repeated,
}

struct Gw {
    dir: Arc<Directory>,
    cache: Arc<Cache>,
    cfg: GatewayConfig,
}

/// Routes to merge into Talaan's HTTP listener. Register the same `cache` as an event sink
/// of `dir`, so that changed passwords and group removals take effect at once.
pub fn router(dir: Arc<Directory>, cache: Arc<Cache>, cfg: GatewayConfig) -> Router {
    let gw = Arc::new(Gw { dir, cache, cfg });
    Router::new()
        .route("/gateway/auth", any(with_policy))
        .route("/gateway/auth/{*rest}", any(auth_only))
        .with_state(gw)
}

async fn with_policy(
    State(gw): State<Arc<Gw>>,
    q: Result<Query<Vec<(String, String)>>, axum::extract::rejection::QueryRejection>,
    client: Option<axum::Extension<Client>>,
    headers: HeaderMap,
) -> Response {
    let q = q.map(|Query(q)| q).unwrap_or_default();
    let policy = Policy {
        groups: q
            .iter()
            .filter(|(k, _)| k == "group")
            .map(|(_, v)| v.clone())
            .collect(),
        require_all: q.iter().any(|(k, v)| k == "mode" && v == "all"),
    };
    decide(gw, client, headers, policy).await
}

async fn auth_only(
    State(gw): State<Arc<Gw>>,
    client: Option<axum::Extension<Client>>,
    headers: HeaderMap,
) -> Response {
    decide(gw, client, headers, Policy::default()).await
}

async fn decide(
    gw: Arc<Gw>,
    client: Option<axum::Extension<Client>>,
    headers: HeaderMap,
    policy: Policy,
) -> Response {
    let mut client = client.map(|c| c.0).unwrap_or_default();
    client.ip = client_ip(client.ip, &headers, &gw.cfg.trusted_proxies);
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // Argon2 and storage block, so keep them off the async threads.
    let g = gw.clone();
    let r = tokio::task::spawn_blocking(move || {
        let id = authorize(&g.dir, &g.cache, &client, &auth, &policy)?;
        // Checked on every request, outside the cache: the user's own change ends it at once.
        // must_change_password is false whenever the server doesn't enforce it.
        let pending = !g.cfg.allow_pending_password_change && g.dir.must_change_password(&id.dn);
        Ok((id, pending))
    })
    .await
    .unwrap_or_else(|e| Err(DirError::Internal(e.to_string())));
    match r {
        Ok((_, true)) => must_change_first(gw.cfg.change_password_url.as_deref()),
        Ok((id, false)) => allowed(&id, gw.cfg.group_dns_header),
        Err(e) => denied(e),
    }
}

/// The real client: walk `X-Forwarded-For` from the right while the hop is a trusted proxy.
fn client_ip(peer: Option<IpAddr>, h: &HeaderMap, trusted: &[Cidr]) -> Option<IpAddr> {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|c| c.contains(ip));
    let mut ip = peer?;
    if !is_trusted(ip) {
        return Some(ip);
    }
    let hops: Vec<&str> = h
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    for hop in hops.iter().rev() {
        match hop.trim().parse::<IpAddr>() {
            Ok(h) => {
                ip = h;
                if !is_trusted(h) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    Some(ip)
}

fn allowed(id: &Identity, form: GroupDnsHeader) -> Response {
    let ok = |v: &str| HeaderValue::from_bytes(v.as_bytes()).is_ok();
    // Who the person is must reach the proxy as is: refuse rather than send it empty or leave it
    // out (a proxy might keep the client's copy).
    if !ok(&id.user) || !ok(&id.dn) {
        tracing::warn!(dn = ?id.dn, "gateway: the user or DN has a control character; refused");
        return StatusCode::FORBIDDEN.into_response();
    }
    // A group name a header can't carry is left out; the header is always sent.
    let names: Vec<String> = id
        .groups
        .iter()
        .filter_map(|g| dn::rdn(g).map(|(_, v)| v))
        .filter(|v| ok(v))
        .collect();
    let mut r = StatusCode::OK.into_response();
    let fixed = [
        ("x-talaan-user", id.user.clone()),
        ("x-talaan-dn", id.dn.clone()),
        ("x-talaan-groups", names.join(",")),
    ];
    for (k, v) in fixed {
        let v = HeaderValue::from_bytes(v.as_bytes()).expect("checked above");
        r.headers_mut().append(HeaderName::from_static(k), v);
    }
    for v in group_dns_values(&id.groups, form) {
        r.headers_mut()
            .append(HeaderName::from_static("x-talaan-group-dns"), v);
    }
    r
}

/// The `X-Talaan-Group-Dns` values for a form. A DN HeaderValue rejects (a control character) is
/// left out, the others kept; every form emits at least one header, so a client's copy is replaced.
fn group_dns_values(groups: &[String], form: GroupDnsHeader) -> Vec<HeaderValue> {
    let value = |v: String| HeaderValue::from_bytes(v.as_bytes()).ok();
    match form {
        GroupDnsHeader::Semicolon => vec![
            value(
                groups
                    .iter()
                    .filter(|g| HeaderValue::from_bytes(g.as_bytes()).is_ok())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(";"),
            )
            .expect("joined from valid header values"),
        ],
        GroupDnsHeader::Json => value(format!(
            "[{}]",
            groups
                .iter()
                .map(|g| json_string(g))
                .collect::<Vec<_>>()
                .join(",")
        ))
        .into_iter()
        .collect(),
        GroupDnsHeader::Repeated => {
            let mut out: Vec<HeaderValue> =
                groups.iter().filter_map(|g| value(g.clone())).collect();
            if out.is_empty() {
                out.push(HeaderValue::from_static(""));
            }
            out
        }
    }
}

/// A JSON string literal (RFC 8259): quotes, backslashes and control characters escaped.
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // DEL is valid in JSON but not in a header value, so it is escaped too.
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A must-change user: to the change form when one is configured, else refused.
fn must_change_first(url: Option<&str>) -> Response {
    let mut r = match url.and_then(|u| HeaderValue::from_str(u).ok()) {
        Some(to) => {
            let mut r = StatusCode::SEE_OTHER.into_response();
            r.headers_mut().insert(header::LOCATION, to);
            r
        }
        None => (StatusCode::FORBIDDEN, "change your password first").into_response(),
    };
    r.headers_mut().insert(
        HeaderName::from_static("x-talaan-reason"),
        HeaderValue::from_static("password-change-required"),
    );
    r
}

fn denied(e: DirError) -> Response {
    let (status, text) = match &e {
        DirError::InvalidCredentials => (StatusCode::UNAUTHORIZED, "login required"),
        DirError::InsufficientAccess => (StatusCode::FORBIDDEN, "not in a required group"),
        DirError::Throttled { .. } => (StatusCode::TOO_MANY_REQUESTS, "too many attempts"),
        DirError::Internal(m) => {
            tracing::error!(error = %m, "internal error");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
        // A malformed header or login name is a failed login, not a server fault.
        _ => (StatusCode::UNAUTHORIZED, "login required"),
    };
    let mut r = (status, text).into_response();
    let h = r.headers_mut();
    match e {
        DirError::Throttled { retry_ms, .. } => {
            h.insert(header::RETRY_AFTER, retry_ms.div_ceil(1000).into());
        }
        _ if status == StatusCode::UNAUTHORIZED => {
            h.insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"talaan\""),
            );
        }
        _ => {}
    }
    r
}

#[cfg(test)]
mod tests;
