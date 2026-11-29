//! The use case "for authorizing gateway requests": may these credentials pass, and as whom?
//! No HTTP here; it only calls Talaan's driving API (`Directory`), so tests need no server.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use talaan_core::{
    Client, DirError, Directory, DirectoryEvent, EventSink, Filter, Principal, Scope, domain::dn,
};

/// Which groups a request needs. Empty `groups`: any authenticated user passes.
/// A group is a DN (`cn=admins,ou=groups,dc=example,dc=org`) or just its RDN value (`admins`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policy {
    pub groups: Vec<String>,
    /// true: member of every group; false: member of at least one.
    pub require_all: bool,
}

impl Policy {
    fn admits(&self, member_of: &[String]) -> bool {
        let has = |want: &String| {
            member_of.iter().any(|g| match dn::normalize(want) {
                Ok(w) if want.contains('=') => w == *g,
                _ => dn::rdn(g).is_some_and(|(_, v)| v.eq_ignore_ascii_case(want)),
            })
        };
        if self.groups.is_empty() {
            true
        } else if self.require_all {
            self.groups.iter().all(has)
        } else {
            self.groups.iter().any(has)
        }
    }
}

/// Who passed. `groups` are normalised DNs of the direct groups (no nesting).
#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub dn: String,
    /// `uid`, or the RDN value when there is none.
    pub user: String,
    pub groups: Vec<String>,
}

const MAX_ENTRIES: usize = 10_000;

/// Recent successful decisions, so a gateway does not cost one Argon2 hash per request.
/// Only successes are cached, so every failure still counts towards lockout. As an
/// `EventSink` it forgets a user as soon as their entry or one of their groups changes.
pub struct Cache {
    ttl: Duration,
    entries: Mutex<HashMap<[u8; 32], (Identity, Instant)>>,
}

impl Cache {
    /// `ttl` zero disables caching.
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn key(header: &str, p: &Policy) -> [u8; 32] {
        let mut groups = p.groups.clone();
        groups.sort();
        let mut h = Sha256::new();
        h.update(header.as_bytes());
        for g in &groups {
            h.update([0]);
            h.update(g.as_bytes());
        }
        h.update([0, p.require_all as u8]);
        h.finalize().into()
    }

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], (Identity, Instant)>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get(&self, k: &[u8; 32]) -> Option<Identity> {
        self.map()
            .get(k)
            .filter(|(_, until)| Instant::now() < *until)
            .map(|(id, _)| id.clone())
    }

    fn put(&self, k: [u8; 32], id: Identity) {
        if self.ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut m = self.map();
        if m.len() >= MAX_ENTRIES {
            m.retain(|_, (_, until)| now < *until);
            if m.len() >= MAX_ENTRIES {
                // shortcut: wholesale clear instead of LRU; fine until a gateway fronts >10k live logins per TTL.
                m.clear();
            }
        }
        m.insert(k, (id, now + self.ttl));
    }
}

impl EventSink for Cache {
    fn publish(&self, ev: &DirectoryEvent) {
        let hit = |d: &String| *d == ev.dn || ev.from.as_ref() == Some(d);
        self.map()
            .retain(|_, (id, _)| !hit(&id.dn) && !id.groups.iter().any(hit));
    }
}

/// Decide one gateway request. `header` is the request's `Authorization` value.
/// Errors are Talaan's own outcomes: `InvalidCredentials` (401), `InsufficientAccess`
/// (403), `Throttled` (429).
pub fn authorize(
    dir: &Directory,
    cache: &Cache,
    client: &Client,
    header: &str,
    policy: &Policy,
) -> Result<Identity, DirError> {
    dir.throttle(client)?;
    let key = Cache::key(header, policy);
    if let Some(id) = cache.get(&key) {
        return Ok(id);
    }
    let id = match dir.authenticate_http(client, header)? {
        Principal::Anonymous => return Err(DirError::InvalidCredentials),
        Principal::User(d) => identity(dir, &d)?,
        // The admin and the API token are not entries and belong to no groups.
        Principal::Admin(d) => Identity {
            user: dn::rdn(&d).map_or(d.clone(), |(_, v)| v),
            dn: d,
            groups: vec![],
        },
    };
    if !policy.admits(&id.groups) {
        return Err(DirError::InsufficientAccess);
    }
    cache.put(key, id.clone());
    Ok(id)
}

fn identity(dir: &Directory, user_dn: &str) -> Result<Identity, DirError> {
    let reader = Principal::Admin("cn=gateway".into());
    let attrs = ["uid".to_string(), "memberOf".to_string()];
    let all = Filter::Present("objectclass".into());
    let e = dir
        .search(&reader, user_dn, Scope::Base, &all, &attrs, None)?
        .into_iter()
        .next()
        .ok_or(DirError::InvalidCredentials)?;
    let norm = dn::normalize(&e.dn)?;
    Ok(Identity {
        user: e
            .first("uid")
            .map(str::to_string)
            .or_else(|| dn::rdn(&norm).map(|(_, v)| v))
            .unwrap_or_default(),
        groups: e
            .get("memberOf")
            .unwrap_or(&[])
            .iter()
            .filter_map(|g| dn::normalize(g).ok())
            .collect(),
        dn: norm,
    })
}
