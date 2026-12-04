//! The use case "for authorizing gateway requests": may these credentials pass, and as whom?
//! No HTTP here; it only calls Talaan's driving API (`Directory`), so tests need no server.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use talaan_core::application::directory::API_ACTOR;
use talaan_core::{
    Client, DirError, Directory, DirectoryEvent, EventSink, Filter, Principal, Scope, domain::dn,
};

/// Which groups a request needs. Empty `groups`: any authenticated user passes.
/// A group is a DN (`cn=admins,ou=groups,dc=example,dc=org`, preferred) or a bare name
/// (`admins`). A bare name must be the `cn` of exactly one group in the directory; when none or
/// several match, it matches nobody (and an error is logged), so a user who may create groups
/// somewhere can't pass by making another group with the same name.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policy {
    pub groups: Vec<String>,
    /// true: member of every group; false: member of at least one.
    pub require_all: bool,
}

impl Policy {
    /// Whether `member_of` (normalised group DNs) satisfies the policy, given each policy group
    /// resolved to a DN ([`resolve_group`]; `None`: it matches nobody). Only DNs are compared.
    fn admits(&self, wanted: &[Option<String>], member_of: &[String]) -> bool {
        let has = |w: &Option<String>| w.as_ref().is_some_and(|w| member_of.contains(w));
        if wanted.is_empty() {
            true
        } else if self.require_all {
            wanted.iter().all(has)
        } else {
            wanted.iter().any(has)
        }
    }
}

/// A policy group as a normalised DN: a DN as given, or a bare name looked up as the `cn` of a
/// group (groupOfNames, groupOfUniqueNames, posixGroup). Refused unless exactly one matches.
pub fn resolve_group(dir: &Directory, want: &str) -> Result<String, DirError> {
    if want.contains('=') {
        return dn::normalize(want).map_err(|_| {
            tracing::error!(group = ?want, "gateway policy: not a valid group DN");
            DirError::InsufficientAccess
        });
    }
    let found = groups_named(dir, want)?;
    match found.as_slice() {
        [one] => Ok(one.clone()),
        _ => {
            not_one(want, found.len());
            Err(DirError::InsufficientAccess)
        }
    }
}

/// Logs why a bare name matched nobody: an error when none matched, a warning when several did
/// (a look-alike group; the names logged are the count, not the DNs).
fn not_one(want: &str, matches: usize) {
    if matches == 0 {
        tracing::error!(
            group = ?want,
            "gateway policy: a bare group name must match exactly one group; use its DN \
             (e.g. ?group=cn=admins,ou=groups,dc=example,dc=org)"
        );
    } else {
        tracing::warn!(
                group = ?want,
            matches,
            "gateway policy: a bare group name matches several groups, so it matches nobody; \
             rename the look-alike group or use its DN (e.g. ?group=cn=admins,ou=groups,dc=example,dc=org)"
        );
    }
}

const GROUP_CLASSES: [&str; 3] = ["groupOfNames", "groupOfUniqueNames", "posixGroup"];

/// The normalised DNs of every group whose `cn` is `want`.
pub(crate) fn groups_named(dir: &Directory, want: &str) -> Result<Vec<String>, DirError> {
    let reader = Principal::Admin("cn=gateway".into());
    let is_group = Filter::Or(
        GROUP_CLASSES
            .iter()
            .map(|c| Filter::Equal("objectClass".into(), (*c).into()))
            .collect(),
    );
    let filter = Filter::And(vec![is_group, Filter::Equal("cn".into(), want.into())]);
    let mut found = Vec::new();
    for base in dir.suffixes() {
        for e in dir.search(&reader, base, Scope::Sub, &filter, &["cn".into()], None)? {
            found.push(dn::normalize(&e.dn)?);
        }
    }
    Ok(found)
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
/// Bare group names remembered at once: they come from the request URL, so bound them.
pub(crate) const MAX_NAMES: usize = 1_024;
/// Longer bare names are looked up each time, not remembered.
pub(crate) const MAX_NAME_BYTES: usize = 255;

/// Recent successful decisions, so a gateway does not cost one Argon2 hash per request.
/// Only successes are cached, so every failure still counts towards lockout. As an
/// `EventSink` it forgets a user as soon as their entry or one of their groups changes; a lock
/// kept only in memory (no entry change) is checked on every hit instead (see `authorize`).
pub struct Cache {
    ttl: Duration,
    entries: Mutex<HashMap<[u8; 32], Cached>>,
    /// Bare policy group names (lowercased): the DN each resolved to (`None`: no single group),
    /// and until when.
    names: Mutex<HashMap<String, (Option<String>, Instant)>>,
    /// Bumped by every event, under the `names` lock: a lookup whose search overlapped an event
    /// doesn't remember its result (the event may have changed it).
    generation: AtomicU64,
}

/// A cached decision: who, until when, and whether a hit must pass the login guards (a user
/// or the configured admin; not the API token, which never goes through a bind).
struct Cached {
    id: Identity,
    until: Instant,
    guarded: bool,
}

impl Cache {
    /// `ttl` zero disables caching.
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
            names: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
        }
    }

    /// A policy group as a DN, with bare names remembered for the TTL (a subtree search each
    /// otherwise) and forgotten as soon as a group changes. `None`: it matches nobody.
    pub(crate) fn group(&self, dir: &Directory, want: &str) -> Option<String> {
        if want.contains('=') || self.ttl.is_zero() || want.len() > MAX_NAME_BYTES {
            return resolve_group(dir, want).ok();
        }
        let key = want.to_lowercase(); // cn matches case-insensitively
        let now = Instant::now();
        if let Some((dn, until)) = self.names_map().get(&key)
            && now < *until
        {
            return dn.clone();
        }
        // Read before the search (no lock held across it): an event in between must stop the
        // result from being remembered.
        let before = self.generation();
        // A failed search isn't remembered.
        let found = groups_named(dir, want).ok()?;
        self.remember(&key, want, &found, before, now)
    }

    /// The DN a lookup found, remembered unless an event was published since `before`. Logs an
    /// ambiguous name, so this is logged once per TTL per name (every time when uncached).
    pub(crate) fn remember(
        &self,
        key: &str,
        want: &str,
        found: &[String],
        before: u64,
        now: Instant,
    ) -> Option<String> {
        let dn = match found {
            [one] => Some(one.clone()),
            _ => {
                not_one(want, found.len());
                None
            }
        };
        let mut names = self.names_map();
        if self.generation() == before {
            if names.len() >= MAX_NAMES {
                names.retain(|_, (_, until)| now < *until);
            }
            if names.len() >= MAX_NAMES {
                // Full of live names: drop the one expiring soonest, so new names still cache.
                let oldest = names.iter().min_by_key(|(_, (_, until))| *until);
                if let Some(oldest) = oldest.map(|(k, _)| k.clone()) {
                    names.remove(&oldest);
                }
            }
            names.insert(key.to_string(), (dn.clone(), now + self.ttl));
        }
        dn
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub(crate) fn names_map(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, (Option<String>, Instant)>> {
        self.names.lock().unwrap_or_else(|e| e.into_inner())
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

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Cached>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get(&self, k: &[u8; 32]) -> Option<(Identity, bool)> {
        self.map()
            .get(k)
            .filter(|c| Instant::now() < c.until)
            .map(|c| (c.id.clone(), c.guarded))
    }

    fn put(&self, k: [u8; 32], id: Identity, guarded: bool) {
        if self.ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut m = self.map();
        if m.len() >= MAX_ENTRIES {
            m.retain(|_, c| now < c.until);
            if m.len() >= MAX_ENTRIES {
                // shortcut: wholesale clear instead of LRU; fine until a gateway fronts >10k live logins per TTL.
                m.clear();
            }
        }
        m.insert(
            k,
            Cached {
                id,
                until: now + self.ttl,
                guarded,
            },
        );
    }
}

impl EventSink for Cache {
    fn publish(&self, ev: &DirectoryEvent) {
        let hit = |d: &String| *d == ev.dn || ev.from.as_ref() == Some(d);
        self.map()
            .retain(|_, c| !hit(&c.id.dn) && !c.id.groups.iter().any(hit));
        // A bare name can resolve differently after a change to any group (a new look-alike
        // included), a delete, or a rename. Otherwise only a name resolved to this DN is stale.
        // `entry` is the full state after the change, so its objectClass says whether it's a group.
        let group = ev.entry.as_ref().is_none_or(|e| {
            e.get("objectClass")
                .unwrap_or(&[])
                .iter()
                .any(|c| GROUP_CLASSES.iter().any(|g| g.eq_ignore_ascii_case(c)))
        });
        let mut names = self.names_map();
        self.generation.fetch_add(1, Ordering::SeqCst);
        if group || ev.from.is_some() {
            names.clear();
        } else {
            // Also a cached None: a user's change can't make a name ambiguous, but the event
            // can't say a None is still right either, so it's looked up again.
            names.retain(|_, (dn, _)| dn.is_some() && dn.as_ref() != Some(&ev.dn));
        }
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
    if let Some((id, guarded)) = cache.get(&key) {
        // A lock kept only in memory changes no entry, so it never evicts this: a follower that
        // can't reach the writer, or the configured admin (never locked by a write). Ask the
        // guards, as a login would before its password check.
        if guarded {
            dir.check_login_guards(client, &id.dn)?;
        }
        return Ok(id);
    }
    let principal = dir.authenticate_http(client, header)?;
    // The API token never goes through a bind, so a lock on its actor name must not refuse it.
    let guarded = !matches!(&principal, Principal::Admin(d) if d == API_ACTOR);
    let id = match principal {
        Principal::Anonymous => return Err(DirError::InvalidCredentials),
        Principal::User(d) => identity(dir, &d)?,
        // The admin and the API token are not entries and belong to no groups.
        Principal::Admin(d) => Identity {
            user: dn::rdn(&d).map_or(d.clone(), |(_, v)| v),
            dn: d,
            groups: vec![],
        },
    };
    // A name that resolves to no single group matches nobody (resolve_group logs why).
    let wanted: Vec<Option<String>> = policy.groups.iter().map(|g| cache.group(dir, g)).collect();
    if !policy.admits(&wanted, &id.groups) {
        return Err(DirError::InsufficientAccess);
    }
    cache.put(key, id.clone(), guarded);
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
