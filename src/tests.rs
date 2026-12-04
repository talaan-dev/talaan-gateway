use super::*;
use crate::authorize::{MAX_NAME_BYTES, MAX_NAMES, groups_named};
use axum::body::Body;
use axum::http::Request;
use std::time::Duration;
use std::time::Instant;
use talaan_core::{DirectoryEvent, EventKind, EventSink};
use talaan_core::{Entry, Modification, Principal};
use tower::ServiceExt;

const SUFFIX: &str = "dc=example,dc=org";
const ALICE: &str = "uid=alice,ou=people,dc=example,dc=org";
const ADMINS: &str = "cn=admins,ou=groups,dc=example,dc=org";
const TOKEN: &str = "gateway-test-api-token-0123456789";

struct World {
    dir: Arc<Directory>,
    cache: Arc<Cache>,
    _tmp: tempfile::TempDir,
}

fn world(ttl: Duration) -> World {
    world_enforced(ttl, false)
}

/// `enforce`: must change at next login enforced (talaan-core 0.4.11).
fn world_enforced(ttl: Duration, enforce: bool) -> World {
    world_with(ttl, enforce, false)
}

/// `replica`: a read-only member that can't write, so a lockout stays in its memory (as on a
/// follower that can't reach the writer): no entry changes, so no event reaches the cache.
fn world_with(ttl: Duration, enforce: bool, replica: bool) -> World {
    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("t.redb")).unwrap();
    let cache = Arc::new(Cache::new(ttl));
    let dir = Directory::new(
        Arc::new(store),
        vec![cache.clone()],
        SUFFIX,
        "cn=admin,dc=example,dc=org",
        "adminpw",
    )
    .unwrap()
    .with_enforce_must_change(enforce)
    .with_api_token(Some(TOKEN.into()));
    dir.bootstrap(&[SUFFIX.to_string()]).unwrap();
    let root = Principal::Admin("cn=test".into());
    dir.add(
        &root,
        Entry::new(ALICE)
            .with("objectClass", &["top", "inetOrgPerson"])
            .with("uid", &["alice"])
            .with("cn", &["Alice"])
            .with("sn", &["A"])
            .with("userPassword", &["secret"]),
    )
    .unwrap();
    dir.add(
        &root,
        Entry::new(ADMINS)
            .with("objectClass", &["top", "groupOfNames"])
            .with("cn", &["admins"])
            .with("member", &[ALICE]),
    )
    .unwrap();
    let dir = if replica {
        dir.read_only("ldap://primary.example.org".into())
    } else {
        dir
    };
    World {
        dir: Arc::new(dir),
        cache,
        _tmp: tmp,
    }
}

fn basic(user: &str, pw: &str) -> String {
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pw}"));
    format!("Basic {b}")
}

fn policy(groups: &[&str], all: bool) -> Policy {
    Policy {
        groups: groups.iter().map(|g| g.to_string()).collect(),
        require_all: all,
    }
}

#[test]
fn use_case_allows_denies_and_forgets() {
    let w = world(Duration::from_secs(60));
    let c = Client::default();
    let ok = basic("alice", "secret");

    let id = authorize(&w.dir, &w.cache, &c, &ok, &policy(&[], false)).unwrap();
    assert_eq!(id.user, "alice");
    assert_eq!(id.groups, vec![ADMINS.to_string()]);
    // By name, by DN, any and all.
    assert!(authorize(&w.dir, &w.cache, &c, &ok, &policy(&["admins"], false)).is_ok());
    assert!(authorize(&w.dir, &w.cache, &c, &ok, &policy(&[ADMINS], true)).is_ok());
    assert!(
        authorize(
            &w.dir,
            &w.cache,
            &c,
            &ok,
            &policy(&["admins", "ops"], false)
        )
        .is_ok()
    );
    assert!(matches!(
        authorize(&w.dir, &w.cache, &c, &ok, &policy(&["admins", "ops"], true)),
        Err(DirError::InsufficientAccess)
    ));
    assert!(matches!(
        authorize(
            &w.dir,
            &w.cache,
            &c,
            &basic("alice", "wrong"),
            &policy(&[], false)
        ),
        Err(DirError::InvalidCredentials)
    ));
    assert!(matches!(
        authorize(&w.dir, &w.cache, &c, "", &policy(&[], false)),
        Err(DirError::InvalidCredentials)
    ));

    // Leaving the group takes effect at once, despite the cached success.
    let root = Principal::Admin("cn=test".into());
    w.dir
        .modify(
            &root,
            ADMINS,
            &[Modification::Delete("member".into(), vec![ALICE.into()])],
        )
        .unwrap();
    assert!(matches!(
        authorize(&w.dir, &w.cache, &c, &ok, &policy(&["admins"], false)),
        Err(DirError::InsufficientAccess)
    ));
    // So does a password change.
    assert!(authorize(&w.dir, &w.cache, &c, &ok, &policy(&[], false)).is_ok());
    w.dir
        .modify(
            &root,
            ALICE,
            &[Modification::Replace(
                "userPassword".into(),
                vec!["new".into()],
            )],
        )
        .unwrap();
    assert!(authorize(&w.dir, &w.cache, &c, &ok, &policy(&[], false)).is_err());
}

#[test]
fn cidr_and_forwarded_for() {
    let lan: Cidr = "10.0.0.0/8".parse().unwrap();
    assert!(lan.contains("10.1.2.3".parse().unwrap()));
    assert!(!lan.contains("11.0.0.1".parse().unwrap()));
    assert!(lan.contains("::ffff:10.0.0.1".parse().unwrap()));
    assert!(
        "0.0.0.0/0"
            .parse::<Cidr>()
            .unwrap()
            .contains("8.8.8.8".parse().unwrap())
    );
    assert!(
        "::/0"
            .parse::<Cidr>()
            .unwrap()
            .contains("2001:db8::1".parse().unwrap())
    );
    assert!("10.0.0.0/33".parse::<Cidr>().is_err());
    // An IPv4-mapped IPv6 range means the IPv4 range (it used to match nothing).
    let mapped: Cidr = "::ffff:10.0.0.0/104".parse().unwrap();
    assert_eq!(mapped, lan);
    assert!(mapped.contains("10.9.9.9".parse().unwrap()));
    assert!(mapped.contains("::ffff:10.9.9.9".parse().unwrap()));
    assert!(
        "::ffff:10.0.0.0/64".parse::<Cidr>().is_err(),
        "wider than IPv4 space"
    );

    let mut h = HeaderMap::new();
    h.insert(
        "x-forwarded-for",
        "6.6.6.6, 1.2.3.4, 10.0.0.9".parse().unwrap(),
    );
    let peer = Some("10.0.0.5".parse().unwrap());
    // From a trusted gateway: the first untrusted hop from the right; the spoofed left one is ignored.
    assert_eq!(
        client_ip(peer, &h, &[lan]),
        Some("1.2.3.4".parse().unwrap())
    );
    // From anyone else the header means nothing.
    assert_eq!(client_ip(peer, &h, &[]), peer);
}

async fn call(w: &World, uri: &str, auth: Option<&str>) -> Response {
    call_with(w, GatewayConfig::default(), uri, auth).await
}

async fn call_with(w: &World, cfg: GatewayConfig, uri: &str, auth: Option<&str>) -> Response {
    let app = router(w.dir.clone(), w.cache.clone(), cfg);
    let mut req = Request::builder().uri(uri);
    if let Some(a) = auth {
        req = req.header(header::AUTHORIZATION, a);
    }
    app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
}

#[tokio::test]
async fn http_adapter() {
    let w = world(Duration::ZERO);
    let ok = basic("alice", "secret");

    let r = call(&w, "/gateway/auth?group=admins", Some(&ok)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["x-talaan-user"], "alice");
    assert_eq!(r.headers()["x-talaan-groups"], "admins");
    assert_eq!(r.headers()["x-talaan-group-dns"], ADMINS);
    assert_eq!(r.headers()["x-talaan-dn"], ALICE);

    let r = call(&w, "/gateway/auth?group=ops", Some(&ok)).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = call(&w, "/gateway/auth", None).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.headers().contains_key(header::WWW_AUTHENTICATE));

    // ext_authz style: the appended path and query never set a policy.
    let r = call(&w, "/gateway/auth/app/page?group=ops&mode=all", Some(&ok)).await;
    assert_eq!(r.status(), StatusCode::OK);

    // Repeated failures are throttled like LDAP binds.
    let bad = basic("alice", "nope");
    let mut last = StatusCode::OK;
    for _ in 0..10 {
        last = call(&w, "/gateway/auth", Some(&bad)).await.status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

/// Found by Patrick: a bare group name matched any group with that name anywhere, so a user who
/// may create groups in some branch could pass a policy meant for the real group.
#[test]
fn a_look_alike_group_elsewhere_does_not_pass_a_policy() {
    let w = world(Duration::from_secs(60));
    let c = Client::default();
    let root = Principal::Admin("cn=test".into());
    // Mallory may add entries under ou=projects and makes her own "admins" there.
    let mallory = "uid=mallory,ou=people,dc=example,dc=org";
    for e in [
        Entry::new(mallory)
            .with("objectClass", &["top", "inetOrgPerson"])
            .with("uid", &["mallory"])
            .with("cn", &["Mallory"])
            .with("sn", &["M"])
            .with("userPassword", &["mallory-pw"]),
        Entry::new("ou=projects,dc=example,dc=org")
            .with("objectClass", &["top", "organizationalUnit"])
            .with("ou", &["projects"]),
        Entry::new("cn=admins,ou=projects,dc=example,dc=org")
            .with("objectClass", &["top", "groupOfNames"])
            .with("cn", &["admins"])
            .with("member", &[mallory]),
    ] {
        w.dir.add(&root, e).unwrap();
    }
    let m = basic("mallory", "mallory-pw");
    let a = basic("alice", "secret");
    // The bare name now matches two groups: it matches nobody (fail closed), so neither passes.
    for who in [&m, &a] {
        assert_eq!(
            authorize(&w.dir, &w.cache, &c, who, &policy(&["admins"], false)),
            Err(DirError::InsufficientAccess)
        );
    }
    // The real group by DN: alice passes, mallory (in the look-alike) does not.
    assert!(authorize(&w.dir, &w.cache, &c, &a, &policy(&[ADMINS], false)).is_ok());
    assert_eq!(
        authorize(&w.dir, &w.cache, &c, &m, &policy(&[ADMINS], false)),
        Err(DirError::InsufficientAccess)
    );
    // A bare name that matches nothing: refused.
    assert_eq!(
        authorize(&w.dir, &w.cache, &c, &a, &policy(&["no-such-group"], false)),
        Err(DirError::InsufficientAccess)
    );
    // Resolution: exactly one, as a normalised DN.
    assert_eq!(resolve_group(&w.dir, ADMINS).unwrap(), ADMINS);
    assert!(resolve_group(&w.dir, "admins").is_err());
}

/// Must change at next login: refused (403 + X-Talaan-Reason), or sent to the change form; never
/// held in the cache; ended by the user's own change; nothing at all when not enforced.
#[tokio::test]
async fn a_pending_password_change_is_refused_or_redirected() {
    let w = world_enforced(Duration::from_secs(60), true);
    let admin = Principal::Admin("cn=test".into());
    w.dir
        .reset_password(&admin, ALICE, Some("Alice-reset-pw-1"), true)
        .unwrap();
    let reset = basic("alice", "Alice-reset-pw-1");

    let r = call(&w, "/gateway/auth?group=admins", Some(&reset)).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(r.headers()["x-talaan-reason"], "password-change-required");
    assert!(
        !r.headers().contains_key("x-talaan-user"),
        "no identity for the app"
    );

    let to_form = GatewayConfig {
        change_password_url: Some("https://id.example/ui/change-password".into()),
        ..Default::default()
    };
    let r = call_with(&w, to_form, "/gateway/auth/app", Some(&reset)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        r.headers()[header::LOCATION],
        "https://id.example/ui/change-password"
    );
    assert_eq!(r.headers()["x-talaan-reason"], "password-change-required");

    let lenient = GatewayConfig {
        allow_pending_password_change: true,
        ..Default::default()
    };
    assert_eq!(
        call_with(&w, lenient, "/gateway/auth", Some(&reset))
            .await
            .status(),
        StatusCode::OK
    );

    // Her own change ends it at once, with no cache to wait out.
    let c = Client::default();
    let p = w.dir.bind(&c, ALICE, "Alice-reset-pw-1").unwrap();
    w.dir
        .password_modify(
            &c,
            &p,
            None,
            Some("Alice-reset-pw-1"),
            Some("Alices-own-pw-2"),
        )
        .unwrap();
    let r = call(
        &w,
        "/gateway/auth?group=admins",
        Some(&basic("alice", "Alices-own-pw-2")),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);

    // A server that doesn't enforce it: pwdReset is an ordinary attribute, nothing is refused.
    let off = world_enforced(Duration::ZERO, false);
    off.dir
        .modify(
            &admin,
            ALICE,
            &[Modification::Replace(
                "pwdReset".into(),
                vec!["TRUE".into()],
            )],
        )
        .unwrap();
    assert_eq!(
        call(&off, "/gateway/auth", Some(&basic("alice", "secret")))
            .await
            .status(),
        StatusCode::OK
    );
}

/// Locks that live only in memory change no entry, so they never evict a cached decision: a
/// hit asks the login guards instead (a follower that can't reach the writer; the admin).
#[test]
fn a_lock_kept_in_memory_refuses_a_cached_decision() {
    let c = Client::default();
    let any = policy(&[], false);
    let fail_until_locked = |w: &World, dn: &str| {
        for _ in 0..5 {
            let _ = w.dir.bind(&c, dn, "wrong");
        }
    };

    // A user on a member that can't write: the lock stays in this member's memory.
    let w = world_with(Duration::from_secs(60), false, true);
    let alice = basic("alice", "secret");
    assert!(authorize(&w.dir, &w.cache, &c, &alice, &any).is_ok());
    fail_until_locked(&w, ALICE);
    assert!(
        matches!(
            authorize(&w.dir, &w.cache, &c, &alice, &any),
            Err(DirError::Throttled { .. })
        ),
        "the cached decision for a locked user must not pass"
    );

    // The configured admin: never locked by a write, only in memory.
    let w = world(Duration::from_secs(60));
    let admin = basic("cn=admin,dc=example,dc=org", "adminpw");
    assert!(authorize(&w.dir, &w.cache, &c, &admin, &any).is_ok());
    fail_until_locked(&w, "cn=admin,dc=example,dc=org");
    assert!(matches!(
        authorize(&w.dir, &w.cache, &c, &admin, &any),
        Err(DirError::Throttled { .. })
    ));

    // The API token never binds: failed binds as its actor name don't refuse it.
    let token = format!("Bearer {TOKEN}");
    assert!(authorize(&w.dir, &w.cache, &c, &token, &any).is_ok());
    fail_until_locked(&w, talaan_core::application::directory::API_ACTOR);
    assert!(authorize(&w.dir, &w.cache, &c, &token, &any).is_ok());
}

fn add_group(w: &World, dn: &str, cn: &str, members: &[&str]) {
    w.dir
        .add(
            &Principal::Admin("cn=test".into()),
            Entry::new(dn)
                .with("objectClass", &["top", "groupOfNames"])
                .with("cn", &[cn])
                .with("member", members),
        )
        .unwrap();
}

/// 0.7.0: a bare policy name is looked up once per TTL, not on every cache miss, and forgotten as
/// soon as a group changes; a name that becomes ambiguous matches nobody.
#[test]
fn bare_group_names_are_cached_and_forgotten_when_groups_change() {
    let w = world(Duration::from_secs(60)); // `w.cache` is the directory's event sink
    let unhooked = Cache::new(Duration::from_secs(60)); // hears no events: shows the caching
    assert_eq!(w.cache.group(&w.dir, "admins").as_deref(), Some(ADMINS));
    assert_eq!(
        unhooked.group(&w.dir, "Admins").as_deref(),
        Some(ADMINS),
        "cn is case-blind"
    );
    assert!(w.cache.names_map().contains_key("admins"));

    w.dir
        .add(
            &Principal::Admin("cn=test".into()),
            Entry::new("ou=projects,dc=example,dc=org")
                .with("objectClass", &["top", "organizationalUnit"])
                .with("ou", &["projects"]),
        )
        .unwrap();
    add_group(
        &w,
        "cn=admins,ou=projects,dc=example,dc=org",
        "admins",
        &[ALICE],
    );

    assert_eq!(
        unhooked.group(&w.dir, "admins").as_deref(),
        Some(ADMINS),
        "remembered for the TTL without a lookup"
    );
    assert_eq!(
        w.cache.group(&w.dir, "admins"),
        None,
        "the look-alike group made it ambiguous"
    );
    assert!(
        resolve_group(&w.dir, "admins").is_err(),
        "the resolver agrees"
    );
    // A DN never needs the name cache.
    assert_eq!(w.cache.group(&w.dir, ADMINS).as_deref(), Some(ADMINS));
}

/// An event for a cached name's DN drops that name, and only that one (here the group no longer
/// has a group objectClass in the event's state, so the rest of the cache is kept).
#[test]
fn a_name_is_forgotten_on_an_event_for_its_dn() {
    let w = world(Duration::from_secs(60));
    add_group(&w, "cn=ops,ou=groups,dc=example,dc=org", "ops", &[ALICE]);
    assert_eq!(w.cache.group(&w.dir, "admins").as_deref(), Some(ADMINS));
    assert_eq!(
        w.cache.group(&w.dir, "ops").as_deref(),
        Some("cn=ops,ou=groups,dc=example,dc=org")
    );
    assert_eq!(w.cache.group(&w.dir, "nobody-has-this"), None);
    w.cache.publish(&DirectoryEvent {
        seq: 1,
        at_ms: 0,
        actor: "cn=test".into(),
        dn: ADMINS.into(),
        kind: EventKind::Modified,
        entry: Some(Entry::new(ADMINS).with("cn", &["admins"])),
        from: None,
    });
    let names = w.cache.names_map();
    assert!(!names.contains_key("admins"), "the event was for its DN");
    assert!(
        names.contains_key("ops"),
        "a name resolved to another DN is kept"
    );
    assert!(
        !names.contains_key("nobody-has-this"),
        "a cached None is looked up again"
    );
}

/// A rename, which the event can't describe, forgets every name: the old name is gone and the
/// new cn resolves.
#[test]
fn a_renamed_group_forgets_its_name() {
    let w = world(Duration::from_secs(60));
    assert_eq!(w.cache.group(&w.dir, "admins").as_deref(), Some(ADMINS));
    w.dir
        .rename(
            &Principal::Admin("cn=test".into()),
            ADMINS,
            "cn=staff",
            true,
            None,
        )
        .unwrap();
    assert_eq!(
        w.cache.group(&w.dir, "admins"),
        None,
        "no longer named admins"
    );
    assert_eq!(
        w.cache.group(&w.dir, "staff").as_deref(),
        Some("cn=staff,ou=groups,dc=example,dc=org")
    );
}

#[test]
fn the_name_cache_is_bounded_and_keeps_caching_new_names() {
    let w = world(Duration::from_secs(60));
    for i in 0..(MAX_NAMES + 10) {
        assert_eq!(w.cache.group(&w.dir, &format!("no-such-group-{i}")), None);
    }
    let names = w.cache.names_map();
    assert!(names.len() <= MAX_NAMES);
    assert!(
        names.contains_key(&format!("no-such-group-{}", MAX_NAMES + 9)),
        "the newest name is cached after the cap"
    );
    drop(names);
    assert_eq!(w.cache.group(&w.dir, "admins").as_deref(), Some(ADMINS));
    assert!(
        w.cache.names_map().contains_key("admins"),
        "a legitimate name still caches"
    );
}

#[test]
fn long_names_are_looked_up_but_not_remembered() {
    let w = world(Duration::from_secs(60));
    let long = "x".repeat(MAX_NAME_BYTES + 1);
    assert_eq!(w.cache.group(&w.dir, &long), None);
    assert!(w.cache.names_map().is_empty());
    let at_limit = "y".repeat(MAX_NAME_BYTES);
    assert_eq!(w.cache.group(&w.dir, &at_limit), None);
    assert!(w.cache.names_map().contains_key(&at_limit));
}

/// A search that overlaps an event may have seen the old state: its answer is returned, not kept.
#[test]
fn a_lookup_overlapping_an_event_is_not_remembered() {
    let w = world(Duration::from_secs(60));
    let before = w.cache.generation();
    let found = groups_named(&w.dir, "admins").unwrap(); // the search
    w.cache.publish(&DirectoryEvent {
        seq: 1,
        at_ms: 0,
        actor: "cn=test".into(),
        dn: ALICE.into(),
        kind: EventKind::Modified,
        entry: Some(Entry::new(ALICE).with("cn", &["Alice"])),
        from: None,
    });
    let dn = w
        .cache
        .remember("admins", "admins", &found, before, Instant::now());
    assert_eq!(
        dn.as_deref(),
        Some(ADMINS),
        "the fresh answer is still returned"
    );
    assert!(
        !w.cache.names_map().contains_key("admins"),
        "but not remembered"
    );
    let dn = w.cache.remember(
        "admins",
        "admins",
        &found,
        w.cache.generation(),
        Instant::now(),
    );
    assert_eq!(dn.as_deref(), Some(ADMINS));
    assert!(
        w.cache.names_map().contains_key("admins"),
        "with no event in between, it is"
    );
}

/// A cached "matches nobody" is dropped by a real user change, so it is looked up again.
#[test]
fn an_ambiguous_name_is_looked_up_again_after_a_user_event() {
    let w = world(Duration::from_secs(60));
    add_group(
        &w,
        "cn=admins-two,ou=groups,dc=example,dc=org",
        "admins",
        &[ALICE],
    );
    assert_eq!(w.cache.group(&w.dir, "admins"), None);
    assert!(w.cache.names_map().contains_key("admins"));
    w.dir
        .modify(
            &Principal::Admin("cn=test".into()),
            ALICE,
            &[Modification::Replace("sn".into(), vec!["B".into()])],
        )
        .unwrap();
    assert!(
        !w.cache.names_map().contains_key("admins"),
        "the user event dropped it"
    );
    assert_eq!(
        w.cache.group(&w.dir, "admins"),
        None,
        "still ambiguous, now re-read"
    );
}

/// Splits a `;`-joined header on the `;` that aren't escaped as `\;` in a DN.
fn split_unescaped(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut esc) = (vec![], String::new(), false);
    for c in s.chars() {
        match c {
            '\\' if !esc => {
                esc = true;
                cur.push(c);
                continue;
            }
            ';' if !esc => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
        esc = false;
    }
    out.push(cur);
    out
}

/// 0.7.0: `X-Talaan-Group-Dns` as one `;`-separated header (default), a JSON array, or repeated.
/// A group DN with a comma and an escaped `\;` must come through every form intact.
#[tokio::test]
async fn the_group_dns_header_forms() {
    let w = world(Duration::ZERO);
    let ops = dn::normalize(r"cn=ops\,team\;x,ou=groups,dc=example,dc=org").unwrap();
    add_group(&w, &ops, "ops,team;x", &[ALICE]);
    dir_add_user(&w, "bob", "pw");
    let ok = basic("alice", "secret");
    let with = |f| GatewayConfig {
        group_dns_header: f,
        ..Default::default()
    };
    let dns = |r: &Response| -> Vec<String> {
        r.headers()
            .get_all("x-talaan-group-dns")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    };
    let mut both = [ADMINS.to_string(), ops.clone()];
    both.sort();

    let r = call(&w, "/gateway/auth", Some(&ok)).await;
    let mut got = split_unescaped(&dns(&r)[0]);
    got.sort();
    assert_eq!(dns(&r).len(), 1, "default: one header");
    assert_eq!(
        got, both,
        r"default: `;`-separated, the escaped `\;` kept inside the DN"
    );
    assert_eq!(split_unescaped(&format!("{ops};{ADMINS}")).len(), 2);
    assert_eq!(
        dns(&r)[0].split(';').count(),
        3,
        "a plain split of the default is wrong: a DN has a `;`"
    );

    let r = call_with(&w, with(GroupDnsHeader::Json), "/gateway/auth", Some(&ok)).await;
    let json = &dns(&r)[0];
    assert!(json.starts_with("[\"") && json.ends_with("\"]"), "{json}");
    for d in &both {
        assert!(json.contains(&json_string(d)), "{json}");
    }
    assert_eq!(dns(&r).len(), 1);

    let r = call_with(
        &w,
        with(GroupDnsHeader::Repeated),
        "/gateway/auth",
        Some(&ok),
    )
    .await;
    let mut got = dns(&r);
    got.sort();
    assert_eq!(
        got, both,
        "repeated: one header per DN, the `;` in a DN untouched"
    );
    assert_eq!(
        r.headers()["x-talaan-user"],
        "alice",
        "the other headers once each"
    );

    let nobody = basic("bob", "pw");
    let r = call_with(
        &w,
        with(GroupDnsHeader::Repeated),
        "/gateway/auth",
        Some(&nobody),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        dns(&r),
        vec![String::new()],
        "repeated: one empty header for no group"
    );
    let r = call_with(
        &w,
        with(GroupDnsHeader::Json),
        "/gateway/auth",
        Some(&nobody),
    )
    .await;
    assert_eq!(
        dns(&r),
        vec!["[]".to_string()],
        "json: an empty array for no group"
    );
    let r = call(&w, "/gateway/auth", Some(&nobody)).await;
    assert_eq!(
        dns(&r),
        vec![String::new()],
        "default: an empty header, as before"
    );
}

fn dir_add_user(w: &World, uid: &str, pw: &str) {
    w.dir
        .add(
            &Principal::Admin("cn=test".into()),
            Entry::new(format!("uid={uid},ou=people,dc=example,dc=org"))
                .with("objectClass", &["top", "inetOrgPerson"])
                .with("uid", &[uid])
                .with("cn", &[uid])
                .with("sn", &["X"])
                .with("userPassword", &[pw]),
        )
        .unwrap();
}

#[test]
fn json_strings_are_escaped() {
    assert_eq!(json_string("cn=a,dc=x"), r#""cn=a,dc=x""#);
    assert_eq!(
        json_string(r#"cn=a\;b "q",dc=x"#),
        r#""cn=a\\;b \"q\",dc=x""#
    );
    assert_eq!(json_string("a\u{1}b"), r#""a\u0001b""#);
    assert_eq!(json_string("café"), "\"café\"", "non-ASCII is kept as is");
    assert_eq!(
        json_string("a\u{7f}b"),
        r#""a\u007fb""#,
        "DEL is escaped: valid JSON, and a header value can't carry it"
    );
}

/// A value HeaderValue refuses (a control character) is left out of each form, and each form still
/// emits a header, so a client's copy is replaced.
#[test]
fn group_dns_values_leave_out_what_a_header_cannot_carry() {
    let bad = "cn=a\u{1}b,dc=x".to_string();
    let good = "cn=ops,dc=x".to_string();
    let text = |v: Vec<HeaderValue>| -> Vec<String> {
        v.iter().map(|v| v.to_str().unwrap().to_string()).collect()
    };
    assert_eq!(
        text(group_dns_values(
            std::slice::from_ref(&bad),
            GroupDnsHeader::Repeated
        )),
        vec![""]
    );
    assert_eq!(
        text(group_dns_values(
            &[bad.clone(), good.clone()],
            GroupDnsHeader::Repeated
        )),
        vec![good.clone()],
        "a bad DN is dropped, the good one kept"
    );
    assert_eq!(
        text(group_dns_values(
            std::slice::from_ref(&bad),
            GroupDnsHeader::Semicolon
        )),
        vec![""],
        "semicolon still sends the header, empty"
    );
    assert_eq!(
        text(group_dns_values(
            &[good.clone(), bad.clone(), good.clone()],
            GroupDnsHeader::Semicolon
        )),
        vec![format!("{good};{good}")],
        "semicolon drops only the bad DN"
    );
    assert_eq!(
        text(group_dns_values(&[bad], GroupDnsHeader::Json)),
        vec![r#"["cn=a\u0001b,dc=x"]"#],
        "json escapes the control character, so nothing is lost"
    );
    assert_eq!(
        text(group_dns_values(&[], GroupDnsHeader::Repeated)),
        vec![""]
    );
    assert_eq!(
        text(group_dns_values(&[], GroupDnsHeader::Json)),
        vec!["[]"]
    );
}

/// `json_string` output parses back to the input, for the characters that need care.
#[test]
fn json_strings_round_trip_through_a_json_parser() {
    let tricky = [
        "cn=a,dc=x",
        r"cn=a\;b",
        r"cn=ops\,team\;x",
        "say \"hi\"",
        "back\\slash",
        "tab\there\nnewline",
        "nul\u{0}and\u{1f}",
        "del\u{7f}and\u{2028}",
        "café — 名前 🦀",
        "",
    ];
    for s in tricky {
        let parsed: String = serde_json::from_str(&json_string(s)).unwrap();
        assert_eq!(parsed, s, "round trip of {s:?}");
    }
}

/// A control character in the user or DN refuses (403) rather than sending a 200 without them; a
/// bad group (a control character or DEL) is left out of each header, and every header is sent.
#[test]
fn allowed_with_a_control_character() {
    use crate::authorize::Identity;
    let id = |user: &str, dn: &str, groups: &[&str]| Identity {
        user: user.into(),
        dn: dn.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
    };
    for bad in [
        id("a\u{1}b", "uid=ab,dc=x", &[]),
        id("ab", "uid=a\u{7f}b,dc=x", &[]),
    ] {
        assert_eq!(
            allowed(&bad, GroupDnsHeader::Semicolon).status(),
            StatusCode::FORBIDDEN
        );
    }
    let groups = ["cn=a\u{1}b,dc=x", "cn=c\u{7f}d,dc=x", "cn=ops,dc=x"];
    for (form, dns) in [
        (GroupDnsHeader::Semicolon, "cn=ops,dc=x"),
        (
            GroupDnsHeader::Json,
            r#"["cn=a\u0001b,dc=x","cn=c\u007fd,dc=x","cn=ops,dc=x"]"#,
        ),
    ] {
        let r = allowed(&id("ab", "uid=ab,dc=x", &groups), form);
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()["x-talaan-user"], "ab");
        assert_eq!(r.headers()["x-talaan-groups"], "ops");
        assert_eq!(r.headers().get_all("x-talaan-group-dns").iter().count(), 1);
        assert_eq!(r.headers()["x-talaan-group-dns"], dns);
    }
}
