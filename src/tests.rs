use super::*;
use axum::body::Body;
use axum::http::Request;
use std::time::Duration;
use talaan_core::{Entry, Modification, Principal};
use tower::ServiceExt;

const SUFFIX: &str = "dc=example,dc=org";
const ALICE: &str = "uid=alice,ou=people,dc=example,dc=org";
const ADMINS: &str = "cn=admins,ou=groups,dc=example,dc=org";

struct World {
    dir: Arc<Directory>,
    cache: Arc<Cache>,
    _tmp: tempfile::TempDir,
}

fn world(ttl: Duration) -> World {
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
    .unwrap();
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
    let app = router(w.dir.clone(), w.cache.clone(), GatewayConfig::default());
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
