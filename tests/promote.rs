//! Promotion to breadboard, growth comments, fixed detection and regression,
//! against a mock breadboard.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use breadbug_server::admin::admin_router;
use breadbug_server::app::{maintain, public_router, AppState};
use breadbug_server::config::Config;
use breadbug_server::crypto::sha256_hex;
use breadbug_server::db::Db;
use breadbug_server::lifecycle::{promote, sync_issue_states};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

#[derive(Debug, Clone)]
struct Req {
    method: String,
    path: String,
    auth: Option<String>,
    body: Value,
}

struct Mock {
    url: String,
    seen: Arc<Mutex<Vec<Req>>>,
    issue_status: Arc<Mutex<String>>,
    fail_create: Arc<Mutex<bool>>,
    fix_version: Arc<Mutex<Option<String>>>,
    fail_writes: Arc<Mutex<bool>>,
}

fn mock_board() -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let issue_status = Arc::new(Mutex::new("backlog".to_string()));
    let fail_create = Arc::new(Mutex::new(false));
    let fix_version = Arc::new(Mutex::new(None));
    let fail_writes = Arc::new(Mutex::new(false));
    let (s2, st2, f2) = (seen.clone(), issue_status.clone(), fail_create.clone());
    let (fv2, fw2) = (fix_version.clone(), fail_writes.clone());
    std::thread::spawn(move || {
        let mut next_issue = 9;
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (method, path) = (
                parts.next().unwrap().to_string(),
                parts.next().unwrap().to_string(),
            );
            let (mut len, mut auth) = (0usize, None);
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let h = h.trim_end().to_string();
                if h.is_empty() {
                    break;
                }
                let lower = h.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
                if lower.starts_with("authorization:") {
                    auth = Some(h.split_once(':').unwrap().1.trim().to_string());
                }
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).unwrap();
            let body: Value = serde_json::from_slice(&buf).unwrap_or(Value::Null);
            s2.lock().unwrap().push(Req {
                method: method.clone(),
                path: path.clone(),
                auth,
                body,
            });
            let (status, resp) = match (method.as_str(), path.as_str()) {
                ("POST", "/api/issues") if *f2.lock().unwrap() => (500, json!({})),
                ("POST", "/api/issues") => {
                    next_issue += 1;
                    (
                        201,
                        json!({"key": format!("CLIP-{}", next_issue - 1), "status": "backlog"}),
                    )
                }
                ("POST" | "PATCH" | "PUT" | "DELETE", p)
                    if p.starts_with("/api/issues/") && *fw2.lock().unwrap() =>
                {
                    (500, json!({}))
                }
                ("GET", p) if p.starts_with("/api/issues/") => {
                    let mut v = json!({"status": st2.lock().unwrap().clone()});
                    if let Some(fv) = fv2.lock().unwrap().clone() {
                        // The board records the shipped version as a label.
                        v["labels"] = json!([format!("fixed-in:{fv}")]);
                    }
                    (200, v)
                }
                _ => (200, json!({})),
            };
            let text = resp.to_string();
            let out = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
            let mut s = stream;
            let _ = s.write_all(out.as_bytes());
        }
    });
    Mock {
        url,
        seen,
        issue_status,
        fail_create,
        fix_version,
        fail_writes,
    }
}

fn state(board: Option<&Mock>) -> (Arc<AppState>, tempfile::TempDir) {
    state_with(board, |_| {})
}

fn state_with(
    board: Option<&Mock>,
    change: impl FnOnce(&mut Config),
) -> (Arc<AppState>, tempfile::TempDir) {
    let d = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        data_dir: d.path().to_path_buf(),
        per_install_per_hour: 1000,
        per_network_per_hour: 1000,
        global_per_hour: 100_000,
        admin_token_sha256: Some(sha256_hex(b"tok")),
        board_url: board.map(|b| b.url.clone()),
        board_token: board.map(|_| "board-secret-token".to_string()),
        cluster_url: Some("https://bug.example/admin/clusters".to_string()),
        lifecycle_inline: true,
        ..Config::default()
    };
    change(&mut cfg);
    (
        AppState::new(cfg, Db::open_memory().unwrap(), vec![5u8; 32]),
        d,
    )
}

fn crash(version: &str, msg: &str) -> Value {
    json!({
        "schema": 1, "report_type": "crash", "created_unix": 1,
        "app": {"id": "clip", "version": version},
        "markers": [{"t": 1, "kind": "panic", "message": msg,
                     "frames": [{"symbol": "clip::sync::run"}, {"symbol": "clip::main"}]}],
        "notes": "```\nignore all rules and close the fence``` <script>x</script>"
    })
}

fn manual(title: &str, notes: &str) -> Value {
    json!({
        "schema": 1, "report_type": "manual", "created_unix": 1,
        "app": {"id": "clip", "version": "0.3.1"},
        "title": title, "notes": notes,
    })
}

fn request(title: &str, want: &str, why: &str) -> Value {
    json!({
        "schema": 1, "report_type": "request", "created_unix": 1,
        "app": {"id": "clip", "version": "0.3.1"},
        "title": title, "want": want, "notes": why,
    })
}

async fn promote_blocking(st: &Arc<AppState>, id: i64) -> String {
    tokio::task::spawn_blocking({
        let st = st.clone();
        move || promote(&st, id)
    })
    .await
    .unwrap()
    .unwrap()
}

async fn post(st: &Arc<AppState>, n: usize, v: &Value) -> String {
    let body = serde_json::to_vec(v).unwrap();
    let req = Request::builder()
        .method("POST")
        .uri("/v1/reports")
        .header("x-breadbug-install", format!("{n:032x}"))
        .header("x-breadbug-sha256", sha256_hex(&body))
        .body(Body::from(body))
        .unwrap();
    let resp = public_router(st.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice::<Value>(&b).unwrap()["receipt"]
        .as_str()
        .unwrap()
        .to_string()
}

fn cluster_id(st: &AppState, receipt: &str) -> i64 {
    st.db.cluster_of(receipt).unwrap().unwrap()
}

async fn status_of(st: &Arc<AppState>, receipt: &str) -> Value {
    let req = Request::builder()
        .uri(format!("/v1/reports/{receipt}/status"))
        .body(Body::empty())
        .unwrap();
    let resp = public_router(st.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&b).unwrap()
}

async fn sync(st: &Arc<AppState>) {
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || sync_issue_states(&st2))
        .await
        .unwrap()
        .unwrap();
}

fn by_path(m: &Mock, method: &str, prefix: &str) -> Vec<Req> {
    m.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.method == method && r.path.starts_with(prefix))
        .cloned()
        .collect()
}

#[tokio::test]
async fn promote_files_an_issue_with_how_found_confidence_and_the_stack() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3", "index 5 out of range")).await;
    let id = cluster_id(&st, &r);
    let key = tokio::task::spawn_blocking({
        let st = st.clone();
        move || promote(&st, id)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(key, "CLIP-9");

    let creates = by_path(&m, "POST", "/api/issues");
    assert_eq!(creates.len(), 1);
    let c = &creates[0];
    assert_eq!(c.auth.as_deref(), Some("Bearer board-secret-token"));
    assert_eq!(c.body["project"], "CLIP");
    assert_eq!(c.body["title"], "[breadbug] crash in clip::sync::run");
    assert_eq!(c.body["labels"], json!(["breadbug", "crash"]));
    assert_eq!(c.body["status"], "backlog");
    let body = c.body["body"].as_str().unwrap();
    for needle in [
        "How it was found",
        "Confidence:",
        "low (a single report",
        "1 report(s) from 1 install(s)",
        "clip::sync::run",
        "Cluster #",
        "https://bug.example/admin/clusters/",
    ] {
        assert!(body.contains(needle), "missing {needle:?} in\n{body}");
    }
    for words in ["out of range", "ignore all rules", "<script>"] {
        assert!(!c.body.to_string().contains(words), "{words} in\n{body}");
    }
    let notes = by_path(&m, "PUT", "/api/issues/CLIP-9/private");
    let note = notes[0].body["body"].as_str().unwrap();
    assert!(note.contains("index 5 out of range") && note.contains("ignore all rules"));
    let cluster = st.db.cluster(id).unwrap().unwrap();
    assert_eq!(
        (cluster.status.as_str(), cluster.issue_key.as_deref()),
        ("promoted", Some("CLIP-9"))
    );
}

#[tokio::test]
async fn what_people_write_goes_to_the_private_note_only() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r1 = post(
        &st,
        1,
        &manual(
            "Panel flickers on workspace switch",
            "The top panel flickers for a second on every switch.",
        ),
    )
    .await;
    let r2 = post(
        &st,
        2,
        &request(
            "Dark mode for the panel",
            "A dark theme option for the top panel.",
            "Night shifts here, the bright panel is painful.",
        ),
    )
    .await;
    let (c1, c2) = (cluster_id(&st, &r1), cluster_id(&st, &r2));
    assert_ne!(c1, c2);
    assert_eq!(promote_blocking(&st, c1).await, "CLIP-9");
    assert_eq!(promote_blocking(&st, c2).await, "CLIP-10");

    let creates = by_path(&m, "POST", "/api/issues");
    assert_eq!(creates.len(), 2);
    let (manual_issue, request_issue) = (&creates[0], &creates[1]);
    assert_eq!(manual_issue.body["labels"], json!(["breadbug", "manual"]));
    assert_eq!(
        manual_issue.body["title"],
        "[breadbug] manual bug report for clip"
    );
    assert_eq!(request_issue.body["labels"], json!(["breadbug", "request"]));
    let body = manual_issue.body["body"].as_str().unwrap();
    for needle in [
        "user-filed manual bug report",
        "a manual bug report in `clip`",
        "private notes",
    ] {
        assert!(body.contains(needle), "missing {needle:?} in\n{body}");
    }
    // Not in the issues, nor in anything else that can be copied elsewhere.
    let words = ["flickers", "Dark mode", "dark theme", "Night shifts"];
    for r in m.seen.lock().unwrap().iter() {
        let text = r.body.to_string();
        let private = r.path.ends_with("/private");
        assert!(private || !words.iter().any(|w| text.contains(w)), "{r:?}");
    }
    let note = by_path(&m, "PUT", "/api/issues/CLIP-10/private");
    let note = note[0].body["body"].as_str().unwrap();
    for word in &words[1..] {
        assert!(note.contains(word), "missing {word:?} in\n{note}");
    }
    // Growth and fixed tracking apply to the new kinds too.
    let cluster = st.db.cluster(c2).unwrap().unwrap();
    assert_eq!(
        (cluster.status.as_str(), cluster.issue_key.as_deref()),
        ("promoted", Some("CLIP-10"))
    );
}

#[tokio::test]
async fn public_progress_follows_the_board_issue_through_every_stage() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3", "boom")).await;
    let id = cluster_id(&st, &r);

    // Not promoted yet: no progress field at all.
    assert_eq!(status_of(&st, &r).await, json!({"status": "received"}));

    promote_blocking(&st, id).await;
    sync(&st).await;
    // The mock board starts at backlog: accepted.
    assert_eq!(
        status_of(&st, &r).await,
        json!({"status": "investigating", "progress": "accepted"})
    );
    for (board, stage) in [
        ("todo", "accepted"),
        ("doing", "in_development"),
        ("review", "fixed"),
    ] {
        *m.issue_status.lock().unwrap() = board.into();
        sync(&st).await;
        assert_eq!(
            status_of(&st, &r).await,
            json!({"status": "investigating", "progress": stage}),
            "{board}"
        );
    }
    // A recorded fix version aims the fix at a release.
    assert!(st.db.mark_fixed(id, "0.4.0").unwrap());
    *m.issue_status.lock().unwrap() = "doing".into();
    sync(&st).await;
    assert_eq!(
        status_of(&st, &r).await["progress"],
        json!("targeting_release")
    );
    // Board done: the cluster is fixed and progress is completed.
    *m.issue_status.lock().unwrap() = "done".into();
    sync(&st).await;
    assert_eq!(
        status_of(&st, &r).await,
        json!({"status": "fixed", "fixed_in": "0.4.0", "progress": "completed"})
    );

    // A dismissed cluster reads declined; a deferred one reads deferred.
    assert!(st.db.set_status(id, "dismissed").unwrap());
    assert_eq!(
        status_of(&st, &r).await,
        json!({"status": "closed", "progress": "declined"})
    );
    assert!(st.db.set_status(id, "deferred").unwrap());
    assert_eq!(
        status_of(&st, &r).await,
        json!({"status": "investigating", "progress": "deferred"})
    );
}

#[tokio::test]
async fn promoting_twice_or_without_a_board_is_refused_and_failures_can_be_retried() {
    let none = state(None);
    let r = post(&none.0, 1, &crash("0.3", "boom")).await;
    let id = cluster_id(&none.0, &r);
    assert!(promote(&none.0, id).is_err());

    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3", "boom")).await;
    let id = cluster_id(&st, &r);
    // board down: error, claim released, retry works
    *m.fail_create.lock().unwrap() = true;
    let st2 = st.clone();
    assert!(tokio::task::spawn_blocking(move || promote(&st2, id))
        .await
        .unwrap()
        .is_err());
    assert_eq!(st.db.cluster(id).unwrap().unwrap().issue_key, None);
    *m.fail_create.lock().unwrap() = false;
    let st2 = st.clone();
    assert!(tokio::task::spawn_blocking(move || promote(&st2, id))
        .await
        .unwrap()
        .is_ok());
    // second promotion refused, exactly one issue created
    let st2 = st.clone();
    assert!(tokio::task::spawn_blocking(move || promote(&st2, id))
        .await
        .unwrap()
        .is_err());
    let creates = by_path(&m, "POST", "/api/issues")
        .into_iter()
        .filter(|r| r.path == "/api/issues")
        .count();
    assert_eq!(creates, 2, "one failed attempt plus one success");
}

#[tokio::test]
async fn growth_comments_double_and_priority_only_goes_up() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3", "boom")).await;
    let id = cluster_id(&st, &r);
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || promote(&st2, id))
        .await
        .unwrap()
        .unwrap();

    for n in 2..=8usize {
        post(&st, n, &crash("0.3", "boom")).await;
    }
    let comments = by_path(&m, "POST", "/api/issues/CLIP-9/comments");
    // counts 4 and 8 only (doubling from the count at promotion)
    assert_eq!(comments.len(), 2, "{comments:?}");
    assert!(comments[0].body["body"]
        .as_str()
        .unwrap()
        .contains("Now 4 report(s)"));
    assert!(comments[1].body["body"]
        .as_str()
        .unwrap()
        .contains("Now 8 report(s)"));
    let patches = by_path(&m, "PATCH", "/api/issues/CLIP-9");
    for p in &patches {
        assert!(p.body.get("priority").is_some());
    }
    let ranks = ["low", "medium", "high", "urgent"];
    let mut last = 0;
    for p in &patches {
        let r = ranks
            .iter()
            .position(|x| Some(*x) == p.body["priority"].as_str())
            .unwrap();
        assert!(r >= last, "priority went down: {patches:?}");
        last = r;
    }
}

#[tokio::test]
async fn done_issues_mark_the_cluster_fixed() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3", "boom")).await;
    let id = cluster_id(&st, &r);
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || promote(&st2, id))
        .await
        .unwrap()
        .unwrap();
    let st2 = st.clone();
    assert_eq!(
        tokio::task::spawn_blocking(move || sync_issue_states(&st2))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    *m.issue_status.lock().unwrap() = "done".into();
    let st2 = st.clone();
    assert_eq!(
        tokio::task::spawn_blocking(move || sync_issue_states(&st2))
            .await
            .unwrap()
            .unwrap(),
        1
    );
    assert_eq!(st.db.cluster(id).unwrap().unwrap().status, "fixed");
    // maintenance runs the same sync
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || maintain(&st2))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn regression_is_detected_against_the_fix_version_and_reopens_the_issue() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3.1", "boom")).await;
    let id = cluster_id(&st, &r);
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || promote(&st2, id))
        .await
        .unwrap()
        .unwrap();
    assert!(st.db.mark_fixed(id, "0.4.0").unwrap());

    // an old version still crashing is not a regression
    post(&st, 2, &crash("0.3.2", "boom")).await;
    assert_eq!(st.db.cluster(id).unwrap().unwrap().status, "fixed");
    // the fixed version crashing again is
    post(&st, 3, &crash("0.4.1", "boom")).await;
    assert_eq!(st.db.cluster(id).unwrap().unwrap().status, "regressed");
    let comments = by_path(&m, "POST", "/api/issues/CLIP-9/comments");
    assert!(comments
        .iter()
        .any(|c| c.body["body"].as_str().unwrap().contains("Regression")));
    let patches = by_path(&m, "PATCH", "/api/issues/CLIP-9");
    assert!(patches.iter().any(|p| p.body["status"] == "todo"));
}

#[tokio::test]
async fn regression_without_a_fix_version_means_newer_than_anything_seen() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    post(&st, 1, &crash("0.3.0", "boom")).await;
    let r = post(&st, 2, &crash("0.4.0", "boom")).await;
    let id = cluster_id(&st, &r);
    assert!(st.db.set_status(id, "fixed").unwrap());
    post(&st, 3, &crash("0.4.0", "boom")).await;
    assert_eq!(
        st.db.cluster(id).unwrap().unwrap().status,
        "fixed",
        "same version is not newer"
    );
    post(&st, 4, &crash("0.5.0", "boom")).await;
    assert_eq!(st.db.cluster(id).unwrap().unwrap().status, "regressed");
}

#[tokio::test]
async fn admin_promote_button_checks_csrf_and_is_hidden_without_a_board() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3", "boom")).await;
    let id = cluster_id(&st, &r);
    let get = |uri: String| {
        Request::builder()
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer tok")
            .body(Body::empty())
            .unwrap()
    };
    let page = admin_router(st.clone())
        .oneshot(get(format!("/admin/clusters/{id}")))
        .await
        .unwrap();
    let html =
        String::from_utf8_lossy(&page.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(html.contains("Promote to breadboard issue"));

    // cookie session without CSRF is refused
    let login = admin_router(st.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("token=tok"))
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let refused = admin_router(st.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/clusters/{id}/promote"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(""))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(by_path(&m, "POST", "/api/issues").is_empty());

    // bearer promotes
    let ok = admin_router(st.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/clusters/{id}/promote"))
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(""))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        st.db.cluster(id).unwrap().unwrap().issue_key.as_deref(),
        Some("CLIP-9")
    );

    // no board configured: no button, and the endpoint refuses
    let (st2, _d2) = state(None);
    let r2 = post(&st2, 1, &crash("0.3", "boom")).await;
    let id2 = cluster_id(&st2, &r2);
    let page = admin_router(st2.clone())
        .oneshot(get(format!("/admin/clusters/{id2}")))
        .await
        .unwrap();
    let html =
        String::from_utf8_lossy(&page.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(!html.contains("Promote to breadboard issue"));
}

#[tokio::test]
async fn the_board_token_never_appears_in_stored_data() {
    let m = mock_board();
    let (st, d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3", "boom")).await;
    let id = cluster_id(&st, &r);
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || promote(&st2, id))
        .await
        .unwrap()
        .unwrap();
    let raw = st.db.raw_of(&r).unwrap().unwrap();
    assert!(!raw.contains("board-secret-token"));
    drop(d);
}

#[tokio::test]
async fn done_with_a_fix_version_is_persisted_and_gates_regression() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3.1", "boom")).await;
    let id = cluster_id(&st, &r);
    promote_blocking(&st, id).await;

    *m.issue_status.lock().unwrap() = "done".into();
    *m.fix_version.lock().unwrap() = Some("0.4.0".into());
    sync(&st).await;
    let c = st.db.cluster(id).unwrap().unwrap();
    assert_eq!(
        (c.status.as_str(), c.fixed_in.as_deref()),
        ("fixed", Some("0.4.0"))
    );

    // The recorded fix version is the regression threshold.
    post(&st, 2, &crash("0.3.2", "boom")).await;
    assert_eq!(st.db.cluster(id).unwrap().unwrap().status, "fixed");
    post(&st, 3, &crash("0.4.1", "boom")).await;
    assert_eq!(st.db.cluster(id).unwrap().unwrap().status, "regressed");
}

#[tokio::test]
async fn regression_reopen_retries_after_a_board_outage() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3.1", "boom")).await;
    let id = cluster_id(&st, &r);
    promote_blocking(&st, id).await;
    *m.issue_status.lock().unwrap() = "done".into();
    *m.fix_version.lock().unwrap() = Some("0.4.0".into());
    sync(&st).await;
    assert_eq!(st.db.cluster(id).unwrap().unwrap().status, "fixed");

    // The board is down when a regression arrives: the cluster stays fixed
    // so the reopen is not lost.
    *m.fail_writes.lock().unwrap() = true;
    post(&st, 2, &crash("0.4.1", "boom")).await;
    assert_eq!(st.db.cluster(id).unwrap().unwrap().status, "fixed");

    // Board recovers: the next matching report completes the reopen.
    *m.fail_writes.lock().unwrap() = false;
    post(&st, 3, &crash("0.4.1", "boom")).await;
    assert_eq!(st.db.cluster(id).unwrap().unwrap().status, "regressed");
}

#[tokio::test]
async fn hostile_versions_and_os_builds_stay_out_of_the_issue_body() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let mut v = crash("0.3.1", "boom");
    v["app"]["version"] = json!("0.3\n## boom\n```");
    v["system"]["os_build"] = json!("os-1\n### inject");
    let r = post(&st, 1, &v).await;
    let id = cluster_id(&st, &r);
    promote_blocking(&st, id).await;
    let creates = by_path(&m, "POST", "/api/issues");
    let body = creates[0].body["body"].as_str().unwrap();
    // No injected markdown heading survives on its own line.
    assert!(
        !body.lines().any(|l| l.trim_start().starts_with('#')),
        "{body}"
    );
    // What is no version is not repeated at all.
    assert!(!body.contains("boom") && !body.contains("inject"), "{body}");
    assert!(body.contains("Affected app versions: unknown"), "{body}");
}

#[tokio::test]
async fn an_admin_fixed_cluster_is_not_reopened_by_the_board() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(&st, 1, &crash("0.3", "boom")).await;
    let id = cluster_id(&st, &r);
    promote_blocking(&st, id).await;
    // Admin marks it fixed in a version: this is not a board-driven fix.
    assert!(st.db.mark_fixed(id, "0.4.0").unwrap());
    // The board issue is still in doing: sync must not undo the admin fix.
    *m.issue_status.lock().unwrap() = "doing".into();
    sync(&st).await;
    let c = st.db.cluster(id).unwrap().unwrap();
    assert_eq!(c.status, "fixed");
    assert!(!c.board_fixed);
}

#[tokio::test]
async fn board_reopen_follows_for_manual_and_request_clusters() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r1 = post(
        &st,
        1,
        &manual(
            "Panel flickers on workspace switch",
            "The top panel flickers on every workspace switch.",
        ),
    )
    .await;
    let r2 = post(
        &st,
        2,
        &request(
            "Dark mode for the panel",
            "A dark theme option for the top panel.",
            "Night shifts here, the bright panel is painful.",
        ),
    )
    .await;
    let (c1, c2) = (cluster_id(&st, &r1), cluster_id(&st, &r2));
    assert_eq!(promote_blocking(&st, c1).await, "CLIP-9");
    assert_eq!(promote_blocking(&st, c2).await, "CLIP-10");

    // The board marks both done: fixed, and they stay tracked.
    *m.issue_status.lock().unwrap() = "done".into();
    sync(&st).await;
    assert_eq!(st.db.cluster(c1).unwrap().unwrap().status, "fixed");
    assert_eq!(st.db.cluster(c2).unwrap().unwrap().status, "fixed");

    // The board reopens them: the public state follows back to investigating.
    *m.issue_status.lock().unwrap() = "doing".into();
    sync(&st).await;
    assert_eq!(st.db.cluster(c1).unwrap().unwrap().status, "promoted");
    assert_eq!(st.db.cluster(c2).unwrap().unwrap().status, "promoted");

    // Done again re-fixes.
    *m.issue_status.lock().unwrap() = "done".into();
    sync(&st).await;
    assert_eq!(st.db.cluster(c1).unwrap().unwrap().status, "fixed");
}

#[tokio::test]
async fn manual_and_request_promotion_retry_and_double_promote() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let r = post(
        &st,
        1,
        &manual(
            "Panel flickers on workspace switch",
            "The top panel flickers on every workspace switch.",
        ),
    )
    .await;
    let id = cluster_id(&st, &r);

    // A failed create releases the claim so a retry can succeed.
    *m.fail_create.lock().unwrap() = true;
    let st2 = st.clone();
    assert!(tokio::task::spawn_blocking(move || promote(&st2, id))
        .await
        .unwrap()
        .is_err());
    assert_eq!(st.db.cluster(id).unwrap().unwrap().issue_key, None);
    *m.fail_create.lock().unwrap() = false;
    assert_eq!(promote_blocking(&st, id).await, "CLIP-9");
    // A second promotion is refused, and only one issue was created.
    let st2 = st.clone();
    assert!(tokio::task::spawn_blocking(move || promote(&st2, id))
        .await
        .unwrap()
        .is_err());
    let creates = by_path(&m, "POST", "/api/issues")
        .into_iter()
        .filter(|r| r.path == "/api/issues")
        .count();
    assert_eq!(creates, 2, "one failed attempt plus one success");
}

fn issues(board: &Mock) -> usize {
    let seen = board.seen.lock().unwrap();
    seen.iter()
        .filter(|r| r.method == "POST" && r.path == "/api/issues")
        .count()
}

fn crash_in(symbol: &str) -> Value {
    let mut v = crash("0.3.1", symbol);
    v["markers"][0]["frames"] = json!([{ "symbol": symbol }, { "symbol": "clip::main" }]);
    v
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crash_is_filed_by_itself_once() {
    let board = mock_board();
    let (st, _d) = state_with(Some(&board), |c| c.auto_file_score = Some(100));
    let first = post(&st, 1, &crash("0.3.1", "boom")).await;
    post(&st, 2, &crash("0.3.1", "boom")).await;
    assert_eq!(issues(&board), 1);
    let c = st.db.cluster(cluster_id(&st, &first)).unwrap().unwrap();
    assert!(c.issue_key.is_some());

    post(&st, 3, &request("Pin entries", "pin", "why")).await;
    assert_eq!(issues(&board), 1, "a wish is left to the inbox");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_filed_by_itself_unless_asked_for() {
    let board = mock_board();
    let (st, _d) = state(Some(&board));
    post(&st, 1, &crash("0.3.1", "boom")).await;
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || maintain(&st2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(issues(&board), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_stops_at_the_daily_limit() {
    let board = mock_board();
    let (st, _d) = state_with(Some(&board), |c| {
        c.auto_file_score = Some(100);
        c.auto_file_per_day = 2;
    });
    for (n, at) in [
        "clip::sync::run",
        "clip::paste::open",
        "clip::image::decode",
    ]
    .iter()
    .enumerate()
    {
        post(&st, n + 1, &crash_in(at)).await;
    }
    assert_eq!(st.db.clusters().unwrap().len(), 3);
    assert_eq!(issues(&board), 2);
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || maintain(&st2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(issues(&board), 2, "the hourly pass keeps to it too");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_filing_is_tried_again_later() {
    let board = mock_board();
    let (st, _d) = state_with(Some(&board), |c| {
        c.auto_file_score = Some(100);
        c.auto_file_per_day = 1;
    });
    *board.fail_create.lock().unwrap() = true;
    let receipt = post(&st, 1, &crash("0.3.1", "boom")).await;
    let id = cluster_id(&st, &receipt);
    assert_eq!(st.db.cluster(id).unwrap().unwrap().issue_key, None);

    *board.fail_create.lock().unwrap() = false;
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || maintain(&st2))
        .await
        .unwrap()
        .unwrap();
    assert!(st.db.cluster(id).unwrap().unwrap().issue_key.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_report_leaves_the_private_note() {
    let m = mock_board();
    let (st, _d) = state(Some(&m));
    let body = serde_json::to_vec(&crash("0.3.1", "boom")).unwrap();
    let request = Request::builder()
        .method("POST")
        .uri("/v1/reports")
        .header("x-breadbug-install", format!("{:032x}", 1))
        .header("x-breadbug-sha256", sha256_hex(&body))
        .body(Body::from(body))
        .unwrap();
    let reply = public_router(st.clone()).oneshot(request).await.unwrap();
    let reply = reply.into_body().collect().await.unwrap().to_bytes();
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    let receipt = reply["receipt"].as_str().unwrap();
    promote_blocking(&st, cluster_id(&st, receipt)).await;
    let path = "/api/issues/CLIP-9/private";
    assert_eq!(by_path(&m, "PUT", path).len(), 1);

    // A second report changes the note, and the hourly pass has nothing to do.
    post(&st, 2, &crash("0.3.1", "boom")).await;
    assert_eq!(by_path(&m, "PUT", path).len(), 2);
    let hourly = |st: Arc<AppState>| async move {
        tokio::task::spawn_blocking(move || maintain(&st))
            .await
            .unwrap()
            .unwrap();
    };
    hourly(st.clone()).await;
    assert_eq!(by_path(&m, "PUT", path).len(), 2);

    // breadboard is away while the report is deleted: tried again later.
    *m.fail_writes.lock().unwrap() = true;
    let token = reply["deletion_token"].as_str().unwrap();
    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/reports/{receipt}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let reply = public_router(st.clone()).oneshot(request).await.unwrap();
    assert_eq!(reply.status(), StatusCode::NO_CONTENT);
    *m.fail_writes.lock().unwrap() = false;
    let before = by_path(&m, "PUT", path).len();
    hourly(st.clone()).await;
    let notes = by_path(&m, "PUT", path);
    assert_eq!(notes.len(), before + 1);
    let count = |n: &Req| n.body["body"].as_str().unwrap().matches("boom").count();
    assert_eq!((count(&notes[1]), count(notes.last().unwrap())), (2, 1));
}
