use graphql_audit::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn serve(vulnerable: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, resp_body): (u16, String) = if !vulnerable {
                if body.contains("__typename") && !body.contains("a0:") && !body.trim_start().starts_with('[') {
                    (200, "{\"data\":{\"__typename\":\"Query\"}}".into())
                } else {
                    (200, "{\"errors\":[{\"message\":\"not allowed\"}],\"data\":null}".into())
                }
            } else if body.trim_start().starts_with('[') {
                (200, "[{\"data\":{\"__typename\":\"Query\"}},{\"data\":{\"__typename\":\"Query\"}}]".into())
            } else if body.contains("__schema") {
                (200, "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"types\":[{\"name\":\"Query\"},{\"name\":\"User\"}]}}}".into())
            } else if body.contains("__type(name") {
                (200, "{\"data\":{\"__type\":{\"name\":\"Query\"}}}".into())
            } else if body.contains("a0:") {
                (200, "{\"data\":{\"a0\":\"Query\"}}".into())
            } else if body.contains("usr") || body.contains("viewr") {
                (200, "{\"errors\":[{\"message\":\"Cannot query field. Did you mean \\\"users\\\"?\"}]}".into())
            } else if body.contains("me {") || body.contains("viewer {") {
                let field = if body.contains("viewer") { "viewer" } else { "me" };
                (200, format!("{{\"data\":{{\"{field}\":{{\"__typename\":\"User\"}}}}}}"))
            } else if body.contains("__nonexistent") {
                (200, "{\"errors\":[{\"message\":\"Traceback in /var/www/app.py exception error\"}]}".into())
            } else {
                (200, "{\"data\":{\"__typename\":\"Query\"}}".into())
            };
            let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}", resp_body.len());
            let _ = s.write_all(resp.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}/graphql")
}

#[test] fn query_builders() {
    assert!(depth_query(3).matches("fields").count() >= 3);
    assert!(alias_query(5).contains("a4: __typename"));
    assert!(batch_body(3).starts_with('['));
    assert!(query_body("{ a \"b\" }").contains("\\\""));
}
#[test] fn type_names_extracted() {
    let names = type_names("{\"name\":\"Query\"},{\"name\":\"User\"}");
    assert_eq!(names, vec!["Query".to_string(), "User".to_string()]);
}
#[test] fn verbose_detection() {
    assert!(!verbose_patterns("stack trace here").is_empty());
    assert!(verbose_patterns("{\"errors\":[{\"message\":\"bad\"}]}").is_empty());
}
#[test] fn https_target_accepted() {
    // HTTPS is fetched via the system curl subprocess; construction must
    // accept the target (no network call is made here).
    let a = Auditor::new("https://example.com/graphql", vec![], Duration::from_secs(1)).unwrap();
    assert!(a.url.https);
    assert_eq!(a.url.port, 443);
    assert_eq!(a.path, "/graphql");
}
#[test] fn vulnerable_fixture_flagged() {
    let target = serve(true);
    let mut a = Auditor::new(&target, vec![("Authorization".into(), "Bearer test".into())], Duration::from_secs(2)).unwrap();
    let findings = a.audit().unwrap();
    let checks: Vec<&str> = findings.iter().map(|x| x.check).collect();
    for expected in ["introspection-enabled","query-depth-unlimited","alias-overloading","batching-enabled","field-suggestion-leakage","unauthenticated-protected-field","verbose-errors"] {
        assert!(checks.contains(&expected), "missing {expected}: {checks:?}");
    }
}
#[test] fn hardened_fixture_silent() {
    let target = serve(false);
    let mut a = Auditor::new(&target, vec![], Duration::from_secs(2)).unwrap();
    assert!(a.audit().unwrap().is_empty());
}
#[test] fn json_output() {
    let j = to_json("http://x/graphql", &[], 2);
    assert!(j.contains("\"finding_count\":0"));
}
