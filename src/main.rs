use graphql_audit::{sev_rank, to_json, Auditor};
use std::process::exit;
use std::time::Duration;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        println!("graphql-audit — GraphQL misconfiguration auditor\n\nUsage: graphql-audit <http(s)://host/graphql> [--header \"Authorization: Bearer T\"] [--depth 12] [--aliases 50] [--batch-size 5] [--timeout 5] [--fail-on high] [--json]\nAuthorised testing only.\nExit: 0 below threshold, 1 threshold met, 2 error.");
        exit(if args.is_empty() { 2 } else { 0 });
    }
    let target = args[0].clone();
    let mut headers = Vec::new(); let mut timeout = 5u64; let mut json = false;
    let mut fail_on = "high".to_string();
    let mut depth = 12usize; let mut aliases = 50usize; let mut batch = 5usize;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--header" => { i += 1; if let Some(h) = args.get(i) {
                if let Some((k, v)) = h.split_once(':') { headers.push((k.trim().to_string(), v.trim().to_string())); }
            } }
            "--timeout" => { i += 1; timeout = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(5); }
            "--depth" => { i += 1; depth = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(12); }
            "--aliases" => { i += 1; aliases = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(50); }
            "--batch-size" => { i += 1; batch = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(5); }
            "--fail-on" => { i += 1; fail_on = args.get(i).cloned().unwrap_or_else(|| "high".into()); }
            other => { eprintln!("unknown argument: {other}"); exit(2); }
        }
        i += 1;
    }
    let mut auditor = match Auditor::new(&target, headers, Duration::from_secs(timeout.max(1))) {
        Ok(a) => a, Err(e) => { eprintln!("error: {e}"); exit(2); }
    };
    auditor.depth = depth; auditor.aliases = aliases; auditor.batch = batch;
    match auditor.audit() {
        Ok(findings) => {
            if json { println!("{}", to_json(&target, &findings, auditor.requests)); }
            else {
                println!("graphql-audit — target: {target}\nRequests: {}\nFindings: {}", auditor.requests, findings.len());
                for x in &findings {
                    println!("\n[{}] {}\n  Evidence: {}\n  Fix: {}", x.severity, x.check, x.evidence, x.fix);
                }
                if findings.is_empty() { println!("No findings on probed checks. Confirm manually before reporting."); }
            }
            let threshold = sev_rank(&match fail_on.to_lowercase().as_str() {
                "critical" => "Critical", "medium" => "Medium", "low" => "Low", _ => "High" });
            exit(if findings.iter().any(|x| sev_rank(x.severity) <= threshold) { 1 } else { 0 });
        }
        Err(e) => { eprintln!("error: {e}"); exit(2); }
    }
}
