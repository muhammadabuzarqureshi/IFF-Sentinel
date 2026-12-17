//! Servers that do not do any of the things we test. None of them may get a PASS.

use probe_engine::config::TargetConfig;
use probe_engine::http::build_http_client;
use probe_engine::probes::{all_probes, run_probe};
use probe_engine::report::ResultStatus;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

/// Starts a server that gives the same answer to every request.
fn server(answer: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = stream.read(&mut [0; 4096]);
                let _ = stream.write_all(answer.as_bytes());
            });
        }
    });
    address
}

fn results(address: &str) -> Vec<(String, ResultStatus)> {
    let demo =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../demo/demo_target.toml")).unwrap();
    let config: TargetConfig = toml::from_str(&demo.replace("http://127.0.0.1:8085", address)).unwrap();
    let client = build_http_client().unwrap();
    all_probes().iter().map(|p| (p.id.to_string(), run_probe(p, &client, &config).result)).collect()
}

fn assert_no_pass(answer: &'static str) {
    let results = results(&server(answer));
    assert_eq!(results.len(), 14);
    for (id, result) in results {
        // This one measures the key itself, which does not depend on what the server does.
        if id == "api_key_entropy_check" {
            continue;
        }
        assert_ne!(result, ResultStatus::Pass, "{id} passed on a server that answers: {answer}");
    }
}

#[test]
fn not_found_for_everything() {
    assert_no_pass("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

#[test]
fn error_for_everything() {
    assert_no_pass("HTTP/1.1 500 Oops\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

#[test]
fn forbidden_for_everything() {
    assert_no_pass("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

#[test]
fn ok_for_everything() {
    assert_no_pass("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
}

#[test]
fn login_page_for_everything() {
    assert_no_pass(
        "HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
}

#[test]
fn nobody_is_listening() {
    for (id, result) in results("http://127.0.0.1:1") {
        assert_eq!(result, ResultStatus::Error, "{id}");
    }
}
