#![cfg(feature = "active")]
//! The real HTTP client and resolver, against local servers; probe orchestration with fakes.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bigtechdetector::{
    detect_with, dns_resolver, http_transport, Confidence, FakeEnvironment, Mode, Options, Probe, Response, RULES,
};

const T: Duration = Duration::from_secs(2);

/// Serves one canned response per connection and records each raw request.
fn serve(response: Vec<u8>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let s = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            s.lock().unwrap().push(String::from_utf8_lossy(&req).into_owned());
            let _ = stream.write_all(&response);
        }
    });
    (format!("http://{addr}"), seen)
}

#[test]
fn sends_exactly_the_request() {
    let (url, seen) =
        serve(b"HTTP/1.1 200 OK\r\nMetadata-Flavor: Google\r\nContent-Length: 7\r\n\r\ni-0abc\nEXTRA".to_vec());
    let r =
        http_transport("GET", &format!("{url}/latest/meta-data/instance-id?x=1"), &[("Metadata-Flavor", "Google")], T)
            .unwrap();
    assert_eq!((r.status, r.body.as_str(), r.headers["metadata-flavor"].as_str()), (200, "i-0abc\n", "Google"));
    let req = seen.lock().unwrap()[0].clone();
    let host = url.trim_start_matches("http://");
    assert_eq!(
        req,
        format!("GET /latest/meta-data/instance-id?x=1 HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\nMetadata-Flavor: Google\r\nConnection: close\r\n\r\n")
    );
    assert!(!req.to_ascii_lowercase().contains("user-agent"));
}

#[test]
fn reads_chunked_and_unframed_bodies() {
    let (url, _) =
        serve(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ni-0\r\n3;ext=1\r\nabc\r\n0\r\n\r\n".to_vec());
    assert_eq!(http_transport("GET", &url, &[], T).unwrap().body, "i-0abc");
    let (url, _) = serve(b"HTTP/1.0 200 OK\r\n\r\nuntil close".to_vec());
    assert_eq!(http_transport("GET", &url, &[], T).unwrap().body, "until close");
}

#[test]
fn caps_body_at_64_kib() {
    let mut resp = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    resp.extend(std::iter::repeat(b'x').take(3 * 65536));
    let (url, _) = serve(resp);
    assert_eq!(http_transport("GET", &url, &[], T).unwrap().body.len(), 65536);
}

#[test]
fn does_not_follow_redirects_or_use_proxies() {
    std::env::set_var("HTTP_PROXY", "http://127.0.0.1:1");
    std::env::set_var("http_proxy", "http://127.0.0.1:1");
    let (url, seen) = serve(b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n".to_vec());
    assert_eq!(http_transport("GET", &format!("{url}/"), &[], T).unwrap().status, 302);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn failures_are_none() {
    // Timeout: a server that accepts and never answers.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    let start = Instant::now();
    assert!(http_transport("GET", &format!("http://{addr}/"), &[], Duration::from_millis(200)).is_none());
    assert!(start.elapsed() < Duration::from_secs(1));
    drop(silent);
    // Refused.
    assert!(http_transport("GET", &format!("http://{addr}/"), &[], T).is_none());
    // Malformed responses.
    for bad in [
        &b"garbage\r\n\r\n"[..],
        b"HTTP/1.1 abc OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
        b"",
    ] {
        let (url, _) = serve(bad.to_vec());
        assert!(http_transport("GET", &url, &[], T).is_none(), "{:?}", String::from_utf8_lossy(bad));
    }
    // Header injection and odd methods are refused before connecting.
    let (url, seen) = serve(b"HTTP/1.1 200 OK\r\n\r\n".to_vec());
    assert!(http_transport("GET", &url, &[("X", "a\r\nInjected: 1")], T).is_none());
    assert!(http_transport("get", &url, &[], T).is_none());
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn https_to_a_plain_http_server_fails() {
    let (url, _) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec());
    assert!(http_transport("GET", &url.replace("http://", "https://"), &[], T).is_none());
}

/// A real TLS server with a self-signed certificate for `localhost`. The client must refuse it
/// during certificate verification (not for some unrelated reason), and send no request.
#[test]
fn https_rejects_an_untrusted_certificate() {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 1024];
        tls.read(&mut buf).map_err(|e| e.to_string())
    });
    assert!(http_transport("GET", &format!("https://localhost:{port}/"), &[], T).is_none());
    let outcome = server.join().unwrap();
    let err = outcome.expect_err("the server received application data over an untrusted connection");
    assert!(err.contains("alert") && (err.contains("UnknownCA") || err.contains("BadCertificate")), "{err}");
}

#[test]
fn real_dns_lookups() {
    assert!(dns_resolver("localhost", T).is_some());
    assert!(dns_resolver("bigtechdetector-test.invalid", T).is_none()); // RFC 2606
    assert!(dns_resolver("bad name with spaces..", T).is_none());
}

#[test]
fn deadline_bounds_hung_and_panicking_probes() {
    let env = FakeEnvironment::new();
    let start = Instant::now();
    let r = detect_with(&Options {
        active: true,
        timeout: Duration::from_millis(100),
        environment: Some(&env),
        transport: Some(Arc::new(|_: &str, _: &str, _: &[(&str, &str)], _| panic!("bug in a custom transport"))),
        resolver: Some(Arc::new(|_: &str, _| {
            thread::sleep(Duration::from_secs(5));
            Some(vec!["10.0.0.1".into()])
        })),
        ..Default::default()
    });
    assert!(start.elapsed() < Duration::from_secs(1), "took {:?}", start.elapsed());
    assert!(!r.is_big_tech() && r.mode == Mode::Active);
}

#[test]
fn probes_run_concurrently_and_only_as_specified() {
    let calls: Arc<Mutex<Vec<String>>> = Arc::default();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (c, f, p) = (calls.clone(), in_flight.clone(), peak.clone());
    let env = FakeEnvironment::new();
    let start = Instant::now();
    detect_with(&Options {
        active: true,
        public_cloud: true,
        min_confidence: Confidence::Low,
        timeout: Duration::from_secs(1),
        environment: Some(&env),
        transport: Some(Arc::new(move |m: &str, u: &str, _: &[(&str, &str)], _| -> Option<Response> {
            let n = f.fetch_add(1, Ordering::SeqCst) + 1;
            p.fetch_max(n, Ordering::SeqCst);
            c.lock().unwrap().push(format!("{m} {u}"));
            thread::sleep(Duration::from_millis(300));
            f.fetch_sub(1, Ordering::SeqCst);
            None
        })),
        resolver: Some(Arc::new(|_: &str, _| None)),
    });
    let mut want: Vec<String> = RULES
        .iter()
        .filter_map(|r| match r.probe {
            Some(Probe::Http(h)) => Some(format!("GET {}", h.url)),
            _ => None,
        })
        .collect();
    let mut got = calls.lock().unwrap().clone();
    want.sort();
    got.sort();
    assert_eq!(got, want);
    assert!(peak.load(Ordering::SeqCst) >= 2 && start.elapsed() < Duration::from_millis(900));
}

#[test]
fn active_without_public_cloud_probes_only_corporate_endpoints() {
    let urls: Arc<Mutex<Vec<String>>> = Arc::default();
    let names: Arc<Mutex<Vec<String>>> = Arc::default();
    let (u, n) = (urls.clone(), names.clone());
    let env = FakeEnvironment::new();
    detect_with(&Options {
        active: true,
        timeout: Duration::from_millis(100),
        environment: Some(&env),
        transport: Some(Arc::new(move |_: &str, url: &str, _: &[(&str, &str)], _| {
            u.lock().unwrap().push(url.into());
            None
        })),
        resolver: Some(Arc::new(move |name: &str, _| {
            n.lock().unwrap().push(name.into());
            None
        })),
        ..Default::default()
    });
    let urls = urls.lock().unwrap();
    assert!(!urls.is_empty() && urls.iter().all(|u| u.starts_with("https://")), "{urls:?}");
    let names = names.lock().unwrap();
    assert!(names.iter().any(|n| n == "kcprr.ant.dev") && names.iter().any(|n| n == "bigtechdetector-control.ant.dev"));
}
