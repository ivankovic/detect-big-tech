//! Active probes (docs/spec.md §7): GET requests and DNS lookups, run concurrently on detached
//! threads under one deadline.
//!
//! The HTTP client is a minimal HTTP/1.1 GET over `std::net::TcpStream` (and rustls for HTTPS,
//! verified against the system trust store). It never consults a proxy, never follows
//! redirects, sends no User-Agent and no cookies, and reads at most 64 KiB of a body.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::parse::trim_ws;
use crate::{DnsProbe, HttpProbe, Options, Probe, Rule};

const MAX_BODY: usize = 64 * 1024;
const MAX_HEAD: usize = 64 * 1024;

/// What a [`Transport`] returns. Header names are lower-cased.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Response headers, names lower-cased (the last of repeated headers wins).
    pub headers: HashMap<String, String>,
    /// Up to 64 KiB of the body, decoded as UTF-8 with replacement.
    pub body: String,
}

/// Performs one request: `(method, url, headers, timeout)`. Returns `None` on any failure
/// (refused, timeout, TLS error, malformed response). Must not follow redirects or use a proxy.
pub type Transport = Arc<dyn Fn(&str, &str, &[(&str, &str)], Duration) -> Option<Response> + Send + Sync>;

/// Resolves a name: `(name, timeout)`. Returns its addresses, or `None` if it does not resolve.
pub type Resolver = Arc<dyn Fn(&str, Duration) -> Option<Vec<String>> + Send + Sync>;

/// The default resolver: the system resolver (`getaddrinfo`). It has no timeout of its own;
/// the probe deadline bounds it.
pub fn dns_resolver(name: &str, _timeout: Duration) -> Option<Vec<String>> {
    let mut addrs: Vec<String> = (name, 0u16).to_socket_addrs().ok()?.map(|a| a.ip().to_string()).collect();
    addrs.sort();
    addrs.dedup();
    Some(addrs).filter(|a| !a.is_empty())
}

struct Target<'a> {
    https: bool,
    host: &'a str,
    port: u16,
    authority: &'a str,
    path: &'a str,
}

fn parse_url(url: &str) -> Option<Target<'_>> {
    let (https, rest) =
        if let Some(r) = url.strip_prefix("https://") { (true, r) } else { (false, url.strip_prefix("http://")?) };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = path.split('#').next().unwrap_or("/");
    let path = if path.starts_with('?') {
        return None;
    } else if path.is_empty() {
        "/"
    } else {
        path
    };
    if authority.contains('@') || authority.is_empty() {
        return None;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        (h, after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(p) => p.parse().ok()?,
        None if https => 443,
        None => 80,
    };
    if host.is_empty() || !path.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(Target { https, host, port, authority, path })
}

fn tls_config() -> Option<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Option<Arc<rustls::ClientConfig>>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(cert);
            }
            if roots.is_empty() {
                return None; // nothing to verify against: every HTTPS probe fails
            }
            // ring is deprecated in rustls only for lacking post-quantum key exchange, which a
            // reachability probe does not need; aws-lc-rs would need CMake/NASM on some platforms.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .ok()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Some(Arc::new(config))
        })
        .clone()
}

fn connect(host: &str, port: u16, timeout: Duration) -> Option<TcpStream> {
    for addr in (host, port).to_socket_addrs().ok()? {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, timeout) {
            stream.set_read_timeout(Some(timeout)).ok()?;
            stream.set_write_timeout(Some(timeout)).ok()?;
            return Some(stream);
        }
    }
    None
}

/// The default [`Transport`]: one HTTP/1.1 request, no proxy, no redirects, no keep-alive,
/// no compression, no User-Agent; HTTPS is verified against the system trust store.
pub fn http_transport(method: &str, url: &str, headers: &[(&str, &str)], timeout: Duration) -> Option<Response> {
    let t = parse_url(url)?;
    let clean = |s: &str| !s.contains(['\r', '\n']);
    if !method.bytes().all(|b| b.is_ascii_uppercase())
        || !headers.iter().all(|(k, v)| clean(k) && clean(v) && !k.contains(':'))
    {
        return None;
    }
    let mut request = format!("{method} {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\n", t.path, t.authority);
    for (k, v) in headers {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("Connection: close\r\n\r\n");

    let tcp = connect(t.host, t.port, timeout)?;
    if t.https {
        let name = rustls::pki_types::ServerName::try_from(t.host.to_string()).ok()?;
        let conn = rustls::ClientConnection::new(tls_config()?, name).ok()?;
        exchange(rustls::StreamOwned::new(conn, tcp), &request)
    } else {
        exchange(tcp, &request)
    }
}

fn exchange(mut stream: impl Read + Write, request: &str) -> Option<Response> {
    stream.write_all(request.as_bytes()).ok()?;
    stream.flush().ok()?;
    let mut reader = Reader { inner: stream, buf: Vec::new(), eof: false };
    let head_end = loop {
        if let Some(i) = find(&reader.buf, b"\r\n\r\n") {
            break i;
        }
        if reader.buf.len() > MAX_HEAD || !reader.fill()? {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&reader.buf[..head_end]).into_owned();
    reader.buf.drain(..head_end + 4);
    let mut lines = head.split("\r\n");
    let mut status_line = lines.next()?.splitn(3, ' ');
    if !status_line.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let status: u16 = status_line.next()?.parse().ok()?;
    if !(200..600).contains(&status) {
        return None;
    }
    let mut headers = HashMap::new();
    for line in lines {
        let (k, v) = line.split_once(':')?;
        headers.insert(k.trim().to_ascii_lowercase(), trim_ws(v).to_string());
    }
    let chunked = headers.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if chunked {
        reader.chunked()?
    } else if let Some(len) = headers.get("content-length") {
        let len: usize = len.parse().ok()?;
        reader.exactly(len.min(MAX_BODY))?
    } else {
        reader.rest()?
    };
    Some(Response { status, headers, body: String::from_utf8_lossy(&body).into_owned() })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

struct Reader<S> {
    inner: S,
    buf: Vec<u8>,
    eof: bool,
}

impl<S: Read> Reader<S> {
    /// Reads more data; `Some(false)` at a clean end of stream.
    fn fill(&mut self) -> Option<bool> {
        if self.eof {
            return Some(false);
        }
        let mut chunk = [0u8; 8192];
        match self.inner.read(&mut chunk) {
            Ok(0) => {
                self.eof = true;
                Some(false)
            }
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                Some(true)
            }
            // A TLS peer that closes without close_notify: the connection is over.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                self.eof = true;
                Some(false)
            }
            Err(_) => None,
        }
    }

    fn exactly(&mut self, n: usize) -> Option<Vec<u8>> {
        while self.buf.len() < n {
            if !self.fill()? {
                return None; // truncated body
            }
        }
        Some(self.buf[..n].to_vec())
    }

    fn rest(&mut self) -> Option<Vec<u8>> {
        while self.buf.len() < MAX_BODY && self.fill()? {}
        self.buf.truncate(MAX_BODY);
        Some(std::mem::take(&mut self.buf))
    }

    fn line(&mut self) -> Option<String> {
        loop {
            if let Some(i) = find(&self.buf, b"\r\n") {
                let line = String::from_utf8_lossy(&self.buf[..i]).into_owned();
                self.buf.drain(..i + 2);
                return Some(line);
            }
            if self.buf.len() > MAX_HEAD || !self.fill()? {
                return None;
            }
        }
    }

    fn chunked(&mut self) -> Option<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let size_line = self.line()?;
            let size = usize::from_str_radix(trim_ws(size_line.split(';').next()?), 16).ok()?;
            if size == 0 || body.len() >= MAX_BODY {
                break;
            }
            let take = size.min(MAX_BODY - body.len());
            body.extend(self.exactly(take)?);
            if take < size {
                break; // capped: the rest is not needed
            }
            self.buf.drain(..size);
            self.line()?; // CRLF after the chunk
        }
        body.truncate(MAX_BODY);
        Some(body)
    }
}

type Job = (&'static str, Box<dyn FnOnce() -> Option<String> + Send>);

/// Runs jobs on detached threads; returns the results of those that succeeded by the deadline.
/// Late jobs are abandoned; a panicking job is a non-match.
fn parallel(jobs: Vec<Job>, deadline: Instant) -> HashMap<&'static str, String> {
    let (tx, rx) = mpsc::channel();
    let mut pending = 0;
    for (key, job) in jobs {
        let tx = tx.clone();
        let spawned = std::thread::Builder::new().name(format!("bigtechdetector-{key}")).spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(job)).ok().flatten();
            let _ = tx.send((key, result));
        });
        if spawned.is_ok() {
            pending += 1;
        }
    }
    let mut out = HashMap::new();
    while pending > 0 {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else { break };
        match rx.recv_timeout(left) {
            Ok((key, result)) => {
                pending -= 1;
                if let Some(v) = result {
                    out.insert(key, v);
                }
            }
            Err(_) => break,
        }
    }
    out
}

pub(crate) fn run_http_probe(p: &HttpProbe, transport: &Transport, timeout: Duration) -> Option<String> {
    let r = transport(p.method, p.url, p.headers, timeout)?;
    if p.expect_status.is_some_and(|s| s != r.status) {
        return None;
    }
    if let Some(h) = p.expect_header {
        let got = r.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(h.name)).map(|(_, v)| v).last()?;
        if trim_ws(got) != h.value {
            return None;
        }
    }
    if p.expect_body_prefix.is_some_and(|pre| !trim_ws(&r.body).starts_with(pre)) {
        return None;
    }
    if p.expect_body_contains.is_some_and(|c| !r.body.contains(c)) {
        return None;
    }
    Some(format!("{} {} -> {}", p.method, p.url, r.status))
}

pub(crate) fn run_dns_probe(p: &DnsProbe, resolver: &Resolver, timeout: Duration) -> Option<String> {
    let jobs: Vec<Job> = p
        .names
        .iter()
        .chain(std::iter::once(&p.control))
        .map(|&name| {
            let resolver = resolver.clone();
            let job: Box<dyn FnOnce() -> Option<String> + Send> =
                Box::new(move || resolver(name, timeout).filter(|a| !a.is_empty()).map(|_| String::new()));
            (name, job)
        })
        .collect();
    let resolved = parallel(jobs, Instant::now() + timeout);
    if resolved.contains_key(p.control) {
        return None; // the resolver invents answers (NXDOMAIN hijacking): the probe proves nothing
    }
    p.names.iter().find(|n| resolved.contains_key(*n)).map(|n| format!("DNS {n} resolves"))
}

pub(crate) fn run_probes(probes: &[&'static Rule], options: &Options<'_>) -> HashMap<&'static str, String> {
    let transport: Transport = options.transport.clone().unwrap_or_else(|| Arc::new(http_transport));
    let resolver: Resolver = options.resolver.clone().unwrap_or_else(|| Arc::new(dns_resolver));
    let timeout = options.timeout;
    // One request per probe; leave room for name resolution before an HTTPS connect.
    let deadline = Instant::now() + timeout * 2 + Duration::from_millis(250);
    let jobs: Vec<Job> = probes
        .iter()
        .filter_map(|&rule| {
            let job: Box<dyn FnOnce() -> Option<String> + Send> = match rule.probe? {
                Probe::Http(p) => {
                    let transport = transport.clone();
                    Box::new(move || run_http_probe(&p, &transport, timeout))
                }
                Probe::Dns(p) => {
                    let resolver = resolver.clone();
                    Box::new(move || run_dns_probe(&p, &resolver, timeout))
                }
            };
            Some((rule.id, job))
        })
        .collect();
    parallel(jobs, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Header;

    #[test]
    fn url_parsing() {
        let t = parse_url("http://169.254.169.254/latest/meta-data/instance-id").unwrap();
        assert!(!t.https && t.host == "169.254.169.254" && t.port == 80 && t.path == "/latest/meta-data/instance-id");
        let t = parse_url("https://cit-cli-metrics.appspot.com/should-upload").unwrap();
        assert!(t.https && t.port == 443 && t.authority == "cit-cli-metrics.appspot.com");
        let t = parse_url("http://127.0.0.1:8080").unwrap();
        assert!(t.port == 8080 && t.path == "/" && t.authority == "127.0.0.1:8080");
        let t = parse_url("http://[::1]:81/x?y=1#frag").unwrap();
        assert!(t.host == "::1" && t.port == 81 && t.path == "/x?y=1");
        for bad in
            ["ftp://x/", "file:///etc/passwd", "http:///x", "http://u@h/", "http://h:99999/", "http://h/a b", "::bad"]
        {
            assert!(parse_url(bad).is_none(), "{bad}");
        }
    }

    fn fixed(status: u16, headers: &[(&str, &str)], body: &str) -> Transport {
        let r = Response {
            status,
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: body.into(),
        };
        Arc::new(move |_: &str, _: &str, _: &[(&str, &str)], _| Some(r.clone()))
    }

    #[test]
    fn http_probe_expectations() {
        let tr = fixed(200, &[("metadata-flavor", " Google ")], "\n i-0abc \n");
        let base = HttpProbe {
            method: "GET",
            url: "http://169.254.169.254/x",
            headers: &[],
            expect_status: Some(200),
            expect_header: None,
            expect_body_prefix: None,
            expect_body_contains: None,
        };
        let t = Duration::from_secs(1);
        let check = |p: HttpProbe| run_http_probe(&p, &tr, t);
        assert_eq!(check(base).as_deref(), Some("GET http://169.254.169.254/x -> 200"));
        assert!(check(HttpProbe { expect_status: Some(404), ..base }).is_none());
        assert!(check(HttpProbe { expect_status: None, ..base }).is_some());
        let header = |name, value| Some(Header { name, value });
        assert!(check(HttpProbe { expect_header: header("Metadata-Flavor", "Google"), ..base }).is_some());
        assert!(check(HttpProbe { expect_header: header("Metadata-Flavor", "google"), ..base }).is_none());
        assert!(check(HttpProbe { expect_header: header("X-Missing", "Google"), ..base }).is_none());
        assert!(check(HttpProbe { expect_body_prefix: Some("i-"), ..base }).is_some());
        assert!(check(HttpProbe { expect_body_prefix: Some("x-"), ..base }).is_none());
        assert!(check(HttpProbe { expect_body_contains: Some("0abc"), ..base }).is_some());
        assert!(check(HttpProbe { expect_body_contains: Some("0abd"), ..base }).is_none());
        let failing: Transport = Arc::new(|_: &str, _: &str, _: &[(&str, &str)], _| None);
        assert!(run_http_probe(&base, &failing, t).is_none());
    }

    #[test]
    fn dns_probe_semantics() {
        let p = DnsProbe { names: &["a.corp.example", "b.corp.example"], control: "control.corp.example" };
        let table = |names: &'static [&'static str]| -> Resolver {
            Arc::new(move |n: &str, _| names.contains(&n).then(|| vec!["10.0.0.1".to_string()]))
        };
        let t = Duration::from_secs(1);
        assert_eq!(run_dns_probe(&p, &table(&["b.corp.example"]), t).as_deref(), Some("DNS b.corp.example resolves"));
        assert_eq!(
            run_dns_probe(&p, &table(&["a.corp.example", "b.corp.example"]), t).as_deref(),
            Some("DNS a.corp.example resolves")
        );
        assert!(run_dns_probe(&p, &table(&[]), t).is_none());
        assert!(run_dns_probe(&p, &table(&["a.corp.example", "control.corp.example"]), t).is_none());
    }
}
