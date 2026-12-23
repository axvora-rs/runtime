//! Cross-process W3C trace propagation into an OTLP collector.
//!
//! The orchestrating test starts a real OpenTelemetry Collector container, then
//! runs two independent child processes from this same test binary: a client
//! that starts a span and sends its `traceparent`/`tracestate` over loopback
//! HTTP, and a service that extracts the context, starts a child span, and
//! exports it. Both processes speak OTLP/JSON through [`OtlpHttpExporter`]; no
//! vendor SDK is involved.
//!
//! Ignored by default because it needs Docker. Run it with:
//!
//! ```sh
//! cargo test -p axvora-observability --all-features \
//!   --test otlp_cross_process -- --ignored --nocapture
//! ```
//!
//! `AXVORA_OTLP_COLLECTOR_IMAGE` overrides the collector image.

use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axvora_observability::otlp::{
    BatchSpanProcessor, OtlpHttpExporter, Resource, Span, SpanKind, SpanStatus,
};
use serde_json::Value;

const ROLE_ENV: &str = "AXVORA_OTLP_CHILD_ROLE";
const COLLECTOR_ENV: &str = "AXVORA_OTLP_COLLECTOR";
const PEER_ENV: &str = "AXVORA_OTLP_PEER_PORT";
const DEFAULT_COLLECTOR_IMAGE: &str = "otel/opentelemetry-collector:0.167.0";
const TRACESTATE: &str = "axvora=propagation-test";
/// The concrete request path carries a query string on the wire; no span may
/// ever record it.
const REQUEST_TARGET: &str = "/orders/123?token=secret";
const ROUTE_TEMPLATE: &str = "/orders/{id}";
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_RESPONSE_BYTES: u64 = 8 * 1024;

fn child_role() -> Option<String> {
    env::var(ROLE_ENV).ok()
}

fn collector_endpoint() -> String {
    env::var(COLLECTOR_ENV)
        .unwrap_or_else(|_| panic!("{COLLECTOR_ENV} must be set for child processes"))
}

fn export(service: &str, spans: &[Span]) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("export runtime should build: {error}"));
    runtime.block_on(async {
        let exporter = OtlpHttpExporter::insecure_loopback(
            collector_endpoint(),
            Resource::new(service).unwrap_or_else(|error| panic!("valid resource: {error}")),
        )
        .unwrap_or_else(|error| panic!("loopback exporter should build: {error}"));
        let processor = BatchSpanProcessor::new(exporter, 16, 8)
            .unwrap_or_else(|error| panic!("processor should build: {error}"));
        for span in spans {
            assert_eq!(
                processor.add(span.clone()),
                axvora_observability::otlp::AddOutcome::Queued,
                "test span should fit the bounded queue"
            );
        }
        let exported = processor
            .flush()
            .await
            .unwrap_or_else(|error| panic!("export should reach the collector: {error}"));
        assert_eq!(exported, spans.len());
    });
}

/// Reads request headers, bounded to [`MAX_HEADER_BYTES`], up to the blank line.
fn read_headers(stream: &mut TcpStream) -> Vec<(String, String)> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        assert!(
            raw.len() < MAX_HEADER_BYTES,
            "request headers must be bounded"
        );
        stream
            .read_exact(&mut byte)
            .unwrap_or_else(|error| panic!("request headers should be readable: {error}"));
        raw.push(byte[0]);
    }
    let raw = String::from_utf8_lossy(&raw);
    raw.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect()
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Service side of the exchange. No-op unless spawned as a child.
#[test]
fn service_process() {
    if child_role().as_deref() != Some("service") {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|error| panic!("service listener should bind: {error}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|error| panic!("service listener should have an address: {error}"))
        .port();
    println!("SERVICE_READY {port}");
    std::io::stdout()
        .flush()
        .unwrap_or_else(|error| panic!("readiness should flush: {error}"));

    let (mut stream, _) = listener
        .accept()
        .unwrap_or_else(|error| panic!("service should accept one request: {error}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap_or_else(|error| panic!("read timeout should apply: {error}"));
    let headers = read_headers(&mut stream);
    let traceparent = header(&headers, "traceparent")
        .unwrap_or_else(|| panic!("client must send traceparent"))
        .to_owned();
    let tracestate = header(&headers, "tracestate").unwrap_or("<none>");
    println!("SERVICE_TRACESTATE {tracestate}");

    let span = Span::remote_child("service.handle", &traceparent)
        .unwrap_or_else(|error| panic!("remote context should be valid: {error}"))
        .with_kind(SpanKind::Server)
        .with_attribute("http.request.method", "GET")
        .with_attribute("http.route", ROUTE_TEMPLATE)
        .with_attribute("http.response.status_code", 200i64)
        .with_status(SpanStatus::Ok)
        .finish();
    export("orders-service", &[span]);

    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .unwrap_or_else(|error| panic!("service response should be written: {error}"));
    stream
        .flush()
        .unwrap_or_else(|error| panic!("service response should flush: {error}"));
    println!("SERVICE_DONE");
    std::io::stdout()
        .flush()
        .unwrap_or_else(|error| panic!("service completion should flush: {error}"));
}

/// Client side of the exchange. No-op unless spawned as a child.
#[test]
fn client_process() {
    if child_role().as_deref() != Some("client") {
        return;
    }
    let port: u16 = env::var(PEER_ENV)
        .unwrap_or_else(|_| panic!("{PEER_ENV} must be set"))
        .parse()
        .unwrap_or_else(|error| panic!("{PEER_ENV} should be a port: {error}"));
    let parent = Span::new("client.dispatch")
        .unwrap_or_else(|error| panic!("client span should start: {error}"))
        .with_kind(SpanKind::Client)
        .with_attribute("http.request.method", "GET")
        .with_attribute("http.route", ROUTE_TEMPLATE)
        .with_attribute("server.address", "127.0.0.1")
        .with_attribute("server.port", i64::from(port))
        .with_status(SpanStatus::Ok)
        .finish();
    let traceparent = parent.traceparent();
    println!("CLIENT_TRACEPARENT {traceparent}");

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .unwrap_or_else(|error| panic!("client should connect to the service: {error}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap_or_else(|error| panic!("read timeout should apply: {error}"));
    let request = format!(
        "GET {REQUEST_TARGET} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\ntraceparent: {traceparent}\r\ntracestate: {TRACESTATE}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .unwrap_or_else(|error| panic!("client request should be written: {error}"));
    let mut response = String::new();
    stream
        .take(MAX_RESPONSE_BYTES)
        .read_to_string(&mut response)
        .unwrap_or_else(|error| panic!("client response should be readable: {error}"));
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "service should answer 200: {response}"
    );

    export("checkout-client", &[parent]);
    println!("CLIENT_DONE");
    std::io::stdout()
        .flush()
        .unwrap_or_else(|error| panic!("client completion should flush: {error}"));
}

/// Stops the collector container and removes the scratch directory on drop.
struct Collector {
    name: String,
    workdir: PathBuf,
}

impl Collector {
    fn stop(&mut self) {
        if self.name.is_empty() {
            return;
        }
        let status = Command::new("docker")
            .args(["stop", "-t", "5", &self.name])
            .output();
        if let Ok(status) = status {
            assert!(
                status.status.success(),
                "collector container should stop cleanly"
            );
        }
        self.name.clear();
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.workdir);
    }
}

fn docker(output: std::process::Output) -> String {
    assert!(
        output.status.success(),
        "docker command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn collector_port(name: &str) -> u16 {
    let mapping = docker(
        Command::new("docker")
            .args(["port", name, "4318/tcp"])
            .output()
            .unwrap_or_else(|error| panic!("docker port should run: {error}")),
    );
    mapping
        .lines()
        .next()
        .and_then(|line| line.rsplit_once(':'))
        .and_then(|(_, port)| port.parse().ok())
        .unwrap_or_else(|| panic!("collector should publish a host port: {mapping}"))
}

fn wait_for_collector(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let probe = b"POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            if stream.write_all(probe).is_ok() {
                let mut response = [0u8; 64];
                if let Ok(read) = stream.read(&mut response)
                    && response[..read].starts_with(b"HTTP/1.1 200")
                {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("collector did not serve OTLP/HTTP on port {port}");
}

fn spawn_child(test: &str, environment: &[(&str, &str)]) -> Child {
    let executable =
        env::current_exe().unwrap_or_else(|error| panic!("test binary should be known: {error}"));
    let mut command = Command::new(executable);
    command
        .args(["--exact", test, "--nocapture"])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    for (name, value) in environment {
        command.env(name, value);
    }
    command
        .spawn()
        .unwrap_or_else(|error| panic!("{test} child should start: {error}"))
}

struct Lines(BufReader<ChildStdout>);

impl Lines {
    fn of(child: &mut Child) -> Self {
        Self(BufReader::new(
            child
                .stdout
                .take()
                .unwrap_or_else(|| panic!("child stdout should be piped")),
        ))
    }

    /// Reads until a line starts with `prefix`, returning the remainder.
    fn until(&mut self, prefix: &str) -> String {
        loop {
            let mut line = String::new();
            let read = self
                .0
                .read_line(&mut line)
                .unwrap_or_else(|error| panic!("child output should be readable: {error}"));
            assert!(read > 0, "child exited before printing `{prefix}`");
            if let Some(rest) = line.trim_end().strip_prefix(prefix) {
                return rest.to_owned();
            }
        }
    }
}

fn exported_spans(path: &Path) -> (Vec<Value>, Vec<Value>) {
    let document = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("collector output should be readable: {error}"));
    let mut spans = Vec::new();
    let mut resources = Vec::new();
    for request in serde_json::Deserializer::from_str(&document).into_iter::<Value>() {
        let request = request.unwrap_or_else(|error| panic!("collector wrote JSON: {error}"));
        let Some(resource_spans) = request["resourceSpans"].as_array() else {
            continue;
        };
        for resource_span in resource_spans {
            resources.extend(
                resource_span["resource"]["attributes"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default(),
            );
            for scope_span in resource_span["scopeSpans"].as_array().into_iter().flatten() {
                spans.extend(scope_span["spans"].as_array().cloned().unwrap_or_default());
            }
        }
    }
    (resources, spans)
}

const FORBIDDEN_KEY_FRAGMENTS: &[&str] = &[
    "tenant",
    "principal",
    "subject",
    "user",
    "email",
    "token",
    "secret",
    "password",
    "authorization",
    "cookie",
    "session",
    "url",
    "query",
    "payload",
    "body",
    "message",
    "statement",
    "error",
    "exception",
];

const FORBIDDEN_VALUE_FRAGMENTS: &[&str] = &[
    "tenant-", "secret", "token", "bearer ", "http://", "https://", "?", "@", "select ", "insert ",
];

/// Asserts that exported context is bounded: allowlisted attribute keys, short
/// scalar values, no free-form status messages, and no tenant, principal, URL,
/// payload, or error text.
fn assert_bounded(resources: &[Value], spans: &[Value]) {
    assert_eq!(
        resources.len(),
        2,
        "each service exports exactly one resource attribute"
    );
    for resource in resources {
        assert_eq!(resource["key"], "service.name");
    }
    assert_eq!(spans.len(), 2);
    for span in spans {
        let name = span["name"].as_str().unwrap_or_default();
        assert!(
            ["client.dispatch", "service.handle"].contains(&name),
            "unexpected span name `{name}`"
        );
        assert!(
            span["status"].get("message").is_none(),
            "span status must not carry free-form messages"
        );
        let attributes = span["attributes"].as_array().cloned().unwrap_or_default();
        assert!(attributes.len() <= 16, "attribute count must be bounded");
        for attribute in attributes {
            let key = attribute["key"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            assert!(
                !FORBIDDEN_KEY_FRAGMENTS
                    .iter()
                    .any(|fragment| key.contains(fragment)),
                "forbidden span attribute key `{key}`"
            );
            let value = attribute["value"]["stringValue"].as_str();
            if let Some(value) = value {
                assert!(value.len() <= 256, "attribute value must be bounded");
                let lowered = value.to_ascii_lowercase();
                assert!(
                    !FORBIDDEN_VALUE_FRAGMENTS
                        .iter()
                        .any(|fragment| lowered.contains(fragment)),
                    "forbidden span attribute value `{value}`"
                );
            }
        }
    }
}

#[test]
#[ignore = "requires Docker to run the OTLP collector; see runtime/docs/ops/OTLP_PROPAGATION.md"]
fn propagates_a_span_across_two_processes_into_a_collector() {
    if child_role().is_some() {
        return;
    }
    let docker_ready = Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|output| output.status.success());
    assert!(
        docker_ready,
        "this live test requires a running Docker daemon"
    );

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        ^ u128::from(SEQUENCE.fetch_add(1, Ordering::Relaxed));
    let workdir = env::temp_dir().join(format!("axvora-otlp-{}-{nonce}", std::process::id()));
    let output_dir = workdir.join("out");
    fs::create_dir_all(&output_dir)
        .unwrap_or_else(|error| panic!("scratch directory should exist: {error}"));
    let config = workdir.join("collector.yaml");
    fs::write(
        &config,
        "receivers:\n  otlp:\n    protocols:\n      http:\n        endpoint: 0.0.0.0:4318\nexporters:\n  file:\n    path: /out/spans.json\n    format: json\n    flush_interval: 100ms\nservice:\n  telemetry:\n    metrics:\n      level: none\n  pipelines:\n    traces:\n      receivers: [otlp]\n      exporters: [file]\n",
    )
    .unwrap_or_else(|error| panic!("collector config should be written: {error}"));

    let image = env::var("AXVORA_OTLP_COLLECTOR_IMAGE")
        .unwrap_or_else(|_| DEFAULT_COLLECTOR_IMAGE.to_owned());
    let name = format!("axvora-otlp-{}-{nonce}", std::process::id());
    let started = Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &name,
            "-p",
            "127.0.0.1:0:4318",
            "-v",
            &format!("{}:/etc/otelcol/collector.yaml:ro", config.display()),
            "-v",
            &format!("{}:/out", output_dir.display()),
            &image,
            "--config=/etc/otelcol/collector.yaml",
        ])
        .output()
        .unwrap_or_else(|error| panic!("docker run should start: {error}"));
    if !started.status.success() {
        let _ = fs::remove_dir_all(&workdir);
        panic!(
            "collector container should start: {}",
            String::from_utf8_lossy(&started.stderr)
        );
    }
    let mut collector = Collector {
        name: name.clone(),
        workdir: workdir.clone(),
    };
    let port = collector_port(&name);
    wait_for_collector(port);
    let endpoint = format!("http://127.0.0.1:{port}");

    let mut service = spawn_child(
        "service_process",
        &[(ROLE_ENV, "service"), (COLLECTOR_ENV, &endpoint)],
    );
    let mut service_lines = Lines::of(&mut service);
    let service_port = service_lines.until("SERVICE_READY ");

    let client = spawn_child(
        "client_process",
        &[
            (ROLE_ENV, "client"),
            (COLLECTOR_ENV, &endpoint),
            (PEER_ENV, &service_port),
        ],
    );
    let client = client
        .wait_with_output()
        .unwrap_or_else(|error| panic!("client child should finish: {error}"));
    let client_stdout = String::from_utf8_lossy(&client.stdout).into_owned();
    assert!(
        client.status.success(),
        "client child failed: {client_stdout}"
    );
    let client_traceparent = client_stdout
        .lines()
        .find_map(|line| line.strip_prefix("CLIENT_TRACEPARENT "))
        .unwrap_or_else(|| panic!("client should report its traceparent: {client_stdout}"))
        .to_owned();

    let tracestate = service_lines.until("SERVICE_TRACESTATE ");
    service_lines.until("SERVICE_DONE");
    let status = service
        .wait()
        .unwrap_or_else(|error| panic!("service child should finish: {error}"));
    assert!(status.success(), "service child failed: {status}");
    assert_eq!(
        tracestate, TRACESTATE,
        "tracestate must cross the process boundary"
    );

    collector.stop();

    let (resources, spans) = exported_spans(&output_dir.join("spans.json"));
    assert_bounded(&resources, &spans);
    let by_name = |name: &str| {
        spans
            .iter()
            .find(|span| span["name"] == name)
            .unwrap_or_else(|| panic!("collector should receive `{name}`"))
    };
    let client = by_name("client.dispatch");
    let service = by_name("service.handle");
    assert_eq!(
        client["traceId"], service["traceId"],
        "the child span must share the parent trace id"
    );
    assert_eq!(
        service["parentSpanId"], client["spanId"],
        "the child span must link to the parent span id"
    );
    assert_eq!(
        client_traceparent,
        format!(
            "00-{}-{}-01",
            client["traceId"].as_str().unwrap_or_default(),
            client["spanId"].as_str().unwrap_or_default()
        )
    );
    let serialized = serde_json::to_string(&spans).unwrap_or_default();
    assert!(!serialized.contains("token=secret"));
    assert!(!serialized.contains(REQUEST_TARGET));
}
