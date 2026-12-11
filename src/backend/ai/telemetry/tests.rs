//! Privacy canaries through every content-bearing shape (JSON and protobuf, spans and logs, nested
//! kvlists and arrays), decoding, storage bounds, and the receiver end to end.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::unnecessary_wraps)]

use super::*;
use opentelemetry_proto::tonic::common::v1::{ArrayValue, KeyValueList};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span};
use prost::Message;
use std::io::{Read, Write};

const CAN: &str = "CANARY7f3a9c";
const CONTENT_KEYS: &[&str] = &[
    "prompt", "user_prompt", "prompt_text", "gen_ai.prompt", "gen_ai.completion", "gen_ai.input.messages", "gen_ai.output.messages",
    "gen_ai.system_instructions", "gen_ai.tool.call.arguments", "gen_ai.tool.call.result", "tool_input", "tool_parameters", "output",
    "response", "assistant_response", "llm_request.context", "input.value", "output.value", "command", "bash_command", "stdout", "stderr",
    "body", "http.request.body", "url.full", "url.query", "http.url", "db.statement", "file_path", "cwd", "diff",
    "http.request.header.authorization", "api_key", "secret", "password", "cookie",
];
const IDENTITY_KEYS: &[&str] = &["user.email", "user.account_uuid", "organization.id", "host.name"];

fn sv(s: &str) -> Option<AnyValue> {
    Some(AnyValue { value: Some(any_value::Value::StringValue(s.into())) })
}
fn kv(k: &str, v: Option<AnyValue>) -> KeyValue {
    KeyValue { key: k.into(), value: v, ..KeyValue::default() }
}

fn canary_attrs() -> Vec<KeyValue> {
    let mut a: Vec<KeyValue> = CONTENT_KEYS.iter().chain(IDENTITY_KEYS).map(|k| kv(k, sv(&format!("{CAN} {k}")))).collect();
    a.push(kv("gen_ai.input", Some(AnyValue { value: Some(any_value::Value::KvlistValue(KeyValueList { values: vec![kv("role", sv("user")), kv("content", sv(&format!("{CAN} nested")))] })) })));
    a.push(kv("messages_list", Some(AnyValue { value: Some(any_value::Value::ArrayValue(ArrayValue { values: vec![AnyValue { value: Some(any_value::Value::KvlistValue(KeyValueList { values: vec![kv("content", sv(&format!("{CAN} in array")))] })) }] })) })));
    a.push(kv("input_tokens", Some(AnyValue { value: Some(any_value::Value::IntValue(42)) })));
    a.push(kv("model", sv("qwen2.5-coder:1.5b")));
    a
}

fn resource() -> Option<Resource> {
    Some(Resource { attributes: vec![kv("service.name", sv("privacy-test")), kv("trinetra.task.id", sv("abcdef012345"))], ..Resource::default() })
}

fn traces() -> ExportTraceServiceRequest {
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: resource(),
            scope_spans: vec![ScopeSpans {
                spans: vec![Span {
                    trace_id: vec![0xab; 16],
                    span_id: vec![0xcd; 8],
                    name: "chat test".into(),
                    start_time_unix_nano: 1,
                    end_time_unix_nano: 900_000_000,
                    attributes: canary_attrs(),
                    ..Span::default()
                }],
                ..ScopeSpans::default()
            }],
            ..ResourceSpans::default()
        }],
    }
}

fn logs() -> ExportLogsServiceRequest {
    let lr = |body: &str, with_attrs: bool| LogRecord {
        time_unix_nano: 5,
        body: sv(body),
        attributes: if with_attrs { canary_attrs() } else { vec![] },
        ..LogRecord::default()
    };
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: resource(),
            scope_logs: vec![ScopeLogs {
                log_records: vec![lr(&format!("{CAN}-short"), true), lr(&format!("free text body {CAN}"), false), lr(CAN, false)],
                ..ScopeLogs::default()
            }],
            ..ResourceLogs::default()
        }],
    }
}

fn leaks(b: &Batch) -> usize {
    b.records.iter().map(|r| serde_json::to_string(r).unwrap()).filter(|s| s.contains(CAN)).count()
}

#[test]
fn no_content_or_identity_is_stored_by_default() {
    let t = from_traces(&traces());
    let l = from_logs(&logs());
    assert_eq!(t.records.len(), 1);
    assert_eq!(l.records.len(), 3);
    assert_eq!(leaks(&t) + leaks(&l), 0);
    let a = &t.records[0].attrs;
    // control: structural values are kept
    assert_eq!(a.get("input_tokens"), Some(&Value::from(42)));
    assert_eq!(a.get("model").and_then(Value::as_str), Some("qwen2.5-coder:1.5b"));
    assert!(a.get("user.email").and_then(Value::as_str).is_some_and(|s| s.starts_with("h:")));
    assert_eq!(t.records[0].task_id.as_deref(), Some("abcdef012345"));
    assert_eq!(t.records[0].span_id.as_deref(), Some("cdcdcdcdcdcdcdcd"));
}

#[test]
fn json_and_protobuf_decode_alike() {
    let req = traces();
    let pb = req.encode_to_vec();
    let json = serde_json::to_vec(&req).unwrap();
    let a = from_traces(&ExportTraceServiceRequest::decode(&pb[..]).unwrap());
    let b = from_traces(&serde_json::from_slice::<ExportTraceServiceRequest>(&json).unwrap());
    assert_eq!(serde_json::to_string(&a.records).unwrap(), serde_json::to_string(&b.records).unwrap());
    // OTLP/JSON as exporters write it (hex ids, string int64)
    let raw = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"claude-code"}}]},
      "scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"claude_code.llm_request",
      "startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000",
      "attributes":[{"key":"input_tokens","value":{"intValue":"2050"}},{"key":"cost_usd","value":{"doubleValue":0.0112}}]}]}]}]}"#;
    let c = from_traces(&serde_json::from_str::<ExportTraceServiceRequest>(raw).unwrap());
    assert_eq!(c.records[0].attrs.get("input_tokens"), Some(&Value::from(2050)));
    assert_eq!(c.records[0].span_id.as_deref(), Some("0102030405060708"));
}

#[test]
fn store_is_bounded_and_queryable() {
    let mut s = Store::open(Path::new(":memory:")).unwrap();
    let b = from_traces(&traces());
    s.add(&b).unwrap();
    let r = s.records(0, Some("abcdef012345"), 10).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].name, "chat test");
    let raw: String = s.db.query_row("select group_concat(attrs) from record", [], |r| r.get(0)).unwrap();
    assert!(!raw.contains(CAN));
}

fn post(port: u16, path: &str, ctype: &str, extra: &str, body: &[u8]) -> u16 {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    write!(s, "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n", body.len()).unwrap();
    s.write_all(body).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
}

#[test]
fn receiver_end_to_end() {
    let port = 14_331;
    otlp::start(None, port);
    let t0 = std::time::Instant::now();
    while otlp::snapshot().listening.is_none() && t0.elapsed() < std::time::Duration::from_secs(5) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(otlp::snapshot().listening.is_some(), "{:?}", otlp::snapshot().error);
    let pb = traces().encode_to_vec();
    assert_eq!(post(port, "/v1/traces", "application/x-protobuf", "", &pb), 200);
    let json = serde_json::to_vec(&logs()).unwrap();
    assert_eq!(post(port, "/v1/logs", "application/json", "", &json), 200);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&pb).unwrap();
    assert_eq!(post(port, "/v1/traces", "application/x-protobuf", "Content-Encoding: gzip\r\n", &gz.finish().unwrap()), 200);
    // a web page must not be able to inject telemetry
    assert_eq!(post(port, "/v1/traces", "application/json", "Origin: https://example.com\r\n", &json), 403);
    assert_eq!(post(port, "/v1/traces", "text/plain", "", b"x"), 415);
    assert_eq!(post(port, "/v1/traces", "application/json", "", b"{not json"), 400);
    assert_eq!(post(port, "/v1/traces", "application/x-protobuf", "", &vec![0u8; MAX_BODY + 1]), 413);
    let st = otlp::snapshot();
    assert_eq!((st.requests, st.protobuf, st.json, st.rejected), (3, 2, 1, 4));
    assert_eq!(st.records, 5);
}
