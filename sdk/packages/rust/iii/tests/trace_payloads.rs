//! A function's `trace_payloads` keeps its calls' input and output off their
//! `execute` spans: all of them (`trace_payloads(false)`), or those its
//! predicate turns down (`trace_payloads_when`), for calls routed by the
//! engine and local calls alike. A test binary of its own, since it installs
//! a recording tracer provider for the whole process.

mod common;

use std::time::Duration;

use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SimpleSpanProcessor};
use serde_json::{Value, json};

use common::mock_engine::MockEngine;
use iii_helpers::observability::OtelConfig;
use iii_sdk::{
    CallRequest, Error, IIIClient, InitOptions, RegisterFunction, WorkerIdentityMode,
    register_worker,
};

const WAIT: Duration = Duration::from_secs(5);

/// The payload events of each `execute <function>` span, in the order the
/// spans ended: the recorded input's JSON, and whether an output was
/// recorded.
fn payload_events(exporter: &InMemorySpanExporter, function: &str) -> Vec<(Option<String>, bool)> {
    exporter
        .get_finished_spans()
        .expect("the exporter")
        .iter()
        .filter(|span| span.name == format!("execute {function}"))
        .map(|span| {
            let input = span
                .events
                .iter()
                .find(|event| event.name == "iii.invocation.input")
                .map(|event| {
                    event
                        .attributes
                        .iter()
                        .find(|kv| kv.key.as_str() == "iii.payload.json")
                        .map(|kv| kv.value.to_string())
                        .unwrap_or_default()
                });
            let output = span
                .events
                .iter()
                .any(|event| event.name == "iii.invocation.output");
            (input, output)
        })
        .collect()
}

async fn hosted_worker(mock: &MockEngine) -> IIIClient {
    let iii = register_worker(
        mock.url(),
        InitOptions {
            otel: Some(OtelConfig {
                enabled: Some(false),
                ..OtelConfig::default()
            }),
            identity: WorkerIdentityMode::Explicit,
            ..InitOptions::default()
        },
    );
    mock.wait_for(
        |m| {
            m.iter()
                .any(|f| f["function_id"] == "engine::workers::register")
        },
        WAIT,
    )
    .await;
    mock.send_to_client(json!({
        "type": "workerregistered", "worker_id": "w-1",
        "features": ["observe.v1", "observe.v2", "local-dispatch.v1"]
    }));
    iii
}

/// Registers `id` (echoing its input) and has the engine confirm it, with
/// local dispatch on.
async fn host(iii: &IIIClient, mock: &MockEngine, id: &str, registration: RegisterFunction) {
    host_with(iii, mock, id, registration, json!([])).await;
}

/// [`host`], with `observers` active on the function: its local calls go
/// through iii's delivery, which evaluates them.
async fn host_with(
    iii: &IIIClient,
    mock: &MockEngine,
    id: &str,
    registration: RegisterFunction,
    observers: Value,
) {
    let observed = observers.as_array().is_some_and(|o| !o.is_empty());
    let function = iii.register_function(id, registration);
    mock.wait_for(
        |m| {
            m.iter()
                .any(|f| f["type"] == "registerfunction" && f["id"] == id)
        },
        WAIT,
    )
    .await;
    mock.send_to_client(json!({
        "type": "functionregistered", "id": id, "namespace": "default",
        "revision": 1, "local_dispatch": true, "observers": observers
    }));
    let deadline = tokio::time::Instant::now() + WAIT;
    while !(function.local_dispatch_active() && function.is_observed() == observed) {
        assert!(tokio::time::Instant::now() < deadline, "{id} never hosted");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn echo() -> RegisterFunction {
    RegisterFunction::new(|input: Value| Ok::<_, Error>(input))
}

/// Calls `id` through the engine (an `invokefunction`) and waits for its
/// answer.
async fn call_routed(mock: &MockEngine, invocation_id: &str, id: &str, data: Value) {
    mock.send_to_client(json!({
        "type": "invokefunction", "invocation_id": invocation_id,
        "function_id": id, "data": data
    }));
    mock.wait_for(
        |m| {
            m.iter()
                .any(|f| f["type"] == "invocationresult" && f["invocation_id"] == invocation_id)
        },
        WAIT,
    )
    .await;
}

#[tokio::test]
async fn a_function_keeps_its_calls_payloads_out_of_the_traces() {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_span_processor(SimpleSpanProcessor::new(exporter.clone()))
        .build();
    opentelemetry::global::set_tracer_provider(provider.clone());
    // SAFETY: the only test of this binary, before it starts a worker.
    unsafe { std::env::remove_var("III_DISABLE_TRACE_PAYLOADS") };

    let mock = MockEngine::start().await;
    let iii = hosted_worker(&mock).await;
    host(&iii, &mock, "tp::default", echo()).await;
    host(&iii, &mock, "tp::off", echo().trace_payloads(false)).await;
    host(&iii, &mock, "tp::on", echo().trace_payloads(true)).await;
    host(
        &iii,
        &mock,
        "tp::when",
        echo().trace_payloads_when(|input| input["db"] != "private"),
    )
    .await;
    host(
        &iii,
        &mock,
        "tp::panics",
        echo().trace_payloads_when(|_| panic!("a predicate that panics")),
    )
    .await;

    // observed: local calls go through iii's delivery
    let observer = || {
        json!([{ "id": "o", "args": {}, "filters": {}, "target": "t::o",
                 "capture": ["input", "output"] }])
    };
    host_with(&iii, &mock, "tp::observed", echo(), observer()).await;
    host_with(
        &iii,
        &mock,
        "tp::observed-off",
        echo().trace_payloads(false),
        observer(),
    )
    .await;
    host_with(
        &iii,
        &mock,
        "tp::observed-when",
        echo().trace_payloads_when(|input| input["db"] == "public"),
        observer(),
    )
    .await;

    // routed by the engine
    call_routed(
        &mock,
        "11111111-0000-4000-8000-000000000001",
        "tp::default",
        json!({ "db": "a" }),
    )
    .await;
    call_routed(
        &mock,
        "11111111-0000-4000-8000-000000000002",
        "tp::off",
        json!({ "db": "a" }),
    )
    .await;
    call_routed(
        &mock,
        "11111111-0000-4000-8000-000000000003",
        "tp::on",
        json!({ "db": "a" }),
    )
    .await;
    call_routed(
        &mock,
        "11111111-0000-4000-8000-000000000004",
        "tp::when",
        json!({ "db": "public" }),
    )
    .await;
    call_routed(
        &mock,
        "11111111-0000-4000-8000-000000000005",
        "tp::when",
        json!({ "db": "private" }),
    )
    .await;
    call_routed(
        &mock,
        "11111111-0000-4000-8000-000000000006",
        "tp::panics",
        json!({ "db": "a" }),
    )
    .await;
    // local calls
    let local = |id: &str, data: Value| iii.call(CallRequest::new(id, data));
    assert_eq!(
        local("tp::off", json!({ "db": "b" })).await.unwrap(),
        json!({ "db": "b" })
    );
    assert_eq!(
        local("tp::when", json!({ "db": "private" })).await.unwrap(),
        json!({ "db": "private" })
    );
    assert_eq!(
        local("tp::when", json!({ "db": "public" })).await.unwrap(),
        json!({ "db": "public" })
    );
    for (id, db) in [
        ("tp::observed", "d"),
        ("tp::observed-off", "d"),
        ("tp::observed-when", "public"),
        ("tp::observed-when", "private"),
    ] {
        assert_eq!(
            local(id, json!({ "db": db })).await.unwrap(),
            json!({ "db": db })
        );
    }
    // the predicate's panic left the call alone
    assert_eq!(
        local("tp::panics", json!({ "db": "c" })).await.unwrap(),
        json!({ "db": "c" })
    );

    // default and `true`: input and output recorded
    for function in ["tp::default", "tp::on"] {
        let events = payload_events(&exporter, function);
        assert_eq!(events.len(), 1, "{function}: {events:?}");
        let (input, output) = &events[0];
        assert!(
            input.as_deref().is_some_and(|json| json.contains("\"a\"")),
            "{function}: {events:?}"
        );
        assert!(output, "{function}: {events:?}");
    }
    // observed: recorded by default, kept out as the function says
    let events = payload_events(&exporter, "tp::observed");
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].0.is_some() && events[0].1, "{events:?}");
    let events = payload_events(&exporter, "tp::observed-off");
    assert_eq!(events, vec![(None, false)]);
    let events = payload_events(&exporter, "tp::observed-when");
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        events.iter().filter(|(input, _)| input.is_some()).count(),
        1,
        "{events:?}"
    );
    assert!(
        events.iter().all(|(input, output)| input
            .as_ref()
            .map_or(!output, |json| json.contains("public") && *output)),
        "{events:?}"
    );
    // `false`: neither, routed or local
    let events = payload_events(&exporter, "tp::off");
    assert_eq!(events, vec![(None, false), (None, false)]);
    // a panicking predicate: neither
    let events = payload_events(&exporter, "tp::panics");
    assert_eq!(events, vec![(None, false), (None, false)]);
    // the predicate: only the calls it admits, by their input
    let events = payload_events(&exporter, "tp::when");
    assert_eq!(events.len(), 4, "{events:?}");
    let recorded: Vec<&String> = events
        .iter()
        .filter_map(|(input, _)| input.as_ref())
        .collect();
    assert_eq!(recorded.len(), 2, "{events:?}");
    assert!(
        recorded.iter().all(|json| json.contains("public")),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .all(|(input, output)| input.is_some() == *output),
        "the output follows the input's decision: {events:?}"
    );

    iii.shutdown_async().await;
    let _ = provider.shutdown();
}
