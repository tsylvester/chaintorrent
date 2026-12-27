//! Core unit tests for `NamedPipeIpcAdapter` construction, accessors, secret-free `Debug`, and consent-trace/ledger snapshot builders.

#![allow(clippy::expect_used)]

use ipc_port::declaration::IpcIdentifier;

use crate::settings::DEFAULT_NAMED_PIPE_ENDPOINT_LABEL;

use super::{
    NAMED_PIPE_ADAPTER_TRACING_TARGET, NamedPipeAdapterLedgerSnapshotOverrides,
    NamedPipeConsentTraceRecordOverrides, NamedPipeIpcAdapter,
    NamedPipeIpcAdapterConstructorParamsOverrides, SETTING_MAX_CONCURRENT_CONNECTIONS,
    SETTING_MAX_INBOUND_FRAME_BYTES, SETTING_MAX_INBOUND_QUEUE_DEPTH,
    SETTING_MAX_OUTBOUND_FRAME_BYTES, SETTING_MAX_PENDING_PRESENCE_NONCES,
    SETTING_PRESENCE_TTL_MILLIS, SETTING_REQUEST_DEADLINE_MILLIS,
    build_named_pipe_adapter_ledger_snapshot, build_named_pipe_consent_trace_record,
    build_named_pipe_ipc_adapter_constructor_params,
};

/// Covers: XA-01@v2, XA-02@v2, XA-04, RO-04, RO-05@v2, BRANCH-ADAPTER-TRY-NEW-VALID-AND-DEBUG, BRANCH-ADAPTER-LEDGER-SNAPSHOT-POISONED-OR-VALID
/// Contract: NamedPipeIpcAdapter::try_new binds \\.\pipe\<endpoint_label>, exposes admitted settings and declaration, renders secret-free Debug for both params and adapter, and initializes an empty ledger snapshot.
/// Arrange: default NamedPipeIpcAdapterConstructorParams and builder records.
/// Act: format params with Debug, construct NamedPipeIpcAdapter via try_new, inspect accessors, ledger_snapshot(), and adapter Debug.
/// Assert: pipe_endpoint_path matches \\.\pipe\chaintorrent-daemon, constants match exact setting names, Debug omits raw secret key bytes, and snapshot starts empty.
#[test]
fn adapter_try_new_valid_accessors_constants_and_secret_free_debug() {
    // Arrange
    let params = build_named_pipe_ipc_adapter_constructor_params(
        NamedPipeIpcAdapterConstructorParamsOverrides::default(),
    );

    // Act
    let params_debug = format!("{params:?}");
    let adapter = NamedPipeIpcAdapter::try_new(params).expect("default adapter constructs");
    let adapter_debug = format!("{adapter:?}");
    let snapshot = adapter.ledger_snapshot().expect("snapshot succeeds");
    let trace_record =
        build_named_pipe_consent_trace_record(NamedPipeConsentTraceRecordOverrides::default());

    // Assert
    assert_eq!(
        NAMED_PIPE_ADAPTER_TRACING_TARGET,
        "adapter_ipc_named_pipe::adapter"
    );
    assert_eq!(SETTING_MAX_INBOUND_FRAME_BYTES, "max_inbound_frame_bytes");
    assert_eq!(SETTING_MAX_OUTBOUND_FRAME_BYTES, "max_outbound_frame_bytes");
    assert_eq!(SETTING_MAX_INBOUND_QUEUE_DEPTH, "max_inbound_queue_depth");
    assert_eq!(
        SETTING_MAX_CONCURRENT_CONNECTIONS,
        "max_concurrent_connections"
    );
    assert_eq!(
        SETTING_MAX_PENDING_PRESENCE_NONCES,
        "max_pending_presence_nonces"
    );
    assert_eq!(SETTING_PRESENCE_TTL_MILLIS, "presence_ttl_millis");
    assert_eq!(SETTING_REQUEST_DEADLINE_MILLIS, "request_deadline_millis");
    assert!(params_debug.contains("NamedPipeIpcAdapterConstructorParams"));
    assert!(!params_debug.contains("chaintorrent-ipc-call-fingerprint-key-01"));
    assert_eq!(
        adapter.settings().endpoint_label().as_str(),
        DEFAULT_NAMED_PIPE_ENDPOINT_LABEL
    );
    assert_eq!(adapter.declaration().member_id(), IpcIdentifier::NamedPipe);
    assert_eq!(
        adapter.pipe_endpoint_path(),
        format!(r"\\.\pipe\{DEFAULT_NAMED_PIPE_ENDPOINT_LABEL}")
    );
    assert!(adapter_debug.contains("NamedPipeIpcAdapter"));
    assert!(adapter_debug.contains("named_pipe"));
    assert!(!adapter_debug.contains("chaintorrent-ipc-call-fingerprint-key-01"));
    assert_eq!(
        snapshot,
        build_named_pipe_adapter_ledger_snapshot(NamedPipeAdapterLedgerSnapshotOverrides::default())
    );
    assert!(trace_record.confirmed);
}
