//! Process-global thread-routing `RecordingSubscriber` harness (`tracing::dispatcher::set_global_default`) and unit tests proving [`super::call_filesystem`] `tracing` span, monotonic `duration_micros` outcome-event, canonical identifier `refusal_detail`, and `governed_setting` bound-warning instrumentation.

#![allow(clippy::expect_used)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemDeclarationOverrides, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlot, FilesystemInputSlotFormsOverrides,
    FilesystemOperationKind, FilesystemStagePlanParamsOverrides, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{FilesystemDisposition, FilesystemRefusalDetail};
use crate::port::{
    FilesystemFreshInputOverrides, FilesystemInvocationEnvelope,
    FilesystemPortCallPayloadOverrides, FilesystemWriteContent, FilesystemWritePayloadOverrides,
    SharedFilesystemPortRef, build_filesystem_fresh_input, build_filesystem_port_call_payload,
    build_filesystem_write_payload,
};

use super::test::poll_ready;
use super::{
    CallFilesystemDepsOverrides, FilesystemCallParamsOverrides, MockFilesystemPortMode,
    MockFilesystemPortOverrides, build_call_filesystem_deps, build_filesystem_call_params,
    build_mock_filesystem_port, call_filesystem,
};

#[derive(Clone, Debug, Default)]
struct TelemetryVisitor {
    str_fields: BTreeMap<String, String>,
    u64_fields: BTreeMap<String, u64>,
    bool_fields: BTreeMap<String, bool>,
    debug_fields: BTreeMap<String, String>,
}

impl Visit for TelemetryVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.str_fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64_fields.insert(field.name().to_owned(), value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.bool_fields.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.debug_fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

#[derive(Clone, Debug)]
struct RecordedSpan {
    name: String,
    fields: TelemetryVisitor,
}

#[derive(Clone, Debug)]
struct RecordedEvent {
    level: Level,
    fields: TelemetryVisitor,
}

const NON_RECORDING_SPAN_ID: u64 = u64::MAX;

static GLOBAL_RECORDING_SUBSCRIBER: OnceLock<()> = OnceLock::new();

#[derive(Clone, Debug, Default)]
struct TelemetryStore {
    next_span_id: u64,
    spans: Vec<RecordedSpan>,
    events: Vec<RecordedEvent>,
}

thread_local! {
    static ACTIVE_THREAD_TELEMETRY: RefCell<Option<TelemetryStore>> = const { RefCell::new(None) };
}

struct ThreadTelemetryCaptureGuard;

impl ThreadTelemetryCaptureGuard {
    fn activate() -> Self {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut guard = slot.borrow_mut();
            assert!(
                guard.is_none(),
                "nested telemetry capture on the same thread is unsupported"
            );
            *guard = Some(TelemetryStore {
                next_span_id: 1_u64,
                ..Default::default()
            });
        });
        Self
    }

    fn take(self) -> TelemetryStore {
        ACTIVE_THREAD_TELEMETRY
            .with(|slot| slot.borrow_mut().take())
            .expect("telemetry capture is active on the current test thread")
    }
}

impl Drop for ThreadTelemetryCaptureGuard {
    fn drop(&mut self) {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

struct RecordingSubscriber;

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(store) = borrow.as_mut() else {
                return Id::from_u64(NON_RECORDING_SPAN_ID);
            };
            let mut visitor = TelemetryVisitor::default();
            span.record(&mut visitor);
            store.spans.push(RecordedSpan {
                name: span.metadata().name().to_owned(),
                fields: visitor,
            });
            let id = store.next_span_id;
            store.next_span_id = store.next_span_id.saturating_add(1_u64);
            Id::from_u64(id)
        })
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            if let Some(store) = slot.borrow_mut().as_mut() {
                let mut visitor = TelemetryVisitor::default();
                event.record(&mut visitor);
                store.events.push(RecordedEvent {
                    level: *event.metadata().level(),
                    fields: visitor,
                });
            }
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn install_global_recording_subscriber() {
    GLOBAL_RECORDING_SUBSCRIBER.get_or_init(|| {
        tracing::dispatcher::set_global_default(Dispatch::new(RecordingSubscriber)).expect(
            "filesystem-port test process installs a single global RecordingSubscriber dispatcher",
        );
    });
}

fn with_recording_subscriber<T>(f: impl FnOnce() -> T) -> (T, TelemetryStore) {
    install_global_recording_subscriber();
    let capture = ThreadTelemetryCaptureGuard::activate();
    let output = f();
    (output, capture.take())
}

/// Covers: SI-05, PR-04, BRANCH-CALL-DISPATCH-AND-COMMIT-SUCCESS, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-ACCEPTANCE-SLOT-FORM-REFUSAL, BRANCH-CALL-WRITE-OR-RESUME-PAYLOAD-CEILING-OR-SECRET-CUSTODY-REFUSAL
/// Contract: call_filesystem executes inside a filesystem_port.call_filesystem span carrying correlation_id, stage_identity_digest, and member, emits monotonic u64 duration_micros on every Ok and Err outcome event, renders refusal_detail strictly as canonical closed-set .name() identifiers without Display prose, and emits governed_setting on reached byte bounds.
/// Arrange: the process-global thread-routing RecordingSubscriber capturing this thread's spans and events across (1) conformant Fresh dispatch, (2) empty-deps UnselectedIdentifier refusal, (3) PrincipalPermission slot-form refusal, and (4) 33-byte write payload exceeding a 32-byte max_payload_bytes ceiling.
/// Act: poll all four call_filesystem invocations inside with_recording_subscriber.
/// Assert: four filesystem_port.call_filesystem spans carry correlation_id, stage_identity_digest, and member == "os"; the INFO completion event carries u64 duration_micros and closed output form descriptors; UnselectedIdentifier, ReceiptFormRefusal, and member-source WARN outcome events each carry u64 duration_micros and canonical refusal_detail ("unselected_identifier" with unselected_identifier == "os", "receipt_form_refusal" with expected_slot == "principal_permission", and "member_source") with zero debug_fields prose; and the bound-reached WARN event carries governed_setting == "max_payload_bytes".
#[test]
fn call_filesystem_emits_duration_canonical_refusal_identifiers_and_governed_settings() {
    // Arrange
    let capped_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        max_payload_bytes: Some(32),
        ..Default::default()
    });
    let capped_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(capped_write)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([
            build_atomic_write_form_descriptor(Default::default()),
            capped_write,
        ])),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        mode: Some(MockFilesystemPortMode::ConformantEcho),
        ..Default::default()
    });
    let lax_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        mode: Some(MockFilesystemPortMode::AdmitUnacceptedOrOutsideBound),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let lax_ref: SharedFilesystemPortRef<'_> = &lax_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let lax_deps = build_call_filesystem_deps(&declaration, lax_ref, Default::default());
    let empty_deps = build_call_filesystem_deps(
        &declaration,
        port_ref,
        CallFilesystemDepsOverrides {
            members: Some(BTreeMap::new()),
        },
    );
    let default_params = build_filesystem_call_params(Default::default());
    let capped_params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(capped_plan),
        ..Default::default()
    });
    let ok_payload = build_filesystem_port_call_payload(Default::default());
    let unselected_payload = build_filesystem_port_call_payload(Default::default());
    let slot_refusal_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let oversized_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    optional_write_payload: Some(Some(build_filesystem_write_payload(
                        FilesystemWritePayloadOverrides {
                            write_form: Some(capped_write),
                            content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(vec![
                                0x33_u8;
                                33
                            ])),
                        },
                    ))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });

    // Act
    let ((ok_res, unsel_res, slot_res, bound_res), telemetry) = with_recording_subscriber(|| {
        (
            poll_ready(call_filesystem(&deps, default_params, ok_payload)),
            poll_ready(call_filesystem(
                &empty_deps,
                default_params,
                unselected_payload,
            )),
            poll_ready(call_filesystem(
                &lax_deps,
                default_params,
                slot_refusal_payload,
            )),
            poll_ready(call_filesystem(&deps, capped_params, oversized_payload)),
        )
    });

    // Assert
    assert!(ok_res.is_ok());
    assert_eq!(
        unsel_res
            .expect_err("empty deps must fail")
            .refusal_detail(),
        Some(&FilesystemRefusalDetail::UnselectedIdentifier {
            identifier: FilesystemIdentifier::Os,
        })
    );
    assert_eq!(
        slot_res
            .expect_err("mismatched permission must fail")
            .refusal_detail(),
        Some(&FilesystemRefusalDetail::ReceiptFormRefusal {
            expected_slot: FilesystemInputSlot::PrincipalPermission,
        })
    );
    assert_eq!(
        bound_res
            .expect_err("oversized payload must fail")
            .disposition(),
        FilesystemDisposition::ValueRefusal
    );

    let guard = &telemetry;
    let call_spans: Vec<&RecordedSpan> = guard
        .spans
        .iter()
        .filter(|s| s.name == "filesystem_port.call_filesystem")
        .collect();
    assert_eq!(call_spans.len(), 4);
    for span in &call_spans {
        assert_eq!(
            span.fields.str_fields.get("member").map(String::as_str),
            Some(FilesystemIdentifier::Os.name())
        );
        assert!(span.fields.str_fields.contains_key("correlation_id"));
        assert!(span.fields.str_fields.contains_key("stage_identity_digest"));
        assert_eq!(
            span.fields
                .str_fields
                .get("holder_scope")
                .map(String::as_str),
            Some(FilesystemHolderScope::ConfigurationStore.name())
        );
        assert_eq!(
            span.fields
                .str_fields
                .get("operation_kind")
                .map(String::as_str),
            Some(FilesystemOperationKind::AtomicTempThenRenameWrite.name())
        );
    }

    let info_events: Vec<&RecordedEvent> = guard
        .events
        .iter()
        .filter(|e| e.level == Level::INFO)
        .collect();
    assert_eq!(info_events.len(), 1);
    assert!(
        info_events[0]
            .fields
            .u64_fields
            .contains_key("duration_micros")
    );
    assert_eq!(
        info_events[0]
            .fields
            .str_fields
            .get("applied_permission")
            .map(String::as_str),
        Some(PrincipalPermissionFormDescriptor::FileReadWrite.name())
    );
    assert!(info_events[0].fields.debug_fields.is_empty());

    let bound_events: Vec<&RecordedEvent> = guard
        .events
        .iter()
        .filter(|e| e.fields.str_fields.contains_key("governed_setting"))
        .collect();
    assert_eq!(bound_events.len(), 1);
    assert_eq!(
        bound_events[0]
            .fields
            .str_fields
            .get("governed_setting")
            .map(String::as_str),
        Some("max_payload_bytes")
    );

    let outcome_warns: Vec<&RecordedEvent> = guard
        .events
        .iter()
        .filter(|e| e.level == Level::WARN && e.fields.str_fields.contains_key("disposition"))
        .collect();
    assert_eq!(outcome_warns.len(), 3);
    for warn_ev in &outcome_warns {
        assert!(warn_ev.fields.u64_fields.contains_key("duration_micros"));
        assert!(warn_ev.fields.debug_fields.is_empty());
    }
    assert_eq!(
        outcome_warns[0]
            .fields
            .str_fields
            .get("refusal_detail")
            .map(String::as_str),
        Some("unselected_identifier")
    );
    assert_eq!(
        outcome_warns[0]
            .fields
            .str_fields
            .get("unselected_identifier")
            .map(String::as_str),
        Some(FilesystemIdentifier::Os.name())
    );
    assert_eq!(
        outcome_warns[1]
            .fields
            .str_fields
            .get("refusal_detail")
            .map(String::as_str),
        Some("receipt_form_refusal")
    );
    assert_eq!(
        outcome_warns[1]
            .fields
            .str_fields
            .get("expected_slot")
            .map(String::as_str),
        Some(FilesystemInputSlot::PrincipalPermission.name())
    );
    assert_eq!(
        outcome_warns[2]
            .fields
            .str_fields
            .get("refusal_detail")
            .map(String::as_str),
        Some("member_source")
    );
} // call_filesystem_emits_duration_canonical_refusal_identifiers_and_governed_settings
