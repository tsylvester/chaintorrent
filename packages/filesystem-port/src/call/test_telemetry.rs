//! Unit tests proving [`super::call_filesystem`] `tracing` span, monotonic `duration_micros` outcome-event, canonical identifier `refusal_detail`, and `governed_setting` bound-warning instrumentation through `telemetry_capture::capture::arm`.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use telemetry_capture::capture::{ArmCaptureParams, RecordedEvent, RecordedSpan, arm};
use tracing::Level;

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemDeclarationOverrides, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlot, FilesystemInputSlotFormsOverrides,
    FilesystemOperationKind, FilesystemStagePlanParamsOverrides, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides, FilesystemRefusalDetail,
    FilesystemStageErrorContextOverrides, build_filesystem_error,
    build_filesystem_stage_error_context,
};
use crate::port::{
    FilesystemFreshInputOverrides, FilesystemInvocationEnvelope,
    FilesystemPortCallPayloadOverrides, FilesystemWriteContent, FilesystemWritePayloadOverrides,
    SharedFilesystemPortRef, build_filesystem_fresh_input, build_filesystem_port_call_payload,
    build_filesystem_write_payload,
};

use super::test::poll_ready;
use super::{
    CallFilesystemDepsOverrides, FilesystemCallParamsOverrides, FilesystemCallValidationError,
    MockFilesystemPortMode, MockFilesystemPortOverrides, build_call_filesystem_deps,
    build_filesystem_call_params, build_mock_filesystem_port, call_filesystem,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CALL-DISPATCH-AND-COMMIT-SUCCESS, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-ACCEPTANCE-SLOT-FORM-REFUSAL, BRANCH-CALL-WRITE-OR-RESUME-PAYLOAD-CEILING-OR-SECRET-CUSTODY-REFUSAL
/// Contract: call_filesystem executes inside a filesystem_port.call_filesystem span carrying correlation_id, stage_identity_digest, and member, emits monotonic u64 duration_micros on every Ok and Err outcome event, renders refusal_detail strictly as canonical closed-set .name() identifiers without Display prose, and emits governed_setting on reached byte bounds.
/// Arrange: ArmCaptureParams targeting "filesystem_port::call" with max_records == 32 alongside fixtures for (1) conformant Fresh dispatch, (2) empty-deps UnselectedIdentifier refusal, (3) PrincipalPermission slot-form refusal, and (4) 33-byte write payload exceeding a 32-byte max_payload_bytes ceiling.
/// Act: arm telemetry_capture::capture::arm, poll all four call_filesystem invocations on the arming thread, and finish the capture guard.
/// Assert: the conformant call succeeds and the three refusal calls match their whole expected FilesystemError values (plus reference-downcast WritePayloadBytesExceedStageCeiling on the bound refusal and None recovered inputs on all three);
/// four entered/exited filesystem_port.call_filesystem spans carry correlation_id, stage_identity_digest, member == "os", holder_scope, and operation_kind;
/// the INFO completion event links to span 0, carries parseable u64 duration_micros and applied_permission == "file_read_write", and omits free-form message prose;
/// UnselectedIdentifier, ReceiptFormRefusal, and member-source WARN outcome events each link to their span, carry parseable u64 duration_micros, omit free-form message prose, and carry canonical refusal_detail ("unselected_identifier" with unselected_identifier == "os", "receipt_form_refusal" with expected_slot == "principal_permission", and "member_source");
/// and the bound-reached WARN event links to span 3 and carries governed_setting == "max_payload_bytes".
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
    let capture_params = ArmCaptureParams {
        targets: vec!["filesystem_port::call".to_owned()],
        max_records: 32,
    };
    let expected_unsel_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                optional_member_identifier: Some(None),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::UnselectedIdentifier {
                identifier: FilesystemIdentifier::Os,
            },
        )),
        optional_recovered_inputs: Some(None),
    });
    let expected_slot_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::ReceiptFormRefusal {
                expected_slot: FilesystemInputSlot::PrincipalPermission,
            },
        )),
        optional_recovered_inputs: Some(None),
        ..Default::default()
    });
    let expected_bound_member =
        FilesystemCallValidationError::WritePayloadBytesExceedStageCeiling {
            actual_bytes: 33,
            declared_write_max_bytes: 32,
            stage_max_io_bytes: 32,
        };
    let expected_bound_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_bound_member.clone(),
        ))),
        optional_recovered_inputs: Some(None),
        ..Default::default()
    });

    // Act
    let capture_guard = arm(capture_params);
    let ok_res = poll_ready(call_filesystem(&deps, default_params, ok_payload));
    let unsel_res = poll_ready(call_filesystem(
        &empty_deps,
        default_params,
        unselected_payload,
    ));
    let slot_res = poll_ready(call_filesystem(
        &lax_deps,
        default_params,
        slot_refusal_payload,
    ));
    let bound_res = poll_ready(call_filesystem(&deps, capped_params, oversized_payload));
    let telemetry = capture_guard.finish();

    // Assert
    assert!(ok_res.is_ok());
    let unsel_err = unsel_res.expect_err("empty deps must fail");
    assert_eq!(unsel_err, expected_unsel_err);
    assert!(unsel_err.into_recovered_inputs().is_none());
    let slot_err = slot_res.expect_err("mismatched permission must fail");
    assert_eq!(slot_err, expected_slot_err);
    assert!(slot_err.into_recovered_inputs().is_none());
    let bound_err = bound_res.expect_err("oversized payload must fail");
    assert_eq!(bound_err, expected_bound_err);
    assert_eq!(
        bound_err.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(&expected_bound_member)
    );
    assert!(bound_err.into_recovered_inputs().is_none());

    let call_spans: Vec<&RecordedSpan> = telemetry
        .spans
        .iter()
        .filter(|s| s.name == "filesystem_port.call_filesystem")
        .collect();
    assert_eq!(call_spans.len(), 4);
    for span in &call_spans {
        assert!(span.enter_count >= 1);
        assert_eq!(span.exit_count, span.enter_count);
        assert_eq!(span.field("member"), Some(FilesystemIdentifier::Os.name()));
        assert!(span.field("correlation_id").is_some());
        assert!(span.field("stage_identity_digest").is_some());
        assert_eq!(
            span.field("holder_scope"),
            Some(FilesystemHolderScope::ConfigurationStore.name())
        );
        assert_eq!(
            span.field("operation_kind"),
            Some(FilesystemOperationKind::AtomicTempThenRenameWrite.name())
        );
    }

    let info_events: Vec<&RecordedEvent> = telemetry
        .events
        .iter()
        .filter(|e| e.level == Level::INFO)
        .collect();
    assert_eq!(info_events.len(), 1);
    assert_eq!(info_events[0].parent_span_id, Some(call_spans[0].id));
    assert!(
        info_events[0]
            .field("duration_micros")
            .and_then(|v| v.parse::<u64>().ok())
            .is_some()
    );
    assert_eq!(
        info_events[0].field("applied_permission"),
        Some(PrincipalPermissionFormDescriptor::FileReadWrite.name())
    );
    assert!(info_events[0].field("message").is_none());

    let bound_events: Vec<&RecordedEvent> = telemetry
        .events
        .iter()
        .filter(|e| e.field("governed_setting").is_some())
        .collect();
    assert_eq!(bound_events.len(), 1);
    assert_eq!(bound_events[0].level, Level::WARN);
    assert_eq!(bound_events[0].parent_span_id, Some(call_spans[3].id));
    assert_eq!(
        bound_events[0].field("governed_setting"),
        Some("max_payload_bytes")
    );

    let outcome_warns: Vec<&RecordedEvent> = telemetry
        .events
        .iter()
        .filter(|e| e.level == Level::WARN && e.field("disposition").is_some())
        .collect();
    assert_eq!(outcome_warns.len(), 3);
    for (idx, warn_ev) in outcome_warns.iter().enumerate() {
        assert_eq!(warn_ev.parent_span_id, Some(call_spans[idx + 1].id));
        assert!(
            warn_ev
                .field("duration_micros")
                .and_then(|v| v.parse::<u64>().ok())
                .is_some()
        );
        assert!(warn_ev.field("message").is_none());
    }
    assert_eq!(
        outcome_warns[0].field("refusal_detail"),
        Some("unselected_identifier")
    );
    assert_eq!(
        outcome_warns[0].field("unselected_identifier"),
        Some(FilesystemIdentifier::Os.name())
    );
    assert_eq!(
        outcome_warns[1].field("refusal_detail"),
        Some("receipt_form_refusal")
    );
    assert_eq!(
        outcome_warns[1].field("expected_slot"),
        Some(FilesystemInputSlot::PrincipalPermission.name())
    );
    assert_eq!(
        outcome_warns[2].field("refusal_detail"),
        Some("member_source")
    );
} // call_filesystem_emits_duration_canonical_refusal_identifiers_and_governed_settings
