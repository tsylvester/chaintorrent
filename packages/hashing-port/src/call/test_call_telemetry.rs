//! Unit tests proving [`super::call_hashing`] `"hashing_port.call"` `tracing::info_span!` correlation fields and
//! secret-free structured `tracing::warn!` outcome events across pre-dispatch member-selection, receipt-acceptance,
//! and `ResumeByKey` branches via [`telemetry_capture::capture::arm`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, RecordedEvent, arm};
use tracing::Level;

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingByteInputFormOverrides,
    HashingByteInputProductConstructorParamsOverrides, HashingByteInputRole,
    HashingDigestSourceInput, HashingIdentifier, HashingInput, HashingInputSlot,
    HashingOperationKind, HashingOutputOverrides, HashingSecurityTier,
    HashingSingleUseInputProductConstructorParamsOverrides, HashingSingleUseInputView,
    HashingStagePlanParams, build_hashing_byte_input_form, build_hashing_byte_input_product,
    build_hashing_domain_tag, build_hashing_member_declaration, build_hashing_output,
    build_hashing_single_use_input_product,
};
use crate::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingSlotForm,
    HashingSyntheticMemberError, HashingSyntheticMemberErrorOverrides,
    build_hashing_synthetic_member_error,
};
use crate::port::{
    HashingInvocationEnvelope, HashingPortPayloadOverrides, SharedHashingPort,
    build_hashing_port_payload,
};

use super::test_call_dispatch::FixedOutcomePort;
use super::test_reference_port::ReferenceTestHashingPort;
use super::{
    HashingCallDepsOverrides, HashingCallMemberOverrides, HashingCallParamsOverrides,
    build_hashing_call_deps, build_hashing_call_member, build_hashing_call_params, call_hashing,
};

fn assert_hashing_call_span_and_event<'a>(
    captured: &'a CapturedTelemetry,
    expected_run_key: &str,
    expected_stage_id: &str,
    expected_member_id: &str,
    expected_operation_kind: &str,
    expected_invocation_kind: &str,
) -> &'a RecordedEvent {
    assert_eq!(captured.spans.len(), 1);
    let span = &captured.spans[0];
    assert_eq!(span.name, "hashing_port.call");
    assert_eq!(span.level, Level::INFO);
    assert!(
        span.target == "hashing_port::call" || span.target.starts_with("hashing_port::call::"),
        "unexpected span target: {}",
        span.target
    );
    assert_eq!(span.parent_span_id, None);
    assert_eq!(span.enter_count, 1);
    assert_eq!(span.exit_count, 1);
    for (key, expected_val) in [
        ("run_key", expected_run_key),
        ("stage_id", expected_stage_id),
        ("member_id", expected_member_id),
        ("operation_kind", expected_operation_kind),
        ("invocation_kind", expected_invocation_kind),
    ] {
        assert_eq!(
            span.field(key),
            Some(expected_val),
            "span field mismatch on {key}"
        );
    }
    assert_eq!(span.fields.len(), 5);

    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert!(
        event.target == "hashing_port::call" || event.target.starts_with("hashing_port::call::"),
        "unexpected event target: {}",
        event.target
    );
    assert_eq!(event.parent_span_id, Some(span.id));
    assert!(
        event
            .field("duration_micros")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some(),
        "event must record numeric duration_micros"
    );
    event
}

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CALL-UNSELECTED-MEMBER@v2
/// Contract: call_hashing emits a structured tracing::warn! event inside "hashing_port.call" carrying duration_micros, disposition "value_refusal", cause_kind "refusal_detail", refusal_detail "unselected_identifier", refused_member_id "blake3_bao", unconsumed_single_use_count 1, and zero cause_member_id or secret leakage when the requested member is absent or mismatched.
/// Arrange: empty HashingCallDeps, StageExecution StageIdempotencyKey (0x12 correlation_id, 0x34 stage_identity_digest), and a Blake3Bao DigestBytes64 call carrying single-use secret "UNSELECTED_SU_SECRET".
/// Act: arm telemetry_capture::capture::arm for target "hashing_port::call" with max_records 8, invoke call_hashing, and finish the CaptureGuard.
/// Assert: returns whole-equal ValueRefusal UnselectedIdentifier { Blake3Bao } error recovering the unconsumed SingleUseWrapper by move, and CapturedTelemetry holds one "hashing_port.call" INFO span and one child WARN event with exact unselected_identifier metadata and zero leaked secret bytes.
#[test]
fn call_hashing_emits_warn_event_in_span_on_unselected_member_with_single_use_count() {
    // Arrange
    let deps = build_hashing_call_deps(Default::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x12_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x34_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: None,
    });
    let su_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 20,
    };
    let su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: su_secret_form,
    };
    let su_wrap = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"UNSELECTED_SU_SECRET".to_vec()),
            },
        ))),
    });
    let expected_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"UNSELECTED_SU_SECRET".to_vec()),
            },
        ))),
    });
    let expected_check_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"UNSELECTED_SU_SECRET".to_vec()),
            },
        ))),
    });
    let su_prod = build_hashing_single_use_input_product(
        HashingSingleUseInputProductConstructorParamsOverrides {
            form: Some(crate::declaration::HashingSingleUseInputForm {
                single_use_form: su_form,
            }),
            view: Some(HashingSingleUseInputView {
                single_use_input: su_wrap,
            }),
        },
    );
    let params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::Blake3Bao),
        plan_params: Some(HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::Classical128,
            domain_tag: build_hashing_domain_tag(Default::default()),
            secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
            }),
        }),
    });
    let payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
            },
        )),
    });
    let expected_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: HashingIdentifier::Blake3Bao,
            },
            unconsumed_single_use_inputs: vec![expected_check_su],
        },
    });
    let expected_run_key = "12".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "34".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec!["hashing_port::call".to_owned()],
        max_records: 8_usize,
    });
    let err = call_hashing(&deps, params, payload).expect_err("unselected member must fail");
    let captured = guard.finish();

    // Assert
    assert_eq!(err, expected_err);
    assert_eq!(err.into_unconsumed_single_use_inputs(), vec![expected_su]);
    let event = assert_hashing_call_span_and_event(
        &captured,
        &expected_run_key,
        &expected_stage_id,
        "blake3_bao",
        "digest_bytes64",
        "fresh",
    );
    assert_eq!(event.level, Level::WARN);
    assert_eq!(event.field("unconsumed_single_use_count"), Some("1"));
    assert_eq!(event.field("cause_member_id"), None);
    for (k, v) in [
        ("outcome", "err"),
        ("disposition", "value_refusal"),
        ("cause_kind", "refusal_detail"),
        ("refusal_detail", "unselected_identifier"),
        ("refused_member_id", "blake3_bao"),
    ] {
        assert_eq!(event.field(k), Some(v), "warn field {k}");
    }
    for val in captured.spans[0]
        .fields
        .values()
        .chain(event.fields.values())
    {
        assert!(!val.contains("UNSELECTED_SU_SECRET"));
    }
} // call_hashing_emits_warn_event_in_span_on_unselected_member_with_single_use_count

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSAL@v2
/// Contract: call_hashing emits a structured tracing::warn! event inside "hashing_port.call" carrying receipt_form_refusal slot and received_form descriptor metadata with absent expected_form and unconsumed_single_use_count ahead of any port call when accept_hashing_forms refuses a Fresh input form.
/// Arrange: CtMerkle FixedOutcomePort, StageExecution StageIdempotencyKey, one CommitMerkle PayloadBytes role-mismatch call, and one confidential single-use DigestBytes64 call targeting public output.
/// Act: arm telemetry_capture::capture::arm (targets ["hashing_port::call"], max_records 8), invoke each pre-dispatch refusal, and finish each CaptureGuard before arming the next.
/// Assert: both calls return whole-equal ReceiptFormRefusal ValueRefusal errors (recovering the single-use wrapper by move on DigestBytes64); CommitMerkle records refusal_slot_kind "input_slot", refusal_slot_target "payload_bytes", received_form_kind "byte_input", unconsumed_single_use_count "0", and no expected_form; DigestBytes64 records refusal_slot_kind "stage_input_envelope", refusal_slot_target "digest_bytes64", received_form_kind "stage_input", unconsumed_single_use_count "1", and zero leaked secret bytes.
#[test]
fn call_hashing_emits_warn_event_in_span_on_slot_and_envelope_receipt_refusals() {
    // Arrange
    let port: SharedHashingPort = Arc::new(FixedOutcomePort {
        output: Some(build_hashing_output(HashingOutputOverrides::default())),
        member_identifier: HashingIdentifier::CtMerkle,
        error_code: 0,
    });
    let deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(port, Default::default()),
        )])),
    });
    let key = build_stage_idempotency_key(Default::default());
    let expected_run_key = "11".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "22".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );

    let bad_role_form = build_hashing_byte_input_form(HashingByteInputFormOverrides {
        input_role: Some(HashingByteInputRole::DomainMessage),
        max_payload_bytes: Some(64),
    });
    let bad_role_prod =
        build_hashing_byte_input_product(HashingByteInputProductConstructorParamsOverrides {
            form: Some(bad_role_form),
            view: None,
        });
    let slot_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::CommitMerkle {
                payload_bytes: bad_role_prod,
                verification_secret: None,
            },
        )),
    });
    let expected_slot_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::ReceiptForm {
                slot: HashingReceiptSlot::InputSlot(HashingInputSlot::PayloadBytes),
                expected_form: None,
                received_form: HashingSlotForm::ByteInput(bad_role_form),
            },
            unconsumed_single_use_inputs: Vec::new(),
        },
    });

    let su_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    let su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: su_secret_form,
    };
    let su_wrap = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"RECEIPT_SU_SECRT".to_vec()),
            },
        ))),
    });
    let expected_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"RECEIPT_SU_SECRT".to_vec()),
            },
        ))),
    });
    let expected_check_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"RECEIPT_SU_SECRT".to_vec()),
            },
        ))),
    });
    let su_prod = build_hashing_single_use_input_product(
        HashingSingleUseInputProductConstructorParamsOverrides {
            form: Some(crate::declaration::HashingSingleUseInputForm {
                single_use_form: su_form,
            }),
            view: Some(HashingSingleUseInputView {
                single_use_input: su_wrap,
            }),
        },
    );
    let env_input = HashingInput::DigestBytes64 {
        public_prefix: None,
        source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
    };
    let env_input_form = env_input.form();
    let expected_env_received = HashingSlotForm::StageInput(env_input_form).to_string();
    let env_params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::CtMerkle),
        plan_params: Some(HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag: build_hashing_domain_tag(Default::default()),
            secret_output_form: None,
        }),
    });
    let env_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(HashingInvocationEnvelope::Fresh(env_input)),
    });
    let expected_env_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::ReceiptForm {
                slot: HashingReceiptSlot::StageInputEnvelope(HashingOperationKind::DigestBytes64),
                expected_form: None,
                received_form: HashingSlotForm::StageInput(env_input_form),
            },
            unconsumed_single_use_inputs: vec![expected_check_su],
        },
    });

    // Act
    let slot_guard = arm(ArmCaptureParams {
        targets: vec!["hashing_port::call".to_owned()],
        max_records: 8_usize,
    });
    let slot_err = call_hashing(
        &deps,
        build_hashing_call_params(Default::default()),
        slot_payload,
    )
    .expect_err("slot receipt refusal must fail");
    let slot_captured = slot_guard.finish();

    let env_guard = arm(ArmCaptureParams {
        targets: vec!["hashing_port::call".to_owned()],
        max_records: 8_usize,
    });
    let env_err = call_hashing(&deps, env_params, env_payload)
        .expect_err("envelope receipt refusal must fail");
    let env_captured = env_guard.finish();

    // Assert
    assert_eq!(slot_err, expected_slot_err);
    assert_eq!(env_err, expected_env_err);
    assert_eq!(
        env_err.into_unconsumed_single_use_inputs(),
        vec![expected_su]
    );
    let slot_event = assert_hashing_call_span_and_event(
        &slot_captured,
        &expected_run_key,
        &expected_stage_id,
        "ct_merkle",
        "commit_merkle",
        "fresh",
    );
    assert_eq!(slot_event.level, Level::WARN);
    assert_eq!(slot_event.field("unconsumed_single_use_count"), Some("0"));
    assert_eq!(slot_event.field("expected_form"), None);
    assert_eq!(slot_event.field("expected_form_kind"), None);
    let expected_byte_summary = HashingSlotForm::ByteInput(bad_role_form).to_string();
    for (k, v) in [
        ("outcome", "err"),
        ("disposition", "value_refusal"),
        ("cause_kind", "refusal_detail"),
        ("refusal_detail", "receipt_form_refusal"),
        ("refusal_slot_kind", "input_slot"),
        ("refusal_slot_target", "payload_bytes"),
        ("received_form_kind", "byte_input"),
        ("received_form", expected_byte_summary.as_str()),
    ] {
        assert_eq!(slot_event.field(k), Some(v), "slot event field {k}");
    }

    let env_event = assert_hashing_call_span_and_event(
        &env_captured,
        &expected_run_key,
        &expected_stage_id,
        "ct_merkle",
        "digest_bytes64",
        "fresh",
    );
    assert_eq!(env_event.level, Level::WARN);
    assert_eq!(env_event.field("unconsumed_single_use_count"), Some("1"));
    for (k, v) in [
        ("refusal_detail", "receipt_form_refusal"),
        ("refusal_slot_kind", "stage_input_envelope"),
        ("refusal_slot_target", "digest_bytes64"),
        ("received_form_kind", "stage_input"),
        ("received_form", expected_env_received.as_str()),
    ] {
        assert_eq!(env_event.field(k), Some(v), "env event field {k}");
    }
    for val in env_captured.spans[0]
        .fields
        .values()
        .chain(env_event.fields.values())
    {
        assert!(!val.contains("RECEIPT_SU_SECRT"));
    }
} // call_hashing_emits_warn_event_in_span_on_slot_and_envelope_receipt_refusals

/// Covers: CR-02@v3, BRANCH-CALL-RESUME-BY-KEY-PORT-REFUSAL-OR-FAIL-CLOSED@v2
/// Contract: call_hashing records invocation_kind "resume_by_key" on the "hashing_port.call" span and emits a structured tracing::warn! event both when a conforming member refuses ResumeByKey (cause_kind "member_source", cause_member_id "ct_merkle") and when a non-conforming member returns Ok(output) (cause_kind "refusal_detail", refusal_slot_kind "stage_output_envelope", expected_form None).
/// Arrange: CtMerkle ReferenceTestHashingPort, rogue FixedOutcomePort returning Ok(default output), AuditCustodyResponse call params, and ResumeByKey payloads.
/// Act: arm telemetry_capture::capture::arm (targets ["hashing_port::call"], max_records 8), invoke call_hashing with ResumeByKey against each deps map, and finish each CaptureGuard before arming the next.
/// Assert: conforming call returns whole-equal PreEffectMember ValueRefusal downcasting to HashingSyntheticMemberError(AuditCustodyResponse, 400) and emits WARN with cause_kind "member_source" and cause_member_id "ct_merkle"; rogue Ok call returns whole-equal StageOutputEnvelope ReceiptFormRefusal and emits WARN with cause_kind "refusal_detail", refusal_detail "receipt_form_refusal", refusal_slot_kind "stage_output_envelope", refusal_slot_target "audit_custody_response", and absent expected_form.
#[test]
fn call_hashing_emits_warn_event_in_span_on_resume_by_key_member_error_and_fail_closed_output() {
    // Arrange
    let ct_decl = build_hashing_member_declaration(Default::default());
    let conforming_port: SharedHashingPort = Arc::new(ReferenceTestHashingPort {
        declaration: ct_decl.clone(),
    });
    let conforming_deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(
                conforming_port,
                HashingCallMemberOverrides {
                    declaration: Some(ct_decl.clone()),
                },
            ),
        )])),
    });
    let rogue_out = build_hashing_output(HashingOutputOverrides::default());
    let rogue_out_form = rogue_out.form();
    let expected_rogue_summary = HashingSlotForm::StageOutput(rogue_out_form).to_string();
    let rogue_port: SharedHashingPort = Arc::new(FixedOutcomePort {
        output: Some(rogue_out),
        member_identifier: HashingIdentifier::CtMerkle,
        error_code: 0,
    });
    let rogue_deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(
                rogue_port,
                HashingCallMemberOverrides {
                    declaration: Some(ct_decl),
                },
            ),
        )])),
    });
    let params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::CtMerkle),
        plan_params: Some(HashingStagePlanParams::AuditCustodyResponse),
    });
    let expected_member_source =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::AuditCustodyResponse),
            detail_code: Some(400),
        });
    let expected_conforming_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(expected_member_source),
            unconsumed_single_use_inputs: Vec::new(),
        },
    });
    let expected_rogue_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::ReceiptForm {
                slot: HashingReceiptSlot::StageOutputEnvelope(
                    HashingOperationKind::AuditCustodyResponse,
                ),
                expected_form: None,
                received_form: HashingSlotForm::StageOutput(rogue_out_form),
            },
            unconsumed_single_use_inputs: Vec::new(),
        },
    });
    let expected_run_key = "11".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "22".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );

    // Act
    let guard_a = arm(ArmCaptureParams {
        targets: vec!["hashing_port::call".to_owned()],
        max_records: 8_usize,
    });
    let err_a = call_hashing(
        &conforming_deps,
        params.clone(),
        build_hashing_port_payload(HashingPortPayloadOverrides {
            idempotency_key: None,
            envelope: Some(HashingInvocationEnvelope::ResumeByKey),
        }),
    )
    .expect_err("conforming ResumeByKey must fail");
    let captured_a = guard_a.finish();

    let guard_b = arm(ArmCaptureParams {
        targets: vec!["hashing_port::call".to_owned()],
        max_records: 8_usize,
    });
    let err_b = call_hashing(
        &rogue_deps,
        params,
        build_hashing_port_payload(HashingPortPayloadOverrides {
            idempotency_key: None,
            envelope: Some(HashingInvocationEnvelope::ResumeByKey),
        }),
    )
    .expect_err("rogue ResumeByKey Ok output must fail closed");
    let captured_b = guard_b.finish();

    // Assert
    assert_eq!(err_a, expected_conforming_err);
    assert_eq!(
        err_a.downcast_member_source::<HashingSyntheticMemberError>(),
        Some(&expected_member_source)
    );
    assert_eq!(err_b, expected_rogue_err);
    let ev_a = assert_hashing_call_span_and_event(
        &captured_a,
        &expected_run_key,
        &expected_stage_id,
        "ct_merkle",
        "audit_custody_response",
        "resume_by_key",
    );
    assert_eq!(ev_a.level, Level::WARN);
    assert_eq!(ev_a.field("unconsumed_single_use_count"), Some("0"));
    assert_eq!(ev_a.field("cause_kind"), Some("member_source"));
    assert_eq!(ev_a.field("cause_member_id"), Some("ct_merkle"));
    assert_eq!(ev_a.field("refusal_detail"), None);

    let ev_b = assert_hashing_call_span_and_event(
        &captured_b,
        &expected_run_key,
        &expected_stage_id,
        "ct_merkle",
        "audit_custody_response",
        "resume_by_key",
    );
    assert_eq!(ev_b.level, Level::WARN);
    assert_eq!(ev_b.field("unconsumed_single_use_count"), Some("0"));
    assert_eq!(ev_b.field("expected_form"), None);
    for (k, v) in [
        ("cause_kind", "refusal_detail"),
        ("refusal_detail", "receipt_form_refusal"),
        ("refusal_slot_kind", "stage_output_envelope"),
        ("refusal_slot_target", "audit_custody_response"),
        ("received_form_kind", "stage_output"),
        ("received_form", expected_rogue_summary.as_str()),
    ] {
        assert_eq!(ev_b.field(k), Some(v), "rogue resume field {k}");
    }
} // call_hashing_emits_warn_event_in_span_on_resume_by_key_member_error_and_fail_closed_output
