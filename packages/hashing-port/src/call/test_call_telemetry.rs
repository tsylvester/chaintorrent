//! Unit tests proving [`super::call_hashing`] `"hashing_port.call"` `tracing::info_span!` correlation fields and
//! secret-free structured `tracing::warn!` outcome events across pre-dispatch member-selection, receipt-acceptance,
//! and `ResumeByKey` branches.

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
use super::test_telemetry_harness::{CallTelemetrySubscriber, ExpectedSpanFields};
use super::{
    HashingCallDepsOverrides, HashingCallMemberOverrides, HashingCallParamsOverrides,
    build_hashing_call_deps, build_hashing_call_member, build_hashing_call_params, call_hashing,
};

/// Covers: CR-02, CR-11, BRANCH-CALL-UNSELECTED-MEMBER
/// Contract: call_hashing emits a structured tracing::warn! event inside "hashing_port.call" carrying duration_micros, disposition "value_refusal", cause_kind "refusal_detail", refusal_detail "unselected_identifier", refused_member_id "blake3_bao", unconsumed_single_use_count 1, and zero cause_member_id or secret leakage when the requested member is absent or mismatched.
/// Arrange: empty HashingCallDeps, StageExecution StageIdempotencyKey (0x12 correlation_id, 0x34 stage_identity_digest), Blake3Bao DigestBytes64 call carrying single-use secret "UNSELECTED_SU_SECRET", and CallTelemetrySubscriber.
/// Act: invoke call_hashing inside tracing::subscriber::with_default.
/// Assert: returns whole-equal ValueRefusal UnselectedIdentifier { Blake3Bao } error recovering the unconsumed SingleUseWrapper by move, and emits one "hashing_port.call" INFO span and one child WARN event with exact unselected_identifier metadata and zero leaked secret bytes.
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
    let subscriber = CallTelemetrySubscriber::new();
    let expected_run_key = "12".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "34".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );

    // Act
    let err = tracing::subscriber::with_default(subscriber.clone(), || {
        call_hashing(&deps, params, payload)
    })
    .expect_err("unselected member must fail");

    // Assert
    assert_eq!(err, expected_err);
    assert_eq!(err.into_unconsumed_single_use_inputs(), vec![expected_su]);
    let event = subscriber.take_single_span_and_event(&ExpectedSpanFields {
        run_key: &expected_run_key,
        stage_id: &expected_stage_id,
        member_id: "blake3_bao",
        operation_kind: "digest_bytes64",
        invocation_kind: "fresh",
    });
    assert_eq!(event.level, Level::WARN);
    assert_eq!(
        event
            .fields
            .u64_fields
            .get("unconsumed_single_use_count")
            .copied(),
        Some(1)
    );
    assert!(!event.fields.str_fields.contains_key("cause_member_id"));
    for (k, v) in [
        ("outcome", "err"),
        ("disposition", "value_refusal"),
        ("cause_kind", "refusal_detail"),
        ("refusal_detail", "unselected_identifier"),
        ("refused_member_id", "blake3_bao"),
    ] {
        assert_eq!(
            event.fields.str_fields.get(k).map(String::as_str),
            Some(v),
            "warn field {k}"
        );
    }
    for val in event.fields.str_fields.values() {
        assert!(!val.contains("UNSELECTED_SU_SECRET"));
    }
} // call_hashing_emits_warn_event_in_span_on_unselected_member_with_single_use_count

/// Covers: CR-02, CR-11, BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSAL
/// Contract: call_hashing emits a structured tracing::warn! event inside "hashing_port.call" carrying receipt_form_refusal slot and received_form descriptor metadata with absent expected_form and unconsumed_single_use_count ahead of any port call when accept_hashing_forms refuses a Fresh input form.
/// Arrange: CtMerkle FixedOutcomePort, StageExecution StageIdempotencyKey, one CommitMerkle PayloadBytes role-mismatch call, and one confidential single-use DigestBytes64 call targeting public output.
/// Act: invoke call_hashing on each pre-dispatch refusal inside its own CallTelemetrySubscriber scope.
/// Assert: both calls return whole-equal ReceiptFormRefusal ValueRefusal errors (recovering the single-use wrapper by move on DigestBytes64); CommitMerkle records refusal_slot_kind "input_slot", refusal_slot_target "payload_bytes", received_form_kind "byte_input", unconsumed_single_use_count 0, and no expected_form; DigestBytes64 records refusal_slot_kind "stage_input_envelope", refusal_slot_target "digest_bytes64", received_form_kind "stage_input", unconsumed_single_use_count 1, and zero leaked secret bytes.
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
    let slot_sub = CallTelemetrySubscriber::new();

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
    let env_sub = CallTelemetrySubscriber::new();

    // Act
    let slot_err = tracing::subscriber::with_default(slot_sub.clone(), || {
        call_hashing(
            &deps,
            build_hashing_call_params(Default::default()),
            slot_payload,
        )
    })
    .expect_err("slot receipt refusal must fail");
    let env_err = tracing::subscriber::with_default(env_sub.clone(), || {
        call_hashing(&deps, env_params, env_payload)
    })
    .expect_err("envelope receipt refusal must fail");

    // Assert
    assert_eq!(slot_err, expected_slot_err);
    assert_eq!(env_err, expected_env_err);
    assert_eq!(
        env_err.into_unconsumed_single_use_inputs(),
        vec![expected_su]
    );
    let slot_event = slot_sub.take_single_span_and_event(&ExpectedSpanFields {
        run_key: &expected_run_key,
        stage_id: &expected_stage_id,
        member_id: "ct_merkle",
        operation_kind: "commit_merkle",
        invocation_kind: "fresh",
    });
    assert_eq!(slot_event.level, Level::WARN);
    assert_eq!(
        slot_event
            .fields
            .u64_fields
            .get("unconsumed_single_use_count")
            .copied(),
        Some(0)
    );
    assert!(!slot_event.fields.str_fields.contains_key("expected_form"));
    assert!(
        !slot_event
            .fields
            .str_fields
            .contains_key("expected_form_kind")
    );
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
        assert_eq!(
            slot_event.fields.str_fields.get(k).map(String::as_str),
            Some(v),
            "slot event field {k}"
        );
    }

    let env_event = env_sub.take_single_span_and_event(&ExpectedSpanFields {
        run_key: &expected_run_key,
        stage_id: &expected_stage_id,
        member_id: "ct_merkle",
        operation_kind: "digest_bytes64",
        invocation_kind: "fresh",
    });
    assert_eq!(env_event.level, Level::WARN);
    assert_eq!(
        env_event
            .fields
            .u64_fields
            .get("unconsumed_single_use_count")
            .copied(),
        Some(1)
    );
    for (k, v) in [
        ("refusal_detail", "receipt_form_refusal"),
        ("refusal_slot_kind", "stage_input_envelope"),
        ("refusal_slot_target", "digest_bytes64"),
        ("received_form_kind", "stage_input"),
        ("received_form", expected_env_received.as_str()),
    ] {
        assert_eq!(
            env_event.fields.str_fields.get(k).map(String::as_str),
            Some(v),
            "env event field {k}"
        );
    }
    for val in env_event.fields.str_fields.values() {
        assert!(!val.contains("RECEIPT_SU_SECRT"));
    }
} // call_hashing_emits_warn_event_in_span_on_slot_and_envelope_receipt_refusals

/// Covers: CR-02, BRANCH-CALL-RESUME-BY-KEY-PORT-REFUSAL-OR-FAIL-CLOSED
/// Contract: call_hashing records invocation_kind "resume_by_key" on the "hashing_port.call" span and emits a structured tracing::warn! event both when a conforming member refuses ResumeByKey (cause_kind "member_source", cause_member_id "ct_merkle") and when a non-conforming member returns Ok(output) (cause_kind "refusal_detail", refusal_slot_kind "stage_output_envelope", expected_form None).
/// Arrange: CtMerkle ReferenceTestHashingPort, rogue FixedOutcomePort returning Ok(default output), AuditCustodyResponse call params, ResumeByKey payloads, and two CallTelemetrySubscriber instances.
/// Act: invoke call_hashing with ResumeByKey against both deps maps inside their subscriber scopes.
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
    let sub_a = CallTelemetrySubscriber::new();
    let sub_b = CallTelemetrySubscriber::new();

    // Act
    let err_a = tracing::subscriber::with_default(sub_a.clone(), || {
        call_hashing(
            &conforming_deps,
            params.clone(),
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::ResumeByKey),
            }),
        )
    })
    .expect_err("conforming ResumeByKey must fail");
    let err_b = tracing::subscriber::with_default(sub_b.clone(), || {
        call_hashing(
            &rogue_deps,
            params,
            build_hashing_port_payload(HashingPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(HashingInvocationEnvelope::ResumeByKey),
            }),
        )
    })
    .expect_err("rogue ResumeByKey Ok output must fail closed");

    // Assert
    assert_eq!(err_a, expected_conforming_err);
    assert_eq!(
        err_a.downcast_member_source::<HashingSyntheticMemberError>(),
        Some(&expected_member_source)
    );
    assert_eq!(err_b, expected_rogue_err);
    let expected_span = ExpectedSpanFields {
        run_key: &expected_run_key,
        stage_id: &expected_stage_id,
        member_id: "ct_merkle",
        operation_kind: "audit_custody_response",
        invocation_kind: "resume_by_key",
    };
    let ev_a = sub_a.take_single_span_and_event(&expected_span);
    assert_eq!(ev_a.level, Level::WARN);
    assert_eq!(
        ev_a.fields.str_fields.get("cause_kind").map(String::as_str),
        Some("member_source")
    );
    assert_eq!(
        ev_a.fields
            .str_fields
            .get("cause_member_id")
            .map(String::as_str),
        Some("ct_merkle")
    );
    assert!(!ev_a.fields.str_fields.contains_key("refusal_detail"));

    let ev_b = sub_b.take_single_span_and_event(&expected_span);
    assert_eq!(ev_b.level, Level::WARN);
    assert!(!ev_b.fields.str_fields.contains_key("expected_form"));
    for (k, v) in [
        ("cause_kind", "refusal_detail"),
        ("refusal_detail", "receipt_form_refusal"),
        ("refusal_slot_kind", "stage_output_envelope"),
        ("refusal_slot_target", "audit_custody_response"),
        ("received_form_kind", "stage_output"),
        ("received_form", expected_rogue_summary.as_str()),
    ] {
        assert_eq!(
            ev_b.fields.str_fields.get(k).map(String::as_str),
            Some(v),
            "rogue resume field {k}"
        );
    }
} // call_hashing_emits_warn_event_in_span_on_resume_by_key_member_error_and_fail_closed_output
