//! Unit tests for [`super::call_signature`] unselected-identifier and pre-dispatch operation/slot-form refusals, single-use recovery, and process-global thread-routing `tracing` telemetry (`CR-03`, `LC08`, `S40`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use tracing::Level;

use crate::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureContextPolicy, SignatureIdentifier, SignatureLayerRole,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureSignInputSlot, SignatureStagePlanParamsInputOverrides,
    SignatureVerifyInputSlot, SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    SigningKeyViewOverrides, SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyFormDescriptor, build_digital_signature_product, build_signature_message_product,
    build_signature_stage_plan_params, build_signing_key_view, build_single_use_signing_material,
    build_verifying_key_product,
};
use crate::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureVerifyCause,
};
use crate::port::{
    SignatureSignInputOverrides, SignatureVerifyInputOverrides, build_signature_sign_input,
    build_signature_verify_input,
};

use super::interface_contract::{TestPollReturn, TestUnitReturn};
use super::test::poll_ready;
use super::test_reference_port::build_all_members_call_deps;
use super::test_telemetry::with_captured_telemetry;
use super::{
    SignatureCallDepsOverrides, SignatureCallInput, SignatureCallParamsOverrides,
    SignatureCallPayloadOverrides, build_signature_call_deps, build_signature_call_params,
    build_signature_call_payload, call_signature,
};

/// Covers: CR-03, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: call_signature refuses an unselected SignatureIdentifier with PreEffectFailure (UnselectedIdentifier) attributed to the widened StageIdempotencyKey, recovers unconsumed SingleUseSigningMaterial on Sign, and emits a secret-free tracing::warn! event inside the signature_call span.
/// Arrange: empty SignatureCallDeps, SingleUseSigningMaterial carrying ASCII secret marker bytes for Sign, Verify payload, and ExecutionStageIdempotencyKey under InnerFamilyCall.
/// Act: invoke call_signature for Sign and Verify inside with_captured_telemetry.
/// Assert: Sign and Verify errors equal the whole expected SignatureError values, Sign recovers intact SingleUseSigningMaterial, and captured signature_call span and warn! events carry exact identifier spellings and zero secret bytes.
#[test]
fn call_signature_refuses_unselected_identifier_preserving_single_use_and_telemetry()
-> TestUnitReturn {
    // Arrange
    let deps = build_signature_call_deps(SignatureCallDepsOverrides::default());
    let exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(1_700_000_050_000),
        },
    );
    let expected_stage_key = exec_key.into_stage_idempotency_key();
    let secret_marker = b"UNSELECTED-SECRET-KEY-MARKER-999";
    let raw_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
        }),
        secret_bytes: Some(secret_marker.to_vec()),
    });
    let marked_view = build_signing_key_view(SigningKeyViewOverrides {
        signing_key_material: Some(raw_secret),
        ..SigningKeyViewOverrides::default()
    });
    let su_for_call = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(marked_view.clone()),
    });
    let su_expected_in_err =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
            view: Some(marked_view.clone()),
        });
    let su_expected_recovered =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
            view: Some(marked_view),
        });

    let sign_params = build_signature_call_params(SignatureCallParamsOverrides {
        identifier: Some(SignatureIdentifier::MlDsa87),
        plan_params: None,
    });
    let sign_input = build_signature_sign_input(SignatureSignInputOverrides {
        signing_material: Some(SigningMaterialSlot::SingleUse(su_for_call)),
        message: None,
    });
    let sign_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
        idempotency_key: Some(exec_key),
        input: Some(SignatureCallInput::Sign(sign_input)),
    });
    let verify_params = build_signature_call_params(SignatureCallParamsOverrides {
        identifier: Some(SignatureIdentifier::Ed25519),
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let verify_input = build_signature_verify_input(SignatureVerifyInputOverrides::default());
    let verify_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
        idempotency_key: Some(exec_key),
        input: Some(SignatureCallInput::Verify(verify_input)),
    });

    // Act
    let (act_res, store) = with_captured_telemetry(|| -> TestPollReturn<_> {
        let sign_err = poll_ready(call_signature(&deps, sign_params, sign_payload))?
            .err()
            .ok_or("expected unselected Sign error")?;
        let verify_err = poll_ready(call_signature(&deps, verify_params, verify_payload))?
            .err()
            .ok_or("expected unselected Verify error")?;
        Ok((sign_err, verify_err))
    });
    let (sign_err, verify_err) = act_res?;

    // Assert
    let expected_sign_err = SignatureError::new(SignatureErrorParams {
        member_identifier: SignatureIdentifier::MlDsa87,
        stage_idempotency_key: Some(expected_stage_key),
        classification: SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::PreEffectFailure,
            cause: SignatureRecoverableSignCause::UnselectedIdentifier,
            unconsumed_signing_material: Some(su_expected_in_err),
        },
    });
    let expected_verify_err = SignatureError::new(SignatureErrorParams {
        member_identifier: SignatureIdentifier::Ed25519,
        stage_idempotency_key: Some(expected_stage_key),
        classification: SignatureErrorClassification::Verify {
            disposition: SignatureDisposition::PreEffectFailure,
            cause: SignatureVerifyCause::UnselectedIdentifier,
        },
    });
    assert_eq!(sign_err, expected_sign_err);
    assert_eq!(verify_err, expected_verify_err);
    assert_eq!(
        sign_err.into_unconsumed_signing_material(),
        Some(su_expected_recovered)
    );

    let telemetry = store.lock().map_err(|_| "telemetry mutex poisoned")?;
    assert_eq!(telemetry.spans.len(), 2);
    assert_eq!(telemetry.events.len(), 2);
    let first_span = telemetry.spans.values().next().ok_or("missing span")?;
    assert_eq!(first_span.name, "signature_call");
    let expected_run_key = "ab".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = "cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH);
    assert_eq!(
        first_span.fields.get("run_key").map(String::as_str),
        Some(expected_run_key.as_str())
    );
    assert_eq!(
        first_span.fields.get("stage_id").map(String::as_str),
        Some(expected_stage_id.as_str())
    );
    assert_eq!(
        first_span.fields.get("execution_scope").map(String::as_str),
        Some("inner_family_call")
    );
    let first_event = telemetry.events.first().ok_or("missing first warn event")?;
    assert_eq!(first_event.level, Level::WARN);
    assert_eq!(
        first_event.active_span_name.as_deref(),
        Some("signature_call")
    );
    assert_eq!(
        first_event.fields.get("outcome").map(String::as_str),
        Some("err")
    );
    assert_eq!(
        first_event.fields.get("disposition").map(String::as_str),
        Some("pre_effect_failure")
    );
    assert_eq!(
        first_event.fields.get("refusal_kind").map(String::as_str),
        Some("unselected_identifier")
    );
    assert_eq!(
        first_event
            .fields
            .get("unselected_identifier")
            .map(String::as_str),
        Some("ml_dsa_87")
    );
    assert_eq!(
        first_event
            .fields
            .get("unconsumed_signing_key_form")
            .map(String::as_str),
        Some("ml_dsa_87_identity_seed")
    );
    let rendered_telemetry = format!("{telemetry:?}");
    assert!(!rendered_telemetry.contains("UNSELECTED-SECRET-KEY-MARKER-999"));
    Ok(())
} // call_signature_refuses_unselected_identifier_preserving_single_use_and_telemetry

/// Covers: CR-03, BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED
/// Contract: call_signature refuses operation mismatches and slot-form incompatibilities (including X33 zero Secp256k1 rotation authority, LC08 layer scoping, SecretMaterialKind mismatch, MessageTranscript disagreement, and DigitalSignature scheme/isolation mismatch) ahead of port delegation as ValueRefusal (ReceiptFormRefusal), preserving SingleUseSigningMaterial on Sign and emitting tracing::warn! with expected_slot.
/// Arrange: SignatureCallDeps registering all eight reference members, plus Sign and Verify cases violating each pre-dispatch rule.
/// Act: invoke call_signature across all pre-dispatch refusal cases inside with_captured_telemetry.
/// Assert: every case resolves to the exact expected whole SignatureError with ValueRefusal and ReceiptFormRefusal blaming the exact slot, every Sign SingleUse case recovers intact SingleUseSigningMaterial, and warn! telemetry records expected_slot.
#[test]
fn call_signature_refuses_operation_and_slot_form_mismatches_before_port_delegation()
-> TestUnitReturn {
    // Arrange
    let deps = build_all_members_call_deps();
    let exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let expected_stage_key = exec_key.into_stage_idempotency_key();

    let pq_rotation_sign_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
            context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
            declared_context_bounds: Some(
                SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
            ),
            required_replay_mode: Some(
                SignatureLayerRole::PqAnchorRotationAndMigration.required_replay_keying_mode(),
            ),
            disallowed_component_commitments: None,
        });
    let handshake_sign_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let handshake_verify_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let ingest_verify_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            layer_role: Some(SignatureLayerRole::UpstreamIngestAttestation),
            context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
            declared_context_bounds: Some(
                SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
            ),
            required_replay_mode: None,
            disallowed_component_commitments: None,
        });

    let sign_cases = [
        (
            "BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED: sign_input_under_verify_plan",
            SignatureIdentifier::MlDsa87,
            handshake_verify_plan.clone(),
            SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            SignatureSignInputSlot::SigningKey,
        ),
        (
            "BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED: x33_secp256k1_denied_pq_rotation_authority",
            SignatureIdentifier::Secp256k1,
            pq_rotation_sign_plan.clone(),
            SigningKeyFormDescriptor::Secp256k1IdentityScalar,
            SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
            SignatureSignInputSlot::SigningKey,
        ),
        (
            "BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED: identity_key_material_denied_on_pq_rotation_layer",
            SignatureIdentifier::MlDsa87,
            pq_rotation_sign_plan,
            SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
            SignatureSignInputSlot::SigningKey,
        ),
        (
            "BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED: sign_message_layer_mismatch_against_plan",
            SignatureIdentifier::MlDsa87,
            handshake_sign_plan.clone(),
            SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
            SignatureSignInputSlot::MessageTranscript,
        ),
    ];

    let verify_cases = [
        (
            "BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED: verify_input_under_sign_plan",
            SignatureIdentifier::MlDsa87,
            handshake_sign_plan,
            VerifyingKeyFormDescriptor::MlDsa87,
            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            DigitalSignatureFormDescriptor::MlDsa87,
            SignatureVerifyInputSlot::VerifyingKey,
        ),
        (
            "BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED: lc08_mldsa87_disallowed_on_upstream_ingest_verify",
            SignatureIdentifier::MlDsa87,
            ingest_verify_plan,
            VerifyingKeyFormDescriptor::MlDsa87,
            SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext,
            DigitalSignatureFormDescriptor::MlDsa87,
            SignatureVerifyInputSlot::VerifyingKey,
        ),
        (
            "BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED: verify_signature_scheme_disagrees_with_verifying_key",
            SignatureIdentifier::MlDsa87,
            handshake_verify_plan.clone(),
            VerifyingKeyFormDescriptor::MlDsa87,
            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            DigitalSignatureFormDescriptor::CompositeMlDsa87P384,
            SignatureVerifyInputSlot::DigitalSignature,
        ),
        (
            "BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED: verify_message_form_disagrees_with_plan",
            SignatureIdentifier::MlDsa87,
            handshake_verify_plan,
            VerifyingKeyFormDescriptor::MlDsa87,
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            DigitalSignatureFormDescriptor::MlDsa87,
            SignatureVerifyInputSlot::MessageTranscript,
        ),
    ];

    // Act
    let (act_res, store) = with_captured_telemetry(|| -> TestPollReturn<_> {
        let mut sign_results = Vec::new();
        for (label, id, plan_params, sk_form, msg_form, blamed_slot) in sign_cases {
            let su_call = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(sk_form),
                view: None,
            });
            let su_expected_err =
                build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(sk_form),
                    view: None,
                });
            let su_expected_rec =
                build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(sk_form),
                    view: None,
                });
            let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                form_descriptor: Some(msg_form),
                view: None,
            });
            let sign_input = build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(su_call)),
                message: Some(msg),
            });
            let call_params = build_signature_call_params(SignatureCallParamsOverrides {
                identifier: Some(id),
                plan_params: Some(plan_params),
            });
            let call_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
                idempotency_key: Some(exec_key),
                input: Some(SignatureCallInput::Sign(sign_input)),
            });
            let err = poll_ready(call_signature(&deps, call_params, call_payload))?
                .err()
                .ok_or(label)?;
            sign_results.push((
                label,
                id,
                blamed_slot,
                su_expected_err,
                su_expected_rec,
                err,
            ));
        }

        let mut verify_results = Vec::new();
        for (label, id, plan_params, vk_form, msg_form, sig_form, blamed_slot) in verify_cases {
            let vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
                form_descriptor: Some(vk_form),
                view: None,
            });
            let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                form_descriptor: Some(msg_form),
                view: None,
            });
            let sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
                form_descriptor: Some(sig_form),
                view: None,
            });
            let verify_input = build_signature_verify_input(SignatureVerifyInputOverrides {
                verifying_key: Some(vk),
                message: Some(msg),
                signature: Some(sig),
            });
            let call_params = build_signature_call_params(SignatureCallParamsOverrides {
                identifier: Some(id),
                plan_params: Some(plan_params),
            });
            let call_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
                idempotency_key: Some(exec_key),
                input: Some(SignatureCallInput::Verify(verify_input)),
            });
            let err = poll_ready(call_signature(&deps, call_params, call_payload))?
                .err()
                .ok_or(label)?;
            verify_results.push((label, id, blamed_slot, err));
        }

        Ok((sign_results, verify_results))
    });
    let (sign_results, verify_results) = act_res?;

    // Assert
    for (label, id, blamed_slot, su_expected_err, su_expected_rec, err) in sign_results {
        let expected_err = SignatureError::new(SignatureErrorParams {
            member_identifier: id,
            stage_idempotency_key: Some(expected_stage_key),
            classification: SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                    expected_slot: blamed_slot,
                },
                unconsumed_signing_material: Some(su_expected_err),
            },
        });
        assert_eq!(err, expected_err, "case: {label}");
        assert_eq!(
            err.into_unconsumed_signing_material(),
            Some(su_expected_rec),
            "case: {label}"
        );
    }

    for (label, id, blamed_slot, err) in verify_results {
        let expected_err = SignatureError::new(SignatureErrorParams {
            member_identifier: id,
            stage_idempotency_key: Some(expected_stage_key),
            classification: SignatureErrorClassification::Verify {
                disposition: SignatureDisposition::ValueRefusal,
                cause: SignatureVerifyCause::ReceiptFormRefusal {
                    expected_slot: blamed_slot,
                },
            },
        });
        assert_eq!(err, expected_err, "case: {label}");
    }

    let telemetry = store.lock().map_err(|_| "telemetry mutex poisoned")?;
    assert_eq!(telemetry.events.len(), 8);
    assert!(telemetry.events.iter().all(|ev| ev.level == Level::WARN));
    assert!(
        telemetry
            .events
            .iter()
            .any(|ev| ev.fields.get("expected_slot").map(String::as_str) == Some("signing_key"))
    );
    assert!(telemetry.events.iter().any(|ev| {
        ev.fields.get("expected_slot").map(String::as_str) == Some("digital_signature")
    }));
    assert!(telemetry.events.iter().any(|ev| {
        ev.fields.get("expected_slot").map(String::as_str) == Some("message_transcript")
    }));
    Ok(())
} // call_signature_refuses_operation_and_slot_form_mismatches_before_port_delegation
