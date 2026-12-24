//! Unit tests for [`super::call_signature`] `Send` `Sign`/`Verify` execution, opaque member-error surfacing, and `telemetry_capture::capture` `tracing` telemetry (`CR-03`, `S40`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_observed_settlement_outcome,
};
use telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, arm};
use tracing::Level;

use crate::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    SignatureIdentifier, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureOperationKind, SignatureStagePlanParamsInputOverrides,
    SignatureVerificationFormDescriptor, SigningKeyConstructorParamsOverrides,
    SigningKeyFormDescriptor, SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyFormDescriptor, build_digital_signature_product, build_signature_message_product,
    build_signature_stage_plan_params, build_single_use_signing_material,
    build_verifying_key_product,
};
use crate::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureSignCause,
    SignatureVerifyCause,
};
use crate::port::{
    ISignaturePort, SignatureSignFuture, SignatureSignInputOverrides, SignatureSignParams,
    SignatureSignPayload, SignatureVerifyFuture, SignatureVerifyInputOverrides,
    SignatureVerifyParams, SignatureVerifyPayload, build_signature_sign_input,
    build_signature_verify_input,
};

use super::interface_contract::{TestPollReturn, TestUnitReturn};
use super::mock_contract::build_keypair_fixture_for_form;
use super::test::poll_ready;
use super::test_reference_port::{
    ReferenceFaultMode, ReferenceMemberError, ReferenceSignaturePort, build_all_members_call_deps,
    declaration_for_identifier,
};
use super::{
    SignatureCallDepsOverrides, SignatureCallInput, SignatureCallOutput,
    SignatureCallParamsOverrides, SignatureCallPayloadOverrides, build_signature_call_deps,
    build_signature_call_params, build_signature_call_payload, call_signature,
};

/// Covers: CR-03@v3, BRANCH-CALL-SIGN-SUCCESS@v2, BRANCH-CALL-VERIFY-SUCCESS@v2
/// Contract: call_signature delegates valid Sign and Verify calls across Send futures to the selected &dyn ISignaturePort member, wraps DigitalSignatureProduct and signature-byte-free SignatureVerificationProduct, and emits structured tracing::info! outcome events in the signature_call span.
/// Arrange: SignatureCallDeps with all eight reference members, CompositeMlDsa87P384 SingleUse Sign input and aligned Verify input, and telemetry_capture::capture::arm on a spawned worker thread.
/// Act: spawn a worker thread, arm telemetry_capture::capture::arm, invoke and poll Sign and Verify via call_signature, finish the CaptureGuard, and return the emitted forms and CapturedTelemetry.
/// Assert: Sign emits CompositeMlDsa87P384 DigitalSignature, Verify emits CompositeMlDsa87P384 VerificationReceipt, and captured signature_call spans link to info! events recording outcome = "ok", emitted_form, scheme_id, usage_isolation, and duration_micros.
#[test]
fn call_signature_executes_send_sign_and_verify_futures_and_emits_info_telemetry() -> TestUnitReturn
{
    struct WorkerOutputs {
        sig_form: DigitalSignatureFormDescriptor,
        ver_form: SignatureVerificationFormDescriptor,
        telemetry: CapturedTelemetry,
    }

    // Arrange
    let deps = Arc::new(build_all_members_call_deps());
    let fixture =
        build_keypair_fixture_for_form(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed);
    let single_use =
        crate::declaration::SingleUseSigningMaterial::try_new(fixture.signing_key_params.clone())?;
    let message = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext),
        view: None,
    });
    let sign_params = build_signature_call_params(SignatureCallParamsOverrides {
        identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Sign),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let verify_params = build_signature_call_params(SignatureCallParamsOverrides {
        identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let sign_input = build_signature_sign_input(SignatureSignInputOverrides {
        signing_material: Some(SigningMaterialSlot::SingleUse(single_use)),
        message: Some(message.clone()),
    });
    let sign_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
        idempotency_key: None,
        input: Some(SignatureCallInput::Sign(sign_input)),
    });

    // Act
    let worker_deps = Arc::clone(&deps);
    let outputs = thread::spawn(move || -> TestPollReturn<WorkerOutputs> {
        let guard = arm(ArmCaptureParams {
            targets: vec!["signature_port::call".to_owned()],
            max_records: 8,
        });
        let sign_out = poll_ready(call_signature(&worker_deps, sign_params, sign_payload))??;
        let SignatureCallOutput::DigitalSignature(sig_product) = sign_out else {
            return Err("expected DigitalSignature output".into());
        };
        let sig_form = sig_product.form_descriptor();

        let verify_input = build_signature_verify_input(SignatureVerifyInputOverrides {
            verifying_key: Some(fixture.verifying_key),
            message: Some(message),
            signature: Some(sig_product),
        });
        let verify_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
            idempotency_key: None,
            input: Some(SignatureCallInput::Verify(verify_input)),
        });
        let verify_out = poll_ready(call_signature(&worker_deps, verify_params, verify_payload))??;
        let SignatureCallOutput::VerificationReceipt(ver_product) = verify_out else {
            return Err("expected VerificationReceipt output".into());
        };
        let ver_form = ver_product.form_descriptor();
        let telemetry = guard.finish();

        Ok(WorkerOutputs {
            sig_form,
            ver_form,
            telemetry,
        })
    })
    .join()
    .map_err(|_| "worker thread panicked")??;

    // Assert
    assert_eq!(
        outputs.sig_form,
        DigitalSignatureFormDescriptor::CompositeMlDsa87P384
    );
    assert_eq!(
        outputs.ver_form,
        SignatureVerificationFormDescriptor::CompositeMlDsa87P384
    );
    let telemetry = outputs.telemetry;
    assert_eq!(telemetry.spans.len(), 2);
    assert_eq!(telemetry.events.len(), 2);

    let sign_span = telemetry.spans.first().ok_or("missing sign span")?;
    assert_eq!(sign_span.name, "signature_call");
    assert_eq!(sign_span.level, Level::INFO);
    assert_eq!(
        sign_span.field("member_identifier"),
        Some("composite_mldsa87_p384")
    );
    assert_eq!(sign_span.field("operation"), Some("sign"));
    assert_eq!(sign_span.enter_count, sign_span.exit_count);
    assert!(sign_span.enter_count >= 1);

    let ver_span = telemetry.spans.get(1).ok_or("missing verify span")?;
    assert_eq!(ver_span.name, "signature_call");
    assert_eq!(ver_span.level, Level::INFO);
    assert_eq!(
        ver_span.field("member_identifier"),
        Some("composite_mldsa87_p384")
    );
    assert_eq!(ver_span.field("operation"), Some("verify"));
    assert_eq!(ver_span.enter_count, ver_span.exit_count);
    assert!(ver_span.enter_count >= 1);

    let sign_ev = telemetry.events.first().ok_or("missing sign event")?;
    assert_eq!(sign_ev.level, Level::INFO);
    assert_eq!(sign_ev.parent_span_id, Some(sign_span.id));
    assert_eq!(sign_ev.field("outcome"), Some("ok"));
    assert_eq!(
        sign_ev.field("emitted_form"),
        Some("digital_signature_composite_mldsa87_p384")
    );
    assert_eq!(
        sign_ev.field("scheme_id"),
        Some("composite_mldsa87_ecdsa_p384_sha512")
    );
    assert_eq!(
        sign_ev.field("usage_isolation"),
        Some("composite_exclusive_no_component_reuse")
    );
    assert!(sign_ev.fields.contains_key("duration_micros"));

    let ver_ev = telemetry.events.get(1).ok_or("missing verify event")?;
    assert_eq!(ver_ev.level, Level::INFO);
    assert_eq!(ver_ev.parent_span_id, Some(ver_span.id));
    assert_eq!(ver_ev.field("outcome"), Some("ok"));
    assert_eq!(
        ver_ev.field("emitted_form"),
        Some("signature_verification_composite_mldsa87_p384")
    );
    assert_eq!(
        ver_ev.field("scheme_id"),
        Some("composite_mldsa87_ecdsa_p384_sha512")
    );
    assert!(ver_ev.fields.contains_key("duration_micros"));
    Ok(())
} // call_signature_executes_send_sign_and_verify_futures_and_emits_info_telemetry

/// Covers: CR-03@v3, BRANCH-CALL-MEMBER-ERROR-SURFACED@v2
/// Contract: call_signature surfaces member Sign and Verify errors unchanged (preserving downcast_member_source, stage_idempotency_key, and SingleUseSigningMaterial move recovery) and emits secret-free tracing::warn! telemetry including RefusalDetail fields.
/// Arrange: MlDsa87 ReferenceSignaturePort configured with SimulateHedgedEntropyPreEffectFailure on SingleUse Sign, plus a ReplayedFailure-emitting ISignaturePort double on Verify.
/// Act: arm telemetry_capture::capture::arm on the current thread, invoke call_signature against both ports, and finish the CaptureGuard.
/// Assert: Sign surfaces ReferenceMemberError::SimulatedHedgedEntropyFailure recoverable via downcast_member_source with intact SingleUseSigningMaterial, Verify surfaces ReplayedFailure unchanged, and both signature_call spans link to warn! telemetry events recording Level::WARN with cause_kind, observed_fact_kind, and outcome_record_version.
#[test]
fn call_signature_surfaces_member_errors_intact_with_downcast_recovery_and_telemetry()
-> TestUnitReturn {
    struct ReplayedFailurePort;
    impl ISignaturePort for ReplayedFailurePort {
        fn sign<'a>(
            &'a self,
            _params: SignatureSignParams,
            payload: SignatureSignPayload,
        ) -> SignatureSignFuture<'a> {
            let outcome = build_observed_settlement_outcome(Default::default());
            Box::pin(std::future::ready(Err(SignatureError::new(
                SignatureErrorParams {
                    member_identifier: SignatureIdentifier::Ed25519,
                    stage_idempotency_key: Some(payload.idempotency_key),
                    classification: SignatureErrorClassification::SignWithoutRecovery {
                        disposition: SignatureDisposition::SettledPostEffectFailure,
                        cause: SignatureSignCause::ReplayedFailure { outcome },
                    },
                },
            ))))
        }

        fn verify<'a>(
            &'a self,
            _params: SignatureVerifyParams,
            payload: SignatureVerifyPayload,
        ) -> SignatureVerifyFuture<'a> {
            let outcome = build_observed_settlement_outcome(Default::default());
            Box::pin(std::future::ready(Err(SignatureError::new(
                SignatureErrorParams {
                    member_identifier: SignatureIdentifier::Ed25519,
                    stage_idempotency_key: Some(payload.idempotency_key),
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::SettledPostEffectFailure,
                        cause: SignatureVerifyCause::ReplayedFailure { outcome },
                    },
                },
            ))))
        }
    }

    // Arrange
    let mut members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
    let hedged_port: Arc<dyn ISignaturePort> = Arc::new(ReferenceSignaturePort {
        declaration: declaration_for_identifier(SignatureIdentifier::MlDsa87),
        fault_mode: ReferenceFaultMode::SimulateHedgedEntropyPreEffectFailure,
    });
    let replayed_port: Arc<dyn ISignaturePort> = Arc::new(ReplayedFailurePort);
    members.insert(SignatureIdentifier::MlDsa87, hedged_port);
    members.insert(SignatureIdentifier::Ed25519, replayed_port);
    let deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(members),
    });

    let exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let expected_stage_key = exec_key.into_stage_idempotency_key();
    let su_call =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());
    let su_expected_outer =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());
    let su_expected_rec =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec!["signature_port::call".to_owned()],
        max_records: 8,
    });
    let hedged_params = build_signature_call_params(SignatureCallParamsOverrides::default());
    let hedged_sign_input = build_signature_sign_input(SignatureSignInputOverrides {
        signing_material: Some(SigningMaterialSlot::SingleUse(su_call)),
        message: None,
    });
    let hedged_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
        idempotency_key: Some(exec_key),
        input: Some(SignatureCallInput::Sign(hedged_sign_input)),
    });
    let hedged_err = poll_ready(call_signature(&deps, hedged_params, hedged_payload))?
        .err()
        .ok_or("expected hedged entropy failure")?;

    let ed_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::Ed25519),
        view: None,
    });
    let ed_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext),
        view: None,
    });
    let ed_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(DigitalSignatureFormDescriptor::Ed25519),
        view: None,
    });
    let ed_verify_input = build_signature_verify_input(SignatureVerifyInputOverrides {
        verifying_key: Some(ed_vk),
        message: Some(ed_msg),
        signature: Some(ed_sig),
    });
    let replay_params = build_signature_call_params(SignatureCallParamsOverrides {
        identifier: Some(SignatureIdentifier::Ed25519),
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let replay_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
        idempotency_key: Some(exec_key),
        input: Some(SignatureCallInput::Verify(ed_verify_input)),
    });
    let replay_err = poll_ready(call_signature(&deps, replay_params, replay_payload))?
        .err()
        .ok_or("expected replayed failure")?;
    let telemetry = guard.finish();

    // Assert
    let expected_hedged_outer = SignatureError::new(SignatureErrorParams {
        member_identifier: SignatureIdentifier::MlDsa87,
        stage_idempotency_key: Some(expected_stage_key),
        classification: SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::PreEffectFailure,
            cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                ReferenceMemberError::SimulatedHedgedEntropyFailure,
            )),
            unconsumed_signing_material: Some(su_expected_outer),
        },
    });
    assert_eq!(hedged_err, expected_hedged_outer);
    assert_eq!(
        hedged_err.downcast_member_source::<ReferenceMemberError>(),
        Some(&ReferenceMemberError::SimulatedHedgedEntropyFailure)
    );
    assert_eq!(
        hedged_err.into_unconsumed_signing_material(),
        Some(su_expected_rec)
    );

    let expected_replay_outcome = build_observed_settlement_outcome(Default::default());
    let expected_replay_outer = SignatureError::new(SignatureErrorParams {
        member_identifier: SignatureIdentifier::Ed25519,
        stage_idempotency_key: Some(expected_stage_key),
        classification: SignatureErrorClassification::Verify {
            disposition: SignatureDisposition::SettledPostEffectFailure,
            cause: SignatureVerifyCause::ReplayedFailure {
                outcome: expected_replay_outcome.clone(),
            },
        },
    });
    assert_eq!(replay_err, expected_replay_outer);

    assert_eq!(telemetry.spans.len(), 2);
    assert_eq!(telemetry.events.len(), 2);
    let first_span = telemetry.spans.first().ok_or("missing hedged span")?;
    assert_eq!(first_span.name, "signature_call");
    assert_eq!(first_span.level, Level::INFO);
    assert_eq!(first_span.field("member_identifier"), Some("ml_dsa_87"));
    assert_eq!(first_span.field("operation"), Some("sign"));
    let second_span = telemetry.spans.get(1).ok_or("missing replay span")?;
    assert_eq!(second_span.name, "signature_call");
    assert_eq!(second_span.level, Level::INFO);
    assert_eq!(second_span.field("member_identifier"), Some("ed25519"));
    assert_eq!(second_span.field("operation"), Some("verify"));

    let first_ev = telemetry.events.first().ok_or("missing hedged warn")?;
    assert_eq!(first_ev.level, Level::WARN);
    assert_eq!(first_ev.parent_span_id, Some(first_span.id));
    assert_eq!(first_ev.field("outcome"), Some("err"));
    assert_eq!(first_ev.field("cause_kind"), Some("member_source"));
    let second_ev = telemetry.events.get(1).ok_or("missing replay warn")?;
    assert_eq!(second_ev.level, Level::WARN);
    assert_eq!(second_ev.parent_span_id, Some(second_span.id));
    assert_eq!(second_ev.field("outcome"), Some("err"));
    assert_eq!(
        second_ev.field("observed_fact_kind"),
        Some(expected_replay_outcome.observation().fact_kind().name())
    );
    assert_eq!(
        second_ev.field("outcome_record_version"),
        Some(expected_replay_outcome.record_version().name())
    );
    Ok(())
} // call_signature_surfaces_member_errors_intact_with_downcast_recovery_and_telemetry
