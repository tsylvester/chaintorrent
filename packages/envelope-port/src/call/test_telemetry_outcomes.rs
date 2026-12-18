//! Unit tests proving [`super::call_envelope`] `"envelope_port.call"` structured `tracing::info!` outcome events across `VerifyPop`, `Wrap`, and `Unwrap` completion with zero secret leakage.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MlKem1024PairwiseWrapCoinsViewOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_ml_kem_1024_pairwise_wrap_coins_view, build_wrap_coins_product,
};
use tracing::Level;

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeOperation, EnvelopeStagePlanParams,
    PairwiseSyncedSecretsFormDescriptor, PairwiseUnwrapPlanParamsOverrides,
    PairwiseWrapPlanParamsOverrides, RecipientVerifyPopPlanParamsOverrides,
    build_pairwise_unwrap_plan_params, build_pairwise_wrap_plan_params,
    build_recipient_verify_pop_plan_params,
};
use crate::port::{
    EnvelopeUnwrapInput, EnvelopeVerifyPopInput, EnvelopeWrapInput, PairwiseUnwrapInputOverrides,
    PairwiseWrapInputOverrides, RecipientVerifyPopInputOverrides, build_pairwise_unwrap_input,
    build_pairwise_wrap_input, build_recipient_verify_pop_input,
};

use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::test_telemetry_harness::{CallTelemetrySubscriber, ExpectedSpanFields};
use super::{
    EnvelopeCallDepsOverrides, EnvelopeCallInput, EnvelopeCallInvocation,
    EnvelopeCallParamsOverrides, EnvelopeCallPayloadOverrides, EnvelopeMemberMap,
    build_envelope_call_deps, build_envelope_call_params, build_envelope_call_payload,
    call_envelope,
};

/// Covers: CR-04, IW-05, BRANCH-CALL-DISPATCH-VERIFY-POP, BRANCH-CALL-DISPATCH-WRAP, BRANCH-CALL-DISPATCH-UNWRAP
/// Contract: call_envelope executes VerifyPop, Wrap, and Unwrap dispatches inside "envelope_port.call" and emits one secret-free structured INFO outcome event per call carrying duration_micros, canonical operation and channel_role spellings, and closed output form descriptor names without leaking raw secret or single-use bytes.
/// Arrange: compliant MlweCat5 and MlKem1024 TestConcreteEnvelopePort members, known StageIdempotencyKey values across SagaRun, SagaCompensation, and SagaFinalizer scopes, a RecipientVerifyPop call, a PairwiseWrap call carrying move-only WrapCoinsProduct with ASCII secret marker "WRAP_SUCCESS_SECRET_COIN_32BYTES", and a PairwiseUnwrap call.
/// Act: invoke and poll each call inside CallTelemetrySubscriber::capture_ok_call.
/// Assert: all three calls return their expected EnvelopeCallOutput arms, record exact "envelope_port.call" INFO spans, and emit child INFO events carrying duration_micros, outcome "ok", canonical operation/channel_role/form-descriptor .name() values, zero Debug fields, and zero occurrence of "WRAP_SUCCESS_SECRET_COIN_32BYTES".
#[test]
fn call_envelope_emits_secret_free_info_events_across_verify_pop_wrap_and_unwrap() {
    // Arrange
    let mut members = EnvelopeMemberMap::new();
    members.insert(
        EnvelopeIdentifier::MlweCat5,
        TestConcreteEnvelopePort::new_handle(
            EnvelopeIdentifier::MlweCat5,
            TestPortFaultMode::Compliant,
        ),
    );
    members.insert(
        EnvelopeIdentifier::MlKem1024,
        TestConcreteEnvelopePort::new_handle(
            EnvelopeIdentifier::MlKem1024,
            TestPortFaultMode::Compliant,
        ),
    );
    let deps = build_envelope_call_deps(EnvelopeCallDepsOverrides {
        members: Some(members),
    });

    let pop_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([0x21_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x43_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: None,
    });
    let pop_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlweCat5),
        plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
            build_recipient_verify_pop_plan_params(RecipientVerifyPopPlanParamsOverrides::default()),
        )),
    });
    let pop_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: Some(pop_key),
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(
                build_recipient_verify_pop_input(RecipientVerifyPopInputOverrides::default()),
            )),
        ))),
    });

    let wrap_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        correlation_id: Some([0x55_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x66_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: None,
    });
    let secret_coin = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(b"WRAP_SUCCESS_SECRET_COIN_32BYTES".to_vec()),
    });
    let wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
                transcript_digest: None,
                hedged_mlkem_coin_m: Some(secret_coin),
            }),
        )),
    });
    let wrap_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
            build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides::default()),
        )),
    });
    let wrap_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: Some(wrap_key),
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::PairwiseDevicePairing(
                build_pairwise_wrap_input(PairwiseWrapInputOverrides {
                    wrap_coins: Some(wrap_coins),
                    ..PairwiseWrapInputOverrides::default()
                }),
            ))),
        ))),
    });

    let unwrap_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
        correlation_id: Some([0x77_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x88_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: None,
    });
    let unwrap_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseUnwrap(
            build_pairwise_unwrap_plan_params(PairwiseUnwrapPlanParamsOverrides::default()),
        )),
    });
    let unwrap_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: Some(unwrap_key),
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(
                build_pairwise_unwrap_input(PairwiseUnwrapInputOverrides::default()),
            )),
        ))),
    });

    let pop_run_key = "21".repeat(CORRELATION_ID_BYTE_LENGTH);
    let pop_stage_id = format!(
        "saga_run:{}",
        "43".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );
    let wrap_run_key = "55".repeat(CORRELATION_ID_BYTE_LENGTH);
    let wrap_stage_id = format!(
        "saga_compensation:{}",
        "66".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );
    let unwrap_run_key = "77".repeat(CORRELATION_ID_BYTE_LENGTH);
    let unwrap_stage_id = format!(
        "saga_finalizer:{}",
        "88".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );

    // Act
    let pop_captured = CallTelemetrySubscriber::capture_ok_call(
        &ExpectedSpanFields {
            run_key: &pop_run_key,
            stage_id: &pop_stage_id,
            member_id: "mlwe_cat5",
        },
        || call_envelope(&deps, pop_params, pop_payload),
    );
    let wrap_captured = CallTelemetrySubscriber::capture_ok_call(
        &ExpectedSpanFields {
            run_key: &wrap_run_key,
            stage_id: &wrap_stage_id,
            member_id: "ml_kem_1024",
        },
        || call_envelope(&deps, wrap_params, wrap_payload),
    );
    let unwrap_captured = CallTelemetrySubscriber::capture_ok_call(
        &ExpectedSpanFields {
            run_key: &unwrap_run_key,
            stage_id: &unwrap_stage_id,
            member_id: "ml_kem_1024",
        },
        || call_envelope(&deps, unwrap_params, unwrap_payload),
    );

    // Assert
    assert_eq!(
        pop_captured.outcome.operation(),
        EnvelopeOperation::VerifyPop
    );
    assert_eq!(
        pop_captured.outcome.channel_role(),
        EnvelopeChannelRole::RecipientDelivery
    );
    assert_eq!(pop_captured.event.level, Level::INFO);
    assert_eq!(pop_captured.event.fields.str_field("outcome"), Some("ok"));
    assert_eq!(
        pop_captured.event.fields.str_field("operation"),
        Some("verify_pop")
    );
    assert_eq!(
        pop_captured.event.fields.str_field("channel_role"),
        Some("recipient_delivery")
    );
    assert_eq!(
        pop_captured.event.fields.str_field("verified_pop_algebra"),
        Some(EnvelopeAlgebraIdentifier::ModuleLweCat5.name())
    );

    assert_eq!(wrap_captured.outcome.operation(), EnvelopeOperation::Wrap);
    assert_eq!(wrap_captured.event.level, Level::INFO);
    assert_eq!(wrap_captured.event.fields.str_field("outcome"), Some("ok"));
    assert_eq!(
        wrap_captured.event.fields.str_field("operation"),
        Some("wrap")
    );
    assert_eq!(
        wrap_captured.event.fields.str_field("channel_role"),
        Some("pairwise_device_pairing")
    );
    assert_eq!(
        wrap_captured
            .event
            .fields
            .str_field("wrapped_envelope_form"),
        Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync.name())
    );
    assert_eq!(
        wrap_captured
            .event
            .fields
            .str_field("wrap_coins_commit_mode"),
        Some(SingleUseCommitMode::OutputEmission.name())
    );
    assert_eq!(
        wrap_captured
            .event
            .fields
            .str_field("wrap_coins_commit_scope"),
        Some(SingleUseScope::Unscoped.name())
    );
    assert!(
        !wrap_captured
            .span
            .fields
            .contains_substring("WRAP_SUCCESS_SECRET_COIN_32BYTES")
    );
    assert!(
        !wrap_captured
            .event
            .fields
            .contains_substring("WRAP_SUCCESS_SECRET_COIN_32BYTES")
    );

    assert_eq!(
        unwrap_captured.outcome.operation(),
        EnvelopeOperation::Unwrap
    );
    assert_eq!(unwrap_captured.event.level, Level::INFO);
    assert_eq!(
        unwrap_captured.event.fields.str_field("outcome"),
        Some("ok")
    );
    assert_eq!(
        unwrap_captured.event.fields.str_field("operation"),
        Some("unwrap")
    );
    assert_eq!(
        unwrap_captured.event.fields.str_field("channel_role"),
        Some("pairwise_device_pairing")
    );
    assert_eq!(
        unwrap_captured
            .event
            .fields
            .str_field("synced_secrets_form"),
        Some(PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle.name())
    );
} // call_envelope_emits_secret_free_info_events_across_verify_pop_wrap_and_unwrap
