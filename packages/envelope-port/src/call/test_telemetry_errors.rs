//! Unit tests proving [`super::call_envelope`] `"envelope_port.call"` structured `tracing::warn!` error-outcome events across `MemberSource` and `FamilyRefusal` (`ReplayedFailure` and `LiveLeaseConflict`) propagation with zero secret or opaque-error leakage.

use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};
use std::future::ready;
use std::sync::{Arc, Mutex, PoisonError};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    SettlementOutcomeNarrowing, SettlementOutcomePayload,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MlKem1024PairwiseWrapCoinsViewOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_ml_kem_1024_pairwise_wrap_coins_view, build_wrap_coins_product,
};
use tracing::Level;

use crate::declaration::{
    EnvelopeIdentifier, EnvelopeOperation, EnvelopeStagePlanParams,
    PairwiseUnwrapPlanParamsOverrides, PairwiseWrapPlanParamsOverrides,
    build_pairwise_unwrap_plan_params, build_pairwise_wrap_plan_params,
};
use crate::error::{
    EnvelopeDisposition, EnvelopeError, EnvelopeInfallibleErrorCause,
    EnvelopeInfallibleErrorParams, EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs,
};
use crate::port::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
    EnvelopeUnwrapCallFuture, EnvelopeUnwrapInput, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
    EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
    EnvelopeWrapCallFuture, EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapParams,
    EnvelopeWrapPayload, IEnvelopePort, PairwiseUnwrapInputOverrides, PairwiseWrapInputOverrides,
    build_pairwise_unwrap_input, build_pairwise_wrap_input,
};

use super::test_telemetry_harness::{CallTelemetrySubscriber, ExpectedSpanFields};
use super::{
    EnvelopeCallDepsOverrides, EnvelopeCallInput, EnvelopeCallInvocation,
    EnvelopeCallParamsOverrides, EnvelopeCallPayloadOverrides, EnvelopePortHandle,
    build_envelope_call_deps, build_envelope_call_params, build_envelope_call_payload,
    call_envelope,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SecretBearingEnvelopeMemberError(&'static str);

impl Display for SecretBearingEnvelopeMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "member_secret_failure({})", self.0)
    }
}

impl std::error::Error for SecretBearingEnvelopeMemberError {}

struct QueuedErrorEnvelopePort {
    queued_unwrap_error: Mutex<Option<EnvelopeError>>,
}

impl QueuedErrorEnvelopePort {
    fn unsupported(operation: EnvelopeOperation) -> EnvelopeError {
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    }
}

impl IEnvelopePort for QueuedErrorEnvelopePort {
    fn generate_keys<'a>(
        &'a self,
        _params: EnvelopeGenerateKeysParams,
        _payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a> {
        Box::pin(ready(Err(Self::unsupported(
            EnvelopeOperation::GenerateKeys,
        ))))
    }

    fn verify_pop<'a>(
        &'a self,
        _params: EnvelopeVerifyPopParams,
        _payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a> {
        Box::pin(ready(Err(Self::unsupported(EnvelopeOperation::VerifyPop))))
    }

    fn wrap<'a>(
        &'a self,
        _params: EnvelopeWrapParams,
        payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a> {
        let unconsumed_single_use_inputs = match payload.invocation {
            EnvelopeWrapInvocation::Fresh(boxed_wrap) => match *boxed_wrap {
                EnvelopeWrapInput::RecipientDelivery(input) => {
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(input.wrap_coins)
                }
                EnvelopeWrapInput::PairwiseDevicePairing(input) => {
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(input.wrap_coins)
                }
            },
            EnvelopeWrapInvocation::ResumeByKey => EnvelopeUnconsumedSingleUseInputs::empty(),
        };
        let error = EnvelopeError::new(EnvelopeInfallibleErrorParams::PreEffectFailure {
            cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(
                SecretBearingEnvelopeMemberError("OPAQUE_MEMBER_ERROR_SECRET_32BYT"),
            )),
            unconsumed_single_use_inputs,
        });
        Box::pin(ready(Err(error)))
    }

    fn unwrap<'a>(
        &'a self,
        _params: EnvelopeUnwrapParams,
        _payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        let queued = self
            .queued_unwrap_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| Self::unsupported(EnvelopeOperation::Unwrap));
        Box::pin(ready(Err(queued)))
    }
}

/// Covers: CR-04, IW-05, BRANCH-CALL-DISPATCH-WRAP, BRANCH-CALL-DISPATCH-UNWRAP
/// Contract: call_envelope surfaces member Err(EnvelopeError) outcomes unchanged while emitting secret-free WARN events inside "envelope_port.call" carrying canonical disposition, cause_kind ("member_source" with absent refusal_detail, or "family_refusal" with canonical refusal_detail), and unconsumed_single_use_count, without dumping opaque MemberSource Display/Debug strings or secret bytes.
/// Arrange: a QueuedErrorEnvelopePort registered under MlKem1024 returning PreEffectFailure MemberSource(SecretBearingEnvelopeMemberError("OPAQUE_MEMBER_ERROR_SECRET_32BYT")) with recovered WrapCoinsProduct on Wrap, SettledPostEffectFailure ReplayedFailure on first Unwrap, and AmbiguousInFlightFailure LiveLeaseConflict on second Unwrap.
/// Act: invoke and poll call_envelope across the Wrap MemberSource failure and both Unwrap FamilyRefusal failures inside CallTelemetrySubscriber::capture_err_call.
/// Assert: Wrap failure equals whole expected PreEffectFailure MemberSource EnvelopeError, downcasts by reference to SecretBearingEnvelopeMemberError, recovers WrapCoinsProduct by move, records cause_kind "member_source", omits refusal_detail, records unconsumed_single_use_count 1, and omits "OPAQUE_MEMBER_ERROR_SECRET_32BYT" and wrap-coin secret bytes; both Unwrap failures equal their expected ReplayedFailure and LiveLeaseConflict errors and emit exact canonical WARN metadata with unconsumed_single_use_count 0.
#[test]
fn call_envelope_emits_secret_free_warn_events_on_member_source_and_family_refusal_errors() {
    // Arrange
    let port = Arc::new(QueuedErrorEnvelopePort {
        queued_unwrap_error: Mutex::new(None),
    });
    let port_handle: EnvelopePortHandle = port.clone();
    let deps = build_envelope_call_deps(EnvelopeCallDepsOverrides {
        members: Some(BTreeMap::from([(
            EnvelopeIdentifier::MlKem1024,
            port_handle,
        )])),
    });

    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x9A_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0xBC_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: None,
    });
    let expected_run_key = "9a".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "bc".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );
    let expected_span = ExpectedSpanFields {
        run_key: &expected_run_key,
        stage_id: &expected_stage_id,
        member_id: "ml_kem_1024",
    };

    let secret_coin = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(b"MEMBER_ERR_PAIRWISE_COIN_32BYTES".to_vec()),
    });
    let wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
                transcript_digest: None,
                hedged_mlkem_coin_m: Some(secret_coin.clone()),
            }),
        )),
    });
    let expected_recovered_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_wrap_coins_view(
                    MlKem1024PairwiseWrapCoinsViewOverrides {
                        transcript_digest: None,
                        hedged_mlkem_coin_m: Some(secret_coin),
                    },
                ),
            )),
        });
    let wrap_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
            build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides::default()),
        )),
    });
    let wrap_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: Some(key),
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::PairwiseDevicePairing(
                build_pairwise_wrap_input(PairwiseWrapInputOverrides {
                    wrap_coins: Some(wrap_coins),
                    ..PairwiseWrapInputOverrides::default()
                }),
            ))),
        ))),
    });

    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
            observed_at_unix_millis: None,
            observed_fact_bytes: None,
        });
    let settlement_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: None,
            fencing_token: None,
            settled_at_unix_millis: None,
            payload: Some(SettlementOutcomePayload::ObservedSettlement(observation)),
        });
    let SettlementOutcomeNarrowing::ObservedSettlement(replayed_outcome) =
        settlement_envelope.into_narrowing()
    else {
        panic!("expected ObservedSettlement narrowing");
    };
    let queued_replayed = EnvelopeError::new(EnvelopeInfallibleErrorParams::ReplayedFailure {
        disposition: EnvelopeDisposition::SettledPostEffectFailure,
        outcome: replayed_outcome.clone(),
    });
    let expected_replayed = EnvelopeError::new(EnvelopeInfallibleErrorParams::ReplayedFailure {
        disposition: EnvelopeDisposition::SettledPostEffectFailure,
        outcome: replayed_outcome,
    });
    let unwrap_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseUnwrap(
            build_pairwise_unwrap_plan_params(PairwiseUnwrapPlanParamsOverrides::default()),
        )),
    });

    // Act
    let member_captured = CallTelemetrySubscriber::capture_err_call(&expected_span, || {
        call_envelope(&deps, wrap_params, wrap_payload)
    });

    *port
        .queued_unwrap_error
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(queued_replayed);
    let replayed_captured = CallTelemetrySubscriber::capture_err_call(&expected_span, || {
        call_envelope(
            &deps,
            unwrap_params,
            build_envelope_call_payload(EnvelopeCallPayloadOverrides {
                idempotency_key: Some(key),
                invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
                    EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(
                        build_pairwise_unwrap_input(PairwiseUnwrapInputOverrides::default()),
                    )),
                ))),
            }),
        )
    });

    *port
        .queued_unwrap_error
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(EnvelopeError::new(
        EnvelopeInfallibleErrorParams::AmbiguousInFlightFailure {
            cause: EnvelopeInfallibleErrorCause::LiveLeaseConflict,
        },
    ));
    let lease_captured = CallTelemetrySubscriber::capture_err_call(&expected_span, || {
        call_envelope(
            &deps,
            unwrap_params,
            build_envelope_call_payload(EnvelopeCallPayloadOverrides {
                idempotency_key: Some(key),
                invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
                    EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(
                        build_pairwise_unwrap_input(PairwiseUnwrapInputOverrides::default()),
                    )),
                ))),
            }),
        )
    });

    // Assert
    let expected_member_err = EnvelopeError::new(EnvelopeInfallibleErrorParams::PreEffectFailure {
        cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(
            SecretBearingEnvelopeMemberError("OPAQUE_MEMBER_ERROR_SECRET_32BYT"),
        )),
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            }),
        ),
    });
    assert_eq!(member_captured.outcome, expected_member_err);
    assert_eq!(
        member_captured
            .outcome
            .downcast_member_source_ref::<SecretBearingEnvelopeMemberError>(),
        Some(&SecretBearingEnvelopeMemberError(
            "OPAQUE_MEMBER_ERROR_SECRET_32BYT"
        ))
    );
    assert_eq!(
        member_captured.outcome.into_unconsumed_wrap_coins(),
        Some(expected_recovered_coins)
    );
    assert_eq!(member_captured.event.level, Level::WARN);
    assert_eq!(
        member_captured.event.fields.str_field("outcome"),
        Some("err")
    );
    assert_eq!(
        member_captured.event.fields.str_field("disposition"),
        Some("pre_effect_failure")
    );
    assert_eq!(
        member_captured.event.fields.str_field("cause_kind"),
        Some("member_source")
    );
    assert_eq!(
        member_captured.event.fields.str_field("refusal_detail"),
        None
    );
    assert_eq!(
        member_captured
            .event
            .fields
            .u64_field("unconsumed_single_use_count"),
        Some(1)
    );
    assert!(
        !member_captured
            .span
            .fields
            .contains_substring("OPAQUE_MEMBER_ERROR_SECRET_32BYT")
    );
    assert!(
        !member_captured
            .event
            .fields
            .contains_substring("OPAQUE_MEMBER_ERROR_SECRET_32BYT")
    );
    assert!(
        !member_captured
            .event
            .fields
            .contains_substring("MEMBER_ERR_PAIRWISE_COIN_32BYTES")
    );

    assert_eq!(replayed_captured.outcome, expected_replayed);
    assert_eq!(replayed_captured.event.level, Level::WARN);
    assert_eq!(
        replayed_captured.event.fields.str_field("disposition"),
        Some("settled_post_effect_failure")
    );
    assert_eq!(
        replayed_captured.event.fields.str_field("cause_kind"),
        Some("family_refusal")
    );
    assert_eq!(
        replayed_captured.event.fields.str_field("refusal_detail"),
        Some("replayed_failure")
    );
    assert_eq!(
        replayed_captured
            .event
            .fields
            .str_field("replayed_record_version"),
        Some("v1")
    );
    assert_eq!(
        replayed_captured
            .event
            .fields
            .str_field("replayed_fact_kind"),
        Some("deadline_elapsed_unfulfilled")
    );
    assert_eq!(
        replayed_captured
            .event
            .fields
            .u64_field("unconsumed_single_use_count"),
        Some(0)
    );

    let expected_lease_err =
        EnvelopeError::new(EnvelopeInfallibleErrorParams::AmbiguousInFlightFailure {
            cause: EnvelopeInfallibleErrorCause::LiveLeaseConflict,
        });
    assert_eq!(lease_captured.outcome, expected_lease_err);
    assert_eq!(lease_captured.event.level, Level::WARN);
    assert_eq!(
        lease_captured.event.fields.str_field("disposition"),
        Some("ambiguous_in_flight_failure")
    );
    assert_eq!(
        lease_captured.event.fields.str_field("cause_kind"),
        Some("family_refusal")
    );
    assert_eq!(
        lease_captured.event.fields.str_field("refusal_detail"),
        Some("live_lease_conflict")
    );
    assert_eq!(
        lease_captured
            .event
            .fields
            .u64_field("unconsumed_single_use_count"),
        Some(0)
    );
} // call_envelope_emits_secret_free_warn_events_on_member_source_and_family_refusal_errors
