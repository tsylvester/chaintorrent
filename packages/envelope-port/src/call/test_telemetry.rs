//! Unit tests for [`super::call_envelope`] `"envelope_port.call"` span correlation fields, pre-dispatch refusal events, and `.await` suspension span release.

use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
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
    PairwiseWrapPlanParamsOverrides, build_pairwise_wrap_plan_params,
};
use crate::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs,
};
use crate::port::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysOutput, EnvelopeGenerateKeysParams,
    EnvelopeGenerateKeysPayload, EnvelopeUnwrapCallFuture, EnvelopeUnwrapInput,
    EnvelopeUnwrapParams, EnvelopeUnwrapPayload, EnvelopeVerifyPopCallFuture,
    EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload, EnvelopeWrapCallFuture, EnvelopeWrapInput,
    EnvelopeWrapParams, EnvelopeWrapPayload, IEnvelopePort, PairwiseWrapInputOverrides,
    RecipientGenerateKeysOutputOverrides, RecipientUnwrapInputOverrides, build_pairwise_wrap_input,
    build_recipient_generate_keys_output, build_recipient_unwrap_input,
};

use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::test_telemetry_harness::{
    CallTelemetrySubscriber, EXPECTED_ENVELOPE_CALL_SPAN_NAME, ExpectedSpanFields,
};
use super::{
    EnvelopeCallDepsOverrides, EnvelopeCallInput, EnvelopeCallInvocation, EnvelopeCallOutput,
    EnvelopeCallParamsOverrides, EnvelopeCallPayloadOverrides, EnvelopeCallReturn,
    EnvelopeMemberMap, EnvelopePortHandle, build_envelope_call_deps, build_envelope_call_params,
    build_envelope_call_payload, call_envelope,
};

/// Covers: CR-04, IW-05, BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER
/// Contract: call_envelope executes an unselected-identifier refusal inside a "envelope_port.call" info_span carrying lowercase-hex run_key, "<scope_kind>:<lowercase_hex_stage_identity_digest>" stage_id, and canonical member_id, emitting a secret-free WARN event with duration_micros, disposition "value_refusal", cause_kind "family_refusal", refusal_detail "unselected_identifier", and unconsumed_single_use_count 1 while recovering move-only WrapCoinsProduct.
/// Arrange: an EnvelopeCallDeps registering only MlweCat5, a StageExecution StageIdempotencyKey (0x12 correlation_id, 0x34 stage_identity_digest), and an unselected MlKem1024 PairwiseWrap call carrying move-only WrapCoinsProduct with ASCII secret marker "TELEMETRY_UNSELECTED_COIN_32BYTE".
/// Act: invoke and poll call_envelope inside CallTelemetrySubscriber::capture_err_call.
/// Assert: returns whole-equal ValueRefusal UnselectedIdentifier EnvelopeError recovering the exact WrapCoinsProduct by move, records "envelope_port.call" INFO span with exact (run_key, stage_id, member_id) and zero Debug fields, and emits one child WARN event with unselected_identifier metadata, unconsumed_single_use_count 1, and zero leaked secret bytes.
#[test]
fn call_envelope_emits_span_and_warn_event_on_unselected_identifier_with_wrap_coins_recovery() {
    // Arrange
    let deps = TestConcreteEnvelopePort::build_deps_for(
        EnvelopeIdentifier::MlweCat5,
        TestPortFaultMode::Compliant,
    );
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x12_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x34_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: None,
        });
    let secret_coin = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(b"TELEMETRY_UNSELECTED_COIN_32BYTE".to_vec()),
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
    let params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
            build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides::default()),
        )),
    });
    let payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: Some(idempotency_key),
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::PairwiseDevicePairing(
                build_pairwise_wrap_input(PairwiseWrapInputOverrides {
                    wrap_coins: Some(wrap_coins),
                    ..PairwiseWrapInputOverrides::default()
                }),
            ))),
        ))),
    });
    let expected_run_key = "12".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "34".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );
    let expected_span = ExpectedSpanFields {
        run_key: &expected_run_key,
        stage_id: &expected_stage_id,
        member_id: "ml_kem_1024",
    };

    // Act
    let captured = CallTelemetrySubscriber::capture_err_call(&expected_span, || {
        call_envelope(&deps, params, payload)
    });

    // Assert
    let expected_err = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
        cause: EnvelopeInfallibleErrorCause::UnselectedIdentifier {
            identifier: EnvelopeIdentifier::MlKem1024,
        },
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            }),
        ),
    });
    assert_eq!(captured.outcome, expected_err);
    assert_eq!(
        captured.outcome.into_unconsumed_wrap_coins(),
        Some(expected_recovered_coins)
    );
    assert_eq!(captured.event.level, Level::WARN);
    assert_eq!(captured.event.fields.str_field("outcome"), Some("err"));
    assert_eq!(
        captured.event.fields.str_field("disposition"),
        Some("value_refusal")
    );
    assert_eq!(
        captured.event.fields.str_field("cause_kind"),
        Some("family_refusal")
    );
    assert_eq!(
        captured.event.fields.str_field("refusal_detail"),
        Some("unselected_identifier")
    );
    assert_eq!(
        captured.event.fields.str_field("refused_member_id"),
        Some("ml_kem_1024")
    );
    assert_eq!(
        captured
            .event
            .fields
            .u64_field("unconsumed_single_use_count"),
        Some(1)
    );
    assert_eq!(
        captured
            .event
            .fields
            .str_field("unconsumed_wrap_coins_form"),
        Some("wrap_coins_ml_kem_1024_pairwise_secret_sync")
    );
    assert!(
        !captured
            .span
            .fields
            .contains_substring("TELEMETRY_UNSELECTED_COIN_32BYTE")
    );
    assert!(
        !captured
            .event
            .fields
            .contains_substring("TELEMETRY_UNSELECTED_COIN_32BYTE")
    );
} // call_envelope_emits_span_and_warn_event_on_unselected_identifier_with_wrap_coins_recovery

/// Covers: CR-04, IW-05, BRANCH-CALL-REFUSE-OPERATION-MISMATCH
/// Contract: call_envelope refuses cross-operation (plan_params, Fresh(input)) pairs ahead of port dispatch inside "envelope_port.call", emitting a structured WARN event carrying duration_micros, disposition "value_refusal", cause_kind "family_refusal", refusal_detail "receipt_form_refusal", receipt_refusal_reason "operation_mismatch", canonical expected/received operation spellings, and unconsumed_single_use_count 0 on non-Wrap inputs.
/// Arrange: a NeverResolve registered MlweCat5 port, an InnerFamilyCall StageIdempotencyKey (0xAB correlation_id, 0xCD stage_identity_digest), and a RecipientGenerateKeys plan paired with a RecipientUnwrap input.
/// Act: invoke and poll call_envelope inside CallTelemetrySubscriber::capture_err_call.
/// Assert: resolves immediately without polling NeverResolve to the whole expected OperationMismatch EnvelopeError with None for unconsumed wrap coins, records "envelope_port.call" INFO span with lowercase-hex InnerFamilyCall fields, and emits one child WARN event with operation_mismatch metadata and unconsumed_single_use_count 0.
#[test]
fn call_envelope_emits_span_and_warn_event_on_operation_mismatch_without_polling_member() {
    // Arrange
    let deps = TestConcreteEnvelopePort::build_deps_for(
        EnvelopeIdentifier::MlweCat5,
        TestPortFaultMode::NeverResolve,
    );
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
            correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: None,
        });
    let params = build_envelope_call_params(EnvelopeCallParamsOverrides::default());
    let payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: Some(idempotency_key),
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(
                build_recipient_unwrap_input(RecipientUnwrapInputOverrides::default()),
            )),
        ))),
    });
    let expected_run_key = "ab".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "inner_family_call:{}",
        "cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );
    let expected_span = ExpectedSpanFields {
        run_key: &expected_run_key,
        stage_id: &expected_stage_id,
        member_id: "mlwe_cat5",
    };

    // Act
    let captured = CallTelemetrySubscriber::capture_err_call(&expected_span, || {
        call_envelope(&deps, params, payload)
    });

    // Assert
    let expected_err = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
        cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
            reason: EnvelopeReceiptRefusalReason::OperationMismatch {
                expected_operation: EnvelopeOperation::GenerateKeys,
                received_operation: EnvelopeOperation::Unwrap,
            },
        },
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
    });
    assert_eq!(captured.outcome, expected_err);
    assert_eq!(captured.outcome.into_unconsumed_wrap_coins(), None);
    assert_eq!(captured.event.level, Level::WARN);
    assert_eq!(captured.event.fields.str_field("outcome"), Some("err"));
    assert_eq!(
        captured.event.fields.str_field("disposition"),
        Some("value_refusal")
    );
    assert_eq!(
        captured.event.fields.str_field("cause_kind"),
        Some("family_refusal")
    );
    assert_eq!(
        captured.event.fields.str_field("refusal_detail"),
        Some("receipt_form_refusal")
    );
    assert_eq!(
        captured.event.fields.str_field("receipt_refusal_reason"),
        Some("operation_mismatch")
    );
    assert_eq!(
        captured.event.fields.str_field("expected_operation"),
        Some("generate_keys")
    );
    assert_eq!(
        captured.event.fields.str_field("received_operation"),
        Some("unwrap")
    );
    assert_eq!(
        captured
            .event
            .fields
            .u64_field("unconsumed_single_use_count"),
        Some(0)
    );
    assert_eq!(
        captured
            .event
            .fields
            .str_field("unconsumed_wrap_coins_form"),
        None
    );
} // call_envelope_emits_span_and_warn_event_on_operation_mismatch_without_polling_member

struct YieldOnceFuture {
    yielded: bool,
}

impl Future for YieldOnceFuture {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

struct YieldOnceGenerateKeysPort;

impl YieldOnceGenerateKeysPort {
    fn unsupported(operation: EnvelopeOperation) -> EnvelopeError {
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    }
}

impl IEnvelopePort for YieldOnceGenerateKeysPort {
    fn generate_keys<'a>(
        &'a self,
        _params: EnvelopeGenerateKeysParams,
        _payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a> {
        Box::pin(async move {
            YieldOnceFuture { yielded: false }.await;
            Ok(EnvelopeGenerateKeysOutput::RecipientDelivery(
                build_recipient_generate_keys_output(
                    RecipientGenerateKeysOutputOverrides::default(),
                ),
            ))
        })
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
        _payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a> {
        Box::pin(ready(Err(Self::unsupported(EnvelopeOperation::Wrap))))
    }

    fn unwrap<'a>(
        &'a self,
        _params: EnvelopeUnwrapParams,
        _payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        Box::pin(ready(Err(Self::unsupported(EnvelopeOperation::Unwrap))))
    }
}

struct SuspensionTelemetryObservation {
    pre_enter: usize,
    pre_stack_empty: bool,
    first_poll: Poll<EnvelopeCallReturn>,
    mid_enter_count: usize,
    mid_exit_count: usize,
    mid_stack_empty: bool,
    mid_events_empty: bool,
    second_poll: Poll<EnvelopeCallReturn>,
}

/// Covers: CR-04, IW-05, BRANCH-CALL-DISPATCH-GENERATE-KEYS
/// Contract: call_envelope attaches the "envelope_port.call" boundary span across EnvelopeCallFuture via tracing::Instrument::instrument so zero span guard remains entered before polling or across a Poll::Pending .await suspension, emitting the structured INFO outcome event only upon Poll::Ready completion.
/// Arrange: an EnvelopeCallDeps registering YieldOnceGenerateKeysPort under MlweCat5, default RecipientGenerateKeys EnvelopeCallParams and EnvelopeCallPayload, and a scoped CallTelemetrySubscriber.
/// Act: inside CallTelemetrySubscriber::with_captured_default, construct EnvelopeCallFuture, inspect pre-poll span state, poll once to Poll::Pending, inspect mid-suspension span and event state, and poll a second time to Poll::Ready(Ok(_)) before dropping the future.
/// Assert: pre-poll enter_count is 0 with empty active_stack; Poll::Pending suspension has enter_count == 1, exit_count == 1, empty active_stack, and zero events; Poll::Ready completion resolves to the built RecipientDelivery GenerateKeys EnvelopeCallOutput, finishes with enter_count == exit_count and empty active_stack, and emits one child INFO outcome event carrying duration_micros, outcome "ok", operation "generate_keys", channel_role "recipient_delivery", and generated_public_key_form "envelope_public_key_module_lwe_cat5_recipient".
#[test]
fn call_envelope_releases_span_across_pending_await_suspension_and_emits_info_on_completion() {
    // Arrange
    let mut members = EnvelopeMemberMap::new();
    let yielding_handle: EnvelopePortHandle = Arc::new(YieldOnceGenerateKeysPort);
    members.insert(EnvelopeIdentifier::MlweCat5, yielding_handle);
    let deps = build_envelope_call_deps(EnvelopeCallDepsOverrides {
        members: Some(members),
    });
    let params = build_envelope_call_params(EnvelopeCallParamsOverrides::default());
    let payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides::default());
    let subscriber = CallTelemetrySubscriber::new();

    // Act
    let observed = CallTelemetrySubscriber::with_captured_default(&subscriber, || {
        let mut fut = call_envelope(&deps, params, payload);
        let pre_enter = subscriber
            .spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&1)
            .expect("envelope_port.call span registered on call_envelope")
            .enter_count;
        let pre_stack_empty = subscriber
            .active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        let mut cx = Context::from_waker(Waker::noop());
        let first_poll = fut.as_mut().poll(&mut cx);
        let mid_span = subscriber
            .spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&1)
            .cloned()
            .expect("span present during Poll::Pending suspension");
        let mid_stack_empty = subscriber
            .active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        let mid_events_empty = subscriber
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        let second_poll = fut.as_mut().poll(&mut cx);
        drop(fut);
        SuspensionTelemetryObservation {
            pre_enter,
            pre_stack_empty,
            first_poll,
            mid_enter_count: mid_span.enter_count,
            mid_exit_count: mid_span.exit_count,
            mid_stack_empty,
            mid_events_empty,
            second_poll,
        }
    });

    // Assert
    assert_eq!(observed.pre_enter, 0);
    assert!(observed.pre_stack_empty);
    assert_eq!(observed.first_poll, Poll::Pending);
    assert_eq!(observed.mid_enter_count, 1);
    assert_eq!(observed.mid_exit_count, 1);
    assert!(observed.mid_stack_empty);
    assert!(observed.mid_events_empty);
    assert_eq!(
        observed.second_poll,
        Poll::Ready(Ok(EnvelopeCallOutput::GenerateKeys(
            EnvelopeGenerateKeysOutput::RecipientDelivery(build_recipient_generate_keys_output(
                RecipientGenerateKeysOutputOverrides::default(),
            ))
        )))
    );

    let final_stack_empty = subscriber
        .active_stack
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_empty();
    assert!(final_stack_empty);
    let spans = subscriber
        .spans
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let final_span = spans.get(&1).expect("final recorded span");
    assert_eq!(final_span.name, EXPECTED_ENVELOPE_CALL_SPAN_NAME);
    assert!(final_span.enter_count >= 2);
    assert_eq!(final_span.enter_count, final_span.exit_count);
    assert!(final_span.fields.debug_fields.is_empty());

    let events = subscriber
        .events
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].level, Level::INFO);
    assert_eq!(events[0].parent_span_id, Some(1));
    assert!(events[0].fields.debug_fields.is_empty());
    assert!(events[0].fields.u64_field("duration_micros").is_some());
    assert_eq!(events[0].fields.str_field("outcome"), Some("ok"));
    assert_eq!(
        events[0].fields.str_field("operation"),
        Some("generate_keys")
    );
    assert_eq!(
        events[0].fields.str_field("channel_role"),
        Some("recipient_delivery")
    );
    assert_eq!(
        events[0].fields.str_field("generated_public_key_form"),
        Some("envelope_public_key_module_lwe_cat5_recipient")
    );
} // call_envelope_releases_span_across_pending_await_suspension_and_emits_info_on_completion
