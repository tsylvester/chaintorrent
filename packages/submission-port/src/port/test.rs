//! Unit tests proving `dyn ISubmissionPort` object-safe dispatchability, move-only payload and single-use recovery semantics, sponsored and keyed-resume envelopes, and metadata-only `Debug` rendering in [`super`].

use std::error::Error;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    build_observed_service_settlement,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, EvmSignedIntentViewOverrides,
    MAX_SECP256K1_SIGNATURE_BYTES, PqSignedIntentViewOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentView,
    build_caip2_chain_id, build_evm_signed_intent_view, build_pq_signed_intent_view,
    build_signed_intent_product,
};
use protocol_products::key_commitment::ML_DSA_87_SIGNATURE_BYTES;

use crate::declaration::{
    QuotaAllowanceConstructorParamsOverrides, QuotaAllowanceFormDescriptor,
    SponsorshipEnvelopeConstructorParamsOverrides, SponsorshipEnvelopeFormDescriptor,
    SubmissionDeduplicationKeyConstructorParamsOverrides, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionReceiptConstructorParamsOverrides, SubmissionReceiptFormDescriptor,
    SubmissionReceiptViewOverrides, SubmissionSettlementStatus, build_quota_allowance,
    build_sponsorship_envelope, build_submission_deduplication_key,
    build_submission_plan_parameters, build_submission_receipt, build_submission_receipt_view,
};
use crate::error::{
    PreEffectRecoveryAction, SampleSubmissionMemberError, SampleSubmissionMemberErrorOverrides,
    SubmissionDisposition, SubmissionError, SubmissionMemberErrorOutcome, SubmissionRecoveryAction,
    TypedSubmissionMemberErrorParams, build_sample_submission_member_error,
    build_typed_submission_member_error_params,
};

use super::interface::{
    ISubmissionPort, SubmissionAbsentStatus, SubmissionFreshInput, SubmissionInvocationEnvelope,
    SubmissionKeyedRequest, SubmissionObservedRefusal, SubmissionOutput, SubmissionPendingStatus,
    SubmissionPortFuture, SubmissionPortParams, SubmissionPortPayload, SubmissionPortReturn,
};
use super::mock::{
    SubmissionAbsentStatusOverrides, SubmissionFreshInputOverrides,
    SubmissionKeyedRequestOverrides, SubmissionObservedRefusalOverrides,
    SubmissionPendingStatusOverrides, SubmissionPortParamsOverrides,
    SubmissionPortPayloadOverrides, build_submission_absent_status, build_submission_fresh_input,
    build_submission_keyed_request, build_submission_observed_refusal,
    build_submission_pending_status, build_submission_port_params, build_submission_port_payload,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_send_sync_unsized<T: Send + Sync + ?Sized>() {}

fn assert_send<T: Send>() {}

fn poll_ready(mut future: SubmissionPortFuture<'_>) -> SubmissionPortReturn {
    assert_send::<SubmissionPortFuture<'_>>();
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => unreachable!("synchronous test port future resolves immediately"),
    }
}

enum ProbeMode {
    ReturnOutput(Box<SubmissionOutput>),
    ReturnPreEffectMemberFailure(SampleSubmissionMemberError),
}

struct DispatchProbePort {
    mode: ProbeMode,
}

impl ISubmissionPort for DispatchProbePort {
    fn invoke<'a>(
        &'a self,
        _params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        Box::pin(async move {
            match &self.mode {
                ProbeMode::ReturnOutput(output) => Ok(output.as_ref().clone()),
                ProbeMode::ReturnPreEffectMemberFailure(member_error) => {
                    let recovered_intent = match payload.envelope {
                        SubmissionInvocationEnvelope::Fresh(fresh) => Some(fresh.signed_intent),
                        SubmissionInvocationEnvelope::ResumeByKey(_) => None,
                    };
                    Err(SubmissionError::from_typed_member_source(
                        TypedSubmissionMemberErrorParams {
                            identifier: SubmissionIdentifier::SelfFunded,
                            member_source: Box::new(member_error.clone()),
                            outcome: SubmissionMemberErrorOutcome::PreEffectFailure {
                                recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
                                unconsumed_signed_intent: recovered_intent,
                            },
                        },
                    ))
                }
            }
        })
    }
}

/// Covers: LC-13, RO-02, XA-11, X33
/// Contract: `dyn ISubmissionPort` is `Send + Sync` object-safe, all owned port types satisfy `Send + Sync + 'static`, `Fresh` `SelfFunded` dispatch returns exact `SubmissionOutput::Receipt`, and pre-effect member failure returns exact `SubmissionError` with downcastable opaque member source and intact recovered move-only `SignedIntentProduct`.
/// Arrange: two `DispatchProbePort` instances behind `Box<dyn ISubmissionPort>` (one returning a `SelfFunded` `OnChainCommit` receipt, one failing pre-effect with `SampleSubmissionMemberError`), `SelfFunded` `NonzeroPaidNative` `SubmissionPortParams`, and two identical `Fresh` `SubmissionPortPayload` instances.
/// Act: invoke both boxed `dyn ISubmissionPort` trait objects and poll each `Send` `SubmissionPortFuture` to completion.
/// Assert: `Send + Sync` bounds hold on `dyn ISubmissionPort` and all nine owned types, the succeeding call returns the exact expected `SubmissionOutput::Receipt`, and the failing call equals the whole expected `SubmissionError`, downcasts `SampleSubmissionMemberError` by reference, and recovers the exact unconsumed `SignedIntentProduct` by move.
#[test]
fn dyn_submission_port_dispatches_self_funded_fresh_submit_and_recovers_unconsumed_intent() {
    // Arrange
    assert_send_sync_unsized::<dyn ISubmissionPort>();
    assert_send_sync_static::<SubmissionPortParams>();
    assert_send_sync_static::<SubmissionFreshInput>();
    assert_send_sync_static::<SubmissionKeyedRequest>();
    assert_send_sync_static::<SubmissionInvocationEnvelope>();
    assert_send_sync_static::<SubmissionPortPayload>();
    assert_send_sync_static::<SubmissionPendingStatus>();
    assert_send_sync_static::<SubmissionAbsentStatus>();
    assert_send_sync_static::<SubmissionObservedRefusal>();
    assert_send_sync_static::<SubmissionOutput>();

    let expected_receipt =
        build_submission_receipt(SubmissionReceiptConstructorParamsOverrides::default());
    let expected_output = SubmissionOutput::Receipt(expected_receipt);
    let ok_port: Box<dyn ISubmissionPort> = Box::new(DispatchProbePort {
        mode: ProbeMode::ReturnOutput(Box::new(expected_output.clone())),
    });
    let member_error = build_sample_submission_member_error(SampleSubmissionMemberErrorOverrides {
        label: Some("simulated-pre-broadcast-timeout".to_owned()),
    });
    let err_port: Box<dyn ISubmissionPort> = Box::new(DispatchProbePort {
        mode: ProbeMode::ReturnPreEffectMemberFailure(member_error.clone()),
    });
    let params = build_submission_port_params(SubmissionPortParamsOverrides::default());
    let ok_payload = build_submission_port_payload(SubmissionPortPayloadOverrides::default());
    let err_payload = build_submission_port_payload(SubmissionPortPayloadOverrides::default());
    let expected_recovered_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_error = SubmissionError::from_typed_member_source(
        build_typed_submission_member_error_params(Default::default()),
    );

    // Act
    let ok_outcome = poll_ready(ok_port.invoke(params.clone(), ok_payload));
    let err_outcome = poll_ready(err_port.invoke(params, err_payload));

    // Assert
    assert_eq!(ok_outcome, Ok(expected_output));
    let actual_error = match err_outcome {
        Ok(_) => unreachable!("error probe port always returns Err"),
        Err(err) => err,
    };
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.disposition(),
        SubmissionDisposition::PreEffectFailure
    );
    assert_eq!(
        actual_error.recovery_action(),
        SubmissionRecoveryAction::CorrectInputAndRetry
    );
    let downcasted = actual_error
        .source()
        .and_then(|source| source.downcast_ref::<SampleSubmissionMemberError>());
    assert_eq!(downcasted, Some(&member_error));
    let recovery_split = actual_error.into_recovery_split();
    assert_eq!(
        recovery_split.unconsumed_signed_intent,
        Some(expected_recovered_intent)
    );
    assert_eq!(
        recovery_split
            .error_without_input
            .unconsumed_signed_intent_form(),
        None
    );
} // dyn_submission_port_dispatches_self_funded_fresh_submit_and_recovers_unconsumed_intent

/// Covers: RO-01, LC07, LC-13, XA-11, X33
/// Contract: `SubmissionPortParams` and `SubmissionFreshInput` carry `Sponsored` `ZeroPricedFreePath` plan parameters with `BaseErc4337Paymaster` and `ChainPqNativeMlDsa87` sponsorship envelopes and `QuotaAllowance` products across `dyn ISubmissionPort::invoke`.
/// Arrange: a `Base` `Paymaster` sponsored invocation and a `Chain_PQ` `Relayer` sponsored invocation paired with matching `ProvisionalReservation` receipts behind `Box<dyn ISubmissionPort>`.
/// Act: dispatch both sponsored invocations through `dyn ISubmissionPort::invoke` and poll each returned future.
/// Assert: both invocations succeed with their exact expected sponsored `SubmissionOutput::Receipt` values carrying non-zero consumed sponsorship units.
#[test]
fn dyn_submission_port_dispatches_sponsored_fresh_submit_with_sponsorship_and_quota() {
    // Arrange
    let base_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
            sponsorship_envelope_form: Some(Some(
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            )),
            quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::PeriodicAllowedActions)),
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            max_sponsor_units: Some(25_000),
            ..Default::default()
        });
    let base_fresh = build_submission_fresh_input(SubmissionFreshInputOverrides {
        sponsorship_envelope: Some(Some(build_sponsorship_envelope(
            SponsorshipEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                view: None,
            },
        ))),
        quota_allowance: Some(Some(build_quota_allowance(
            QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicAllowedActions),
                view: None,
            },
        ))),
        ..Default::default()
    });
    let base_expected = SubmissionOutput::Receipt(build_submission_receipt(
        SubmissionReceiptConstructorParamsOverrides {
            form_descriptor: Some(SubmissionReceiptFormDescriptor::ProvisionalReservation),
            view: Some(build_submission_receipt_view(
                SubmissionReceiptViewOverrides {
                    identifier: Some(SubmissionIdentifier::Paymaster),
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    settlement_status: Some(SubmissionSettlementStatus::ProvisionalReserved),
                    sponsorship_units_consumed: Some(1_500),
                    ..Default::default()
                },
            )),
        },
    ));
    let base_port: Box<dyn ISubmissionPort> = Box::new(DispatchProbePort {
        mode: ProbeMode::ReturnOutput(Box::new(base_expected.clone())),
    });

    let pq_chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            target_chain_id: Some(pq_chain_id.clone()),
            signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
            sponsorship_envelope_form: Some(Some(
                SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            )),
            quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::AllowedActions)),
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            max_sponsor_units: Some(30_000),
            ..Default::default()
        });
    let pq_fresh = build_submission_fresh_input(SubmissionFreshInputOverrides {
        signed_intent: Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            },
        )),
        sponsorship_envelope: Some(Some(build_sponsorship_envelope(
            SponsorshipEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87),
                view: None,
            },
        ))),
        quota_allowance: Some(Some(build_quota_allowance(
            QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
                view: None,
            },
        ))),
        ..Default::default()
    });
    let pq_dedup =
        build_submission_deduplication_key(SubmissionDeduplicationKeyConstructorParamsOverrides {
            chain_id: Some(pq_chain_id),
            ..Default::default()
        });
    let pq_expected = SubmissionOutput::Receipt(build_submission_receipt(
        SubmissionReceiptConstructorParamsOverrides {
            form_descriptor: Some(SubmissionReceiptFormDescriptor::ProvisionalReservation),
            view: Some(build_submission_receipt_view(
                SubmissionReceiptViewOverrides {
                    identifier: Some(SubmissionIdentifier::Relayer),
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    settlement_status: Some(SubmissionSettlementStatus::ProvisionalReserved),
                    deduplication_key: Some(pq_dedup),
                    sponsorship_units_consumed: Some(2_200),
                    ..Default::default()
                },
            )),
        },
    ));
    let pq_port: Box<dyn ISubmissionPort> = Box::new(DispatchProbePort {
        mode: ProbeMode::ReturnOutput(Box::new(pq_expected.clone())),
    });

    // Act
    let base_outcome = poll_ready(base_port.invoke(
        build_submission_port_params(SubmissionPortParamsOverrides {
            plan_params: Some(base_plan),
        }),
        build_submission_port_payload(SubmissionPortPayloadOverrides {
            envelope: Some(SubmissionInvocationEnvelope::Fresh(base_fresh)),
            ..Default::default()
        }),
    ));
    let pq_outcome = poll_ready(pq_port.invoke(
        build_submission_port_params(SubmissionPortParamsOverrides {
            plan_params: Some(pq_plan),
        }),
        build_submission_port_payload(SubmissionPortPayloadOverrides {
            envelope: Some(SubmissionInvocationEnvelope::Fresh(pq_fresh)),
            ..Default::default()
        }),
    ));

    // Assert
    assert_eq!(base_outcome, Ok(base_expected));
    assert_eq!(pq_outcome, Ok(pq_expected));
} // dyn_submission_port_dispatches_sponsored_fresh_submit_with_sponsorship_and_quota

/// Covers: LC-13, XA-11, X33
/// Contract: `SubmissionInvocationEnvelope::ResumeByKey` dispatches unleased `QueryReceipt` (`fencing_token: None`) across `dyn ISubmissionPort` and returns all four `SubmissionOutput` variants (`Receipt`, `Pending` with `Some(Included)` and `None` tier, `Absent`, and data-only `ObservedRefusal`).
/// Arrange: `QueryReceipt` `Resumable` `SubmissionPortParams`, unleased `ResumeByKey` `SubmissionPortPayload`, and five `SubmissionOutput` variants covering `ConfirmedSettlement`, `Pending` with `Some(Included)`, `Pending` with `None`, `Absent`, and `ObservedRefusal`.
/// Act: invoke a `Box<dyn ISubmissionPort>` for each expected output case and poll each returned `Send` future to completion.
/// Assert: every case returns its exact expected `SubmissionOutput` variant with nonzero timestamps and zero reconstructed error objects.
#[test]
fn dyn_submission_port_dispatches_resume_by_key_across_query_receipt_outputs() {
    // Arrange
    let query_params = build_submission_port_params(SubmissionPortParamsOverrides {
        plan_params: Some(build_submission_plan_parameters(
            SubmissionPlanParametersConstructorParamsOverrides {
                operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                finality_mode: Some(SubmissionFinalityMode::Resumable),
                ..Default::default()
            },
        )),
    });
    let expected_outputs = [
        SubmissionOutput::Receipt(build_submission_receipt(
            SubmissionReceiptConstructorParamsOverrides {
                form_descriptor: Some(SubmissionReceiptFormDescriptor::ConfirmedSettlement),
                view: None,
            },
        )),
        SubmissionOutput::Pending(build_submission_pending_status(
            SubmissionPendingStatusOverrides::default(),
        )),
        SubmissionOutput::Pending(build_submission_pending_status(
            SubmissionPendingStatusOverrides {
                observed_tier: Some(None),
                ..Default::default()
            },
        )),
        SubmissionOutput::Absent(build_submission_absent_status(
            SubmissionAbsentStatusOverrides::default(),
        )),
        SubmissionOutput::ObservedRefusal(build_submission_observed_refusal(
            SubmissionObservedRefusalOverrides {
                observation: Some(build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
    ];

    // Act
    let actual_outputs: Vec<SubmissionPortReturn> = expected_outputs
        .iter()
        .map(|expected| {
            let port: Box<dyn ISubmissionPort> = Box::new(DispatchProbePort {
                mode: ProbeMode::ReturnOutput(Box::new(expected.clone())),
            });
            let payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
                fencing_token: Some(None),
                input_fingerprint: Some(None),
                envelope: Some(SubmissionInvocationEnvelope::ResumeByKey(
                    build_submission_keyed_request(SubmissionKeyedRequestOverrides::default()),
                )),
                ..Default::default()
            });
            poll_ready(port.invoke(query_params.clone(), payload))
        })
        .collect();

    // Assert
    for (actual, expected) in actual_outputs.into_iter().zip(expected_outputs) {
        assert_eq!(actual, Ok(expected));
    }
} // dyn_submission_port_dispatches_resume_by_key_across_query_receipt_outputs

/// Covers: LC-13, XA-11, X33
/// Contract: `Debug` formatting of `SubmissionFreshInput`, `SubmissionInvocationEnvelope::Fresh`, and `SubmissionPortPayload` renders `SignedIntentFormDescriptor` without exposing call-payload or signature bytes.
/// Arrange: both `EvmEip712` and `PqNativeMlDsa87` `SubmissionPortPayload` instances whose `SignedIntentProduct` views embed distinctive sentinel call-payload (`0xFE, 0xDC, 0xBA, 0x98`) and signature (`0xED`) byte patterns.
/// Act: format each `SubmissionFreshInput`, `SubmissionInvocationEnvelope`, and `SubmissionPortPayload` with `{:?}`.
/// Assert: each `Debug` string contains the expected `SignedIntentFormDescriptor` variant name and never contains the decimal or hexadecimal sentinel payload or signature byte sequences.
#[test]
fn fresh_input_and_payload_debug_render_form_descriptors_without_payload_or_signature_bytes() {
    // Arrange
    let sentinel_payload = vec![0xFE_u8, 0xDC, 0xBA, 0x98, 0x76, 0x54];
    let evm_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                call_payload: Some(sentinel_payload.clone()),
                signature_bytes: Some(vec![0xED_u8; MAX_SECP256K1_SIGNATURE_BYTES]),
                ..Default::default()
            },
        ))),
    });
    let pq_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        view: Some(SignedIntentView::PqNativeMlDsa87(
            build_pq_signed_intent_view(PqSignedIntentViewOverrides {
                call_payload: Some(sentinel_payload),
                signature_bytes: Some(vec![0xED_u8; ML_DSA_87_SIGNATURE_BYTES]),
                ..Default::default()
            }),
        )),
    });
    let cases = [(evm_intent, "EvmEip712"), (pq_intent, "PqNativeMlDsa87")];

    // Act
    let rendered_cases: Vec<(&str, [String; 3])> = cases
        .into_iter()
        .map(|(signed_intent, expected_descriptor)| {
            let fresh = build_submission_fresh_input(SubmissionFreshInputOverrides {
                signed_intent: Some(signed_intent),
                ..Default::default()
            });
            let fresh_debug = format!("{fresh:?}");
            let envelope = SubmissionInvocationEnvelope::Fresh(fresh);
            let envelope_debug = format!("{envelope:?}");
            let payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
                envelope: Some(envelope),
                ..Default::default()
            });
            let payload_debug = format!("{payload:?}");
            (
                expected_descriptor,
                [fresh_debug, envelope_debug, payload_debug],
            )
        })
        .collect();

    // Assert
    for (expected_descriptor, rendered_strings) in rendered_cases {
        for rendered in rendered_strings {
            assert!(rendered.contains(expected_descriptor));
            assert!(!rendered.contains("254, 220, 186, 152"));
            assert!(!rendered.contains("237, 237, 237, 237"));
            assert!(!rendered.contains("fedcba98"));
            assert!(!rendered.contains("edededed"));
        }
    }
} // fresh_input_and_payload_debug_render_form_descriptors_without_payload_or_signature_bytes
