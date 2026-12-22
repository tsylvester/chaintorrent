//! Concrete-independent test-only [`ISubmissionPort`] fixture with injectable fault modes and synchronous future poller for [`super`] unit tests.

use std::future::Future;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, build_observed_service_settlement,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentReceiptParams,
    build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorReceiptParams;

use crate::declaration::{
    QuotaAllowanceReceiptParams, SponsorshipEnvelopeReceiptParams, SubmissionDeduplicationKey,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclaration, SubmissionOperationKind, SubmissionReceipt,
    SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor, SubmissionReceiptView,
    SubmissionSettlementStatus, SubmissionSlotIdentifier,
};
use crate::error::{
    PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
    SampleSubmissionMemberErrorOverrides, SubmissionError, SubmissionMemberErrorOutcome,
    TypedSubmissionMemberErrorParams, TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
    ValueRefusalRecoveryAction, build_sample_submission_member_error,
};
use crate::port::{
    ISubmissionPort, SubmissionAbsentStatus, SubmissionInvocationEnvelope,
    SubmissionObservedRefusal, SubmissionOutput, SubmissionPendingStatus, SubmissionPortFuture,
    SubmissionPortParams, SubmissionPortPayload,
};

/// Polls a ready future synchronously without waiting on real time or starting a runtime.
pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut boxed = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match boxed.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("test future resolved to Pending instead of Ready"),
    }
}

/// Injectable behavior mode for [`TestSubmissionAdapter`] exercising producer and consumer contract failure paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestAdapterBehavior {
    /// Fully conforming adapter decoding all inputs via receipt decoders and emitting conforming receipts/statuses.
    Conforming,
    /// Returns a `SampleSubmissionMemberError` opaque source on every invocation.
    AlwaysMemberError,
    /// Emits `SubmissionOutput::Pending` even on `SubmitIntent`.
    ReturnPendingOnSubmit,
    /// Emits `SubmissionOutput::Absent` on `QueryReceipt` (valid) and conforming receipts otherwise.
    ReturnAbsentOnQuery,
    /// Emits `SubmissionOutput::ObservedRefusal` on `QueryReceipt` (valid) and conforming receipts otherwise.
    ReturnObservedRefusalOnQuery,
    /// Emits a receipt with the wrong [`SubmissionReceiptFormDescriptor`] on `SubmitIntent`.
    WrongReceiptFormOnSubmit,
    /// Emits a receipt whose `identifier` disagrees with the declaration.
    WrongIdentifierInReceipt,
    /// Emits a receipt consuming nonzero sponsorship units exceeding `plan_params.max_sponsor_units()`.
    ExcessSponsorUnitsInReceipt,
    /// Accepts malformed `SignedIntentProduct` / `TlsProfileDescriptor` / `SponsorshipEnvelope` / `QuotaAllowance` encodings instead of refusing them.
    AcceptMalformedInputs,
    /// Refuses malformed inputs with `PreEffectFailure` instead of `ValueRefusal`.
    WrongDispositionOnMalformed,
    /// Refuses malformed inputs with `ValueRefusal` while dropping the unconsumed `SignedIntentProduct`.
    DropSingleUseOnMalformed,
    /// Refuses malformed inputs with `ValueRefusal` while substituting a different `SignedIntentProduct`.
    CorruptSingleUseOnMalformed,
}

/// Concrete-independent in-memory [`ISubmissionPort`] fixture parameterized by [`SubmissionMemberDeclaration`] and [`TestAdapterBehavior`].
pub(super) struct TestSubmissionAdapter {
    declaration: SubmissionMemberDeclaration,
    behavior: TestAdapterBehavior,
    invocations: AtomicUsize,
}

impl TestSubmissionAdapter {
    pub(super) fn new(
        declaration: SubmissionMemberDeclaration,
        behavior: TestAdapterBehavior,
    ) -> Self {
        Self {
            declaration,
            behavior,
            invocations: AtomicUsize::new(0),
        }
    }

    pub(super) fn invocation_count(&self) -> usize {
        self.invocations.load(Ordering::SeqCst)
    }
}

fn value_refusal(
    identifier: SubmissionIdentifier,
    slot: SubmissionSlotIdentifier,
    unconsumed_signed_intent: Option<
        protocol_products::intent_and_voucher_forms::SignedIntentProduct,
    >,
) -> SubmissionError {
    SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
        refusal: TypedSubmissionRefusal::PreEffect {
            disposition: PreEffectSubmissionDisposition::ValueRefusal,
            identifier: Some(identifier),
            detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal { slot },
            unconsumed_signed_intent,
        },
    })
}

fn malformed_failure_for_behavior(
    behavior: TestAdapterBehavior,
    identifier: SubmissionIdentifier,
    slot: SubmissionSlotIdentifier,
    signed_intent: Option<protocol_products::intent_and_voucher_forms::SignedIntentProduct>,
) -> SubmissionError {
    match behavior {
        TestAdapterBehavior::WrongDispositionOnMalformed => {
            SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
                refusal: TypedSubmissionRefusal::PreEffect {
                    disposition: PreEffectSubmissionDisposition::PreEffectFailure,
                    identifier: Some(identifier),
                    detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal { slot },
                    unconsumed_signed_intent: signed_intent,
                },
            })
        }
        TestAdapterBehavior::DropSingleUseOnMalformed => value_refusal(identifier, slot, None),
        TestAdapterBehavior::CorruptSingleUseOnMalformed => {
            let replacement_form = match signed_intent.as_ref().map(|s| s.form_descriptor()) {
                Some(SignedIntentFormDescriptor::PqNativeMlDsa87) => {
                    SignedIntentFormDescriptor::PqNativeMlDsa87
                }
                Some(SignedIntentFormDescriptor::EvmEip712) | None => {
                    SignedIntentFormDescriptor::EvmEip712
                }
            };
            let corrupted = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(replacement_form),
                view: None,
            });
            value_refusal(identifier, slot, Some(corrupted))
        }
        TestAdapterBehavior::Conforming
        | TestAdapterBehavior::AlwaysMemberError
        | TestAdapterBehavior::ReturnPendingOnSubmit
        | TestAdapterBehavior::ReturnAbsentOnQuery
        | TestAdapterBehavior::ReturnObservedRefusalOnQuery
        | TestAdapterBehavior::WrongReceiptFormOnSubmit
        | TestAdapterBehavior::WrongIdentifierInReceipt
        | TestAdapterBehavior::ExcessSponsorUnitsInReceipt
        | TestAdapterBehavior::AcceptMalformedInputs => {
            value_refusal(identifier, slot, signed_intent)
        }
    }
}

fn build_receipt_for_plan(
    declaration: &SubmissionMemberDeclaration,
    behavior: TestAdapterBehavior,
    params: &SubmissionPortParams,
    deduplication_key: SubmissionDeduplicationKey,
) -> SubmissionOutput {
    let observed_at = NonZeroU64::MIN.saturating_add(1_700_000_010_000);
    if behavior == TestAdapterBehavior::ReturnPendingOnSubmit
        && params.plan_params.operation_kind() == SubmissionOperationKind::SubmitIntent
    {
        return SubmissionOutput::Pending(SubmissionPendingStatus {
            identifier: declaration.identifier(),
            deduplication_key,
            observed_tier: None,
            observed_at_unix_millis: observed_at,
        });
    }
    if params.plan_params.operation_kind() == SubmissionOperationKind::QueryReceipt {
        if behavior == TestAdapterBehavior::ReturnAbsentOnQuery {
            return SubmissionOutput::Absent(SubmissionAbsentStatus {
                identifier: declaration.identifier(),
                deduplication_key,
                observed_at_unix_millis: observed_at,
            });
        }
        if behavior == TestAdapterBehavior::ReturnObservedRefusalOnQuery {
            return SubmissionOutput::ObservedRefusal(SubmissionObservedRefusal {
                identifier: declaration.identifier(),
                deduplication_key,
                observation: build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            });
        }
    }

    let (form_descriptor, finality_mode, settlement_status) = if behavior
        == TestAdapterBehavior::WrongReceiptFormOnSubmit
        && params.plan_params.operation_kind() == SubmissionOperationKind::SubmitIntent
    {
        match params.plan_params.finality_mode() {
            SubmissionFinalityMode::Terminal => (
                SubmissionReceiptFormDescriptor::ConfirmedSettlement,
                SubmissionFinalityMode::Resumable,
                SubmissionSettlementStatus::ConfirmedAtTier,
            ),
            SubmissionFinalityMode::Compensable | SubmissionFinalityMode::Resumable => (
                SubmissionReceiptFormDescriptor::OnChainCommit,
                SubmissionFinalityMode::Terminal,
                SubmissionSettlementStatus::BroadcastCommitted,
            ),
        }
    } else {
        match params.plan_params.finality_mode() {
            SubmissionFinalityMode::Compensable => (
                SubmissionReceiptFormDescriptor::ProvisionalReservation,
                SubmissionFinalityMode::Compensable,
                match params.plan_params.operation_kind() {
                    SubmissionOperationKind::CompensateProvisional => {
                        SubmissionSettlementStatus::Compensated
                    }
                    SubmissionOperationKind::FinalizeProvisional => {
                        SubmissionSettlementStatus::Finalized
                    }
                    SubmissionOperationKind::SubmitIntent
                    | SubmissionOperationKind::QueryReceipt => {
                        SubmissionSettlementStatus::ProvisionalReserved
                    }
                },
            ),
            SubmissionFinalityMode::Terminal => (
                SubmissionReceiptFormDescriptor::OnChainCommit,
                SubmissionFinalityMode::Terminal,
                SubmissionSettlementStatus::BroadcastCommitted,
            ),
            SubmissionFinalityMode::Resumable => (
                SubmissionReceiptFormDescriptor::ConfirmedSettlement,
                SubmissionFinalityMode::Resumable,
                SubmissionSettlementStatus::ConfirmedAtTier,
            ),
        }
    };

    let identifier = if behavior == TestAdapterBehavior::WrongIdentifierInReceipt {
        match declaration.identifier() {
            SubmissionIdentifier::SelfFunded => SubmissionIdentifier::Paymaster,
            SubmissionIdentifier::Paymaster | SubmissionIdentifier::Relayer => {
                SubmissionIdentifier::SelfFunded
            }
        }
    } else {
        declaration.identifier()
    };

    let sponsorship_units_consumed = match params.plan_params.funding_mode() {
        SubmissionFundingMode::SelfFunded => 0,
        SubmissionFundingMode::Sponsored => {
            if behavior == TestAdapterBehavior::ExcessSponsorUnitsInReceipt {
                params.plan_params.max_sponsor_units().saturating_add(1)
            } else {
                params.plan_params.max_sponsor_units().min(1)
            }
        }
    };

    let receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
        form_descriptor,
        view: SubmissionReceiptView {
            identifier,
            funding_mode: params.plan_params.funding_mode(),
            finality_mode,
            settlement_status,
            settlement_tier: params.plan_params.minimum_confirmation_tier(),
            deduplication_key,
            tx_or_operation_id: [0x9A_u8; BYTES64_IDENTIFIER_BYTES],
            settled_at_unix_millis: observed_at.get(),
            sponsorship_units_consumed,
        },
    })
    .expect("test adapter constructs valid SubmissionReceipt");
    SubmissionOutput::Receipt(receipt)
}

impl ISubmissionPort for TestSubmissionAdapter {
    fn invoke<'a>(
        &'a self,
        params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let id = self.declaration.identifier();
        if self.behavior == TestAdapterBehavior::AlwaysMemberError {
            let unconsumed_signed_intent = match payload.envelope {
                SubmissionInvocationEnvelope::Fresh(fresh) => Some(fresh.signed_intent),
                SubmissionInvocationEnvelope::ResumeByKey(_) => None,
            };
            let err = SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
                identifier: id,
                member_source: Box::new(build_sample_submission_member_error(
                    SampleSubmissionMemberErrorOverrides {
                        label: Some("injected-member-failure".to_owned()),
                    },
                )),
                outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                    recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
                    unconsumed_signed_intent,
                },
            });
            return Box::pin(async move { Err(err) });
        }

        match payload.envelope {
            SubmissionInvocationEnvelope::Fresh(fresh) => {
                if self.behavior == TestAdapterBehavior::AcceptMalformedInputs {
                    let dedup = crate::declaration::build_submission_deduplication_key(
                        crate::declaration::SubmissionDeduplicationKeyConstructorParamsOverrides {
                            chain_id: Some(params.plan_params.target_chain_id().clone()),
                            ..Default::default()
                        },
                    );
                    let out =
                        build_receipt_for_plan(&self.declaration, self.behavior, &params, dedup);
                    return Box::pin(async move { Ok(out) });
                }

                let intent_view =
                    match fresh
                        .signed_intent
                        .decode_receipt(SignedIntentReceiptParams {
                            accepted_form: params.plan_params.signed_intent_form(),
                        }) {
                        Ok(view) => view,
                        Err(_) => {
                            let err = malformed_failure_for_behavior(
                                self.behavior,
                                id,
                                SubmissionSlotIdentifier::SignedIntent,
                                Some(fresh.signed_intent),
                            );
                            return Box::pin(async move { Err(err) });
                        }
                    };
                if fresh
                    .tls_profile
                    .decode_receipt(TlsProfileDescriptorReceiptParams {
                        accepted_form: params.plan_params.tls_profile_form(),
                    })
                    .is_err()
                {
                    let err = malformed_failure_for_behavior(
                        self.behavior,
                        id,
                        SubmissionSlotIdentifier::TlsProfile,
                        Some(fresh.signed_intent),
                    );
                    return Box::pin(async move { Err(err) });
                }
                if let (Some(env), Some(expected_form)) = (
                    fresh.sponsorship_envelope.as_ref(),
                    params.plan_params.sponsorship_envelope_form(),
                ) && env
                    .decode_receipt(SponsorshipEnvelopeReceiptParams {
                        accepted_form: expected_form,
                    })
                    .is_err()
                {
                    let err = malformed_failure_for_behavior(
                        self.behavior,
                        id,
                        SubmissionSlotIdentifier::SponsorshipEnvelope,
                        Some(fresh.signed_intent),
                    );
                    return Box::pin(async move { Err(err) });
                }
                if let (Some(quota), Some(expected_form)) = (
                    fresh.quota_allowance.as_ref(),
                    params.plan_params.quota_allowance_form(),
                ) && quota
                    .decode_receipt(QuotaAllowanceReceiptParams {
                        accepted_form: expected_form,
                    })
                    .is_err()
                {
                    let err = malformed_failure_for_behavior(
                        self.behavior,
                        id,
                        SubmissionSlotIdentifier::QuotaAllowance,
                        Some(fresh.signed_intent),
                    );
                    return Box::pin(async move { Err(err) });
                }
                let dedup = match SubmissionDeduplicationKey::from_signed_intent_view(&intent_view)
                {
                    Ok(key) => key,
                    Err(_) => {
                        let err = value_refusal(
                            id,
                            SubmissionSlotIdentifier::SignedIntent,
                            Some(fresh.signed_intent),
                        );
                        return Box::pin(async move { Err(err) });
                    }
                };
                let out = build_receipt_for_plan(&self.declaration, self.behavior, &params, dedup);
                Box::pin(async move { Ok(out) })
            }
            SubmissionInvocationEnvelope::ResumeByKey(keyed) => {
                if self.behavior != TestAdapterBehavior::AcceptMalformedInputs
                    && keyed
                        .tls_profile
                        .decode_receipt(TlsProfileDescriptorReceiptParams {
                            accepted_form: params.plan_params.tls_profile_form(),
                        })
                        .is_err()
                {
                    let err = malformed_failure_for_behavior(
                        self.behavior,
                        id,
                        SubmissionSlotIdentifier::TlsProfile,
                        None,
                    );
                    return Box::pin(async move { Err(err) });
                }
                let out = build_receipt_for_plan(
                    &self.declaration,
                    self.behavior,
                    &params,
                    keyed.deduplication_key,
                );
                Box::pin(async move { Ok(out) })
            }
        }
    }
}
