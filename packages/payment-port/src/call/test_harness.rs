//! Private `#[cfg(test)]` deterministic future poller and configurable in-memory [`IPaymentPort`] test harness for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    SettlementOutcomeRecordVersion, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseCommitReceipt, SingleUseCommitReceiptOverrides, SingleUseFormDescriptor,
    build_single_use_commit_receipt,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, EntitlementIdReceiptParams, EntitlementIdView,
    IntervalIndexReceiptParams, PaymentAssetId, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, SignedIntentProduct};

use crate::declaration::{
    CheckedPaymentAmount, PaymentCallEnvelope, PaymentCallPayload, PaymentFreshInput,
    PaymentIdentifier, PaymentLockId, PaymentLockLifecycleState, PaymentLockReceipt,
    PaymentLockReceiptOverrides, PaymentLockStatusQuery, PaymentLockStatusSnapshot,
    PaymentMemberDeclaration, PaymentOperationKind, PaymentRefundReceipt, PaymentReleaseReceipt,
    PaymentSettlementOutput, PublishedLockExpiryWindow, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParams, build_payment_lock_receipt,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentMemberErrorParams, PaymentReceiptSlot,
    PaymentRefusalDetail, PaymentRefusalErrorParams, StubPaymentMemberErrorOverrides,
    build_stub_payment_member_error,
};
use crate::port::{
    IPaymentPort, PaymentPortInvokeFuture, PaymentPortLockStatusFuture, PaymentPortParams,
};

pub(super) use super::test_harness_faults::HarnessFault;
use super::test_harness_faults::{apply_output_faults, validate_fresh_slots};

/// Polls an immediately ready future once with a noop waker without blocking or spawning an executor.
pub(super) fn poll_ready<F: Future>(future: F) -> Result<F::Output, &'static str> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned: Pin<Box<F>> = Box::pin(future);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err("expected immediately ready test future"),
    }
}

type DeliveryReplayKey = (Caip2ChainId, EntitlementIdFormDescriptor, Vec<u8>, u64, u64);

struct HarnessState {
    locks: BTreeMap<PaymentLockId, (PaymentLockLifecycleState, PublishedLockExpiryWindow)>,
    settled: BTreeMap<ExecutionStageIdempotencyKey, PaymentSettlementOutput>,
    spent_delivery_intervals: BTreeSet<DeliveryReplayKey>,
}

/// Configurable strict in-memory [`IPaymentPort`] test harness.
pub(super) struct HarnessPaymentPort {
    pub(super) declaration: PaymentMemberDeclaration,
    pub(super) min_payment_amount: CheckedPaymentAmount,
    pub(super) max_payment_amount: CheckedPaymentAmount,
    pub(super) fault: HarnessFault,
    invoke_calls: AtomicUsize,
    state: Mutex<HarnessState>,
}

impl HarnessPaymentPort {
    pub(super) fn new(
        declaration: PaymentMemberDeclaration,
        min_payment_amount: CheckedPaymentAmount,
        max_payment_amount: CheckedPaymentAmount,
        fault: HarnessFault,
    ) -> Self {
        Self {
            declaration,
            min_payment_amount,
            max_payment_amount,
            fault,
            invoke_calls: AtomicUsize::new(0),
            state: Mutex::new(HarnessState {
                locks: BTreeMap::new(),
                settled: BTreeMap::new(),
                spent_delivery_intervals: BTreeSet::new(),
            }),
        }
    }

    pub(super) fn invoke_call_count(&self) -> usize {
        self.invoke_calls.load(Ordering::SeqCst)
    }

    fn make_refusal(
        &self,
        disposition: PaymentDisposition,
        operation_kind: PaymentOperationKind,
        lock_id: PaymentLockId,
        expected_slot: PaymentReceiptSlot,
        unconsumed: Option<UnconsumedPaymentInputs>,
    ) -> PaymentError {
        let kept_unconsumed = if self.fault == HarnessFault::DropUnconsumedOnRefusal {
            None
        } else {
            unconsumed
        };
        let effective_disposition = if self.fault == HarnessFault::WrongDispositionOnMalformed
            && disposition == PaymentDisposition::ValueRefusal
        {
            PaymentDisposition::PreEffectFailure
        } else {
            disposition
        };
        match PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
            disposition: effective_disposition,
            member_id: Some(self.declaration.member_id),
            operation_kind: Some(operation_kind),
            lock_id: Some(lock_id),
            detail: PaymentRefusalDetail::ReceiptFormRefusal { expected_slot },
            unconsumed_inputs: kept_unconsumed,
        }) {
            Ok(err) => err,
            Err(_) => unreachable!("harness refusal parameters satisfy PaymentError invariants"),
        }
    }

    fn make_member_err(
        &self,
        disposition: PaymentDisposition,
        operation_kind: PaymentOperationKind,
        lock_id: PaymentLockId,
        detail: &str,
        unconsumed: Option<UnconsumedPaymentInputs>,
    ) -> PaymentError {
        let kept_unconsumed = if self.fault == HarnessFault::DropUnconsumedOnRefusal
            || !disposition.admits_unconsumed_input_recovery()
        {
            None
        } else {
            unconsumed
        };
        match PaymentError::try_from_member_source(PaymentMemberErrorParams {
            disposition,
            member_id: Some(self.declaration.member_id),
            operation_kind: Some(operation_kind),
            lock_id: Some(lock_id),
            source: Box::new(build_stub_payment_member_error(
                StubPaymentMemberErrorOverrides {
                    member_id: Some(self.declaration.member_id),
                    operation_kind: Some(operation_kind),
                    detail: Some(detail.to_owned()),
                },
            )),
            unconsumed_inputs: kept_unconsumed,
        }) {
            Ok(err) => err,
            Err(_) => {
                unreachable!("harness member error parameters satisfy PaymentError invariants")
            }
        }
    }

    fn commit_intent(&self, intent: SignedIntentProduct) -> SingleUseCommitReceipt {
        let fallback_form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 64,
        };
        let mut receipt = intent
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            })
            .unwrap_or_else(|_| {
                build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                    form_descriptor: Some(fallback_form),
                    ..SingleUseCommitReceiptOverrides::default()
                })
            });
        if self.fault == HarnessFault::CorruptReceiptCommitKind {
            receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                    declared_byte_length: 64,
                }),
                ..SingleUseCommitReceiptOverrides::default()
            });
        }
        receipt
    }

    fn other_payment_asset(&self) -> PaymentAssetId {
        let form = match self.declaration.member_id {
            PaymentIdentifier::Native => PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            PaymentIdentifier::ContractAsset => PaymentAssetIdFormDescriptor::Caip19Native,
        };
        build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        })
    }

    fn asset_is_admitted(&self, asset: &PaymentAssetId) -> bool {
        self.declaration
            .admitted_payment_assets
            .values()
            .any(|admitted| admitted == asset)
    }
}

impl IPaymentPort for HarnessPaymentPort {
    fn invoke<'a>(
        &'a self,
        params: PaymentPortParams,
        payload: PaymentCallPayload,
    ) -> PaymentPortInvokeFuture<'a> {
        let _ = self.invoke_calls.fetch_add(1, Ordering::SeqCst);
        let plan = params.plan_params;
        Box::pin(async move {
            let lock_id = payload.envelope.lock_id();
            let op = payload.envelope.operation_kind();
            if let HarnessFault::ReturnMemberError(disposition) = self.fault {
                let unconsumed = payload.envelope.try_into_unconsumed_inputs();
                return Err(self.make_member_err(
                    disposition,
                    op,
                    lock_id,
                    "injected harness member failure",
                    unconsumed,
                ));
            }
            match payload.envelope {
                PaymentCallEnvelope::Fresh(fresh) => {
                    if self.fault == HarnessFault::FailFreshUnexpectedly {
                        return Err(self.make_member_err(
                            PaymentDisposition::PreEffectFailure,
                            op,
                            lock_id,
                            "injected unexpected fresh failure",
                            Some(fresh.into_unconsumed_inputs()),
                        ));
                    }
                    let input_form = fresh.input_form();
                    if self.fault != HarnessFault::AcceptUnacceptedInputForm
                        && !self.declaration.accepted_input_forms.contains(&input_form)
                    {
                        return Err(self.make_refusal(
                            PaymentDisposition::ValueRefusal,
                            op,
                            lock_id,
                            PaymentReceiptSlot::InputForm,
                            Some(fresh.into_unconsumed_inputs()),
                        ));
                    }
                    if self.fault != HarnessFault::AcceptUnboundAsset
                        && !self.asset_is_admitted(&plan.payment_asset_id)
                    {
                        return Err(self.make_refusal(
                            PaymentDisposition::ValueRefusal,
                            op,
                            lock_id,
                            PaymentReceiptSlot::PaymentAsset,
                            Some(fresh.into_unconsumed_inputs()),
                        ));
                    }
                    if self.fault != HarnessFault::AcceptOutOfBoundExpiryCap
                        && plan.max_lock_expiry_window_seconds
                            > self.declaration.max_lock_expiry_window_seconds
                    {
                        return Err(self.make_member_err(
                            PaymentDisposition::ValueRefusal,
                            op,
                            lock_id,
                            "expiry window cap exceeds member declaration",
                            Some(fresh.into_unconsumed_inputs()),
                        ));
                    }
                    if self.fault != HarnessFault::AcceptOutOfBoundDeadline
                        && plan.call_deadline_millis > self.declaration.max_call_deadline_millis
                    {
                        return Err(self.make_member_err(
                            PaymentDisposition::ValueRefusal,
                            op,
                            lock_id,
                            "call deadline exceeds member declaration",
                            Some(fresh.into_unconsumed_inputs()),
                        ));
                    }
                    let amount = fresh.amount();
                    if self.fault != HarnessFault::AcceptOutOfBoundAmount
                        && (amount < self.min_payment_amount || amount > self.max_payment_amount)
                    {
                        return Err(self.make_member_err(
                            PaymentDisposition::ValueRefusal,
                            op,
                            lock_id,
                            "amount outside configured bounds",
                            Some(fresh.into_unconsumed_inputs()),
                        ));
                    }
                    if self.fault != HarnessFault::AcceptMalformedInput
                        && let Some(bad_slot) = validate_fresh_slots(&fresh)
                    {
                        return Err(self.make_refusal(
                            PaymentDisposition::ValueRefusal,
                            op,
                            lock_id,
                            bad_slot,
                            Some(fresh.into_unconsumed_inputs()),
                        ));
                    }

                    let version = plan.outcome_record_version;
                    let envelope = build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            record_version: Some(version),
                            fencing_token: Some(payload.context.fencing_token),
                            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
                        },
                    );
                    let digest = build_keyed_digest(KeyedDigestOverrides::default());
                    let output = match *fresh {
                        PaymentFreshInput::Lock(req) => {
                            let commit_receipt = self.commit_intent(req.buyer_signed_intent);
                            if let Ok(mut guard) = self.state.lock() {
                                let _ = guard.locks.insert(
                                    req.lock_id,
                                    (
                                        PaymentLockLifecycleState::ProvisionalLocked,
                                        req.expiry_window,
                                    ),
                                );
                            }
                            PaymentSettlementOutput::Locked(Box::new(PaymentLockReceipt {
                                output_form: req.input_form.expected_output_form(version),
                                lock_id: req.lock_id,
                                payment_asset_id: req.payment_asset_id,
                                amount: req.amount,
                                buyer_principal: req.buyer_principal,
                                seller_principal: req.seller_principal,
                                entitlement_id: req.entitlement_id,
                                expiry_window: req.expiry_window,
                                settled_tier: plan.minimum_settlement_tier,
                                single_use_commit_receipt: commit_receipt,
                                settlement_digest: digest,
                                outcome_envelope: envelope,
                            }))
                        }
                        PaymentFreshInput::Release(req) => {
                            let replay_key: Option<DeliveryReplayKey> = req
                                .entitlement_id
                                .decode_receipt(EntitlementIdReceiptParams {
                                    accepted_form: req.input_form.entitlement_form(),
                                })
                                .ok()
                                .and_then(|ent_view| {
                                    let ent_bytes = match ent_view {
                                        EntitlementIdView::EvmUint256(v) => v.bytes.to_vec(),
                                        EntitlementIdView::ProtocolBytes64(v) => v.bytes.to_vec(),
                                    };
                                    let old_iv = req
                                        .old_interval
                                        .decode_receipt(IntervalIndexReceiptParams {
                                            accepted_form: req.old_interval.form_descriptor(),
                                        })
                                        .ok()?
                                        .interval;
                                    let new_iv = req
                                        .new_interval
                                        .decode_receipt(IntervalIndexReceiptParams {
                                            accepted_form: req.new_interval.form_descriptor(),
                                        })
                                        .ok()?
                                        .interval;
                                    Some((
                                        plan.chain_id.clone(),
                                        req.input_form.entitlement_form(),
                                        ent_bytes,
                                        old_iv,
                                        new_iv,
                                    ))
                                });
                            if let Some(key) = replay_key
                                && let Ok(mut guard) = self.state.lock()
                            {
                                if !guard.spent_delivery_intervals.insert(key) {
                                    return Err(self.make_member_err(
                                        PaymentDisposition::ValueRefusal,
                                        op,
                                        lock_id,
                                        "delivery interval replayed",
                                        Some(
                                            PaymentFreshInput::Release(req)
                                                .into_unconsumed_inputs(),
                                        ),
                                    ));
                                }
                                if let Some(entry) = guard.locks.get_mut(&req.lock_id) {
                                    entry.0 = PaymentLockLifecycleState::ReleasedToSeller;
                                }
                            } else if let Ok(mut guard) = self.state.lock()
                                && let Some(entry) = guard.locks.get_mut(&req.lock_id)
                            {
                                entry.0 = PaymentLockLifecycleState::ReleasedToSeller;
                            }
                            let commit_receipt = self.commit_intent(req.release_signed_intent);
                            PaymentSettlementOutput::Released(Box::new(PaymentReleaseReceipt {
                                output_form: req.input_form.expected_output_form(version),
                                lock_id: req.lock_id,
                                payment_asset_id: req.payment_asset_id,
                                amount: req.amount,
                                buyer_principal: req.buyer_principal,
                                seller_principal: req.seller_principal,
                                entitlement_id: req.entitlement_id,
                                old_interval: req.old_interval,
                                new_interval: req.new_interval,
                                settled_tier: plan.minimum_settlement_tier,
                                single_use_commit_receipt: commit_receipt,
                                settlement_digest: digest,
                                outcome_envelope: envelope,
                            }))
                        }
                        PaymentFreshInput::Refund(req) => {
                            let commit_receipt = self.commit_intent(req.refund_signed_intent);
                            if let Ok(mut guard) = self.state.lock()
                                && let Some(entry) = guard.locks.get_mut(&req.lock_id)
                            {
                                entry.0 = PaymentLockLifecycleState::RefundedToBuyer;
                            }
                            PaymentSettlementOutput::Refunded(Box::new(PaymentRefundReceipt {
                                output_form: req.input_form.expected_output_form(version),
                                lock_id: req.lock_id,
                                payment_asset_id: req.payment_asset_id,
                                amount: req.amount,
                                buyer_principal: req.buyer_principal,
                                seller_principal: req.seller_principal,
                                entitlement_id: req.entitlement_id,
                                refund_trigger: req.refund_trigger,
                                refunded_at_unix_seconds: req.observed_at_unix_seconds,
                                settled_tier: plan.minimum_settlement_tier,
                                single_use_commit_receipt: commit_receipt,
                                settlement_digest: digest,
                                outcome_envelope: envelope,
                            }))
                        }
                    };
                    let final_output =
                        apply_output_faults(self.fault, output, self.other_payment_asset());
                    if let Ok(mut guard) = self.state.lock() {
                        let _ = guard
                            .settled
                            .insert(payload.context.idempotency_key, final_output.clone());
                    }
                    Ok(final_output)
                }
                PaymentCallEnvelope::ResumeByKey(resume) => {
                    if self.fault == HarnessFault::FailResumeUnexpectedly {
                        return Err(self.make_member_err(
                            PaymentDisposition::PreEffectFailure,
                            resume.operation_kind,
                            resume.lock_id,
                            "injected unexpected resume failure",
                            None,
                        ));
                    }
                    if self.fault == HarnessFault::FailResumeWithUnconsumedInputs {
                        let bogus = UnconsumedPaymentInputs::from_signed_intent(
                            UnconsumedPaymentInputsConstructorParams {
                                signed_intent:
                                    protocol_products::intent_and_voucher_forms::build_signed_intent_product(
                                        Default::default(),
                                    ),
                            },
                        );
                        return Err(self.make_member_err(
                            PaymentDisposition::PreEffectFailure,
                            resume.operation_kind,
                            resume.lock_id,
                            "injected bogus unconsumed inputs on resume",
                            Some(bogus),
                        ));
                    }
                    let existing = self.state.lock().ok().and_then(|guard| {
                        guard.settled.get(&payload.context.idempotency_key).cloned()
                    });
                    if let Some(output) = existing {
                        Ok(output)
                    } else {
                        let fallback = PaymentSettlementOutput::Locked(Box::new(
                            build_payment_lock_receipt(PaymentLockReceiptOverrides {
                                output_form: Some(resume.expected_output_form),
                                lock_id: Some(resume.lock_id),
                                payment_asset_id: Some(plan.payment_asset_id),
                                settled_tier: Some(plan.minimum_settlement_tier),
                                ..Default::default()
                            }),
                        ));
                        Ok(apply_output_faults(
                            self.fault,
                            fallback,
                            self.other_payment_asset(),
                        ))
                    }
                }
            }
        })
    }

    fn inspect_lock_status<'a>(
        &'a self,
        _params: PaymentPortParams,
        payload: PaymentLockStatusQuery,
    ) -> PaymentPortLockStatusFuture<'a> {
        Box::pin(async move {
            Ok(PaymentLockStatusSnapshot {
                lock_id: payload.lock_id,
                lifecycle_state: PaymentLockLifecycleState::Absent,
                payment_asset_id: None,
                amount: None,
                expiry_window: None,
                settled_tier: None,
                observed_at_unix_seconds: payload.observed_at_unix_seconds,
            })
        })
    }
}

pub(super) fn v1_version() -> SettlementOutcomeRecordVersion {
    SettlementOutcomeRecordVersion::V1
}
