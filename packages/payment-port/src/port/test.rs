//! Unit tests proving `Send + Sync` object-safety bounds, `PaymentPortParams` deterministic `BTreeMap` table composition, `mock.rs` builder fidelity, read-only `inspect_lock_status`, and pending-future cancel safety in [`super`], alongside shared test-fixture helpers for `test_dispatch_and_recovery` (`LC-05`, `LC-10`, `RO-02`, `BS28`).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, SettlementOutcomeRecordVersion,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::deployment_identity::{
    PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainIdConstructorParamsOverrides,
    build_chain_pq_caip2_chain_id,
};

use crate::declaration::{
    PAYMENT_LOCK_ID_BYTES, PaymentCallEnvelope, PaymentCallPayload, PaymentCallPayloadOverrides,
    PaymentFreshInput, PaymentFundingMode, PaymentIdentifier, PaymentLockId,
    PaymentLockIdConstructorParamsOverrides, PaymentLockLifecycleState,
    PaymentLockReceiptOverrides, PaymentLockStatusQuery, PaymentLockStatusQueryOverrides,
    PaymentLockStatusSnapshotOverrides, PaymentOperationKind, PaymentPlanParamsOverrides,
    PaymentRefundReceiptOverrides, PaymentReleaseReceiptOverrides, PaymentSettlementOutput,
    build_payment_call_payload, build_payment_lock_id, build_payment_lock_receipt,
    build_payment_lock_status_query, build_payment_lock_status_snapshot, build_payment_plan_params,
    build_payment_refund_receipt, build_payment_release_receipt,
};
use crate::error::{
    PaymentDisposition, PaymentMemberErrorParamsOverrides, PaymentReceiptSlot,
    PaymentRefusalDetail, PaymentRefusalErrorParamsOverrides, StubPaymentMemberErrorOverrides,
    build_payment_member_error, build_payment_refusal_error, build_stub_payment_member_error,
};

use super::{
    IPaymentPort, PaymentPortInvokeFuture, PaymentPortInvokeReturn, PaymentPortLockStatusFuture,
    PaymentPortLockStatusReturn, PaymentPortParams, PaymentPortParamsOverrides,
    build_payment_port_params,
};

fn assert_send<T: Send>() {}
fn assert_send_sync<T: Send + Sync + ?Sized>() {}
fn assert_send_sync_static<T: Send + Sync + 'static>() {}

pub(super) fn poll_once<T>(mut fut: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> Poll<T> {
    let mut cx = Context::from_waker(Waker::noop());
    fut.as_mut().poll(&mut cx)
}

#[derive(Clone, Copy)]
pub(super) enum TestPortMode {
    Normal,
    ValueRefusalAssetSlot,
    PreEffectInsufficientBalance,
    ReplayedSettledFailure,
    AmbiguousInFlight,
    AlwaysPending,
}

struct PendingForeverFuture;

impl Future for PendingForeverFuture {
    type Output = PaymentPortInvokeReturn;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Pending
    }
}

pub(super) struct TestPaymentPortFixture {
    mode: TestPortMode,
    known_lock_id: PaymentLockId,
    invoke_mutations: AtomicUsize,
}

impl TestPaymentPortFixture {
    pub(super) fn new(mode: TestPortMode, known_lock_id: PaymentLockId) -> Self {
        Self {
            mode,
            known_lock_id,
            invoke_mutations: AtomicUsize::new(0),
        }
    }

    pub(super) fn mutation_count(&self) -> usize {
        self.invoke_mutations.load(Ordering::SeqCst)
    }
}

impl IPaymentPort for TestPaymentPortFixture {
    fn invoke<'a>(
        &'a self,
        params: PaymentPortParams,
        payload: PaymentCallPayload,
    ) -> PaymentPortInvokeFuture<'a> {
        if let TestPortMode::AlwaysPending = self.mode {
            return Box::pin(PendingForeverFuture);
        }
        Box::pin(async move {
            let member_id = params.plan_params.member_id;
            let op_kind = payload.envelope.operation_kind();
            let lock_id = payload.envelope.lock_id();
            match self.mode {
                TestPortMode::AlwaysPending => unreachable_pending_error(member_id, op_kind),
                TestPortMode::ValueRefusalAssetSlot => {
                    let unconsumed_inputs = payload.envelope.try_into_unconsumed_inputs();
                    Err(build_payment_refusal_error(
                        PaymentRefusalErrorParamsOverrides {
                            disposition: Some(PaymentDisposition::ValueRefusal),
                            member_id: Some(Some(member_id)),
                            operation_kind: Some(Some(op_kind)),
                            lock_id: Some(Some(lock_id)),
                            detail: Some(PaymentRefusalDetail::ReceiptFormRefusal {
                                expected_slot: PaymentReceiptSlot::PaymentAsset,
                            }),
                            unconsumed_inputs: Some(unconsumed_inputs),
                        },
                    ))
                }
                TestPortMode::PreEffectInsufficientBalance => {
                    let unconsumed_inputs = payload.envelope.try_into_unconsumed_inputs();
                    let source = build_stub_payment_member_error(StubPaymentMemberErrorOverrides {
                        member_id: Some(member_id),
                        operation_kind: Some(op_kind),
                        detail: Some("insufficient buyer balance".to_owned()),
                    });
                    Err(build_payment_member_error(
                        PaymentMemberErrorParamsOverrides {
                            disposition: Some(PaymentDisposition::PreEffectFailure),
                            member_id: Some(Some(member_id)),
                            operation_kind: Some(Some(op_kind)),
                            lock_id: Some(Some(lock_id)),
                            source: Some(Box::new(source)),
                            unconsumed_inputs: Some(unconsumed_inputs),
                        },
                    ))
                }
                TestPortMode::ReplayedSettledFailure => {
                    let outcome = build_observed_settlement_outcome(
                        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                    );
                    Err(build_payment_refusal_error(
                        PaymentRefusalErrorParamsOverrides {
                            disposition: Some(PaymentDisposition::SettledPostEffectFailure),
                            member_id: Some(Some(member_id)),
                            operation_kind: Some(Some(op_kind)),
                            lock_id: Some(Some(lock_id)),
                            detail: Some(PaymentRefusalDetail::ReplayedFailure { outcome }),
                            unconsumed_inputs: Some(None),
                        },
                    ))
                }
                TestPortMode::AmbiguousInFlight => {
                    let source = build_stub_payment_member_error(StubPaymentMemberErrorOverrides {
                        member_id: Some(member_id),
                        operation_kind: Some(op_kind),
                        detail: Some("settlement deadline expired while in flight".to_owned()),
                    });
                    Err(build_payment_member_error(
                        PaymentMemberErrorParamsOverrides {
                            disposition: Some(PaymentDisposition::AmbiguousInFlightFailure),
                            member_id: Some(Some(member_id)),
                            operation_kind: Some(Some(op_kind)),
                            lock_id: Some(Some(lock_id)),
                            source: Some(Box::new(source)),
                            unconsumed_inputs: Some(None),
                        },
                    ))
                }
                TestPortMode::Normal => {
                    let _ = self.invoke_mutations.fetch_add(1, Ordering::SeqCst);
                    let version = params.plan_params.outcome_record_version;
                    match payload.envelope {
                        PaymentCallEnvelope::Fresh(fresh) => match *fresh {
                            PaymentFreshInput::Lock(req) => {
                                let commit_receipt = req
                                    .buyer_signed_intent
                                    .commit(SingleUseCommitParams {
                                        mode: SingleUseCommitMode::DurableStoreCustody,
                                    })
                                    .ok();
                                let receipt =
                                    build_payment_lock_receipt(PaymentLockReceiptOverrides {
                                        output_form: Some(
                                            req.input_form.expected_output_form(version),
                                        ),
                                        lock_id: Some(req.lock_id),
                                        payment_asset_id: Some(req.payment_asset_id),
                                        amount: Some(req.amount),
                                        single_use_commit_receipt: commit_receipt,
                                        ..PaymentLockReceiptOverrides::default()
                                    });
                                Ok(PaymentSettlementOutput::Locked(Box::new(receipt)))
                            }
                            PaymentFreshInput::Release(req) => {
                                let commit_receipt = req
                                    .release_signed_intent
                                    .commit(SingleUseCommitParams {
                                        mode: SingleUseCommitMode::DurableStoreCustody,
                                    })
                                    .ok();
                                let receipt =
                                    build_payment_release_receipt(PaymentReleaseReceiptOverrides {
                                        output_form: Some(
                                            req.input_form.expected_output_form(version),
                                        ),
                                        lock_id: Some(req.lock_id),
                                        payment_asset_id: Some(req.payment_asset_id),
                                        amount: Some(req.amount),
                                        old_interval: Some(req.old_interval),
                                        new_interval: Some(req.new_interval),
                                        single_use_commit_receipt: commit_receipt,
                                        ..PaymentReleaseReceiptOverrides::default()
                                    });
                                Ok(PaymentSettlementOutput::Released(Box::new(receipt)))
                            }
                            PaymentFreshInput::Refund(req) => {
                                let commit_receipt = req
                                    .refund_signed_intent
                                    .commit(SingleUseCommitParams {
                                        mode: SingleUseCommitMode::DurableStoreCustody,
                                    })
                                    .ok();
                                let receipt =
                                    build_payment_refund_receipt(PaymentRefundReceiptOverrides {
                                        output_form: Some(
                                            req.input_form.expected_output_form(version),
                                        ),
                                        lock_id: Some(req.lock_id),
                                        payment_asset_id: Some(req.payment_asset_id),
                                        amount: Some(req.amount),
                                        refund_trigger: Some(req.refund_trigger),
                                        refunded_at_unix_seconds: Some(
                                            req.observed_at_unix_seconds,
                                        ),
                                        single_use_commit_receipt: commit_receipt,
                                        ..PaymentRefundReceiptOverrides::default()
                                    });
                                Ok(PaymentSettlementOutput::Refunded(Box::new(receipt)))
                            }
                        },
                        PaymentCallEnvelope::ResumeByKey(resume) => {
                            let receipt = build_payment_lock_receipt(PaymentLockReceiptOverrides {
                                output_form: Some(resume.expected_output_form),
                                lock_id: Some(resume.lock_id),
                                ..PaymentLockReceiptOverrides::default()
                            });
                            Ok(PaymentSettlementOutput::Locked(Box::new(receipt)))
                        }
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
            let lifecycle_state = if payload.lock_id == self.known_lock_id {
                PaymentLockLifecycleState::ProvisionalLocked
            } else {
                PaymentLockLifecycleState::Absent
            };
            Ok(build_payment_lock_status_snapshot(
                PaymentLockStatusSnapshotOverrides {
                    lock_id: Some(payload.lock_id),
                    lifecycle_state: Some(lifecycle_state),
                    observed_at_unix_seconds: Some(payload.observed_at_unix_seconds),
                    ..PaymentLockStatusSnapshotOverrides::default()
                },
            ))
        })
    }
}

fn unreachable_pending_error(
    member_id: PaymentIdentifier,
    op_kind: PaymentOperationKind,
) -> PaymentPortInvokeReturn {
    Err(build_payment_refusal_error(
        PaymentRefusalErrorParamsOverrides {
            disposition: Some(PaymentDisposition::PreEffectFailure),
            member_id: Some(Some(member_id)),
            operation_kind: Some(Some(op_kind)),
            lock_id: Some(None),
            detail: Some(PaymentRefusalDetail::LiveLeaseConflict),
            unconsumed_inputs: Some(None),
        },
    ))
}

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: dyn IPaymentPort is Send + Sync, PaymentPortInvokeFuture and PaymentPortLockStatusFuture are Send, PaymentPortParams and return aliases satisfy Send + Sync + 'static, BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>> composes Native and ContractAsset members deterministically, and PaymentPortParams preserves validated Native and ContractAsset plans with equality and Debug.
/// Arrange: default Native Base PaymentPortParams, ContractAsset Chain_PQ PaymentPortParams, and two Arc<dyn IPaymentPort> fixtures inserted into a BTreeMap keyed by PaymentIdentifier.
/// Act: evaluate compile-time Send/Sync/'static assertions, validate both PaymentPlanParams, compare PaymentPortParams equality and Debug output, and inspect BTreeMap key ordering.
/// Assert: all thread-safety bounds hold, both plans validate, cloned params compare equal while distinct params compare unequal, Debug renders PaymentPortParams alongside both Native and ContractAsset member identifiers, and BTreeMap orders Native before ContractAsset.
#[test]
fn payment_port_types_satisfy_send_sync_object_safety_and_table_composition() {
    // Arrange
    assert_send_sync::<dyn IPaymentPort>();
    assert_send::<PaymentPortInvokeFuture<'_>>();
    assert_send::<PaymentPortLockStatusFuture<'_>>();
    assert_send_sync_static::<PaymentPortParams>();
    assert_send_sync_static::<PaymentPortInvokeReturn>();
    assert_send_sync_static::<PaymentPortLockStatusReturn>();
    assert_send_sync_static::<PaymentPortParamsOverrides>();

    let native_params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let contract_params = build_payment_port_params(PaymentPortParamsOverrides {
        plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            member_id: Some(PaymentIdentifier::ContractAsset),
            operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
            chain_id: Some(
                build_chain_pq_caip2_chain_id(
                    ChainPqCaip2ChainIdConstructorParamsOverrides::default(),
                )
                .into_caip2_chain_id(),
            ),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
            ..PaymentPlanParamsOverrides::default()
        })),
    });
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let native_port: Arc<dyn IPaymentPort> =
        Arc::new(TestPaymentPortFixture::new(TestPortMode::Normal, lock_id));
    let contract_port: Arc<dyn IPaymentPort> =
        Arc::new(TestPaymentPortFixture::new(TestPortMode::Normal, lock_id));

    // Act
    let native_valid = native_params.plan_params.validate();
    let contract_valid = contract_params.plan_params.validate();
    let table: BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>> = BTreeMap::from([
        (PaymentIdentifier::ContractAsset, contract_port),
        (PaymentIdentifier::Native, native_port),
    ]);
    let ordered_keys: Vec<PaymentIdentifier> = table.keys().copied().collect();
    let native_debug = format!("{native_params:?}");
    let contract_debug = format!("{contract_params:?}");

    // Assert
    assert_eq!(native_valid, Ok(()));
    assert_eq!(contract_valid, Ok(()));
    assert_eq!(native_params, native_params.clone());
    assert_ne!(native_params, contract_params);
    assert!(native_debug.contains("PaymentPortParams"));
    assert!(native_debug.contains("Native"));
    assert!(contract_debug.contains("PaymentPortParams"));
    assert!(contract_debug.contains("ContractAsset"));
    assert_eq!(
        ordered_keys,
        vec![PaymentIdentifier::Native, PaymentIdentifier::ContractAsset]
    );
} // payment_port_types_satisfy_send_sync_object_safety_and_table_composition

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: build_payment_port_params delegates default plan_params construction to build_payment_plan_params and applies explicit PaymentPlanParams overrides verbatim.
/// Arrange: default PaymentPortParamsOverrides and a ContractAsset RefundOnExpiry Chain_PQ PaymentPlanParams override.
/// Act: build both default and overridden PaymentPortParams and compare with direct struct construction.
/// Assert: default params match PaymentPortParams { plan_params: build_payment_plan_params(Default::default()) } with BuyerSelfFunded and Caip19Native, while overridden params differ from default and match the supplied ContractAsset Chain_PQ Caip19ContractAsset plan verbatim.
#[test]
fn build_payment_port_params_defaults_and_applies_plan_params_override() {
    // Arrange
    let expected_default = PaymentPortParams {
        plan_params: build_payment_plan_params(PaymentPlanParamsOverrides::default()),
    };
    let custom_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        operation_kind: Some(PaymentOperationKind::RefundOnExpiry),
        chain_id: Some(
            build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides::default())
                .into_caip2_chain_id(),
        ),
        outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
        ..PaymentPlanParamsOverrides::default()
    });

    // Act
    let default_built = build_payment_port_params(PaymentPortParamsOverrides::default());
    let overridden_built = build_payment_port_params(PaymentPortParamsOverrides {
        plan_params: Some(custom_plan.clone()),
    });

    // Assert
    assert_eq!(default_built, expected_default);
    assert_eq!(
        default_built.plan_params.funding_mode,
        PaymentFundingMode::BuyerSelfFunded
    );
    assert_eq!(
        default_built.plan_params.payment_asset_id.form_descriptor(),
        PaymentAssetIdFormDescriptor::Caip19Native
    );
    assert_ne!(overridden_built, default_built);
    assert_eq!(overridden_built.plan_params, custom_plan);
    assert_eq!(
        overridden_built.plan_params.chain_id.namespace(),
        Caip2ChainNamespace::ChainPq
    );
    assert_eq!(
        overridden_built
            .plan_params
            .payment_asset_id
            .form_descriptor(),
        PaymentAssetIdFormDescriptor::Caip19ContractAsset
    );
} // build_payment_port_params_defaults_and_applies_plan_params_override

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: IPaymentPort::inspect_lock_status returns populated ProvisionalLocked snapshots for known locks and None-attributed Absent snapshots for unknown locks without mutating port state.
/// Arrange: Arc<TestPaymentPortFixture> knowing default lock_id exposed as Arc<dyn IPaymentPort>, default PaymentPortParams, and PaymentLockStatusQuery values for known_lock_id and absent_lock_id.
/// Act: inspect both lock_ids through dyn IPaymentPort::inspect_lock_status and read mutation_count before and after.
/// Assert: mutation_count remains 0, known lock resolves ProvisionalLocked with Some asset/amount/expiry/tier, and unknown lock resolves Absent with None asset/amount/expiry/tier.
#[test]
fn dyn_ipayment_port_inspects_present_and_absent_lock_status_without_mutation() {
    // Arrange
    let known_lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let absent_lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides {
        bytes: Some([0x99_u8; PAYMENT_LOCK_ID_BYTES]),
    });
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let fixture = Arc::new(TestPaymentPortFixture::new(
        TestPortMode::Normal,
        known_lock_id,
    ));
    let port: Arc<dyn IPaymentPort> = fixture.clone();
    let present_query = build_payment_lock_status_query(PaymentLockStatusQueryOverrides {
        lock_id: Some(known_lock_id),
        observed_at_unix_seconds: Some(1_700_000_250),
    });
    let absent_query = build_payment_lock_status_query(PaymentLockStatusQueryOverrides {
        lock_id: Some(absent_lock_id),
        observed_at_unix_seconds: Some(1_700_000_250),
    });

    // Act
    let mutations_before = fixture.mutation_count();
    let present_poll = poll_once(port.inspect_lock_status(params.clone(), present_query));
    let absent_poll = poll_once(port.inspect_lock_status(params, absent_query));
    let mutations_after = fixture.mutation_count();

    // Assert
    assert_eq!(mutations_before, 0);
    assert_eq!(mutations_after, 0);
    let Poll::Ready(Ok(present)) = present_poll else {
        assert!(matches!(present_poll, Poll::Ready(Ok(_))));
        return;
    };
    assert_eq!(
        present.lifecycle_state,
        PaymentLockLifecycleState::ProvisionalLocked
    );
    assert!(present.payment_asset_id.is_some());
    assert!(present.amount.is_some());
    assert!(present.expiry_window.is_some());
    assert!(present.settled_tier.is_some());

    let Poll::Ready(Ok(absent)) = absent_poll else {
        assert!(matches!(absent_poll, Poll::Ready(Ok(_))));
        return;
    };
    assert_eq!(absent.lifecycle_state, PaymentLockLifecycleState::Absent);
    assert!(absent.payment_asset_id.is_none());
    assert!(absent.amount.is_none());
    assert!(absent.expiry_window.is_none());
    assert!(absent.settled_tier.is_none());
} // dyn_ipayment_port_inspects_present_and_absent_lock_status_without_mutation

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: dropping a pending IPaymentPort::invoke future before completion leaves zero side effect on the port.
/// Arrange: Arc<TestPaymentPortFixture> in AlwaysPending mode behind Arc<dyn IPaymentPort>, default PaymentPortParams, and default Fresh CreateLock payload.
/// Act: poll the returned Send future once, drop it while pending, and read mutation_count.
/// Assert: the initial poll returns Poll::Pending and mutation_count equals 0 after dropping the future.
#[test]
fn dyn_ipayment_port_dropping_pending_future_leaves_zero_side_effect() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let fixture = Arc::new(TestPaymentPortFixture::new(
        TestPortMode::AlwaysPending,
        lock_id,
    ));
    let port: Arc<dyn IPaymentPort> = fixture.clone();
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides::default());

    // Act
    let mut pending_future = port.invoke(params, payload);
    let mut cx = Context::from_waker(Waker::noop());
    let poll = pending_future.as_mut().poll(&mut cx);
    drop(pending_future);
    let mutations = fixture.mutation_count();

    // Assert
    assert!(poll.is_pending());
    assert_eq!(mutations, 0);
} // dyn_ipayment_port_dropping_pending_future_leaves_zero_side_effect
