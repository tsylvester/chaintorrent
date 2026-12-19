//! Unit tests covering borrow-only malformed protocol-product receipt-decoding refusals (`BRANCH-PRE-DISPATCH-INPUT-ENVELOPE-MISMATCH`) for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, arb_malformed_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier, arb_malformed_deployment_id,
    arb_malformed_single_use_deployment_id,
};

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyStoreIdentifier, ProtocolProductCustodySlotParams,
    ServiceDeduplicationIdentity, SingleUseCustodySlot, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct, build_idempotency_outcome_record_form,
    build_input_fingerprint_record, build_single_use_custody_slot,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams, ReceiptFormRefusalContext,
    ScopedReceiptFormRefusalParams,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePayloadOverrides,
    IdempotencyStorePortParams, build_acquire_stage_lease_request, build_idempotency_store_payload,
};

use super::call_idempotency_store;
use super::mock::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallPayloadOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_call_payload, build_idempotency_store_registered_member,
};
use super::mock_contract_types::block_on_future;

struct MalformedReceiptNeverInvokedPort {
    calls: AtomicUsize,
}

impl IIdempotencyStorePort for MalformedReceiptNeverInvokedPort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let op = payload.input_form.operation_kind();
        Box::pin(std::future::ready(Err(
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: op,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: crate::error::IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier: IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            }),
        )))
    }
}

struct MalformedProductReceiptCase {
    name: &'static str,
    call_payload: super::interface::IdempotencyStoreCallPayload,
    expected_target: OperationScopedReceiptSlot,
    expected_error_slots: Vec<SingleUseCustodySlot>,
    expected_recovered_slots: Vec<SingleUseCustodySlot>,
}

/// Covers: XA-03, BRANCH-PRE-DISPATCH-INPUT-ENVELOPE-MISMATCH
/// Contract: call_idempotency_store refuses malformed single-use custody and deduplication product encodings ahead of port invocation with the exact OperationScopedReceiptSlot and recovers all unconsumed SingleUseCustodySlots intact by move.
/// Arrange: a registered MalformedReceiptNeverInvokedPort member and seeded malformed SingleUseDeploymentId, IssuanceSecretProduct, and DeploymentId payloads under valid descriptors.
/// Act: invoke call_idempotency_store on each malformed-product payload.
/// Assert: port.calls remains 0, every whole error equals ValueRefusal ReceiptFormRefusal on SingleUseCustodyBatch or ServiceDeduplicationSlot, and unconsumed SingleUseCustodySlots are recovered intact by constant-time equality.
#[test]
fn pre_dispatch_malformed_product_receipts_refuse_and_recover_inputs() {
    // Arrange
    let port = Arc::new(MalformedReceiptNeverInvokedPort {
        calls: AtomicUsize::new(0),
    });
    let member = build_idempotency_store_registered_member(port.clone(), Default::default());
    let deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
    });
    let params = build_idempotency_store_call_params(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let fp = build_input_fingerprint_record(Default::default());

    let mut rng_runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x44_u8; 32]),
    );
    let mut twin_runner_a = rng_runner.clone();
    let mut twin_runner_b = rng_runner.clone();
    let mal_su_dep_strat =
        arb_malformed_single_use_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
            .boxed();
    let mal_su_dep = mal_su_dep_strat
        .new_tree(&mut rng_runner)
        .expect("malformed single_use_deployment_id tree")
        .current();
    let mal_su_dep_err = mal_su_dep_strat
        .new_tree(&mut twin_runner_a)
        .expect("twin malformed single_use_deployment_id tree")
        .current();
    let mal_su_dep_rec = mal_su_dep_strat
        .new_tree(&mut twin_runner_b)
        .expect("recovered malformed single_use_deployment_id tree")
        .current();

    let mut twin_iss_runner_a = rng_runner.clone();
    let mut twin_iss_runner_b = rng_runner.clone();
    let mal_iss_strat = arb_malformed_issuance_secret_product(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    )
    .boxed();
    let mal_iss = mal_iss_strat
        .new_tree(&mut rng_runner)
        .expect("malformed issuance_secret tree")
        .current();
    let mal_iss_err = mal_iss_strat
        .new_tree(&mut twin_iss_runner_a)
        .expect("twin malformed issuance_secret tree")
        .current();
    let mal_iss_rec = mal_iss_strat
        .new_tree(&mut twin_iss_runner_b)
        .expect("recovered malformed issuance_secret tree")
        .current();

    let mal_dep = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
        .boxed()
        .new_tree(&mut rng_runner)
        .expect("malformed deployment_id tree")
        .current();

    let dep_slot_form = SingleUseCustodySlotForm::DeploymentAllocation(
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );
    let iss_slot_form = SingleUseCustodySlotForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );

    let cases: Vec<MalformedProductReceiptCase> = vec![
        MalformedProductReceiptCase {
            name: "acquire_malformed_single_use_products",
            call_payload: {
                let acq_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    fingerprint_slots: fp.slot_forms(),
                    custody_slots: vec![dep_slot_form, iss_slot_form],
                    deduplication_form: None,
                    expected_outcome_form: outcome_form.clone(),
                    expected_issuance_scope: None,
                    expected_artifact_commitment_scheme: None,
                    expected_replay_keying_mode: None,
                    required_minimum_settlement_tier: None,
                };
                let mal_dep_slot =
                    SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                        slot_index: 0,
                        product: CustodyEligibleProtocolProduct::DeploymentAllocation(mal_su_dep),
                    });
                let mal_iss_slot =
                    SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                        slot_index: 1,
                        product: CustodyEligibleProtocolProduct::IssuanceSecret(mal_iss),
                    });
                build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(acq_slots.clone()),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(acq_slots.to_input_form()),
                            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                                build_acquire_stage_lease_request(
                                    AcquireStageLeaseRequestOverrides {
                                        input_fingerprint: Some(fp.clone()),
                                        single_use_custody_inputs: Some(vec![
                                            mal_dep_slot,
                                            mal_iss_slot,
                                        ]),
                                        expected_outcome_form: Some(outcome_form.clone()),
                                        ..Default::default()
                                    },
                                ),
                            ))),
                        },
                    )),
                })
            },
            expected_target: OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
            },
            expected_error_slots: vec![
                SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                    slot_index: 0,
                    product: CustodyEligibleProtocolProduct::DeploymentAllocation(mal_su_dep_err),
                }),
                SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                    slot_index: 1,
                    product: CustodyEligibleProtocolProduct::IssuanceSecret(mal_iss_err),
                }),
            ],
            expected_recovered_slots: vec![
                SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                    slot_index: 0,
                    product: CustodyEligibleProtocolProduct::DeploymentAllocation(mal_su_dep_rec),
                }),
                SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                    slot_index: 1,
                    product: CustodyEligibleProtocolProduct::IssuanceSecret(mal_iss_rec),
                }),
            ],
        },
        MalformedProductReceiptCase {
            name: "acquire_malformed_deduplication_deployment_id",
            call_payload: {
                let mal_dedup = ServiceDeduplicationIdentity::from_validated_product(
                    ValidatedDeduplicationIdentityParams {
                        product: ValidatedDeduplicationProduct::RegistryDeployment {
                            deployment_id: mal_dep,
                            entitlement_id: None,
                            interval_index: None,
                            minimum_tier: SettlementTierIdentifier::Hard,
                        },
                    },
                );
                let acq_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    fingerprint_slots: fp.slot_forms(),
                    custody_slots: vec![dep_slot_form],
                    deduplication_form: Some(mal_dedup.form_descriptor()),
                    expected_outcome_form: outcome_form.clone(),
                    expected_issuance_scope: None,
                    expected_artifact_commitment_scheme: None,
                    expected_replay_keying_mode: None,
                    required_minimum_settlement_tier: None,
                };
                build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(acq_slots.clone()),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(acq_slots.to_input_form()),
                            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                                build_acquire_stage_lease_request(
                                    AcquireStageLeaseRequestOverrides {
                                        input_fingerprint: Some(fp),
                                        single_use_custody_inputs: Some(vec![
                                            build_single_use_custody_slot(
                                                SingleUseCustodySlotOverrides {
                                                    slot_index: Some(0),
                                                    slot_form: Some(dep_slot_form),
                                                    value: None,
                                                },
                                            ),
                                        ]),
                                        deduplication_identity: Some(Some(mal_dedup)),
                                        expected_outcome_form: Some(outcome_form),
                                        ..Default::default()
                                    },
                                ),
                            ))),
                        },
                    )),
                })
            },
            expected_target: OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreStageSlotKind::ServiceDeduplicationSlot,
            },
            expected_error_slots: vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(dep_slot_form),
                    value: None,
                },
            )],
            expected_recovered_slots: vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(dep_slot_form),
                    value: None,
                },
            )],
        },
    ];

    for case in cases {
        let expected_err = IdempotencyStoreError::from_pre_custody_receipt_refusal(
            PreCustodyReceiptRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
                    ScopedReceiptFormRefusalParams {
                        target: case.expected_target,
                        declaration_error: None,
                    },
                ),
                unconsumed_single_use_slots: case.expected_error_slots,
            },
        );

        // Act
        let actual_err = block_on_future(call_idempotency_store(
            &deps,
            params.clone(),
            case.call_payload,
        ))
        .expect_err("malformed product receipt must refuse before port invocation");

        // Assert
        assert_eq!(
            actual_err, expected_err,
            "mismatch on malformed product case {}",
            case.name
        );
        assert_eq!(
            actual_err.into_unconsumed_single_use_slots(),
            case.expected_recovered_slots,
            "recovered single-use slots mismatch on malformed product case {}",
            case.name
        );
    }
    assert_eq!(port.calls.load(Ordering::SeqCst), 0);
} // pre_dispatch_malformed_product_receipts_refuse_and_recover_inputs
