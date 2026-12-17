//! Multi-sample seeded `proptest` strategies (`arb_*`) for [`IdempotencyStoreOperationSlotForms`] and [`IdempotencyStoreAcceptancePayload`] in [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use proptest::collection;
use proptest::option;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample;
use protocol_products::credential_forms::IdentityScope;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyRecordTableKind, MAX_INPUT_FINGERPRINT_SLOTS,
    MAX_SAGA_STAGE_PROGRESS_ENTRIES, MAX_SCAN_BATCH_RECORDS, MAX_SINGLE_USE_CUSTODY_SLOTS,
    ServiceDeduplicationForm, arb_input_fingerprint_slot_form,
};

use super::interface::{IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms};
use super::mock_proptest_helpers::{
    arb_coherent_custody_slot_form, arb_coherent_deduplication_form, arb_coherent_outcome_form,
};

fn arb_acquire_stage_lease_slots(
    stage_scopes: Vec<IdempotencyScopeKind>,
) -> BoxedStrategy<IdempotencyStoreOperationSlotForms> {
    let fp_count = prop_oneof![
        Just(1_usize),
        Just(MAX_INPUT_FINGERPRINT_SLOTS),
        2_usize..MAX_INPUT_FINGERPRINT_SLOTS,
    ];
    let custody_count = prop_oneof![
        Just(0_usize),
        Just(1_usize),
        Just(MAX_SINGLE_USE_CUSTODY_SLOTS),
        2_usize..MAX_SINGLE_USE_CUSTODY_SLOTS,
    ];
    (
        sample::select(stage_scopes),
        sample::select(PrincipalIdFormDescriptor::ALL.to_vec()),
        option::of(sample::select(IdentityScope::ALL.to_vec())),
        fp_count.prop_flat_map(|count| collection::vec(arb_input_fingerprint_slot_form(), count)),
        custody_count,
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_flat_map(
            |(
                scope_kind,
                principal_form,
                expected_issuance_scope,
                fingerprint_slots,
                cust_len,
                check_scheme,
                check_replay,
                check_tier,
            )| {
                (
                    Just((
                        scope_kind,
                        expected_issuance_scope,
                        fingerprint_slots,
                        check_scheme,
                        check_replay,
                        check_tier,
                    )),
                    collection::vec(
                        arb_coherent_custody_slot_form(principal_form, expected_issuance_scope),
                        cust_len,
                    ),
                    arb_coherent_deduplication_form(principal_form),
                    arb_coherent_outcome_form(principal_form, expected_issuance_scope),
                )
            },
        )
        .prop_map(
            |(
                (
                    scope_kind,
                    expected_issuance_scope,
                    fingerprint_slots,
                    check_scheme,
                    check_replay,
                    check_tier,
                ),
                custody_slots,
                deduplication_form,
                expected_outcome_form,
            )| {
                let expected_artifact_commitment_scheme = match (check_scheme, deduplication_form) {
                    (
                        true,
                        Some(ServiceDeduplicationForm::MerkleArtifactRoot { commitment_scheme }),
                    ) => Some(commitment_scheme),
                    (false, _)
                    | (
                        true,
                        None
                        | Some(
                            ServiceDeduplicationForm::ChainIntentNonce { .. }
                            | ServiceDeduplicationForm::ClaimVoucherIdentifier
                            | ServiceDeduplicationForm::KeyRotationCounter { .. }
                            | ServiceDeduplicationForm::RegistryDeploymentAllocation { .. }
                            | ServiceDeduplicationForm::HostScopedLabel,
                        ),
                    ) => None,
                };
                let expected_replay_keying_mode = match (check_replay, deduplication_form) {
                    (true, Some(ServiceDeduplicationForm::ChainIntentNonce { .. })) => {
                        Some(ReplayKeyingModeIdentifier::IntentCounter)
                    }
                    (true, Some(ServiceDeduplicationForm::ClaimVoucherIdentifier)) => {
                        Some(ReplayKeyingModeIdentifier::VoucherIdentifier)
                    }
                    (true, Some(ServiceDeduplicationForm::KeyRotationCounter { .. })) => {
                        Some(ReplayKeyingModeIdentifier::RotationCounter)
                    }
                    (false, _)
                    | (
                        true,
                        None
                        | Some(
                            ServiceDeduplicationForm::RegistryDeploymentAllocation { .. }
                            | ServiceDeduplicationForm::MerkleArtifactRoot { .. }
                            | ServiceDeduplicationForm::HostScopedLabel,
                        ),
                    ) => None,
                };
                let required_minimum_settlement_tier = match (check_tier, deduplication_form) {
                    (
                        true,
                        Some(ServiceDeduplicationForm::RegistryDeploymentAllocation {
                            minimum_tier,
                            ..
                        }),
                    ) => Some(minimum_tier),
                    (false, _)
                    | (
                        true,
                        None
                        | Some(
                            ServiceDeduplicationForm::ChainIntentNonce { .. }
                            | ServiceDeduplicationForm::ClaimVoucherIdentifier
                            | ServiceDeduplicationForm::KeyRotationCounter { .. }
                            | ServiceDeduplicationForm::MerkleArtifactRoot { .. }
                            | ServiceDeduplicationForm::HostScopedLabel,
                        ),
                    ) => None,
                };
                IdempotencyStoreOperationSlotForms::AcquireStageLease {
                    scope_kind,
                    fingerprint_slots,
                    custody_slots,
                    deduplication_form,
                    expected_outcome_form,
                    expected_issuance_scope,
                    expected_artifact_commitment_scheme,
                    expected_replay_keying_mode,
                    required_minimum_settlement_tier,
                }
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`IdempotencyStoreOperationSlotForms`] covering all eight operation variants and declared bound edges.
pub fn arb_idempotency_store_operation_slot_forms()
-> BoxedStrategy<IdempotencyStoreOperationSlotForms> {
    let stage_scopes = vec![
        IdempotencyScopeKind::StageExecution,
        IdempotencyScopeKind::InnerFamilyCall,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];
    let acquire = arb_acquire_stage_lease_slots(stage_scopes.clone());
    let resume_count = prop_oneof![
        Just(0_usize),
        Just(1_usize),
        Just(MAX_SINGLE_USE_CUSTODY_SLOTS),
        2_usize..MAX_SINGLE_USE_CUSTODY_SLOTS,
    ];
    let resume = (
        sample::select(stage_scopes.clone()),
        sample::select(PrincipalIdFormDescriptor::ALL.to_vec()),
        resume_count,
    )
        .prop_flat_map(|(scope_kind, principal_form, count)| {
            (
                Just(scope_kind),
                collection::vec(arb_coherent_custody_slot_form(principal_form, None), count),
                arb_coherent_outcome_form(principal_form, None),
            )
        })
        .prop_map(
            |(scope_kind, custodied_input_slots, expected_outcome_form)| {
                IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                    scope_kind,
                    custodied_input_slots,
                    expected_outcome_form,
                }
            },
        );
    let renew = sample::select(stage_scopes.clone())
        .prop_map(|scope_kind| IdempotencyStoreOperationSlotForms::RenewStageLease { scope_kind });
    let settle = (
        sample::select(stage_scopes.clone()),
        sample::select(SettlementOutcomeRecordVersion::ALL.to_vec()),
        sample::select(PrincipalIdFormDescriptor::ALL.to_vec())
            .prop_flat_map(|principal_form| arb_coherent_outcome_form(principal_form, None)),
        sample::select(ObservedSettlementFactKind::ALL.to_vec()),
    )
        .prop_map(
            |(scope_kind, record_version, outcome_form, fallback_fact)| {
                let observed_fact_kind = match outcome_form.arm_form() {
                    IdempotencyOutcomeArmForm::OutputProducts { .. } => None,
                    IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind } => {
                        Some(allowed_fact_kind.unwrap_or(fallback_fact))
                    }
                };
                IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                    scope_kind,
                    record_version,
                    outcome_form,
                    observed_fact_kind,
                }
            },
        );
    let claim_count = prop_oneof![
        Just(1_usize),
        Just(MAX_SINGLE_USE_CUSTODY_SLOTS),
        2_usize..MAX_SINGLE_USE_CUSTODY_SLOTS,
    ];
    let claim = (
        sample::select(stage_scopes),
        sample::select(PrincipalIdFormDescriptor::ALL.to_vec()),
        claim_count,
    )
        .prop_flat_map(|(scope_kind, principal_form, count)| {
            (
                Just(scope_kind),
                collection::vec(arb_coherent_custody_slot_form(principal_form, None), count),
            )
        })
        .prop_map(|(scope_kind, claimed_output_slots)| {
            IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
                scope_kind,
                claimed_output_slots,
            }
        });
    let max_saga_u16 = u16::try_from(MAX_SAGA_STAGE_PROGRESS_ENTRIES).unwrap_or(64_u16);
    let checkpoint = (
        sample::select(SettlementOutcomeRecordVersion::ALL.to_vec()),
        prop_oneof![
            Just(0_u16),
            Just(1_u16),
            Just(max_saga_u16),
            2_u16..max_saga_u16
        ],
    )
        .prop_map(|(record_version, compensable_stage_count)| {
            IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version,
                compensable_stage_count,
            }
        });
    let scan_count = prop_oneof![
        Just(1_u16),
        Just(MAX_SCAN_BATCH_RECORDS),
        2_u16..MAX_SCAN_BATCH_RECORDS,
    ];
    let list_lapsed = (
        sample::select(IdempotencyRecordTableKind::ALL.to_vec()),
        scan_count.clone(),
    )
        .prop_map(|(table_kind, max_records)| {
            IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                table_kind,
                max_records,
            }
        });
    let purge_expired = (
        sample::select(IdempotencyRecordTableKind::ALL.to_vec()),
        scan_count,
    )
        .prop_map(|(table_kind, max_records)| {
            IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
                table_kind,
                max_records,
            }
        });
    prop_oneof![
        acquire,
        resume,
        renew,
        settle,
        claim,
        checkpoint,
        list_lapsed,
        purge_expired,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`IdempotencyStoreAcceptancePayload`] covering all eight operation variants and declared bound edges.
pub fn arb_idempotency_store_acceptance_payload() -> BoxedStrategy<IdempotencyStoreAcceptancePayload>
{
    arb_idempotency_store_operation_slot_forms()
        .prop_map(|operation_slots| {
            let input_form = operation_slots.to_input_form();
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            }
        })
        .boxed()
}
