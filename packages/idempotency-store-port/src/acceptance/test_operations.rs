//! Unit tests proving observed-settlement fact, saga-stage ceiling, scan-batch bound refusals, and accepted output-form projections across all eight store operations in [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use protocol_products::credential_forms::{IdentityScope, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyOutcomeArmForm,
    IdempotencyOutcomeRecordFormOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreOutputForm,
    IdempotencyStorePlanParamsOverrides, InputFingerprintSlotForm, ServiceDeduplicationForm,
    SingleUseCustodySlotForm, build_idempotency_namespace, build_idempotency_outcome_record_form,
    build_idempotency_store_declaration, build_idempotency_store_plan_params,
};

use super::accept_idempotency_store_forms;
use super::interface::{IdempotencyStoreCompositionRefusal, IdempotencyStoreOperationSlotForms};
use super::mock::{
    IdempotencyStoreAcceptanceParamsOverrides, IdempotencyStoreAcceptancePayloadOverrides,
    build_idempotency_store_acceptance_deps, build_idempotency_store_acceptance_params,
    build_idempotency_store_acceptance_payload,
};

/// Covers: XA-03, BRANCH-OBSERVED-SETTLEMENT-FACT-DISALLOWED, BRANCH-SAGA-STAGE-COUNT-EXCEEDS-MEMBER-CEILING, BRANCH-SCAN-BATCH-COUNT-OUT-OF-BOUNDS
/// Contract: accept_idempotency_store_forms refuses disallowed ObservedSettlementFactKind combinations on SettleStageOutcome, saga stage counts exceeding max_saga_compensable_stages, and 0 or excess scan batches on ListLapsedRecords and PurgeExpiredRecords.
/// Arrange: SettleStageOutcome arm mismatches, CheckpointSagaRun requesting 5 stages against a ceiling of 4, and ListLapsedRecords/PurgeExpiredRecords requesting 0 and 33 records against a ceiling of 32.
/// Act: invoke accept_idempotency_store_forms across all eight refusal cases.
/// Assert: returns ObservedSettlementFactDisallowed, SagaStageCountExceedsMemberCeiling, and ScanBatchCountOutOfBounds with exact expected and actual values.
#[test]
fn accept_forms_refuses_disallowed_observed_facts_excess_saga_stages_and_out_of_bounds_scan_batches()
 {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        max_saga_compensable_stages: Some(4),
        max_scan_batch_records: Some(32),
        ..Default::default()
    });
    let params =
        build_idempotency_store_acceptance_params(IdempotencyStoreAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: None,
        });
    let products_outcome = build_idempotency_outcome_record_form(Default::default());
    let any_observed_outcome =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            minimum_record_version: None,
            arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: None,
            }),
        });
    let constrained_observed_outcome =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            minimum_record_version: None,
            arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            }),
        });

    let fact_cases = [
        (
            products_outcome,
            Some(ObservedSettlementFactKind::NoEffectObserved),
            None,
            Some(ObservedSettlementFactKind::NoEffectObserved),
        ),
        (any_observed_outcome, None, None, None),
        (
            constrained_observed_outcome,
            Some(ObservedSettlementFactKind::RevertedOnServiceState),
            Some(ObservedSettlementFactKind::NoEffectObserved),
            Some(ObservedSettlementFactKind::RevertedOnServiceState),
        ),
    ];

    for (outcome_form, observed_fact_kind, expected_allowed, expected_actual) in fact_cases {
        let payload = build_idempotency_store_acceptance_payload(
            IdempotencyStoreAcceptancePayloadOverrides {
                input_form: None,
                operation_slots: Some(IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form,
                    observed_fact_kind,
                }),
            },
        );
        let result = accept_idempotency_store_forms(&deps, params.clone(), payload);
        assert_eq!(
            result,
            Err(
                IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed {
                    allowed_fact_kind: expected_allowed,
                    actual_fact_kind: expected_actual,
                }
            )
        );
    }

    let saga_payload =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 5,
            }),
        });
    let scan_cases = [
        (
            IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 0,
            },
            0_u16,
        ),
        (
            IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                max_records: 33,
            },
            33_u16,
        ),
        (
            IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 0,
            },
            0_u16,
        ),
        (
            IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                max_records: 33,
            },
            33_u16,
        ),
    ];

    // Act
    let saga_res = accept_idempotency_store_forms(&deps, params.clone(), saga_payload);

    // Assert
    assert_eq!(
        saga_res,
        Err(
            IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling {
                actual_stages: 5,
                max_stages: 4,
            }
        )
    );
    for (operation_slots, actual_records) in scan_cases {
        let payload = build_idempotency_store_acceptance_payload(
            IdempotencyStoreAcceptancePayloadOverrides {
                input_form: None,
                operation_slots: Some(operation_slots),
            },
        );
        let result = accept_idempotency_store_forms(&deps, params.clone(), payload);
        assert_eq!(
            result,
            Err(
                IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds {
                    actual_records,
                    max_records: 32,
                }
            )
        );
    }
} // accept_forms_refuses_disallowed_observed_facts_excess_saga_stages_and_out_of_bounds_scan_batches

/// Covers: XA-03, BRANCH-ACCEPT-ACQUIRE-STAGE-LEASE, BRANCH-ACCEPT-RESUME-STAGE-BY-KEY, BRANCH-ACCEPT-RENEW-STAGE-LEASE, BRANCH-ACCEPT-SETTLE-STAGE-OUTCOME, BRANCH-ACCEPT-CLAIM-SINGLE-USE-OUTPUTS, BRANCH-ACCEPT-CHECKPOINT-SAGA-RUN, BRANCH-ACCEPT-LIST-LAPSED-RECORDS, BRANCH-ACCEPT-PURGE-EXPIRED-RECORDS
/// Contract: accept_idempotency_store_forms computes exact namespace-bound IdempotencyStoreOutputForm descriptors across all eight admitted store operations and coherent protocol relations.
/// Arrange: custom holder namespace "surface.holder_07.saga" and valid payloads covering all eight store operations, coherent Merkle/replay/tier/issuance AcquireStageLease variants, 0-slot and 1-slot ResumeStageByKey, ObservedSettlement SettleStageOutcome, and 0-stage CheckpointSagaRun.
/// Act: invoke accept_idempotency_store_forms across every valid operation payload.
/// Assert: every call returns Ok(expected_output_form) matching the operation_kind and holder namespace.
#[test]
fn accept_forms_emits_namespace_bound_output_forms_across_all_eight_admitted_operations() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("surface.holder_07.saga".to_owned()),
    });
    let params =
        build_idempotency_store_acceptance_params(IdempotencyStoreAcceptanceParamsOverrides {
            declaration: None,
            plan_params: Some(build_idempotency_store_plan_params(
                IdempotencyStorePlanParamsOverrides {
                    namespace: Some(namespace.clone()),
                    ..Default::default()
                },
            )),
        });
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let observed_outcome =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            minimum_record_version: None,
            arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            }),
        });
    let fp = vec![InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 512,
    }];
    let asset_custody = vec![
        SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
    ];

    let cases = [
        (
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: asset_custody.clone(),
                deduplication_form: Some(ServiceDeduplicationForm::ChainIntentNonce {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: Some(IdentityScope::Asset),
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
                required_minimum_settlement_tier: None,
            },
            IdempotencyStoreOutputForm::StageLeaseOrReplay {
                namespace: namespace.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
                custody_slots: asset_custody.clone(),
                expected_outcome_form: outcome_form.clone(),
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                fingerprint_slots: fp.clone(),
                custody_slots: Vec::new(),
                deduplication_form: Some(ServiceDeduplicationForm::MerkleArtifactRoot {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                }),
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            IdempotencyStoreOutputForm::StageLeaseOrReplay {
                namespace: namespace.clone(),
                scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                custody_slots: Vec::new(),
                expected_outcome_form: outcome_form.clone(),
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp,
                custody_slots: Vec::new(),
                deduplication_form: Some(ServiceDeduplicationForm::RegistryDeploymentAllocation {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    minimum_tier: SettlementTierIdentifier::Hard,
                }),
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
            },
            IdempotencyStoreOutputForm::StageLeaseOrReplay {
                namespace: namespace.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
                custody_slots: Vec::new(),
                expected_outcome_form: outcome_form.clone(),
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: outcome_form.clone(),
            },
            IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: namespace.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: outcome_form.clone(),
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
                expected_outcome_form: outcome_form.clone(),
            },
            IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: namespace.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
                expected_outcome_form: outcome_form,
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::RenewStageLease {
                scope_kind: IdempotencyScopeKind::SagaCompensation,
            },
            IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: namespace.clone(),
                scope_kind: IdempotencyScopeKind::SagaCompensation,
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::SagaFinalizer,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: observed_outcome.clone(),
                observed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            },
            IdempotencyStoreOutputForm::StageOutcomeSettled {
                namespace: namespace.clone(),
                scope_kind: IdempotencyScopeKind::SagaFinalizer,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: observed_outcome,
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
                scope_kind: IdempotencyScopeKind::StageExecution,
                claimed_output_slots: asset_custody.clone(),
            },
            IdempotencyStoreOutputForm::SingleUseOutputsClaimed {
                namespace: namespace.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
                claimed_output_slots: asset_custody,
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
            IdempotencyStoreOutputForm::SagaRunCheckpointed {
                namespace: namespace.clone(),
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                max_records: 32,
            },
            IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace: namespace.clone(),
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                max_records: 32,
            },
        ),
        (
            IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 128,
            },
            IdempotencyStoreOutputForm::ExpiredRecordsPurged {
                namespace: namespace.clone(),
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 128,
            },
        ),
    ];

    // Act & Assert
    for (operation_slots, expected_output) in cases {
        let expected_operation = operation_slots.operation_kind();
        let payload = build_idempotency_store_acceptance_payload(
            IdempotencyStoreAcceptancePayloadOverrides {
                input_form: None,
                operation_slots: Some(operation_slots),
            },
        );

        // Act
        let result = accept_idempotency_store_forms(&deps, params.clone(), payload);

        // Assert
        if let Ok(actual_output) = &result {
            assert_eq!(actual_output.operation_kind(), expected_operation);
            assert_eq!(actual_output.namespace(), &namespace);
        }
        assert_eq!(result, Ok(expected_output));
    }
} // accept_forms_emits_namespace_bound_output_forms_across_all_eight_admitted_operations
