//! Unit tests proving infallible outcome slot/form constructors and `ObservedSettlementOutcomeRecord` narrowing in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, IdempotencyScopeKind,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, StageIdempotencyKeyConstructorParamsOverrides,
    build_observed_service_settlement, build_stage_idempotency_key,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use super::interface::{
    ClassifiedOutcomeRecord, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    MultiUseOutputCustodyMode, ObservedSettlementOutcomeRecord, OutcomeOutputSlotDeclaration,
    SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind,
};
use super::mock_records::{
    IdempotencyOutcomeRecordFormConstructorParamsOverrides,
    ObservedSettlementOutcomeFormParamsOverrides,
    ObservedSettlementOutcomeRecordConstructorParamsOverrides,
    SingleOutputOutcomeFormParamsOverrides, ValidOutcomeOutputSlotParamsOverrides,
    build_idempotency_outcome_record_constructor_params,
    build_idempotency_outcome_record_form_constructor_params,
    build_observed_settlement_outcome_form_params,
    build_observed_settlement_outcome_record_constructor_params,
    build_single_output_outcome_form_params, build_valid_outcome_output_slot_params,
};

/// Covers: XA-03@v2, BRANCH-OUTCOME-SLOT-AND-FORM-INFALLIBLE-CONSTRUCTORS
/// Contract: MultiUseOutputCustodyMode, ValidOutcomeOutputSlotKind, OutcomeOutputSlotDeclaration::from_valid_slot, and IdempotencyOutcomeRecordForm::from_observed_settlement_form / from_single_output_slot project aligned custody modes and single-slot or observed forms infallibly.
/// Arrange: MultiUseOutputCustodyMode::ALL, all five ValidOutcomeOutputSlotKind variants, and observed/single-output form params.
/// Act: evaluate name, to_custody_mode, custody_mode, single_use_custody_form, from_valid_slot, from_observed_settlement_form, and from_single_output_slot.
/// Assert: every projection matches its OutputSlotCustodyMode and Option<SingleUseCustodySlotForm>, and infallible forms match try_new equivalents.
#[test]
fn outcome_slot_and_form_infallible_constructors_project_aligned_custody_and_single_slot_forms() {
    // Arrange
    let kinds = [
        (
            ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
            OutputSlotCustodyMode::PublicMultiUse,
            None,
        ),
        (
            ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::EncryptedAtRest),
            OutputSlotCustodyMode::EncryptedMultiUse,
            None,
        ),
        (
            ValidOutcomeOutputSlotKind::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
            OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            Some(SingleUseCustodySlotForm::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            )),
        ),
        (
            ValidOutcomeOutputSlotKind::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            ),
            OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
            Some(SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            )),
        ),
        (
            ValidOutcomeOutputSlotKind::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
            OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            Some(SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712,
            )),
        ),
        (
            ValidOutcomeOutputSlotKind::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
            OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            Some(SingleUseCustodySlotForm::ClaimVoucher(
                ClaimVoucherFormDescriptor::BaseDualSigned,
            )),
        ),
    ];

    // Act
    let multi_names = MultiUseOutputCustodyMode::ALL.map(MultiUseOutputCustodyMode::name);
    let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        build_observed_settlement_outcome_form_params(
            ObservedSettlementOutcomeFormParamsOverrides {
                allowed_fact_kind: Some(Some(ObservedSettlementFactKind::RevertedOnServiceState)),
                ..Default::default()
            },
        ),
    );
    let try_observed_form = IdempotencyOutcomeRecordForm::try_new(
        build_idempotency_outcome_record_form_constructor_params(
            IdempotencyOutcomeRecordFormConstructorParamsOverrides {
                arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                    allowed_fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                }),
                ..Default::default()
            },
        ),
    )
    .expect("valid ObservedSettlement outcome form admits");
    let single_slot = OutcomeOutputSlotDeclaration::from_valid_slot(
        build_valid_outcome_output_slot_params(ValidOutcomeOutputSlotParamsOverrides {
            slot_index: Some(3),
            slot_kind: Some(ValidOutcomeOutputSlotKind::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            )),
        }),
    );
    let single_form = IdempotencyOutcomeRecordForm::from_single_output_slot(
        build_single_output_outcome_form_params(SingleOutputOutcomeFormParamsOverrides {
            output_slot: Some(single_slot),
            ..Default::default()
        }),
    );
    let try_single_form = IdempotencyOutcomeRecordForm::try_new(
        build_idempotency_outcome_record_form_constructor_params(
            IdempotencyOutcomeRecordFormConstructorParamsOverrides {
                arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                    output_slots: vec![single_slot],
                }),
                ..Default::default()
            },
        ),
    )
    .expect("valid single-slot OutputProducts outcome form admits");

    // Assert
    assert_eq!(multi_names, ["public_canonical", "encrypted_at_rest"]);
    for (slot_kind, expected_mode, expected_form) in kinds {
        let decl = OutcomeOutputSlotDeclaration::from_valid_slot(
            build_valid_outcome_output_slot_params(ValidOutcomeOutputSlotParamsOverrides {
                slot_index: Some(0),
                slot_kind: Some(slot_kind),
            }),
        );
        assert_eq!(decl.custody_mode(), expected_mode);
        assert_eq!(decl.single_use_custody_form(), expected_form);
    }
    assert_eq!(observed_form, try_observed_form);
    assert_eq!(single_form, try_single_form);
    assert_eq!(
        observed_form.arm_form(),
        &IdempotencyOutcomeArmForm::ObservedSettlement {
            allowed_fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
        }
    );
    assert_eq!(
        single_form.arm_form(),
        &IdempotencyOutcomeArmForm::OutputProducts {
            output_slots: vec![single_slot],
        }
    );
} // outcome_slot_and_form_infallible_constructors_project_aligned_custody_and_single_slot_forms

/// Covers: XA-03@v2, BRANCH-OBSERVED-OUTCOME-RECORD-TRY-NEW, BRANCH-OBSERVED-OUTCOME-RECORD-CLASSIFY
/// Contract: ObservedSettlementOutcomeRecord::try_new refuses SagaRun scopes, zero settlement timestamps, and non-causal settlement timestamps, and classify partitions OutputProducts vs ObservedSettlement infallibly.
/// Arrange: SagaRun key, zero settlement timestamp, pre-issue settlement timestamp, valid ObservedSettlementOutcomeRecord params, and an OutputProducts IdempotencyOutcomeRecord.
/// Act: invoke ObservedSettlementOutcomeRecord::try_new, inspect projections, and invoke ObservedSettlementOutcomeRecord::classify on both arms.
/// Assert: invalid try_new cases fail with exact typed errors, valid observed record exposes all projections, and classify partitions OutputProducts and ObservedSettlement accurately.
#[test]
fn observed_settlement_outcome_record_validates_boundaries_and_classifies_outcomes_infallibly() {
    // Arrange
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        issued_at_unix_millis: Some(1_700_000_010_000),
        ..Default::default()
    });
    let obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            observed_at_unix_millis: Some(1_700_000_009_000),
            ..Default::default()
        });
    let products_record = IdempotencyOutcomeRecord::try_new(
        build_idempotency_outcome_record_constructor_params(Default::default()),
    )
    .expect("valid OutputProducts record");

    // Act
    let bad_scope = ObservedSettlementOutcomeRecord::try_new(
        build_observed_settlement_outcome_record_constructor_params(
            ObservedSettlementOutcomeRecordConstructorParamsOverrides {
                stage_key: Some(saga_key),
                ..Default::default()
            },
        ),
    );
    let zero_settle = ObservedSettlementOutcomeRecord::try_new(
        build_observed_settlement_outcome_record_constructor_params(
            ObservedSettlementOutcomeRecordConstructorParamsOverrides {
                stage_key: Some(stage_key),
                settled_at_unix_millis: Some(0),
                ..Default::default()
            },
        ),
    );
    let pre_issue = ObservedSettlementOutcomeRecord::try_new(
        build_observed_settlement_outcome_record_constructor_params(
            ObservedSettlementOutcomeRecordConstructorParamsOverrides {
                stage_key: Some(stage_key),
                observed_settlement: Some(obs.clone()),
                settled_at_unix_millis: Some(1_700_000_009_500),
                ..Default::default()
            },
        ),
    );
    let valid_params = build_observed_settlement_outcome_record_constructor_params(
        ObservedSettlementOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(stage_key),
            observed_settlement: Some(obs.clone()),
            settled_at_unix_millis: Some(1_700_000_011_000),
            ..Default::default()
        },
    );
    let valid_observed = ObservedSettlementOutcomeRecord::try_new(valid_params.clone())
        .expect("valid ObservedSettlementOutcomeRecord");
    let classified_products = ObservedSettlementOutcomeRecord::classify(products_record.clone());
    let classified_observed =
        ObservedSettlementOutcomeRecord::classify(valid_observed.clone().into_record());

    // Assert
    assert_eq!(
        bad_scope,
        Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    let zero_settle_err = zero_settle.expect_err("zero settlement timestamp fails closed");
    assert_eq!(
        zero_settle_err,
        IdempotencyStoreDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroSettlementTimestamp,
        )
    );
    assert_eq!(
        zero_settle_err
            .source()
            .and_then(|src| src.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::ZeroSettlementTimestamp)
    );
    assert_eq!(
        pre_issue,
        Err(
            IdempotencyStoreDeclarationError::SettlementPrecedesKeyIssue {
                issued_at_unix_millis: 1_700_000_010_000,
                settled_at_unix_millis: 1_700_000_009_500,
            }
        )
    );
    assert_eq!(valid_observed.record().stage_key(), stage_key);
    assert_eq!(valid_observed.namespace(), &valid_params.namespace);
    assert_eq!(valid_observed.stage_key(), stage_key);
    assert_eq!(valid_observed.namespaced_stage_key().stage_key(), stage_key);
    assert_eq!(
        valid_observed.input_fingerprint(),
        valid_params.input_fingerprint
    );
    assert_eq!(valid_observed.deduplication_identity(), None);
    assert_eq!(valid_observed.record_version(), valid_params.record_version);
    assert_eq!(valid_observed.fencing_token(), valid_params.fencing_token);
    assert_eq!(
        valid_observed.fact_kind(),
        ObservedSettlementFactKind::CounterpartyStateOccupied
    );
    assert_eq!(valid_observed.observed_settlement(), &obs);
    assert_eq!(valid_observed.settled_at_unix_millis(), 1_700_000_011_000);
    assert_eq!(
        classified_products,
        ClassifiedOutcomeRecord::OutputProducts(Box::new(products_record))
    );
    assert_eq!(
        classified_observed,
        ClassifiedOutcomeRecord::ObservedSettlement(Box::new(valid_observed))
    );
} // observed_settlement_outcome_record_validates_boundaries_and_classifies_outcomes_infallibly
