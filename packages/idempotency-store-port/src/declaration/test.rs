//! Unit tests proving closed identifier boundary admissions, table/operation projections, and canonical closed-set ordering in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    IdempotencyOutcomeArmForm, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreDomain, IdempotencyStoreIdentifier, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, InputFingerprintSlotForm,
    SagaEscalationState, SagaRunLifecycleState, SagaStageProgressState, ServiceDeduplicationForm,
    SingleUseCustodySlotForm,
};
use super::mock::{IdempotencyNamespaceOverrides, build_idempotency_namespace};
use super::mock_records::{
    OutcomeOutputSlotDeclarationOverrides, build_idempotency_outcome_record_form,
    build_outcome_output_slot_declaration,
};
use super::mock_saga_and_forms::{
    IdempotencyStoreInputFormOverrides, IdempotencyStoreOutputFormOverrides,
    build_idempotency_store_input_form, build_idempotency_store_output_form,
};

fn assert_identifier_contract<T>(
    all: &[T],
    expected_pairs: &[(&'static str, u8)],
    domain: IdempotencyStoreDomain,
    name_of: fn(T) -> &'static str,
    wire_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, IdempotencyStoreDeclarationError>,
    from_wire: fn(u8) -> Result<T, IdempotencyStoreDeclarationError>,
) where
    T: Copy
        + Eq
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = IdempotencyStoreDeclarationError>
        + TryFrom<u8, Error = IdempotencyStoreDeclarationError>,
{
    assert_eq!(all.len(), expected_pairs.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (variant, (expected_name, expected_code)) in
        all.iter().copied().zip(expected_pairs.iter().copied())
    {
        assert_eq!(name_of(variant), expected_name);
        assert_eq!(wire_of(variant), expected_code);
        assert_ne!(expected_code, 0_u8);
        assert!(seen_names.insert(expected_name));
        assert!(seen_codes.insert(expected_code));
        assert_eq!(from_name(expected_name), Ok(variant));
        assert_eq!(T::try_from(expected_name), Ok(variant));
        assert_eq!(from_wire(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
    let unknown = "unrecognized_identifier_spelling";
    assert_eq!(
        from_name(unknown),
        Err(IdempotencyStoreDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: unknown.to_owned(),
        })
    );
    assert_eq!(
        T::try_from(unknown),
        Err(IdempotencyStoreDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: unknown.to_owned(),
        })
    );
    assert_eq!(
        from_wire(0_u8),
        Err(IdempotencyStoreDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(IdempotencyStoreDeclarationError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
}

/// Covers: XA-03, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed identifier type maps ALL variants to distinct snake-case spellings and nonzero wire codes, round-trips known names and codes, and refuses unknown names and 0/out-of-range wire codes under its owning domain.
/// Arrange: ALL slices and expected (name, wire_code) tables across all seven closed identifier enums.
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: every variant round-trips its exact spelling and wire code while unknown names and invalid wire codes return UnknownIdentifierName and UnknownWireCode for the target domain.
#[test]
fn closed_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknown_inputs() {
    // Arrange
    let domain_pairs = [
        ("domain", 1_u8),
        ("member_identifier", 2_u8),
        ("record_table", 3_u8),
        ("store_operation", 4_u8),
        ("fingerprint_slot_source", 5_u8),
        ("custody_slot_kind", 6_u8),
        ("deduplication_kind", 7_u8),
        ("saga_stage_state", 8_u8),
        ("saga_lifecycle", 9_u8),
        ("saga_escalation", 10_u8),
    ];
    let member_pairs = [("redb", 1_u8)];
    let table_pairs = [("stage_leases_and_outcomes", 1_u8), ("saga_runs", 2_u8)];
    let operation_pairs = [
        ("acquire_stage_lease", 1_u8),
        ("resume_stage_by_key", 2_u8),
        ("renew_stage_lease", 3_u8),
        ("settle_stage_outcome", 4_u8),
        ("claim_single_use_outputs", 5_u8),
        ("checkpoint_saga_run", 6_u8),
        ("list_lapsed_records", 7_u8),
        ("purge_expired_records", 8_u8),
    ];
    let stage_state_pairs = [
        ("provisionally_committed", 1_u8),
        ("compensation_in_flight", 2_u8),
        ("compensated", 3_u8),
        ("finalizer_in_flight", 4_u8),
        ("finalized", 5_u8),
        ("compensation_unresolvable", 6_u8),
    ];
    let lifecycle_pairs = [
        ("executing_forward", 1_u8),
        ("compensating_reverse", 2_u8),
        ("finalizing", 3_u8),
        ("completed", 4_u8),
        ("compensated_aborted", 5_u8),
        ("escalated_unresolvable", 6_u8),
    ];
    let escalation_pairs = [
        ("clear", 1_u8),
        ("pending_operator_alert", 2_u8),
        ("alert_dispatched", 3_u8),
    ];

    // Act
    let member_wire_codes =
        IdempotencyStoreIdentifier::ALL.map(IdempotencyStoreIdentifier::wire_code);

    // Assert
    assert_eq!(member_wire_codes, [1_u8]);
    assert_identifier_contract(
        &IdempotencyStoreDomain::ALL,
        &domain_pairs,
        IdempotencyStoreDomain::Domain,
        IdempotencyStoreDomain::name,
        IdempotencyStoreDomain::wire_code,
        IdempotencyStoreDomain::try_from_name,
        IdempotencyStoreDomain::try_from_wire_code,
    );
    assert_identifier_contract(
        &IdempotencyStoreIdentifier::ALL,
        &member_pairs,
        IdempotencyStoreDomain::MemberIdentifier,
        IdempotencyStoreIdentifier::name,
        IdempotencyStoreIdentifier::wire_code,
        IdempotencyStoreIdentifier::try_from_name,
        IdempotencyStoreIdentifier::try_from_wire_code,
    );
    assert_identifier_contract(
        &IdempotencyRecordTableKind::ALL,
        &table_pairs,
        IdempotencyStoreDomain::RecordTable,
        IdempotencyRecordTableKind::name,
        IdempotencyRecordTableKind::wire_code,
        IdempotencyRecordTableKind::try_from_name,
        IdempotencyRecordTableKind::try_from_wire_code,
    );
    assert_identifier_contract(
        &IdempotencyStoreOperationKind::ALL,
        &operation_pairs,
        IdempotencyStoreDomain::StoreOperation,
        IdempotencyStoreOperationKind::name,
        IdempotencyStoreOperationKind::wire_code,
        IdempotencyStoreOperationKind::try_from_name,
        IdempotencyStoreOperationKind::try_from_wire_code,
    );
    assert_identifier_contract(
        &SagaStageProgressState::ALL,
        &stage_state_pairs,
        IdempotencyStoreDomain::SagaStageState,
        SagaStageProgressState::name,
        SagaStageProgressState::wire_code,
        SagaStageProgressState::try_from_name,
        SagaStageProgressState::try_from_wire_code,
    );
    assert_identifier_contract(
        &SagaRunLifecycleState::ALL,
        &lifecycle_pairs,
        IdempotencyStoreDomain::SagaLifecycle,
        SagaRunLifecycleState::name,
        SagaRunLifecycleState::wire_code,
        SagaRunLifecycleState::try_from_name,
        SagaRunLifecycleState::try_from_wire_code,
    );
    assert_identifier_contract(
        &SagaEscalationState::ALL,
        &escalation_pairs,
        IdempotencyStoreDomain::SagaEscalation,
        SagaEscalationState::name,
        SagaEscalationState::wire_code,
        SagaEscalationState::try_from_name,
        SagaEscalationState::try_from_wire_code,
    );
} // closed_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknown_inputs

/// Covers: XA-03, BRANCH-TABLE-ADMITS-STAGE-SCOPE, BRANCH-TABLE-ADMITS-SAGA-RUN-SCOPE, BRANCH-TABLE-REFUSES-DISJOINT-SCOPE, BRANCH-OPERATION-FIXED-OR-PARAMETERIZED-TABLE
/// Contract: IdempotencyRecordTableKind::admits_scope_kind partitions stage scopes from SagaRun disjointly, and IdempotencyStoreOperationKind::fixed_table_kind maps fixed vs table-parameterized operations.
/// Arrange: all five IdempotencyScopeKind variants across both IdempotencyRecordTableKind variants and all eight IdempotencyStoreOperationKind variants.
/// Act: evaluate admits_scope_kind and fixed_table_kind across every closed variant combination.
/// Assert: StageLeasesAndOutcomes admits solely the four stage scopes, SagaRuns admits solely SagaRun, and fixed_table_kind maps 1..=5 to StageLeasesAndOutcomes, 6 to SagaRuns, and 7..=8 to None.
#[test]
fn table_scope_isolation_and_operation_fixed_table_projections_hold() {
    // Arrange
    let stage_scopes = [
        IdempotencyScopeKind::StageExecution,
        IdempotencyScopeKind::InnerFamilyCall,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];
    let stage_table = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
    let saga_table = IdempotencyRecordTableKind::SagaRuns;

    // Act
    let stage_table_admissions = stage_scopes.map(|scope| stage_table.admits_scope_kind(scope));
    let saga_table_rejections = stage_scopes.map(|scope| saga_table.admits_scope_kind(scope));
    let saga_run_admitted = saga_table.admits_scope_kind(IdempotencyScopeKind::SagaRun);
    let stage_run_rejected = stage_table.admits_scope_kind(IdempotencyScopeKind::SagaRun);
    let actual_fixed_tables =
        IdempotencyStoreOperationKind::ALL.map(IdempotencyStoreOperationKind::fixed_table_kind);

    // Assert
    assert_eq!(stage_table_admissions, [true; 4]);
    assert_eq!(saga_table_rejections, [false; 4]);
    assert!(saga_run_admitted);
    assert!(!stage_run_rejected);
    assert_eq!(
        actual_fixed_tables,
        [
            Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            Some(IdempotencyRecordTableKind::SagaRuns),
            None,
            None,
        ]
    );
} // table_scope_isolation_and_operation_fixed_table_projections_hold

fn assert_all_slice_strict_order<T: Copy + Ord + std::fmt::Debug>(all: &[T], wire_of: fn(T) -> u8) {
    for pair in all.windows(2) {
        if let [left, right] = pair {
            assert!(left < right);
            assert!(wire_of(*left) < wire_of(*right));
        }
    }
    let collected: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
}

fn assert_parameterized_closed_set_order<T: Clone + Ord + std::fmt::Debug>(ordered: &[T]) {
    for pair in ordered.windows(2) {
        if let [left, right] = pair {
            assert!(left < right);
        }
    }
    let collected: Vec<T> = ordered
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), ordered);
}

/// Covers: XA-03, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord across every closed identifier and closed form descriptor in declaration strictly matches ALL/wire_code order, variant declaration order, and field order.
/// Arrange: ALL slices of all seven closed identifier enums plus variant-ordered and single-field-differing sequences of InputFingerprintSlotForm, SingleUseCustodySlotForm, ServiceDeduplicationForm, IdempotencyOutcomeArmForm, IdempotencyStoreInputForm, and IdempotencyStoreOutputForm.
/// Act: compare adjacent items under Ord and insert reversed sequences into BTreeSet.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code, every parameterized closed set orders by declared variant and field, and BTreeSet reproduces canonical order.
#[test]
fn closed_set_types_maintain_canonical_total_order_and_btree_reproducibility() {
    // Arrange
    let secret_32 = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_64 = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 64,
    };
    let fingerprint_forms = [
        InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 64,
        },
        InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 128,
        },
        InputFingerprintSlotForm::SecretWrapperDigest {
            secret_form: secret_32,
        },
        InputFingerprintSlotForm::SecretWrapperDigest {
            secret_form: secret_64,
        },
        InputFingerprintSlotForm::SingleUseWrapperDigest {
            single_use_form: SingleUseFormDescriptor::Unscoped {
                secret_form: secret_32,
            },
        },
    ];
    let custody_forms = [
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::Unscoped {
            secret_form: secret_32,
        }),
        SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ),
        SingleUseCustodySlotForm::IssuanceSecret(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::PqNativeMlDsa87),
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::PqPureMlDsa87),
    ];
    let dedup_forms = [
        ServiceDeduplicationForm::ChainIntentNonce {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        ServiceDeduplicationForm::ChainIntentNonce {
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        ServiceDeduplicationForm::ClaimVoucherIdentifier,
        ServiceDeduplicationForm::KeyRotationCounter {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            signer_scheme: SignatureSchemeId::MlDsa87,
        },
        ServiceDeduplicationForm::RegistryDeploymentAllocation {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            minimum_tier: SettlementTierIdentifier::Soft,
        },
        ServiceDeduplicationForm::RegistryDeploymentAllocation {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            minimum_tier: SettlementTierIdentifier::Hard,
        },
        ServiceDeduplicationForm::MerkleArtifactRoot {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
        ServiceDeduplicationForm::MerkleArtifactRoot {
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        ServiceDeduplicationForm::HostScopedLabel,
    ];
    let arm_forms = [
        IdempotencyOutcomeArmForm::OutputProducts {
            output_slots: vec![build_outcome_output_slot_declaration(
                OutcomeOutputSlotDeclarationOverrides {
                    slot_index: Some(0),
                    custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                    single_use_custody_form: None,
                },
            )],
        },
        IdempotencyOutcomeArmForm::ObservedSettlement {
            allowed_fact_kind: None,
        },
        IdempotencyOutcomeArmForm::ObservedSettlement {
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    ];
    let input_forms: Vec<IdempotencyStoreInputForm> = IdempotencyStoreOperationKind::ALL
        .into_iter()
        .map(|op| {
            build_idempotency_store_input_form(IdempotencyStoreInputFormOverrides {
                operation_kind: Some(op),
                ..Default::default()
            })
        })
        .collect();
    let renew_stage = IdempotencyStoreInputForm::RenewStageLease {
        scope_kind: IdempotencyScopeKind::StageExecution,
    };
    let renew_inner = IdempotencyStoreInputForm::RenewStageLease {
        scope_kind: IdempotencyScopeKind::InnerFamilyCall,
    };
    let output_forms: Vec<IdempotencyStoreOutputForm> = IdempotencyStoreOperationKind::ALL
        .into_iter()
        .map(|op| {
            build_idempotency_store_output_form(IdempotencyStoreOutputFormOverrides {
                operation_kind: Some(op),
                ..Default::default()
            })
        })
        .collect();
    let ns_alpha = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("alpha.stage".to_owned()),
    });
    let ns_beta = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("beta.stage".to_owned()),
    });
    let out_alpha = IdempotencyStoreOutputForm::StageOutcomeSettled {
        namespace: ns_alpha,
        scope_kind: IdempotencyScopeKind::StageExecution,
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: build_idempotency_outcome_record_form(Default::default()),
    };
    let out_beta = IdempotencyStoreOutputForm::StageOutcomeSettled {
        namespace: ns_beta,
        scope_kind: IdempotencyScopeKind::StageExecution,
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: build_idempotency_outcome_record_form(Default::default()),
    };

    // Act
    let renew_cmp = renew_stage.cmp(&renew_inner);
    let out_cmp = out_alpha.cmp(&out_beta);

    // Assert
    assert_all_slice_strict_order(
        &IdempotencyStoreDomain::ALL,
        IdempotencyStoreDomain::wire_code,
    );
    assert_all_slice_strict_order(
        &IdempotencyStoreIdentifier::ALL,
        IdempotencyStoreIdentifier::wire_code,
    );
    assert_all_slice_strict_order(
        &IdempotencyRecordTableKind::ALL,
        IdempotencyRecordTableKind::wire_code,
    );
    assert_all_slice_strict_order(
        &IdempotencyStoreOperationKind::ALL,
        IdempotencyStoreOperationKind::wire_code,
    );
    assert_all_slice_strict_order(
        &SagaStageProgressState::ALL,
        SagaStageProgressState::wire_code,
    );
    assert_all_slice_strict_order(
        &SagaRunLifecycleState::ALL,
        SagaRunLifecycleState::wire_code,
    );
    assert_all_slice_strict_order(&SagaEscalationState::ALL, SagaEscalationState::wire_code);
    assert_parameterized_closed_set_order(&fingerprint_forms);
    assert_parameterized_closed_set_order(&custody_forms);
    assert_parameterized_closed_set_order(&dedup_forms);
    assert_parameterized_closed_set_order(&arm_forms);
    assert_parameterized_closed_set_order(&input_forms);
    assert_eq!(renew_cmp, std::cmp::Ordering::Less);
    assert_parameterized_closed_set_order(&output_forms);
    assert_eq!(out_cmp, std::cmp::Ordering::Less);
} // closed_set_types_maintain_canonical_total_order_and_btree_reproducibility
