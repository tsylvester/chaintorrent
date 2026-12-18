//! Unit tests proving closed identifier boundary admissions, table/operation projections, and canonical closed-set ordering in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use super::interface::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, IdempotencyStoreDomain,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, SagaEscalationState,
    SagaRunLifecycleState, SagaStageProgressState,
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

/// Covers: XA-03@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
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

/// Covers: XA-03@v2, BRANCH-TABLE-ADMITS-STAGE-SCOPE, BRANCH-TABLE-ADMITS-SAGA-RUN-SCOPE, BRANCH-TABLE-REFUSES-DISJOINT-SCOPE, BRANCH-TABLE-FOR-SCOPE-KIND, BRANCH-OPERATION-FIXED-OR-PARAMETERIZED-TABLE
/// Contract: IdempotencyRecordTableKind::admits_scope_kind and for_scope_kind partition stage scopes from SagaRun disjointly, and IdempotencyStoreOperationKind::fixed_table_kind maps fixed vs table-parameterized operations.
/// Arrange: all five IdempotencyScopeKind variants across both IdempotencyRecordTableKind variants and all eight IdempotencyStoreOperationKind variants.
/// Act: evaluate admits_scope_kind, for_scope_kind, and fixed_table_kind across every closed variant combination.
/// Assert: StageLeasesAndOutcomes admits solely the four stage scopes, SagaRuns admits solely SagaRun, for_scope_kind(s).admits_scope_kind(s) holds for all five scopes, and fixed_table_kind maps 1..=5 to StageLeasesAndOutcomes, 6 to SagaRuns, and 7..=8 to None.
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
    let mapped_tables = IdempotencyScopeKind::ALL.map(IdempotencyRecordTableKind::for_scope_kind);
    let mapped_self_admissions = IdempotencyScopeKind::ALL
        .map(|scope| IdempotencyRecordTableKind::for_scope_kind(scope).admits_scope_kind(scope));
    let actual_fixed_tables =
        IdempotencyStoreOperationKind::ALL.map(IdempotencyStoreOperationKind::fixed_table_kind);

    // Assert
    assert_eq!(stage_table_admissions, [true; 4]);
    assert_eq!(saga_table_rejections, [false; 4]);
    assert!(saga_run_admitted);
    assert!(!stage_run_rejected);
    assert_eq!(
        mapped_tables,
        [
            IdempotencyRecordTableKind::SagaRuns,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        ]
    );
    assert_eq!(mapped_self_admissions, [true; 5]);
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
