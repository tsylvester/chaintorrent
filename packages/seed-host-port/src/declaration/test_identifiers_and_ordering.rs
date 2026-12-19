//! Unit tests for closed-set ordering, identifier spellings, wire-code admissions, predicates, and Merkle object-role conversion.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::MerkleObjectRole;

use super::{
    ObjectSeedingDirective, SeedHostAuthorityScopeOverrides, SeedHostCapacityQuotaOverrides,
    SeedHostCrashRepetitionBehavior, SeedHostCustodyAuditStatus, SeedHostCustodyState,
    SeedHostDeclarationError, SeedHostDeclarationOverrides, SeedHostDeduplicationIdentityOverrides,
    SeedHostDomain, SeedHostEvictionPolicy, SeedHostFinalityDeclarationOverrides,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier, SeedHostInnerFamilyKind,
    SeedHostInputFormOverrides, SeedHostInputSlot, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOutputFormOverrides, SeedHostOutputSlot, SeedHostPlanParamsOverrides,
    SeedHostQuotaMode, SeedHostSlotInheritanceOverrides, VoluntaryHoldingPolicy,
    build_seed_host_authority_scope, build_seed_host_capacity_quota, build_seed_host_declaration,
    build_seed_host_deduplication_identity, build_seed_host_finality_declaration,
    build_seed_host_input_form, build_seed_host_output_form, build_seed_host_plan_params,
    build_seed_host_slot_inheritance,
};

fn assert_strictly_ascending_closed_set<T>(all: &[T], code_of: fn(T) -> u8)
where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        let left = pair[0];
        let right = pair[1];
        assert!(left < right, "expected {left:?} < {right:?}");
        assert!(
            code_of(left) < code_of(right),
            "expected wire_code({left:?}) < wire_code({right:?})"
        );
    }
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
}

/// Covers: SW-03@v2, SW-04@v2, SW-05, SW-07, PR-05, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set identifier ALL array and every ordered quota, scope, plan, form, inheritance, finality, declaration, and deduplication type orders strictly in declaration and ascending wire-code order.
/// Arrange: all sixteen identifier ALL arrays plus ordered pairs of quota, authority-scope, plan-params, input-form, slot-inheritance, output-form, finality-declaration, declaration, and deduplication-identity values.
/// Act: compare adjacent ALL items, reverse-insert into BTreeSet, and compare distinct struct values under Ord.
/// Assert: every ALL slice matches BTreeSet iteration order with strictly ascending Ord and wire codes, and every ordered struct ranks deterministically by field order.
#[test]
fn closed_sets_and_ordered_descriptors_maintain_strict_total_order() {
    // Arrange
    let unbounded_quota = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::Unbounded),
        max_bytes: Some(None),
    });
    let bounded_quota = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::BoundedBytes),
        max_bytes: Some(Some(2_048)),
    });
    let pin_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_operations: Some(BTreeSet::from([SeedHostOperationKind::PinCustody])),
        ..SeedHostAuthorityScopeOverrides::default()
    });
    let update_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_operations: Some(BTreeSet::from([SeedHostOperationKind::UpdateHoldingPolicy])),
        ..SeedHostAuthorityScopeOverrides::default()
    });
    let pin_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::PinCustody),
        ..SeedHostPlanParamsOverrides::default()
    });
    let archive_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::InspectArchive),
        ..SeedHostPlanParamsOverrides::default()
    });
    let absent_root_form = build_seed_host_input_form(SeedHostInputFormOverrides {
        target_root_form: Some(None),
        ..SeedHostInputFormOverrides::default()
    });
    let present_root_form = build_seed_host_input_form(SeedHostInputFormOverrides::default());
    let root_inheritance = build_seed_host_slot_inheritance(SeedHostSlotInheritanceOverrides {
        output_slot: Some(SeedHostOutputSlot::Root),
        inherited_from: Some(SeedHostInputSlot::TargetRoot),
    });
    let locator_inheritance = build_seed_host_slot_inheritance(SeedHostSlotInheritanceOverrides {
        output_slot: Some(SeedHostOutputSlot::Locator),
        inherited_from: Some(SeedHostInputSlot::Locator),
    });
    let pin_out_form = build_seed_host_output_form(SeedHostOutputFormOverrides::default());
    let finalize_out_form = build_seed_host_output_form(SeedHostOutputFormOverrides {
        operation: Some(SeedHostOperationKind::FinalizeCustody),
        effective_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        provisional_on_return: Some(false),
        ..SeedHostOutputFormOverrides::default()
    });
    let dedup_finality =
        build_seed_host_finality_declaration(SeedHostFinalityDeclarationOverrides {
            crash_repetition: Some(SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity),
            ..SeedHostFinalityDeclarationOverrides::default()
        });
    let repeat_finality =
        build_seed_host_finality_declaration(SeedHostFinalityDeclarationOverrides {
            crash_repetition: Some(SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash),
            ..SeedHostFinalityDeclarationOverrides::default()
        });
    let owned_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        member_id: Some(SeedHostIdentifier::Owned),
        ..SeedHostDeclarationOverrides::default()
    });
    let rqbit_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        requires_delegated_custody_challenge: Some(true),
        ..SeedHostDeclarationOverrides::default()
    });
    let low_dedup =
        build_seed_host_deduplication_identity(SeedHostDeduplicationIdentityOverrides {
            bytes: Some([0x01_u8; 64]),
        });
    let high_dedup =
        build_seed_host_deduplication_identity(SeedHostDeduplicationIdentityOverrides {
            bytes: Some([0xFE_u8; 64]),
        });

    // Act
    assert_strictly_ascending_closed_set(&SeedHostDomain::ALL, SeedHostDomain::wire_code);
    assert_strictly_ascending_closed_set(&SeedHostIdentifier::ALL, SeedHostIdentifier::wire_code);
    assert_strictly_ascending_closed_set(&SeedHostHoldingKind::ALL, SeedHostHoldingKind::wire_code);
    assert_strictly_ascending_closed_set(
        &VoluntaryHoldingPolicy::ALL,
        VoluntaryHoldingPolicy::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &ObjectSeedingDirective::ALL,
        ObjectSeedingDirective::wire_code,
    );
    assert_strictly_ascending_closed_set(&SeedHostQuotaMode::ALL, SeedHostQuotaMode::wire_code);
    assert_strictly_ascending_closed_set(
        &SeedHostEvictionPolicy::ALL,
        SeedHostEvictionPolicy::wire_code,
    );
    assert_strictly_ascending_closed_set(&SeedHostObjectRole::ALL, SeedHostObjectRole::wire_code);
    assert_strictly_ascending_closed_set(
        &SeedHostCustodyState::ALL,
        SeedHostCustodyState::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &SeedHostCustodyAuditStatus::ALL,
        SeedHostCustodyAuditStatus::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &SeedHostOperationKind::ALL,
        SeedHostOperationKind::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &SeedHostFinalityMode::ALL,
        SeedHostFinalityMode::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &SeedHostCrashRepetitionBehavior::ALL,
        SeedHostCrashRepetitionBehavior::wire_code,
    );
    assert_strictly_ascending_closed_set(
        &SeedHostInnerFamilyKind::ALL,
        SeedHostInnerFamilyKind::wire_code,
    );
    assert_strictly_ascending_closed_set(&SeedHostInputSlot::ALL, SeedHostInputSlot::wire_code);
    assert_strictly_ascending_closed_set(&SeedHostOutputSlot::ALL, SeedHostOutputSlot::wire_code);

    // Assert
    assert!(unbounded_quota < bounded_quota);
    assert!(pin_scope < update_scope);
    assert!(pin_plan < archive_plan);
    assert!(absent_root_form < present_root_form);
    assert!(root_inheritance < locator_inheritance);
    assert!(pin_out_form < finalize_out_form);
    assert!(dedup_finality < repeat_finality);
    assert!(owned_decl < rqbit_decl);
    assert!(low_dedup < high_dedup);
} // closed_sets_and_ordered_descriptors_maintain_strict_total_order

fn assert_identifier_name_and_wire_contract<T>(
    domain: SeedHostDomain,
    all: &[T],
    expected: &[(&'static str, u8)],
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, SeedHostDeclarationError>,
    from_code: fn(u8) -> Result<T, SeedHostDeclarationError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + std::fmt::Display
        + TryFrom<&'static str, Error = SeedHostDeclarationError>
        + TryFrom<u8, Error = SeedHostDeclarationError>,
{
    assert_eq!(all.len(), expected.len());
    let mut seen_names = BTreeSet::new();
    for (&variant, &(exp_name, exp_code)) in all.iter().zip(expected.iter()) {
        assert!(seen_names.insert(exp_name));
        assert_eq!(name_of(variant), exp_name);
        assert_eq!(variant.to_string(), exp_name);
        assert_eq!(code_of(variant), exp_code);
        assert_eq!(from_name(exp_name), Ok(variant));
        assert_eq!(T::try_from(exp_name), Ok(variant));
        assert_eq!(from_code(exp_code), Ok(variant));
        assert_eq!(T::try_from(exp_code), Ok(variant));
    }
    assert_eq!(
        from_name("unknown_boundary_spelling"),
        Err(SeedHostDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from("unknown_boundary_spelling"),
        })
    );
    assert_eq!(
        T::try_from(""),
        Err(SeedHostDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::new(),
        })
    );
    assert_eq!(
        from_code(0_u8),
        Err(SeedHostDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(SeedHostDeclarationError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
}

/// Covers: SW-03@v2, SW-04@v2, SW-05, SW-07, PR-05, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all sixteen closed-set identifiers map variants to distinct snake-case spellings and nonzero wire codes, admit known boundary values, and fail closed under their SeedHostDomain on unknown names or wire codes.
/// Arrange: complete expected (spelling, wire_code) tables for all sixteen closed-set identifier enums plus unknown text and reserved/out-of-range wire codes 0 and 255.
/// Act: evaluate name, Display, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across every enum.
/// Assert: every variant matches its declared spelling and wire code, round-trips admissions, and unknown spellings or wire codes return UnknownIdentifierName or UnknownWireCode with the target SeedHostDomain.
#[test]
fn all_sixteen_closed_identifiers_round_trip_and_refuse_unknown_boundary_values() {
    // Arrange
    let domain_expected = [
        ("domain", 1_u8),
        ("member", 2_u8),
        ("holding_kind", 3_u8),
        ("voluntary_policy", 4_u8),
        ("seeding_directive", 5_u8),
        ("quota_mode", 6_u8),
        ("eviction_policy", 7_u8),
        ("object_role", 8_u8),
        ("custody_state", 9_u8),
        ("custody_audit_status", 10_u8),
        ("operation_kind", 11_u8),
        ("finality_mode", 12_u8),
        ("crash_repetition", 13_u8),
        ("inner_family", 14_u8),
        ("input_slot", 15_u8),
        ("output_slot", 16_u8),
    ];

    // Act
    let domain_count = SeedHostDomain::ALL.len();

    // Assert
    assert_eq!(domain_count, domain_expected.len());
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::Domain,
        &SeedHostDomain::ALL,
        &domain_expected,
        SeedHostDomain::name,
        SeedHostDomain::wire_code,
        SeedHostDomain::try_from_name,
        SeedHostDomain::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::Member,
        &SeedHostIdentifier::ALL,
        &[("owned", 1_u8), ("rqbit", 2_u8)],
        SeedHostIdentifier::name,
        SeedHostIdentifier::wire_code,
        SeedHostIdentifier::try_from_name,
        SeedHostIdentifier::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::HoldingKind,
        &SeedHostHoldingKind::ALL,
        &[("obligated", 1_u8), ("voluntary", 2_u8)],
        SeedHostHoldingKind::name,
        SeedHostHoldingKind::wire_code,
        SeedHostHoldingKind::try_from_name,
        SeedHostHoldingKind::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::VoluntaryPolicy,
        &VoluntaryHoldingPolicy::ALL,
        &[
            ("keep_own_closure", 1_u8),
            ("keep_everything_fetched", 2_u8),
            ("keep_nothing_beyond_obligation", 3_u8),
        ],
        VoluntaryHoldingPolicy::name,
        VoluntaryHoldingPolicy::wire_code,
        VoluntaryHoldingPolicy::try_from_name,
        VoluntaryHoldingPolicy::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::SeedingDirective,
        &ObjectSeedingDirective::ALL,
        &[("seed", 1_u8), ("do_not_seed", 2_u8)],
        ObjectSeedingDirective::name,
        ObjectSeedingDirective::wire_code,
        ObjectSeedingDirective::try_from_name,
        ObjectSeedingDirective::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::QuotaMode,
        &SeedHostQuotaMode::ALL,
        &[("unbounded", 1_u8), ("bounded_bytes", 2_u8)],
        SeedHostQuotaMode::name,
        SeedHostQuotaMode::wire_code,
        SeedHostQuotaMode::try_from_name,
        SeedHostQuotaMode::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::EvictionPolicy,
        &SeedHostEvictionPolicy::ALL,
        &[("evict_voluntary_lru", 1_u8), ("refuse_over_quota", 2_u8)],
        SeedHostEvictionPolicy::name,
        SeedHostEvictionPolicy::wire_code,
        SeedHostEvictionPolicy::try_from_name,
        SeedHostEvictionPolicy::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::ObjectRole,
        &SeedHostObjectRole::ALL,
        &[("ciphertext", 1_u8), ("sidecar", 2_u8)],
        SeedHostObjectRole::name,
        SeedHostObjectRole::wire_code,
        SeedHostObjectRole::try_from_name,
        SeedHostObjectRole::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::CustodyState,
        &SeedHostCustodyState::ALL,
        &[
            ("provisional", 1_u8),
            ("resuming_transfer", 2_u8),
            ("verified_seeding", 3_u8),
            ("verified_paused", 4_u8),
        ],
        SeedHostCustodyState::name,
        SeedHostCustodyState::wire_code,
        SeedHostCustodyState::try_from_name,
        SeedHostCustodyState::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::CustodyAuditStatus,
        &SeedHostCustodyAuditStatus::ALL,
        &[
            ("local_outboard_verified", 1_u8),
            ("delegated_challenge_verified", 2_u8),
        ],
        SeedHostCustodyAuditStatus::name,
        SeedHostCustodyAuditStatus::wire_code,
        SeedHostCustodyAuditStatus::try_from_name,
        SeedHostCustodyAuditStatus::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::OperationKind,
        &SeedHostOperationKind::ALL,
        &[
            ("pin_custody", 1_u8),
            ("finalize_custody", 2_u8),
            ("compensate_custody", 3_u8),
            ("update_holding_policy", 4_u8),
            ("evict_voluntary", 5_u8),
            ("challenge_custody", 6_u8),
            ("inspect_archive", 7_u8),
        ],
        SeedHostOperationKind::name,
        SeedHostOperationKind::wire_code,
        SeedHostOperationKind::try_from_name,
        SeedHostOperationKind::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::FinalityMode,
        &SeedHostFinalityMode::ALL,
        &[("compensable", 1_u8), ("resumable", 2_u8)],
        SeedHostFinalityMode::name,
        SeedHostFinalityMode::wire_code,
        SeedHostFinalityMode::try_from_name,
        SeedHostFinalityMode::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::CrashRepetition,
        &SeedHostCrashRepetitionBehavior::ALL,
        &[
            ("deduplicated_by_identity", 1_u8),
            ("may_repeat_after_crash", 2_u8),
        ],
        SeedHostCrashRepetitionBehavior::name,
        SeedHostCrashRepetitionBehavior::wire_code,
        SeedHostCrashRepetitionBehavior::try_from_name,
        SeedHostCrashRepetitionBehavior::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::InnerFamily,
        &SeedHostInnerFamilyKind::ALL,
        &[
            ("filesystem", 1_u8),
            ("storage", 2_u8),
            ("transport", 3_u8),
            ("hashing", 4_u8),
            ("entropy", 5_u8),
            ("idempotency_store", 6_u8),
        ],
        SeedHostInnerFamilyKind::name,
        SeedHostInnerFamilyKind::wire_code,
        SeedHostInnerFamilyKind::try_from_name,
        SeedHostInnerFamilyKind::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::InputSlot,
        &SeedHostInputSlot::ALL,
        &[
            ("target_root", 1_u8),
            ("deployment_id", 2_u8),
            ("parameter_set_digest", 3_u8),
            ("piece_geometry", 4_u8),
            ("outboard", 5_u8),
            ("verified_slice", 6_u8),
            ("locator", 7_u8),
            ("challenge_request", 8_u8),
            ("single_use_ticket", 9_u8),
        ],
        SeedHostInputSlot::name,
        SeedHostInputSlot::wire_code,
        SeedHostInputSlot::try_from_name,
        SeedHostInputSlot::try_from_wire_code,
    );
    assert_identifier_name_and_wire_contract(
        SeedHostDomain::OutputSlot,
        &SeedHostOutputSlot::ALL,
        &[
            ("emitted_root", 1_u8),
            ("emitted_deployment_id", 2_u8),
            ("emitted_locator", 3_u8),
            ("emitted_audit_packet", 4_u8),
        ],
        SeedHostOutputSlot::name,
        SeedHostOutputSlot::wire_code,
        SeedHostOutputSlot::try_from_name,
        SeedHostOutputSlot::try_from_wire_code,
    );
} // all_sixteen_closed_identifiers_round_trip_and_refuse_unknown_boundary_values

/// Covers: SW-03@v2, SW-04@v2, SW-05, SW-07, PR-05, BRANCH-MEMBER-DELEGATION-CLASSIFICATION, BRANCH-HOLDING-KIND-EVICTION-AND-RETENTION, BRANCH-CUSTODY-STATE-AND-OPERATION-CLASSIFICATION
/// Contract: member delegation, holding eviction/merge, voluntary retention, archive visibility, operation irreversibility, and saga settlement predicates classify every closed variant deterministically.
/// Arrange: all closed variants of SeedHostIdentifier, SeedHostHoldingKind, VoluntaryHoldingPolicy, SeedHostCustodyState, and SeedHostOperationKind.
/// Act: evaluate is_delegated, admits_eviction, merge_retention, retains_voluntary_after_use, is_visible_in_archive, is_irreversible, and is_saga_settlement_step.
/// Assert: every predicate and lattice merge equals its exact declared outcome.
#[test]
fn identifier_classification_predicates_and_holding_retention_lattice_hold() {
    // Arrange
    let ob = SeedHostHoldingKind::Obligated;
    let vol = SeedHostHoldingKind::Voluntary;

    // Act
    let custody_visibility =
        SeedHostCustodyState::ALL.map(SeedHostCustodyState::is_visible_in_archive);
    let op_irreversible = SeedHostOperationKind::ALL.map(SeedHostOperationKind::is_irreversible);
    let op_settlement =
        SeedHostOperationKind::ALL.map(SeedHostOperationKind::is_saga_settlement_step);

    // Assert
    assert!(!SeedHostIdentifier::Owned.is_delegated());
    assert!(SeedHostIdentifier::Rqbit.is_delegated());
    assert!(!ob.admits_eviction());
    assert!(vol.admits_eviction());
    assert_eq!(ob.merge_retention(ob), SeedHostHoldingKind::Obligated);
    assert_eq!(ob.merge_retention(vol), SeedHostHoldingKind::Obligated);
    assert_eq!(vol.merge_retention(ob), SeedHostHoldingKind::Obligated);
    assert_eq!(vol.merge_retention(vol), SeedHostHoldingKind::Voluntary);
    assert!(VoluntaryHoldingPolicy::OwnClosure.retains_voluntary_after_use());
    assert!(VoluntaryHoldingPolicy::EverythingFetched.retains_voluntary_after_use());
    assert!(!VoluntaryHoldingPolicy::NothingBeyondObligation.retains_voluntary_after_use());
    assert_eq!(custody_visibility, [false, false, true, true]);
    assert_eq!(
        op_irreversible,
        [true, true, true, true, true, false, false]
    );
    assert_eq!(
        op_settlement,
        [false, true, true, false, false, false, false]
    );
} // identifier_classification_predicates_and_holding_retention_lattice_hold

/// Covers: SW-03@v2, BRANCH-OBJECT-ROLE-TO-MERKLE, BRANCH-OBJECT-ROLE-ADMIT-CIPHERTEXT-OR-SIDECAR, BRANCH-OBJECT-ROLE-REFUSE-PLAINTEXT-OR-CLAIM-SET
/// Contract: SeedHostObjectRole maps Ciphertext and Sidecar losslessly to and from MerkleObjectRole while refusing Plaintext and ClaimSet.
/// Arrange: SeedHostObjectRole::ALL and all four MerkleObjectRole variants.
/// Act: evaluate to_merkle_object_role and try_from_merkle_object_role.
/// Assert: Ciphertext and Sidecar round-trip while Plaintext and ClaimSet return Err(ForbiddenMerkleObjectRole).
#[test]
fn object_role_admits_ciphertext_and_sidecar_and_refuses_plaintext_and_claim_set() {
    // Arrange
    let ct = SeedHostObjectRole::Ciphertext;
    let sc = SeedHostObjectRole::Sidecar;

    // Act
    let admit_ct = SeedHostObjectRole::try_from_merkle_object_role(MerkleObjectRole::Ciphertext);
    let admit_sc = SeedHostObjectRole::try_from_merkle_object_role(MerkleObjectRole::Sidecar);
    let refuse_pt = SeedHostObjectRole::try_from_merkle_object_role(MerkleObjectRole::Plaintext);
    let refuse_cs = SeedHostObjectRole::try_from_merkle_object_role(MerkleObjectRole::ClaimSet);

    // Assert
    assert_eq!(ct.to_merkle_object_role(), MerkleObjectRole::Ciphertext);
    assert_eq!(sc.to_merkle_object_role(), MerkleObjectRole::Sidecar);
    assert_eq!(admit_ct, Ok(SeedHostObjectRole::Ciphertext));
    assert_eq!(admit_sc, Ok(SeedHostObjectRole::Sidecar));
    assert_eq!(
        refuse_pt,
        Err(SeedHostDeclarationError::ForbiddenMerkleObjectRole {
            role: MerkleObjectRole::Plaintext,
        })
    );
    assert_eq!(
        refuse_cs,
        Err(SeedHostDeclarationError::ForbiddenMerkleObjectRole {
            role: MerkleObjectRole::ClaimSet,
        })
    );
} // object_role_admits_ciphertext_and_sidecar_and_refuses_plaintext_and_claim_set
