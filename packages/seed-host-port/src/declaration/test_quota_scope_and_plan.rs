//! Unit tests for `SeedHostCapacityQuota`, `SeedHostAuthorityScope`, and `SeedHostPlanParams`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use super::{
    MIN_BOUNDED_QUOTA_BYTES, SeedHostAuthorityScope,
    SeedHostAuthorityScopeConstructorParamsOverrides, SeedHostAuthorityScopeOverrides,
    SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParamsOverrides,
    SeedHostCapacityQuotaOverrides, SeedHostDeclarationError, SeedHostEvictionPolicy,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostPlanParams, SeedHostPlanParamsConstructorParamsOverrides, SeedHostPlanParamsOverrides,
    SeedHostQuotaAdditionParamsOverrides, SeedHostQuotaMode, VoluntaryHoldingPolicy,
    build_seed_host_authority_scope, build_seed_host_authority_scope_constructor_params,
    build_seed_host_capacity_quota, build_seed_host_capacity_quota_constructor_params,
    build_seed_host_plan_params, build_seed_host_plan_params_constructor_params,
    build_seed_host_quota_addition_params,
};

/// Covers: SW-05, BRANCH-QUOTA-UNBOUNDED-WITH-LIMIT-REFUSED
/// Contract: SeedHostCapacityQuota::try_new refuses Unbounded quota mode paired with Some(unexpected_max_bytes).
/// Arrange: SeedHostCapacityQuotaConstructorParams with mode Unbounded and max_bytes Some(4096).
/// Act: invoke SeedHostCapacityQuota::try_new.
/// Assert: returns Err(SeedHostDeclarationError::UnboundedQuotaCarriesByteLimit { unexpected_max_bytes: 4096 }).
#[test]
fn quota_try_new_refuses_unbounded_mode_carrying_byte_limit() {
    // Arrange
    let params = build_seed_host_capacity_quota_constructor_params(
        SeedHostCapacityQuotaConstructorParamsOverrides {
            mode: Some(SeedHostQuotaMode::Unbounded),
            max_bytes: Some(Some(4_096)),
        },
    );

    // Act
    let result = SeedHostCapacityQuota::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(SeedHostDeclarationError::UnboundedQuotaCarriesByteLimit {
            unexpected_max_bytes: 4_096,
        })
    );
} // quota_try_new_refuses_unbounded_mode_carrying_byte_limit

/// Covers: SW-05, BRANCH-QUOTA-BOUNDED-MISSING-OR-ZERO-REFUSED
/// Contract: SeedHostCapacityQuota::try_new refuses BoundedBytes quota mode when max_bytes is None or 0.
/// Arrange: two BoundedBytes parameter rows with max_bytes None and max_bytes Some(0).
/// Act: invoke SeedHostCapacityQuota::try_new for both rows.
/// Assert: both return Err(SeedHostDeclarationError::BoundedQuotaMissingOrZeroByteLimit).
#[test]
fn quota_try_new_refuses_bounded_mode_with_missing_or_zero_limit() {
    // Arrange
    let missing_params = build_seed_host_capacity_quota_constructor_params(
        SeedHostCapacityQuotaConstructorParamsOverrides {
            mode: Some(SeedHostQuotaMode::BoundedBytes),
            max_bytes: Some(None),
        },
    );
    let zero_params = build_seed_host_capacity_quota_constructor_params(
        SeedHostCapacityQuotaConstructorParamsOverrides {
            mode: Some(SeedHostQuotaMode::BoundedBytes),
            max_bytes: Some(Some(0)),
        },
    );

    // Act
    let missing_result = SeedHostCapacityQuota::try_new(missing_params);
    let zero_result = SeedHostCapacityQuota::try_new(zero_params);

    // Assert
    assert_eq!(
        missing_result,
        Err(SeedHostDeclarationError::BoundedQuotaMissingOrZeroByteLimit)
    );
    assert_eq!(
        zero_result,
        Err(SeedHostDeclarationError::BoundedQuotaMissingOrZeroByteLimit)
    );
} // quota_try_new_refuses_bounded_mode_with_missing_or_zero_limit

/// Covers: SW-05, BRANCH-QUOTA-TRY-NEW-VALID, BRANCH-QUOTA-FITS-WITHIN, BRANCH-QUOTA-ADDITION-OVERFLOW, BRANCH-QUOTA-ADDITION-EVALUATED
/// Contract: SeedHostCapacityQuota admits Unbounded and positive BoundedBytes quotas, enforces fits_within containment, checks u64 addition overflow, and evaluates bounded addition ceilings.
/// Arrange: Unbounded quota, MIN_BOUNDED_QUOTA_BYTES quota, 1000-byte BoundedBytes quota, overflowing u64::MAX addition, and exact/exceeding byte additions.
/// Act: construct quotas and invoke fits_within and admits_additional_bytes.
/// Assert: Unbounded refuses fits_within(BoundedBytes), BoundedBytes fits within Unbounded and larger BoundedBytes, overflow returns CapacityByteArithmeticOverflow, and 900 + 100 vs 900 + 101 evaluate to Ok(true) and Ok(false).
#[test]
fn quota_valid_construction_containment_and_overflow_checked_addition() {
    // Arrange
    let unbounded =
        SeedHostCapacityQuota::try_new(build_seed_host_capacity_quota_constructor_params(
            SeedHostCapacityQuotaConstructorParamsOverrides {
                mode: Some(SeedHostQuotaMode::Unbounded),
                max_bytes: Some(None),
            },
        ))
        .expect("Unbounded with None max_bytes is valid");
    let min_bounded =
        SeedHostCapacityQuota::try_new(build_seed_host_capacity_quota_constructor_params(
            SeedHostCapacityQuotaConstructorParamsOverrides {
                mode: Some(SeedHostQuotaMode::BoundedBytes),
                max_bytes: Some(Some(MIN_BOUNDED_QUOTA_BYTES)),
            },
        ))
        .expect("MIN_BOUNDED_QUOTA_BYTES is valid");
    let ceiling_1000 = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::BoundedBytes),
        max_bytes: Some(Some(1_000)),
    });
    let overflow_add =
        build_seed_host_quota_addition_params(SeedHostQuotaAdditionParamsOverrides {
            current_total_bytes: Some(u64::MAX),
            additional_bytes: Some(1),
        });
    let exact_add = build_seed_host_quota_addition_params(SeedHostQuotaAdditionParamsOverrides {
        current_total_bytes: Some(900),
        additional_bytes: Some(100),
    });
    let over_add = build_seed_host_quota_addition_params(SeedHostQuotaAdditionParamsOverrides {
        current_total_bytes: Some(900),
        additional_bytes: Some(101),
    });

    // Act
    let overflow_result = unbounded.admits_additional_bytes(overflow_add);
    let unbounded_admits = unbounded.admits_additional_bytes(over_add);
    let exact_result = ceiling_1000.admits_additional_bytes(exact_add);
    let over_result = ceiling_1000.admits_additional_bytes(over_add);

    // Assert
    assert_eq!(unbounded.mode(), SeedHostQuotaMode::Unbounded);
    assert_eq!(unbounded.max_bytes(), None);
    assert_eq!(min_bounded.max_bytes(), Some(1));
    assert!(unbounded.fits_within(unbounded));
    assert!(!unbounded.fits_within(ceiling_1000));
    assert!(ceiling_1000.fits_within(unbounded));
    assert!(min_bounded.fits_within(ceiling_1000));
    assert!(!ceiling_1000.fits_within(min_bounded));
    assert_eq!(
        overflow_result,
        Err(SeedHostDeclarationError::CapacityByteArithmeticOverflow {
            current_total_bytes: u64::MAX,
            additional_bytes: 1,
        })
    );
    assert_eq!(unbounded_admits, Ok(true));
    assert_eq!(exact_result, Ok(true));
    assert_eq!(over_result, Ok(false));
} // quota_valid_construction_containment_and_overflow_checked_addition

/// Covers: SW-03@v2, SW-05, BRANCH-SCOPE-EMPTY-REQUIRED-SET-REFUSED, BRANCH-SCOPE-HOLDING-AUTHORITY-REFUSED, BRANCH-SCOPE-TRY-NEW-VALID-AND-CONTAINMENT
/// Contract: SeedHostAuthorityScope::try_new refuses empty operations/roles/schemes and missing holding-kind authority, and admits valid scopes enforcing subscope and plan-parameter containment.
/// Arrange: scopes with empty operations, empty roles, empty schemes, PinCustody without holding kinds, EvictVoluntary with Obligated-only holding kinds, and valid parent/narrower/wider scopes and plan params.
/// Act: invoke SeedHostAuthorityScope::try_new, admits_subscope, and admits_plan_params.
/// Assert: each invalid scope returns its exact typed error, narrower subscopes and matching plans return true, and widened operations or quotas return false.
#[test]
fn authority_scope_enforces_required_sets_holding_rules_and_containment() {
    // Arrange
    let empty_ops = build_seed_host_authority_scope_constructor_params(
        SeedHostAuthorityScopeConstructorParamsOverrides {
            admitted_operations: Some(BTreeSet::new()),
            ..SeedHostAuthorityScopeConstructorParamsOverrides::default()
        },
    );
    let empty_roles = build_seed_host_authority_scope_constructor_params(
        SeedHostAuthorityScopeConstructorParamsOverrides {
            admitted_object_roles: Some(BTreeSet::new()),
            ..SeedHostAuthorityScopeConstructorParamsOverrides::default()
        },
    );
    let empty_schemes = build_seed_host_authority_scope_constructor_params(
        SeedHostAuthorityScopeConstructorParamsOverrides {
            admitted_commitment_schemes: Some(BTreeSet::new()),
            ..SeedHostAuthorityScopeConstructorParamsOverrides::default()
        },
    );
    let pin_without_holding = build_seed_host_authority_scope_constructor_params(
        SeedHostAuthorityScopeConstructorParamsOverrides {
            admitted_operations: Some(BTreeSet::from([SeedHostOperationKind::PinCustody])),
            admitted_holding_kinds: Some(BTreeSet::new()),
            ..SeedHostAuthorityScopeConstructorParamsOverrides::default()
        },
    );
    let evict_without_voluntary = build_seed_host_authority_scope_constructor_params(
        SeedHostAuthorityScopeConstructorParamsOverrides {
            admitted_operations: Some(BTreeSet::from([SeedHostOperationKind::EvictVoluntary])),
            admitted_holding_kinds: Some(BTreeSet::from([SeedHostHoldingKind::Obligated])),
            ..SeedHostAuthorityScopeConstructorParamsOverrides::default()
        },
    );
    let parent_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_operations: Some(BTreeSet::from([
            SeedHostOperationKind::PinCustody,
            SeedHostOperationKind::InspectArchive,
        ])),
        admitted_object_roles: Some(BTreeSet::from([SeedHostObjectRole::Ciphertext])),
        admitted_holding_kinds: Some(BTreeSet::from([SeedHostHoldingKind::Obligated])),
        admitted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        max_capacity_quota: Some(build_seed_host_capacity_quota(
            SeedHostCapacityQuotaOverrides {
                mode: Some(SeedHostQuotaMode::BoundedBytes),
                max_bytes: Some(Some(4_096)),
            },
        )),
    });
    let narrower_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_operations: Some(BTreeSet::from([SeedHostOperationKind::InspectArchive])),
        admitted_object_roles: Some(BTreeSet::from([SeedHostObjectRole::Ciphertext])),
        admitted_holding_kinds: Some(BTreeSet::new()),
        admitted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        max_capacity_quota: Some(build_seed_host_capacity_quota(
            SeedHostCapacityQuotaOverrides {
                mode: Some(SeedHostQuotaMode::BoundedBytes),
                max_bytes: Some(Some(2_048)),
            },
        )),
    });
    let wider_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides::default());
    let quota_widened_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_operations: Some(BTreeSet::from([SeedHostOperationKind::InspectArchive])),
        admitted_object_roles: Some(BTreeSet::from([SeedHostObjectRole::Ciphertext])),
        admitted_holding_kinds: Some(BTreeSet::new()),
        admitted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        max_capacity_quota: Some(build_seed_host_capacity_quota(
            SeedHostCapacityQuotaOverrides {
                mode: Some(SeedHostQuotaMode::BoundedBytes),
                max_bytes: Some(Some(8_192)),
            },
        )),
    });
    let admitted_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::PinCustody),
        object_role: Some(Some(SeedHostObjectRole::Ciphertext)),
        commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        capacity_quota: Some(build_seed_host_capacity_quota(
            SeedHostCapacityQuotaOverrides {
                mode: Some(SeedHostQuotaMode::BoundedBytes),
                max_bytes: Some(Some(4_096)),
            },
        )),
        ..SeedHostPlanParamsOverrides::default()
    });
    let quota_widened_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::PinCustody),
        object_role: Some(Some(SeedHostObjectRole::Ciphertext)),
        commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        capacity_quota: Some(build_seed_host_capacity_quota(
            SeedHostCapacityQuotaOverrides {
                mode: Some(SeedHostQuotaMode::BoundedBytes),
                max_bytes: Some(Some(8_192)),
            },
        )),
        ..SeedHostPlanParamsOverrides::default()
    });
    let refused_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::PinCustody),
        object_role: Some(Some(SeedHostObjectRole::Sidecar)),
        ..SeedHostPlanParamsOverrides::default()
    });

    // Act
    let r_ops = SeedHostAuthorityScope::try_new(empty_ops);
    let r_roles = SeedHostAuthorityScope::try_new(empty_roles);
    let r_schemes = SeedHostAuthorityScope::try_new(empty_schemes);
    let r_holding = SeedHostAuthorityScope::try_new(pin_without_holding);
    let r_evict = SeedHostAuthorityScope::try_new(evict_without_voluntary);

    // Assert
    assert_eq!(
        r_ops,
        Err(SeedHostDeclarationError::EmptyAdmittedOperations)
    );
    assert_eq!(
        r_roles,
        Err(SeedHostDeclarationError::EmptyAdmittedObjectRoles)
    );
    assert_eq!(
        r_schemes,
        Err(SeedHostDeclarationError::EmptyAdmittedCommitmentSchemes)
    );
    assert_eq!(
        r_holding,
        Err(SeedHostDeclarationError::CustodyMutationRequiresAdmittedHoldingKind)
    );
    assert_eq!(
        r_evict,
        Err(SeedHostDeclarationError::VoluntaryEvictionRequiresVoluntaryHoldingAuthority)
    );
    assert_eq!(parent_scope.max_capacity_quota().max_bytes(), Some(4_096));
    assert!(parent_scope.admits_subscope(&narrower_scope));
    assert!(!parent_scope.admits_subscope(&wider_scope));
    assert!(!parent_scope.admits_subscope(&quota_widened_scope));
    assert!(parent_scope.admits_plan_params(&admitted_plan));
    assert!(!parent_scope.admits_plan_params(&refused_plan));
    assert!(!parent_scope.admits_plan_params(&quota_widened_plan));
} // authority_scope_enforces_required_sets_holding_rules_and_containment

/// Covers: SW-03@v2, SW-04@v2, SW-05, SW-07, PR-05, BRANCH-PLAN-PARAMS-ROLE-REFUSED, BRANCH-PLAN-PARAMS-HOLDING-KIND-REFUSED, BRANCH-PLAN-PARAMS-FINALITY-OR-REPETITION-REFUSED, BRANCH-PLAN-PARAMS-TRY-NEW-VALID
/// Contract: SeedHostPlanParams::try_new enforces per-operation object-role, holding-kind, finality, and crash-repetition invariants and exposes copy accessors on valid stage plans.
/// Arrange: plan params omitting role on PinCustody, omitting holding_kind on PinCustody, evicting Obligated, carrying holding_kind on ChallengeCustody, omitting finality on PinCustody, requesting Compensable on FinalizeCustody, requesting finality or crash-repetition on InspectArchive, and a valid PinCustody plan.
/// Act: invoke SeedHostPlanParams::try_new across all configurations and inspect getters on the valid plan.
/// Assert: each invalid configuration returns its exact SeedHostDeclarationError variant and the valid plan exposes all twelve configured fields.
#[test]
fn plan_params_enforces_role_holding_kind_finality_and_repetition_rules() {
    // Arrange
    let missing_role = build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::PinCustody),
            object_role: Some(None),
            ..SeedHostPlanParamsConstructorParamsOverrides::default()
        },
    );
    let missing_holding = build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::PinCustody),
            holding_kind: Some(None),
            ..SeedHostPlanParamsConstructorParamsOverrides::default()
        },
    );
    let obligated_evict = build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::EvictVoluntary),
            holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
            ..SeedHostPlanParamsConstructorParamsOverrides::default()
        },
    );
    let unexpected_holding = build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::ChallengeCustody),
            holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
            ..SeedHostPlanParamsConstructorParamsOverrides::default()
        },
    );
    let missing_finality = build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::PinCustody),
            requested_finality: Some(None),
            ..SeedHostPlanParamsConstructorParamsOverrides::default()
        },
    );
    let settlement_compensable = build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::FinalizeCustody),
            requested_finality: Some(Some(SeedHostFinalityMode::Compensable)),
            ..SeedHostPlanParamsConstructorParamsOverrides::default()
        },
    );
    let readonly_finality = build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::InspectArchive),
            requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
            ..SeedHostPlanParamsConstructorParamsOverrides::default()
        },
    );
    let readonly_repetition = build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::InspectArchive),
            admits_crash_repetition: Some(true),
            ..SeedHostPlanParamsConstructorParamsOverrides::default()
        },
    );
    let valid_params = build_seed_host_plan_params_constructor_params(
        SeedHostPlanParamsConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::PinCustody),
            object_role: Some(Some(SeedHostObjectRole::Sidecar)),
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
            swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
            emitted_locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
            holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
            voluntary_policy: Some(VoluntaryHoldingPolicy::EverythingFetched),
            capacity_quota: Some(build_seed_host_capacity_quota(
                SeedHostCapacityQuotaOverrides {
                    mode: Some(SeedHostQuotaMode::BoundedBytes),
                    max_bytes: Some(Some(8_192)),
                },
            )),
            eviction_policy: Some(SeedHostEvictionPolicy::RefuseOverQuota),
            requested_finality: Some(Some(SeedHostFinalityMode::Compensable)),
            admits_crash_repetition: Some(true),
        },
    );

    // Act
    let valid = SeedHostPlanParams::try_new(valid_params).expect("valid plan params succeed");

    // Assert
    assert_eq!(
        SeedHostPlanParams::try_new(missing_role),
        Err(SeedHostDeclarationError::MissingObjectRoleForOperation {
            operation: SeedHostOperationKind::PinCustody,
        })
    );
    assert_eq!(
        SeedHostPlanParams::try_new(missing_holding),
        Err(SeedHostDeclarationError::MissingHoldingKindForOperation {
            operation: SeedHostOperationKind::PinCustody,
        })
    );
    assert_eq!(
        SeedHostPlanParams::try_new(obligated_evict),
        Err(SeedHostDeclarationError::ObligatedHoldingEvictionForbidden)
    );
    assert_eq!(
        SeedHostPlanParams::try_new(unexpected_holding),
        Err(
            SeedHostDeclarationError::UnexpectedHoldingKindForOperation {
                operation: SeedHostOperationKind::ChallengeCustody,
            }
        )
    );
    assert_eq!(
        SeedHostPlanParams::try_new(missing_finality),
        Err(
            SeedHostDeclarationError::MissingFinalityForIrreversibleOperation {
                operation: SeedHostOperationKind::PinCustody,
            }
        )
    );
    assert_eq!(
        SeedHostPlanParams::try_new(settlement_compensable),
        Err(
            SeedHostDeclarationError::SagaSettlementRequiresResumableFinality {
                operation: SeedHostOperationKind::FinalizeCustody,
            }
        )
    );
    assert_eq!(
        SeedHostPlanParams::try_new(readonly_finality),
        Err(
            SeedHostDeclarationError::UnexpectedFinalityForReadOnlyOperation {
                operation: SeedHostOperationKind::InspectArchive,
            }
        )
    );
    assert_eq!(
        SeedHostPlanParams::try_new(readonly_repetition),
        Err(
            SeedHostDeclarationError::UnexpectedCrashRepetitionForReadOnlyOperation {
                operation: SeedHostOperationKind::InspectArchive,
            }
        )
    );
    assert_eq!(valid.operation(), SeedHostOperationKind::PinCustody);
    assert_eq!(valid.object_role(), Some(SeedHostObjectRole::Sidecar));
    assert_eq!(
        valid.commitment_scheme_id(),
        CommitmentSchemeId::Blake3Bao1k
    );
    assert_eq!(valid.merkle_codec_kind(), MerkleCodecKind::EvmAbi);
    assert_eq!(valid.swarm_codec_kind(), SwarmCodecKind::EvmAbi);
    assert_eq!(
        valid.emitted_locator_kind(),
        SwarmLocatorKind::MerkleStreamNative
    );
    assert_eq!(valid.holding_kind(), Some(SeedHostHoldingKind::Voluntary));
    assert_eq!(
        valid.voluntary_policy(),
        VoluntaryHoldingPolicy::EverythingFetched
    );
    assert_eq!(valid.capacity_quota().max_bytes(), Some(8_192));
    assert_eq!(
        valid.eviction_policy(),
        SeedHostEvictionPolicy::RefuseOverQuota
    );
    assert_eq!(
        valid.requested_finality(),
        Some(SeedHostFinalityMode::Compensable)
    );
    assert!(valid.admits_crash_repetition());
} // plan_params_enforces_role_holding_kind_finality_and_repetition_rules
