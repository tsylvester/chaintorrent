//! Unit tests for holder-scoped least-authority operation, object-role, holding-kind, commitment-scheme, and capacity-quota refusals in [`super::accept_seed_host`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    SeedHostAuthorityScopeOverrides, SeedHostCapacityQuotaOverrides, SeedHostDeclarationOverrides,
    SeedHostHoldingKind, SeedHostIdentifier, SeedHostInputFormOverrides, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostPlanParamsOverrides, SeedHostQuotaMode,
    build_seed_host_authority_scope, build_seed_host_capacity_quota, build_seed_host_declaration,
    build_seed_host_input_form, build_seed_host_plan_params,
};

use super::{
    SeedHostAcceptanceDepsOverrides, SeedHostAcceptanceParamsOverrides,
    SeedHostAcceptancePayloadOverrides, SeedHostCompositionRefusal, accept_seed_host,
    build_seed_host_acceptance_deps, build_seed_host_acceptance_params,
    build_seed_host_acceptance_payload,
};

/// Covers: IC-05, SW-03, BRANCH-REFUSE-OPERATION-OUTSIDE-SCOPE
/// Contract: accept_seed_host refuses a stage operation absent from authority_scope.admitted_operations before evaluating role, holding-kind, scheme, quota, codec, finality, or input-slot descriptors.
/// Arrange: an Rqbit declaration admitting only InspectArchive on Sidecar Blake3Bao1k with a 512-byte ceiling, paired with a PinCustody Ciphertext CtMerkle512_4kV1 1-GiB stage plan and an empty input form.
/// Act: evaluate accept_seed_host over the scope-restricted Rqbit parameters and empty payload.
/// Assert: returns Err(OperationNotAdmittedByScope { member_id: Rqbit, operation: PinCustody }).
#[test]
fn accept_seed_host_refuses_operation_outside_authority_scope_ahead_of_later_checks() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let params = build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
        declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
            member_id: Some(SeedHostIdentifier::Rqbit),
            authority_scope: Some(build_seed_host_authority_scope(
                SeedHostAuthorityScopeOverrides {
                    admitted_operations: Some(BTreeSet::from([
                        SeedHostOperationKind::InspectArchive,
                    ])),
                    admitted_object_roles: Some(BTreeSet::from([SeedHostObjectRole::Sidecar])),
                    admitted_holding_kinds: Some(BTreeSet::new()),
                    admitted_commitment_schemes: Some(BTreeSet::from([
                        CommitmentSchemeId::Blake3Bao1k,
                    ])),
                    max_capacity_quota: Some(build_seed_host_capacity_quota(
                        SeedHostCapacityQuotaOverrides {
                            mode: Some(SeedHostQuotaMode::BoundedBytes),
                            max_bytes: Some(Some(512)),
                        },
                    )),
                },
            )),
            accepted_piece_geometry_forms: Some(BTreeSet::new()),
            ..SeedHostDeclarationOverrides::default()
        })),
        plan_params: None,
    });
    let payload = build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
        input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            target_root_form: Some(None),
            piece_geometry_form: Some(None),
            outboard_form: Some(None),
            locator_form: Some(None),
            ..SeedHostInputFormOverrides::default()
        })),
    });

    // Act
    let result = accept_seed_host(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(SeedHostCompositionRefusal::OperationNotAdmittedByScope {
            member_id: SeedHostIdentifier::Rqbit,
            operation: SeedHostOperationKind::PinCustody,
        }),
    );
} // accept_seed_host_refuses_operation_outside_authority_scope_ahead_of_later_checks

/// Covers: IC-05, SW-03, BRANCH-REFUSE-PLAN-OBJECT-ROLE-OUTSIDE-SCOPE
/// Contract: accept_seed_host refuses a stage plan whose explicit object_role lies outside authority_scope.admitted_object_roles.
/// Arrange: an Owned declaration scoped exclusively to Ciphertext paired with an UpdateHoldingPolicy stage plan targeting Sidecar.
/// Act: evaluate accept_seed_host over the Ciphertext-only declaration and Sidecar stage plan.
/// Assert: returns Err(ObjectRoleNotAdmittedByScope { member_id: Owned, object_role: Sidecar }).
#[test]
fn accept_seed_host_refuses_plan_object_role_outside_authority_scope() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let params = build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
        declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
            authority_scope: Some(build_seed_host_authority_scope(
                SeedHostAuthorityScopeOverrides {
                    admitted_object_roles: Some(BTreeSet::from([SeedHostObjectRole::Ciphertext])),
                    ..SeedHostAuthorityScopeOverrides::default()
                },
            )),
            ..SeedHostDeclarationOverrides::default()
        })),
        plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
            object_role: Some(Some(SeedHostObjectRole::Sidecar)),
            ..SeedHostPlanParamsOverrides::default()
        })),
    });
    let payload = build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides::default());

    // Act
    let result = accept_seed_host(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope {
            member_id: SeedHostIdentifier::Owned,
            object_role: SeedHostObjectRole::Sidecar,
        }),
    );
} // accept_seed_host_refuses_plan_object_role_outside_authority_scope

/// Covers: IC-05, SW-05, BRANCH-REFUSE-HOLDING-KIND-OUTSIDE-SCOPE
/// Contract: accept_seed_host refuses Obligated holding requests on Voluntary-only scopes and Voluntary holding requests on Obligated-only scopes.
/// Arrange: a Voluntary-only declaration invoked with Obligated PinCustody, and an Obligated-only declaration invoked with Voluntary PinCustody.
/// Act: evaluate accept_seed_host for each scope-versus-plan holding-kind mismatch.
/// Assert: each call returns Err(HoldingKindNotAdmittedByScope) carrying the refusing member_id and unadmitted holding_kind.
#[test]
fn accept_seed_host_refuses_holding_kind_outside_authority_scope() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-REFUSE-HOLDING-KIND-OUTSIDE-SCOPE: voluntary-only scope refuses obligated pin",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    authority_scope: Some(build_seed_host_authority_scope(
                        SeedHostAuthorityScopeOverrides {
                            admitted_holding_kinds: Some(BTreeSet::from([
                                SeedHostHoldingKind::Voluntary,
                            ])),
                            ..SeedHostAuthorityScopeOverrides::default()
                        },
                    )),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope {
                member_id: SeedHostIdentifier::Owned,
                holding_kind: SeedHostHoldingKind::Obligated,
            },
        ),
        (
            "BRANCH-REFUSE-HOLDING-KIND-OUTSIDE-SCOPE: obligated-only scope refuses voluntary pin",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                    member_id: Some(SeedHostIdentifier::Rqbit),
                    authority_scope: Some(build_seed_host_authority_scope(
                        SeedHostAuthorityScopeOverrides {
                            admitted_operations: Some(BTreeSet::from([
                                SeedHostOperationKind::PinCustody,
                                SeedHostOperationKind::ChallengeCustody,
                            ])),
                            admitted_holding_kinds: Some(BTreeSet::from([
                                SeedHostHoldingKind::Obligated,
                            ])),
                            ..SeedHostAuthorityScopeOverrides::default()
                        },
                    )),
                    ..SeedHostDeclarationOverrides::default()
                })),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope {
                member_id: SeedHostIdentifier::Rqbit,
                holding_kind: SeedHostHoldingKind::Voluntary,
            },
        ),
    ];

    for (case_name, params, expected_refusal) in cases {
        let payload =
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides::default());

        // Act
        let result = accept_seed_host(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
    }
} // accept_seed_host_refuses_holding_kind_outside_authority_scope

/// Covers: IC-05, SW-04, BRANCH-REFUSE-COMMITMENT-SCHEME-OUTSIDE-SCOPE
/// Contract: accept_seed_host refuses a stage plan whose commitment_scheme_id lies outside authority_scope.admitted_commitment_schemes.
/// Arrange: an Owned declaration scoped exclusively to CtMerkle512_4kV1 paired with a Blake3Bao1k stage plan.
/// Act: evaluate accept_seed_host over the CtMerkle512_4kV1-only declaration and Blake3Bao1k stage plan.
/// Assert: returns Err(CommitmentSchemeNotAdmittedByScope { member_id: Owned, commitment_scheme_id: Blake3Bao1k }).
#[test]
fn accept_seed_host_refuses_commitment_scheme_outside_authority_scope() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let params = build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
        declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
            authority_scope: Some(build_seed_host_authority_scope(
                SeedHostAuthorityScopeOverrides {
                    admitted_commitment_schemes: Some(BTreeSet::from([
                        CommitmentSchemeId::CtMerkle512_4kV1,
                    ])),
                    ..SeedHostAuthorityScopeOverrides::default()
                },
            )),
            ..SeedHostDeclarationOverrides::default()
        })),
        plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..SeedHostPlanParamsOverrides::default()
        })),
    });
    let payload = build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides::default());

    // Act
    let result = accept_seed_host(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope {
                member_id: SeedHostIdentifier::Owned,
                commitment_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        ),
    );
} // accept_seed_host_refuses_commitment_scheme_outside_authority_scope

/// Covers: IC-05, SW-05, BRANCH-REFUSE-QUOTA-EXCEEDS-SCOPE-CEILING
/// Contract: accept_seed_host refuses Unbounded stage quotas under a BoundedBytes ceiling and BoundedBytes stage quotas exceeding max_capacity_quota.
/// Arrange: a 4096-byte BoundedBytes holder ceiling evaluated against an Unbounded stage quota and an 8192-byte BoundedBytes stage quota.
/// Act: evaluate accept_seed_host for both over-ceiling stage quota requests.
/// Assert: each call returns Err(CapacityQuotaExceedsAuthorityCeiling) with the exact requested_quota and max_admitted_quota.
#[test]
fn accept_seed_host_refuses_capacity_quota_exceeding_authority_ceiling() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let ceiling = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::BoundedBytes),
        max_bytes: Some(Some(4_096)),
    });
    let unbounded = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::Unbounded),
        max_bytes: None,
    });
    let oversized = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::BoundedBytes),
        max_bytes: Some(Some(8_192)),
    });
    let cases = [
        (
            "BRANCH-REFUSE-QUOTA-EXCEEDS-SCOPE-CEILING: unbounded escapes bounded ceiling",
            unbounded,
        ),
        (
            "BRANCH-REFUSE-QUOTA-EXCEEDS-SCOPE-CEILING: 8192 exceeds 4096 ceiling",
            oversized,
        ),
    ];

    for (case_name, requested_quota) in cases {
        let params = build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
            declaration: Some(build_seed_host_declaration(SeedHostDeclarationOverrides {
                authority_scope: Some(build_seed_host_authority_scope(
                    SeedHostAuthorityScopeOverrides {
                        max_capacity_quota: Some(ceiling),
                        ..SeedHostAuthorityScopeOverrides::default()
                    },
                )),
                ..SeedHostDeclarationOverrides::default()
            })),
            plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                capacity_quota: Some(requested_quota),
                ..SeedHostPlanParamsOverrides::default()
            })),
        });
        let payload =
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides::default());

        // Act
        let result = accept_seed_host(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(
                SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling {
                    member_id: SeedHostIdentifier::Owned,
                    requested_quota,
                    max_admitted_quota: ceiling,
                }
            ),
            "{case_name}",
        );
    }
} // accept_seed_host_refuses_capacity_quota_exceeding_authority_ceiling
