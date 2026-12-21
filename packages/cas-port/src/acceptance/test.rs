//! Unit tests for stage policy, quota, eviction, tarball-ceiling bounds, and test-support builders and mock in [`super`].

use std::collections::BTreeSet;

use crate::declaration::{
    CasCiphertextIsolationForm, CasCrossSlotRelation, CasEvictionFormDescriptor,
    CasHitAccessBoundaryForm, CasMemberDeclarationConstructorParamsOverrides,
    CasQuotaBytesConstructorParamsOverrides, CasQuotaFormDescriptor, CasQuotaMode,
    CasStagePlanParamsOverrides, CasSymlinkPolicyForm,
    CasTarballByteLimitConstructorParamsOverrides, MAX_CAS_TARBALL_BYTE_LENGTH,
    build_cas_member_declaration, build_cas_output_slot_forms, build_cas_quota_bytes,
    build_cas_stage_plan_params, build_cas_tarball_byte_limit,
};

use super::accept_cas_forms;
use super::interface::{CasAcceptanceFn, CasCompositionRefusal};
use super::mock::{
    CasAcceptanceParamsOverrides, build_cas_acceptance_deps, build_cas_acceptance_params,
    build_cas_acceptance_payload, mock_accept_cas_forms,
};

/// Covers: IC-05, PR-04, BRANCH-ACCEPT-REFUSE-SYMLINK-POLICY
/// Contract: accept_cas_forms refuses SymlinksPermitted with SymlinkPolicyViolation ahead of later checks.
/// Arrange: default CommitArtifact params overridden with symlink_policy = SymlinksPermitted and ciphertext_isolation = SharedWithCiphertextStore.
/// Act: invoke accept_cas_forms over the built deps, params, and payload.
/// Assert: returns Err(CasCompositionRefusal::SymlinkPolicyViolation { requested_policy: SymlinksPermitted }).
#[test]
fn accept_cas_forms_refuses_symlink_policy_violation_first() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            symlink_policy: Some(CasSymlinkPolicyForm::SymlinksPermitted),
            ciphertext_isolation: Some(CasCiphertextIsolationForm::SharedWithCiphertextStore),
            ..Default::default()
        })),
        ..Default::default()
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let outcome = accept_cas_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(CasCompositionRefusal::SymlinkPolicyViolation {
            requested_policy: CasSymlinkPolicyForm::SymlinksPermitted,
        })
    );
} // accept_cas_forms_refuses_symlink_policy_violation_first

/// Covers: IC-05, PR-05, BRANCH-ACCEPT-REFUSE-CIPHERTEXT-COUPLING
/// Contract: accept_cas_forms refuses SharedWithCiphertextStore with CiphertextStoreCoupling after symlink policy passes.
/// Arrange: compliant symlink policy paired with ciphertext_isolation = SharedWithCiphertextStore and hit_access_boundary = RequiresRemoteOrAuthorization.
/// Act: invoke accept_cas_forms over the built deps, params, and payload.
/// Assert: returns Err(CasCompositionRefusal::CiphertextStoreCoupling { requested_isolation: SharedWithCiphertextStore }).
#[test]
fn accept_cas_forms_refuses_ciphertext_store_coupling() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            ciphertext_isolation: Some(CasCiphertextIsolationForm::SharedWithCiphertextStore),
            hit_access_boundary: Some(CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization),
            ..Default::default()
        })),
        ..Default::default()
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let outcome = accept_cas_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(CasCompositionRefusal::CiphertextStoreCoupling {
            requested_isolation: CasCiphertextIsolationForm::SharedWithCiphertextStore,
        })
    );
} // accept_cas_forms_refuses_ciphertext_store_coupling

/// Covers: IC-05, PR-06, BRANCH-ACCEPT-REFUSE-HIT-REQUIRES-REMOTE-OR-AUTH
/// Contract: accept_cas_forms refuses RequiresRemoteOrAuthorization with HitRequiresRemoteOrAuthorization after symlink and ciphertext checks pass.
/// Arrange: compliant symlink and ciphertext policies paired with hit_access_boundary = RequiresRemoteOrAuthorization.
/// Act: invoke accept_cas_forms over the built deps, params, and payload.
/// Assert: returns Err(CasCompositionRefusal::HitRequiresRemoteOrAuthorization { requested_boundary: RequiresRemoteOrAuthorization }).
#[test]
fn accept_cas_forms_refuses_hit_requiring_remote_or_authorization() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            hit_access_boundary: Some(CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization),
            ..Default::default()
        })),
        ..Default::default()
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let outcome = accept_cas_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(CasCompositionRefusal::HitRequiresRemoteOrAuthorization {
            requested_boundary: CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization,
        })
    );
} // accept_cas_forms_refuses_hit_requiring_remote_or_authorization

/// Covers: IC-05, PR-05, BRANCH-ACCEPT-REFUSE-UNACCEPTED-QUOTA-MODE
/// Contract: accept_cas_forms refuses a CasQuotaMode absent from declaration.accepted_quota_modes().
/// Arrange: member declaration admitting only UnboundedRetention paired with a BoundedBytes plan quota_form.
/// Act: invoke accept_cas_forms over the built deps, params, and payload.
/// Assert: returns Err(CasCompositionRefusal::UnacceptedQuotaMode { requested_mode: BoundedBytes }).
#[test]
fn accept_cas_forms_refuses_unaccepted_quota_mode() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let declaration =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides {
            accepted_quota_modes: Some(BTreeSet::from([CasQuotaMode::UnboundedRetention])),
            ..Default::default()
        });
    let quota_bytes = build_cas_quota_bytes(Default::default());
    let plan_params = build_cas_stage_plan_params(CasStagePlanParamsOverrides {
        quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: quota_bytes,
        }),
        ..Default::default()
    });
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(plan_params),
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let outcome = accept_cas_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(CasCompositionRefusal::UnacceptedQuotaMode {
            requested_mode: CasQuotaMode::BoundedBytes,
        })
    );
} // accept_cas_forms_refuses_unaccepted_quota_mode

/// Covers: IC-05, PR-05, BRANCH-ACCEPT-REFUSE-UNACCEPTED-EVICTION-FORM
/// Contract: accept_cas_forms refuses a CasEvictionFormDescriptor absent from declaration.accepted_eviction_forms().
/// Arrange: member declaration admitting only RefuseOnQuotaExceeded paired with plan eviction_form = EvictReauthorizableUnpinnedOnly.
/// Act: invoke accept_cas_forms over the built deps, params, and payload.
/// Assert: returns Err(CasCompositionRefusal::UnacceptedEvictionForm { requested_form: EvictReauthorizableUnpinnedOnly }).
#[test]
fn accept_cas_forms_refuses_unaccepted_eviction_form() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let declaration =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides {
            accepted_eviction_forms: Some(BTreeSet::from([
                CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
            ])),
            ..Default::default()
        });
    let plan_params = build_cas_stage_plan_params(CasStagePlanParamsOverrides {
        eviction_form: Some(CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly),
        ..Default::default()
    });
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(plan_params),
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let outcome = accept_cas_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(CasCompositionRefusal::UnacceptedEvictionForm {
            requested_form: CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly,
        })
    );
} // accept_cas_forms_refuses_unaccepted_eviction_form

/// Covers: IC-05, PR-04, BRANCH-ACCEPT-REFUSE-ZERO-TARBALL-CEILING
/// Contract: accept_cas_forms refuses declared_tarball_byte_ceiling = Some(0) with ZeroDeclaredTarballByteCeiling.
/// Arrange: compliant stage plan overridden with declared_tarball_byte_ceiling = Some(0_u64).
/// Act: invoke accept_cas_forms over the built deps, params, and payload.
/// Assert: returns Err(CasCompositionRefusal::ZeroDeclaredTarballByteCeiling).
#[test]
fn accept_cas_forms_refuses_zero_declared_tarball_byte_ceiling() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            declared_tarball_byte_ceiling: Some(Some(0_u64)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let outcome = accept_cas_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(CasCompositionRefusal::ZeroDeclaredTarballByteCeiling)
    );
} // accept_cas_forms_refuses_zero_declared_tarball_byte_ceiling

/// Covers: IC-05, PR-04, BRANCH-ACCEPT-REFUSE-TARBALL-CEILING-ABOVE-PROTOCOL-MAX
/// Contract: accept_cas_forms refuses declared_tarball_byte_ceiling exceeding MAX_CAS_TARBALL_BYTE_LENGTH.
/// Arrange: compliant stage plan overridden with declared_tarball_byte_ceiling = Some(1_073_741_825_u64).
/// Act: invoke accept_cas_forms over the built deps, params, and payload.
/// Assert: returns Err(DeclaredTarballCeilingExceedsProtocolMaximum) carrying 1_073_741_825 and MAX_CAS_TARBALL_BYTE_LENGTH.
#[test]
fn accept_cas_forms_refuses_declared_tarball_ceiling_above_protocol_max() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let oversized_bytes = 1_073_741_825_u64;
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            declared_tarball_byte_ceiling: Some(Some(oversized_bytes)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let outcome = accept_cas_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            CasCompositionRefusal::DeclaredTarballCeilingExceedsProtocolMaximum {
                declared_bytes: oversized_bytes,
                protocol_max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
            }
        )
    );
} // accept_cas_forms_refuses_declared_tarball_ceiling_above_protocol_max

/// Covers: IC-05, PR-04, BRANCH-ACCEPT-REFUSE-TARBALL-CEILING-ABOVE-MEMBER-LIMIT
/// Contract: accept_cas_forms refuses a protocol-valid declared_tarball_byte_ceiling exceeding declaration.max_tarball_byte_length().
/// Arrange: member declaration capped at 4_096 bytes paired with declared_tarball_byte_ceiling = Some(8_192).
/// Act: invoke accept_cas_forms over the built deps, params, and payload.
/// Assert: returns Err(DeclaredTarballCeilingExceedsMemberLimit) with exact declared_limit and member_limit.
#[test]
fn accept_cas_forms_refuses_declared_tarball_ceiling_above_member_limit() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let member_limit =
        build_cas_tarball_byte_limit(CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(4_096_u64),
        });
    let declared_limit =
        build_cas_tarball_byte_limit(CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(8_192_u64),
        });
    let declaration =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides {
            max_tarball_byte_length: Some(member_limit),
            ..Default::default()
        });
    let plan_params = build_cas_stage_plan_params(CasStagePlanParamsOverrides {
        declared_tarball_byte_ceiling: Some(Some(declared_limit.get())),
        ..Default::default()
    });
    let params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(plan_params),
    });
    let payload = build_cas_acceptance_payload(Default::default());

    // Act
    let outcome = accept_cas_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            CasCompositionRefusal::DeclaredTarballCeilingExceedsMemberLimit {
                declared_limit,
                member_limit,
            }
        )
    );
} // accept_cas_forms_refuses_declared_tarball_ceiling_above_member_limit

/// Covers: IC-05, PR-05, BRANCH-ACCEPT-REFUSE-BOUNDED-QUOTA-BELOW-TARBALL-CEILING, BRANCH-ACCEPT-COMMIT-ARTIFACT
/// Contract: accept_cas_forms refuses BoundedBytes quota smaller than the effective tarball ceiling when declared or required by BoundedQuotaAdmitsDeclaredTarballCeiling, and admits when both declared ceiling is None and that relation is omitted.
/// Arrange: three cases sharing a 4_096-byte bounded quota: (1) explicit 8_192-byte declared ceiling, (2) None declared ceiling with member limit 16_384 and relation required, and (3) None declared ceiling with member limit 16_384 and relation omitted.
/// Act: invoke accept_cas_forms on all three cases.
/// Assert: cases (1) and (2) fail with BoundedQuotaBelowTarballCeiling carrying their exact effective ceilings, and case (3) succeeds.
#[test]
fn accept_cas_forms_enforces_bounded_quota_against_effective_tarball_ceiling() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let quota_bytes = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(4_096_u64),
    });
    let declared_limit =
        build_cas_tarball_byte_limit(CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(8_192_u64),
        });
    let member_limit =
        build_cas_tarball_byte_limit(CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(16_384_u64),
        });
    let payload = build_cas_acceptance_payload(Default::default());

    let explicit_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(build_cas_member_declaration(
            CasMemberDeclarationConstructorParamsOverrides {
                max_tarball_byte_length: Some(member_limit),
                required_slot_relations: Some(BTreeSet::new()),
                ..Default::default()
            },
        )),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
                max_retained_bytes: quota_bytes,
            }),
            declared_tarball_byte_ceiling: Some(Some(declared_limit.get())),
            ..Default::default()
        })),
    });

    let required_relation_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(build_cas_member_declaration(
            CasMemberDeclarationConstructorParamsOverrides {
                max_tarball_byte_length: Some(member_limit),
                required_slot_relations: Some(BTreeSet::from([
                    CasCrossSlotRelation::BoundedQuotaAdmitsDeclaredTarballCeiling,
                ])),
                ..Default::default()
            },
        )),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
                max_retained_bytes: quota_bytes,
            }),
            declared_tarball_byte_ceiling: Some(None),
            ..Default::default()
        })),
    });

    let relaxed_relation_params = build_cas_acceptance_params(CasAcceptanceParamsOverrides {
        declaration: Some(build_cas_member_declaration(
            CasMemberDeclarationConstructorParamsOverrides {
                max_tarball_byte_length: Some(member_limit),
                required_slot_relations: Some(BTreeSet::new()),
                ..Default::default()
            },
        )),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
                max_retained_bytes: quota_bytes,
            }),
            declared_tarball_byte_ceiling: Some(None),
            ..Default::default()
        })),
    });

    // Act
    let explicit_outcome = accept_cas_forms(&deps, explicit_params, payload);
    let required_outcome = accept_cas_forms(&deps, required_relation_params, payload);
    let relaxed_outcome = accept_cas_forms(&deps, relaxed_relation_params, payload);

    // Assert
    assert_eq!(
        explicit_outcome,
        Err(CasCompositionRefusal::BoundedQuotaBelowTarballCeiling {
            quota_bytes,
            tarball_ceiling: declared_limit,
        })
    );
    assert_eq!(
        required_outcome,
        Err(CasCompositionRefusal::BoundedQuotaBelowTarballCeiling {
            quota_bytes,
            tarball_ceiling: member_limit,
        })
    );
    assert!(relaxed_outcome.is_ok());
} // accept_cas_forms_enforces_bounded_quota_against_effective_tarball_ceiling

/// Covers: IC-05, PR-04, PR-05, BRANCH-ACCEPT-COMMIT-ARTIFACT
/// Contract: default test-support builders compose a valid CommitArtifact acceptance request whose real output equals mock_accept_cas_forms.
/// Arrange: default deps, params, and payload from mock builders and both real and mock CasAcceptanceFn pointers.
/// Act: invoke accept_cas_forms and mock_accept_cas_forms through CasAcceptanceFn.
/// Assert: both return Ok(build_cas_output_slot_forms(Default::default())).
#[test]
fn default_builders_and_mock_accept_cas_forms_align_with_real_acceptance() {
    // Arrange
    let deps = build_cas_acceptance_deps(Default::default());
    let params = build_cas_acceptance_params(Default::default());
    let payload = build_cas_acceptance_payload(Default::default());
    let real_fn: CasAcceptanceFn = accept_cas_forms;
    let mock_fn: CasAcceptanceFn = mock_accept_cas_forms;
    let expected = build_cas_output_slot_forms(Default::default());

    // Act
    let real_outcome = real_fn(&deps, params.clone(), payload);
    let mock_outcome = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(real_outcome, Ok(expected.clone()));
    assert_eq!(mock_outcome, Ok(expected));
} // default_builders_and_mock_accept_cas_forms_align_with_real_acceptance
