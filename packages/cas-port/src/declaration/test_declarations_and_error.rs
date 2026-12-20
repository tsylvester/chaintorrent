//! Unit tests for [`super::CasOperationDeclaration`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use super::interface::{
    CasAdmittedFinalityMode, CasCompensableRefusalProfile, CasCrashRepetitionBehavior,
    CasDeclarationError, CasOperationDeclaration, CasOperationKind,
    CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile,
    CasPrimaryIrreversibleOperationKind, CasReadOnlyOperationKind,
    CasValidOperationDeclarationParams,
};
use super::mock_declarations::{
    CasOperationDeclarationConstructorParamsOverrides, CasValidPrimaryIrreversibleParamsOverrides,
    build_cas_operation_declaration_constructor_params,
    build_cas_valid_compensation_operation_params, build_cas_valid_eviction_operation_params,
    build_cas_valid_finalizer_operation_params, build_cas_valid_primary_irreversible_params,
    build_cas_valid_read_only_operation_params,
};

/// Covers: PR-04, PR-05, PR-06, BRANCH-OPERATION-DECL-FROM-VALID, BRANCH-OPERATION-DECL-TRY-NEW-VALID
/// Contract: CasOperationDeclaration::from_valid covers every valid arm and refusal/scope profile, and each round-trips through CasOperationDeclaration::try_new.
/// Arrange: ReadOnly, PrimaryIrreversible across all finality/refusal/scope profiles, Finalizer, Compensation, and Eviction valid params.
/// Act: build each via from_valid and re-admit its fields via try_new.
/// Assert: every field matches the profile's contract and try_new returns Ok equal to from_valid.
#[test]
fn operation_declaration_from_valid_and_try_new_round_trip() {
    // Arrange
    let cases = [
        (
            CasValidOperationDeclarationParams::ReadOnly {
                operation: CasReadOnlyOperationKind::ServeHit,
                params: build_cas_valid_read_only_operation_params(Default::default()),
            },
            CasOperationKind::ServeHit,
            false,
            BTreeSet::new(),
            BTreeSet::new(),
            true,
            false,
        ),
        (
            CasValidOperationDeclarationParams::PrimaryIrreversible {
                operation: CasPrimaryIrreversibleOperationKind::CommitArtifact,
                params: build_cas_valid_primary_irreversible_params(
                    CasValidPrimaryIrreversibleParamsOverrides {
                        execution_scope_profile: Some(
                            CasPrimaryExecutionScopeProfile::StageExecutionOnly,
                        ),
                        finality_profile: Some(CasPrimaryFinalityProfile::ResumableOnly {
                            can_raise_post_admission_refusal: true,
                        }),
                        ..Default::default()
                    },
                ),
            },
            CasOperationKind::CommitArtifact,
            true,
            BTreeSet::from([CasAdmittedFinalityMode::Resumable]),
            BTreeSet::from([ExecutionIdempotencyScopeKind::StageExecution]),
            true,
            false,
        ),
        (
            CasValidOperationDeclarationParams::PrimaryIrreversible {
                operation: CasPrimaryIrreversibleOperationKind::PinProject,
                params: build_cas_valid_primary_irreversible_params(
                    CasValidPrimaryIrreversibleParamsOverrides {
                        execution_scope_profile: Some(
                            CasPrimaryExecutionScopeProfile::InnerFamilyCallOnly,
                        ),
                        finality_profile: Some(CasPrimaryFinalityProfile::CompensableOnly {
                            refusal_profile: CasCompensableRefusalProfile::NoPostAdmissionRefusal,
                        }),
                        ..Default::default()
                    },
                ),
            },
            CasOperationKind::PinProject,
            true,
            BTreeSet::from([CasAdmittedFinalityMode::Compensable]),
            BTreeSet::from([ExecutionIdempotencyScopeKind::InnerFamilyCall]),
            false,
            false,
        ),
        (
            CasValidOperationDeclarationParams::PrimaryIrreversible {
                operation: CasPrimaryIrreversibleOperationKind::CommitArtifact,
                params: build_cas_valid_primary_irreversible_params(
                    CasValidPrimaryIrreversibleParamsOverrides {
                        execution_scope_profile: Some(
                            CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
                        ),
                        finality_profile: Some(
                            CasPrimaryFinalityProfile::CompensableAndResumable {
                                refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
                            },
                        ),
                        ..Default::default()
                    },
                ),
            },
            CasOperationKind::CommitArtifact,
            true,
            BTreeSet::from([
                CasAdmittedFinalityMode::Compensable,
                CasAdmittedFinalityMode::Resumable,
            ]),
            BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ]),
            true,
            false,
        ),
        (
            CasValidOperationDeclarationParams::PrimaryIrreversible {
                operation: CasPrimaryIrreversibleOperationKind::UnpinProject,
                params: build_cas_valid_primary_irreversible_params(
                    CasValidPrimaryIrreversibleParamsOverrides {
                        execution_scope_profile: Some(
                            CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
                        ),
                        finality_profile: Some(
                            CasPrimaryFinalityProfile::CompensableAndResumable {
                                refusal_profile:
                                    CasCompensableRefusalProfile::MayRefuseAfterOwnEffect,
                            },
                        ),
                        ..Default::default()
                    },
                ),
            },
            CasOperationKind::UnpinProject,
            true,
            BTreeSet::from([
                CasAdmittedFinalityMode::Compensable,
                CasAdmittedFinalityMode::Resumable,
            ]),
            BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ]),
            true,
            true,
        ),
        (
            CasValidOperationDeclarationParams::Finalizer(
                build_cas_valid_finalizer_operation_params(Default::default()),
            ),
            CasOperationKind::FinalizeCommit,
            true,
            BTreeSet::from([CasAdmittedFinalityMode::Resumable]),
            BTreeSet::from([ExecutionIdempotencyScopeKind::SagaFinalizer]),
            true,
            false,
        ),
        (
            CasValidOperationDeclarationParams::Compensation(
                build_cas_valid_compensation_operation_params(Default::default()),
            ),
            CasOperationKind::CompensateCommit,
            true,
            BTreeSet::from([CasAdmittedFinalityMode::Resumable]),
            BTreeSet::from([ExecutionIdempotencyScopeKind::SagaCompensation]),
            true,
            false,
        ),
        (
            CasValidOperationDeclarationParams::Eviction(
                build_cas_valid_eviction_operation_params(Default::default()),
            ),
            CasOperationKind::EnforceQuotaEviction,
            true,
            BTreeSet::from([CasAdmittedFinalityMode::Resumable]),
            BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ]),
            true,
            false,
        ),
    ];

    // Act & Assert
    for (
        valid_params,
        expected_op,
        expected_irreversible,
        expected_finality,
        expected_scopes,
        expected_post_admission,
        expected_post_effect,
    ) in cases
    {
        let decl = CasOperationDeclaration::from_valid(valid_params);
        assert_eq!(decl.operation(), expected_op);
        assert_eq!(decl.performs_irreversible_effect(), expected_irreversible);
        assert_eq!(decl.admitted_finality_modes(), &expected_finality);
        assert_eq!(decl.admitted_execution_scopes(), &expected_scopes);
        assert_eq!(
            decl.crash_repetition(),
            CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey
        );
        assert_eq!(
            decl.can_raise_post_admission_refusal(),
            expected_post_admission
        );
        assert_eq!(decl.can_refuse_after_own_effect(), expected_post_effect);
        let rebuilt =
            CasOperationDeclaration::try_new(build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    operation: Some(decl.operation()),
                    performs_irreversible_effect: Some(decl.performs_irreversible_effect()),
                    admitted_finality_modes: Some(decl.admitted_finality_modes().clone()),
                    admitted_execution_scopes: Some(decl.admitted_execution_scopes().clone()),
                    crash_repetition: Some(decl.crash_repetition()),
                    can_raise_post_admission_refusal: Some(decl.can_raise_post_admission_refusal()),
                    can_refuse_after_own_effect: Some(decl.can_refuse_after_own_effect()),
                },
            ));
        assert_eq!(rebuilt, Ok(decl));
    }
} // operation_declaration_from_valid_and_try_new_round_trip

/// Covers: PR-04, PR-05, BRANCH-OPERATION-DECL-READ-ONLY-IRREVERSIBLE-METADATA, BRANCH-OPERATION-DECL-IRREVERSIBLE-MISSING-FINALITY, BRANCH-OPERATION-DECL-IRREVERSIBLE-MISSING-SCOPES, BRANCH-OPERATION-DECL-INVALID-FINALITY-FOR-KIND, BRANCH-OPERATION-DECL-INVALID-SCOPES-FOR-KIND, BRANCH-OPERATION-DECL-POST-EFFECT-REFUSAL-WITHOUT-COMPENSABLE
/// Contract: CasOperationDeclaration::try_new enforces read-only invariants, non-empty finality and scopes, kind-specific finality/scope restrictions, and post-effect refusal prerequisites.
/// Arrange: invalid constructor params for each of the six operation-declaration refusal branches.
/// Act: invoke CasOperationDeclaration::try_new on each case.
/// Assert: every case returns its exact expected CasDeclarationError variant.
#[test]
fn operation_declaration_try_new_refuses_invalid_combinations() {
    // Arrange
    let cases = [
        (
            "read_only_with_irreversible_flag",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    operation: Some(CasOperationKind::ServeHit),
                    performs_irreversible_effect: Some(true),
                    admitted_finality_modes: Some(BTreeSet::new()),
                    admitted_execution_scopes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::ReadOnlyOperationDeclaresIrreversibleMetadata {
                operation: CasOperationKind::ServeHit,
            },
        ),
        (
            "read_only_with_crash_repetition",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    operation: Some(CasOperationKind::InspectCachePolicy),
                    performs_irreversible_effect: Some(false),
                    admitted_finality_modes: Some(BTreeSet::new()),
                    admitted_execution_scopes: Some(BTreeSet::new()),
                    crash_repetition: Some(CasCrashRepetitionBehavior::MayRepeatAfterCrash),
                    ..Default::default()
                },
            ),
            CasDeclarationError::ReadOnlyOperationDeclaresIrreversibleMetadata {
                operation: CasOperationKind::InspectCachePolicy,
            },
        ),
        (
            "irreversible_empty_finality",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    admitted_finality_modes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::IrreversibleOperationMissingFinalityModes {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
        (
            "irreversible_false_flag",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    performs_irreversible_effect: Some(false),
                    ..Default::default()
                },
            ),
            CasDeclarationError::IrreversibleOperationMissingFinalityModes {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
        (
            "irreversible_empty_scopes",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    admitted_execution_scopes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::IrreversibleOperationMissingExecutionScopes {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
        (
            "finalizer_compensable_refused",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    operation: Some(CasOperationKind::FinalizeCommit),
                    admitted_finality_modes: Some(BTreeSet::from([
                        CasAdmittedFinalityMode::Compensable,
                    ])),
                    admitted_execution_scopes: Some(BTreeSet::from([
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                    ])),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOperationFinalityModes {
                operation: CasOperationKind::FinalizeCommit,
            },
        ),
        (
            "eviction_compensable_refused",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    operation: Some(CasOperationKind::EnforceQuotaEviction),
                    admitted_finality_modes: Some(BTreeSet::from([
                        CasAdmittedFinalityMode::Compensable,
                    ])),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOperationFinalityModes {
                operation: CasOperationKind::EnforceQuotaEviction,
            },
        ),
        (
            "compensation_wrong_scope",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    operation: Some(CasOperationKind::CompensateCommit),
                    admitted_finality_modes: Some(BTreeSet::from([
                        CasAdmittedFinalityMode::Resumable,
                    ])),
                    admitted_execution_scopes: Some(BTreeSet::from([
                        ExecutionIdempotencyScopeKind::StageExecution,
                    ])),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOperationExecutionScopes {
                operation: CasOperationKind::CompensateCommit,
            },
        ),
        (
            "commit_saga_finalizer_scope_refused",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    admitted_execution_scopes: Some(BTreeSet::from([
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                    ])),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOperationExecutionScopes {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
        (
            "post_effect_refusal_without_post_admission",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    can_raise_post_admission_refusal: Some(false),
                    can_refuse_after_own_effect: Some(true),
                    ..Default::default()
                },
            ),
            CasDeclarationError::PostEffectRefusalRequiresCompensableFinality {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
        (
            "post_effect_refusal_without_compensable",
            build_cas_operation_declaration_constructor_params(
                CasOperationDeclarationConstructorParamsOverrides {
                    admitted_finality_modes: Some(BTreeSet::from([
                        CasAdmittedFinalityMode::Resumable,
                    ])),
                    can_raise_post_admission_refusal: Some(true),
                    can_refuse_after_own_effect: Some(true),
                    ..Default::default()
                },
            ),
            CasDeclarationError::PostEffectRefusalRequiresCompensableFinality {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, expected_err) in cases {
        assert_eq!(
            CasOperationDeclaration::try_new(params),
            Err(expected_err),
            "{case_name}: unexpected try_new result"
        );
    }
} // operation_declaration_try_new_refuses_invalid_combinations
