//! Unit tests for release compatibility-set, credential-form coverage, non-irreversible execution scope, single-use commit mode, and admission settlement-tier checks in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{
    PairingStageDeclarationConstructorParamsOverrides,
    PairingStagePlanParamsConstructorParamsOverrides, RecipientDeliverySecretForm,
    VerifiedAdmissionSettlementTier, build_pairing_stage_declaration,
    build_pairing_stage_plan_params,
};

use super::{
    PairingStageAcceptanceDepsOverrides, PairingStageAcceptanceParamsOverrides,
    PairingStageAcceptancePayloadOverrides, PairingStageCompositionRefusal,
    admit_pairing_stage_composition, build_pairing_stage_acceptance_deps,
    build_pairing_stage_acceptance_params, build_pairing_stage_acceptance_payload,
};

/// Covers: IC-05, IW-05, BRANCH-RELEASE-SET-OR-CREDENTIAL-COVERAGE-REFUSED
/// Contract: PostQuantumOnly releases refuse classical recipient secret forms ahead of classical Evm chain_forms, and required credential forms must be admitted by release set, chain_forms, and synced_recipient_secret_forms.
/// Arrange: (PostQuantumOnly, Evm) plans with classical ElGamal secrets vs PQ ModuleLweCat5 secrets, plus uncovered credential-form combinations across release set, chain_forms, and synced secrets.
/// Act: invoke admit_pairing_stage_composition for each violation and for a fully covered required_credential_forms set.
/// Assert: classical secret under PostQuantumOnly returns RecipientSecretFormExcludedByReleaseSet, PQ secret on Evm under PostQuantumOnly returns ChainFormsExcludedByReleaseSet, uncovered forms return lowest-ordered UncoveredCredentialForm, and covered forms succeed.
#[test]
fn release_compatibility_set_and_credential_coverage_refusals_follow_exact_precedence() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);

    let classical_evm_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            synced_recipient_secret_forms: Some(BTreeSet::from([
                RecipientDeliverySecretForm::ElGamalBn254,
                RecipientDeliverySecretForm::ElGamalBls12_381,
            ])),
            ..Default::default()
        });
    let pq_on_evm_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            synced_recipient_secret_forms: Some(BTreeSet::from([
                RecipientDeliverySecretForm::ModuleLweCat5,
            ])),
            ..Default::default()
        });
    let pq_chain_cat5_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            synced_recipient_secret_forms: Some(BTreeSet::from([
                RecipientDeliverySecretForm::ModuleLweCat5,
            ])),
            ..Default::default()
        });

    let refusal_cases = [
        (
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            classical_evm_plan,
            BTreeSet::new(),
            PairingStageCompositionRefusal::RecipientSecretFormExcludedByReleaseSet {
                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                secret_form: RecipientDeliverySecretForm::ElGamalBls12_381,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
        ),
        (
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            pq_on_evm_plan,
            BTreeSet::new(),
            PairingStageCompositionRefusal::ChainFormsExcludedByReleaseSet {
                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                requested_chain_forms: SuiteChainFormsIdentifier::Evm,
            },
        ),
        (
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            pq_chain_cat5_plan.clone(),
            BTreeSet::from([
                CredentialForm::C12MpCat3Asset,
                CredentialForm::BonehBoyenBls12_381Asset,
            ]),
            PairingStageCompositionRefusal::UncoveredCredentialForm {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            },
        ),
        (
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            pq_chain_cat5_plan.clone(),
            BTreeSet::from([CredentialForm::BonehBoyenBn254Asset]),
            PairingStageCompositionRefusal::UncoveredCredentialForm {
                credential_form: CredentialForm::BonehBoyenBn254Asset,
            },
        ),
        (
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            pq_chain_cat5_plan.clone(),
            BTreeSet::from([
                CredentialForm::C12MpCat3Asset,
                CredentialForm::AlternativeDDualEntitlement,
            ]),
            PairingStageCompositionRefusal::UncoveredCredentialForm {
                credential_form: CredentialForm::AlternativeDDualEntitlement,
            },
        ),
    ];

    for (release_compatibility_form, plan_params, required_credential_forms, expected_refusal) in
        refusal_cases
    {
        let payload =
            build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
                input_forms: Some(plan_params.expected_input_forms()),
                ..Default::default()
            });
        let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            release_compatibility_form: Some(release_compatibility_form),
            required_credential_forms: Some(required_credential_forms),
            ..Default::default()
        });

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal));
    }

    // Arrange (covered required credential form succeeds)
    let expected_covered_outputs = pq_chain_cat5_plan.computed_output_forms();
    let covered_payload =
        build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
            input_forms: Some(pq_chain_cat5_plan.expected_input_forms()),
            ..Default::default()
        });
    let covered_params =
        build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            plan_params: Some(pq_chain_cat5_plan),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            required_credential_forms: Some(BTreeSet::from([CredentialForm::C12MpCat5Asset])),
            ..Default::default()
        });

    // Act
    let covered_result = admit_pairing_stage_composition(&deps, covered_params, covered_payload);

    // Assert
    assert_eq!(covered_result, Ok(expected_covered_outputs));
} // release_compatibility_set_and_credential_coverage_refusals_follow_exact_precedence

/// Covers: IC-05, IW-05, BRANCH-EXECUTION-SCOPE-OR-COMMIT-MODE-REFUSED
/// Contract: SagaRun, SagaCompensation, and SagaFinalizer scopes and non-OutputEmission commit modes are refused in scope -> commit_mode order while StageExecution and InnerFamilyCall with OutputEmission succeed.
/// Arrange: all 5 IdempotencyScopeKind variants crossed with SingleUseCommitMode variants.
/// Act: invoke admit_pairing_stage_composition for each refusal pair and for InnerFamilyCall + OutputEmission.
/// Assert: SagaRun returns SagaRunScopeForbiddenOnStageExecution ahead of commit-mode error, compensation/finalizer return CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage, non-OutputEmission returns ForbiddenSingleUseCommitMode, and InnerFamilyCall + OutputEmission returns Ok.
#[test]
fn execution_scope_and_single_use_commit_mode_refuse_forbidden_combinations() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let refusal_cases = [
        (
            IdempotencyScopeKind::SagaRun,
            SingleUseCommitMode::DurableStoreCustody,
            PairingStageCompositionRefusal::SagaRunScopeForbiddenOnStageExecution,
        ),
        (
            IdempotencyScopeKind::SagaCompensation,
            SingleUseCommitMode::HolderAssistedGrantEmission,
            PairingStageCompositionRefusal::CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage {
                actual_scope: IdempotencyScopeKind::SagaCompensation,
            },
        ),
        (
            IdempotencyScopeKind::SagaFinalizer,
            SingleUseCommitMode::OutputEmission,
            PairingStageCompositionRefusal::CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage {
                actual_scope: IdempotencyScopeKind::SagaFinalizer,
            },
        ),
        (
            IdempotencyScopeKind::StageExecution,
            SingleUseCommitMode::DurableStoreCustody,
            PairingStageCompositionRefusal::ForbiddenSingleUseCommitMode {
                actual_mode: SingleUseCommitMode::DurableStoreCustody,
            },
        ),
        (
            IdempotencyScopeKind::InnerFamilyCall,
            SingleUseCommitMode::HolderAssistedGrantEmission,
            PairingStageCompositionRefusal::ForbiddenSingleUseCommitMode {
                actual_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            },
        ),
    ];

    for (execution_scope, single_use_commit_mode, expected_refusal) in refusal_cases {
        let params =
            build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides::default());
        let payload =
            build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
                execution_scope: Some(execution_scope),
                single_use_commit_mode: Some(single_use_commit_mode),
                ..Default::default()
            });

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal));
    }

    // Arrange (InnerFamilyCall + OutputEmission admitted)
    let params =
        build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides::default());
    let expected_outputs = params.plan_params.computed_output_forms();
    let payload = build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
        execution_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
        single_use_commit_mode: Some(SingleUseCommitMode::OutputEmission),
        ..Default::default()
    });

    // Act
    let inner_call_result = admit_pairing_stage_composition(&deps, params, payload);

    // Assert
    assert_eq!(inner_call_result, Ok(expected_outputs));
} // execution_scope_and_single_use_commit_mode_refuse_forbidden_combinations

/// Covers: IC-05, IW-05, BRANCH-ADMISSION-SETTLEMENT-TIER-REFUSED
/// Contract: monotonic finality floors refuse plan minimums below declaration minimums, unconfirmed Included tiers, and observed tiers below plan minimums in that order, while admitting tiers at or above plan minimum.
/// Arrange: (Hard decl, Soft plan, Included observed), (Soft decl, Hard plan, Included observed), (Soft decl, Settled plan, Hard observed), and (Soft decl, Hard plan, Settled observed).
/// Act: invoke admit_pairing_stage_composition for each tier combination.
/// Assert: returns PlanAdmissionTierBelowDeclarationMinimum, UnverifiedIncludedAdmissionTierRefused, AdmissionTierBelowPlanMinimum, and Ok respectively.
#[test]
fn admission_settlement_tier_enforces_monotonic_finality_floors() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let hard_decl =
        build_pairing_stage_declaration(PairingStageDeclarationConstructorParamsOverrides {
            minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Hard),
            ..Default::default()
        });
    let soft_decl =
        build_pairing_stage_declaration(PairingStageDeclarationConstructorParamsOverrides {
            minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
            ..Default::default()
        });
    let soft_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
            ..Default::default()
        });
    let hard_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Hard),
            ..Default::default()
        });
    let settled_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Settled),
            ..Default::default()
        });

    let refusal_cases = [
        (
            hard_decl,
            soft_plan,
            SettlementTierIdentifier::Included,
            PairingStageCompositionRefusal::PlanAdmissionTierBelowDeclarationMinimum {
                declaration_minimum: VerifiedAdmissionSettlementTier::Hard,
                plan_minimum: VerifiedAdmissionSettlementTier::Soft,
            },
        ),
        (
            soft_decl.clone(),
            hard_plan.clone(),
            SettlementTierIdentifier::Included,
            PairingStageCompositionRefusal::UnverifiedIncludedAdmissionTierRefused,
        ),
        (
            soft_decl.clone(),
            settled_plan,
            SettlementTierIdentifier::Hard,
            PairingStageCompositionRefusal::AdmissionTierBelowPlanMinimum {
                required_minimum: VerifiedAdmissionSettlementTier::Settled,
                actual_tier: SettlementTierIdentifier::Hard,
            },
        ),
    ];

    for (declaration, plan_params, admission_settlement_tier, expected_refusal) in refusal_cases {
        let payload =
            build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
                admission_settlement_tier: Some(admission_settlement_tier),
                input_forms: Some(plan_params.expected_input_forms()),
                ..Default::default()
            });
        let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: Some(plan_params),
            ..Default::default()
        });

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal));
    }

    // Arrange (Settled satisfies Hard plan minimum)
    let expected_outputs = hard_plan.computed_output_forms();
    let ok_payload =
        build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
            admission_settlement_tier: Some(SettlementTierIdentifier::Settled),
            input_forms: Some(hard_plan.expected_input_forms()),
            ..Default::default()
        });
    let ok_params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
        declaration: Some(soft_decl),
        plan_params: Some(hard_plan),
        ..Default::default()
    });

    // Act
    let ok_result = admit_pairing_stage_composition(&deps, ok_params, ok_payload);

    // Assert
    assert_eq!(ok_result, Ok(expected_outputs));
} // admission_settlement_tier_enforces_monotonic_finality_floors
