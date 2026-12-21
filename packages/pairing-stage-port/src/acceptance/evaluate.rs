//! Deterministic collaborator, cryptographic-policy, declaration, release-set, execution-scope, commit-mode, and settlement-tier evaluation helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{PairingEffectPosture, VerifiedAdmissionSettlementTier};

use super::interface::{
    InternalAcceptanceCheckReturn, PairingStageAcceptanceDeps, PairingStageAcceptanceParams,
    PairingStageAcceptancePayload, PairingStageAcceptanceReturn, PairingStageCompositionRefusal,
};
use super::slot_checks::check_input_forms;

fn check_wired_collaborators(
    params: &PairingStageAcceptanceParams,
) -> InternalAcceptanceCheckReturn {
    for &collaborator in params.declaration.declared_inner_collaborators() {
        if !params.wired_collaborators.contains(&collaborator) {
            return Err(
                PairingStageCompositionRefusal::MissingWiredInnerCollaborator {
                    missing_collaborator: collaborator,
                },
            );
        }
    }
    Ok(())
}

fn check_cryptographic_and_replay_policy(
    params: &PairingStageAcceptanceParams,
) -> InternalAcceptanceCheckReturn {
    let required_scheme = params.declaration.required_signer_scheme();
    if !params
        .device_signer_scheme
        .has_pq_rotation_and_migration_authority()
        || params.device_signer_scheme != required_scheme
    {
        return Err(
            PairingStageCompositionRefusal::NonMlDsa87DeviceSignerScheme {
                required_scheme,
                actual_scheme: params.device_signer_scheme,
            },
        );
    }

    let required_kdf = params.declaration.required_kdf();
    if !params.session_kdf.is_option_h1_post_quantum_capable() || params.session_kdf != required_kdf
    {
        return Err(PairingStageCompositionRefusal::NonPostQuantumSessionKdf {
            required_kdf,
            actual_kdf: params.session_kdf,
        });
    }

    let required_mode = params.declaration.required_replay_keying_mode();
    if params.replay_keying_mode != required_mode {
        return Err(
            PairingStageCompositionRefusal::UnsupportedReplayKeyingMode {
                required_mode,
                actual_mode: params.replay_keying_mode,
            },
        );
    }

    Ok(())
}

fn check_declaration_accepted_sets(
    params: &PairingStageAcceptanceParams,
) -> InternalAcceptanceCheckReturn {
    let decl = &params.declaration;
    let plan = &params.plan_params;

    if !decl.accepted_kem_suites().contains(&plan.kem_suite()) {
        return Err(
            PairingStageCompositionRefusal::KemSuiteNotAcceptedByDeclaration {
                requested_suite: plan.kem_suite(),
            },
        );
    }
    if !decl
        .accepted_commit_reveal_forms()
        .contains(&plan.commit_reveal_form())
    {
        return Err(
            PairingStageCompositionRefusal::CommitRevealFormNotAcceptedByDeclaration {
                requested_form: plan.commit_reveal_form(),
            },
        );
    }
    if !decl
        .accepted_sas_confirmation_forms()
        .contains(&plan.sas_confirmation_form())
    {
        return Err(
            PairingStageCompositionRefusal::SasConfirmationFormNotAcceptedByDeclaration {
                requested_form: plan.sas_confirmation_form(),
            },
        );
    }
    if !decl.accepted_session_forms().contains(&plan.session_form()) {
        return Err(
            PairingStageCompositionRefusal::SessionFormNotAcceptedByDeclaration {
                requested_form: plan.session_form(),
            },
        );
    }
    if !decl.accepted_chain_forms().contains(&plan.chain_forms()) {
        return Err(
            PairingStageCompositionRefusal::ChainFormsNotAcceptedByDeclaration {
                requested_chain_forms: plan.chain_forms(),
            },
        );
    }
    if !decl
        .accepted_pq_anchor_forms()
        .contains(&plan.pq_anchor_form())
    {
        return Err(
            PairingStageCompositionRefusal::PqAnchorFormNotAcceptedByDeclaration {
                requested_form: plan.pq_anchor_form(),
            },
        );
    }
    for &secret_form in plan.synced_recipient_secret_forms() {
        if !decl
            .accepted_recipient_secret_forms()
            .contains(&secret_form)
        {
            return Err(
                PairingStageCompositionRefusal::RecipientSecretFormNotAcceptedByDeclaration {
                    requested_form: secret_form,
                },
            );
        }
    }

    Ok(())
}

fn check_release_set_and_credential_coverage(
    params: &PairingStageAcceptanceParams,
) -> InternalAcceptanceCheckReturn {
    let release_compatibility_form = params.release_compatibility_form;
    for &secret_form in params.plan_params.synced_recipient_secret_forms() {
        let statement_form = CompatibilityStatementFormDescriptor::from_capability_choice(
            secret_form.capability_choice(),
        );
        if !release_compatibility_form.admits_statement_form(statement_form) {
            return Err(
                PairingStageCompositionRefusal::RecipientSecretFormExcludedByReleaseSet {
                    release_compatibility_form,
                    secret_form,
                    statement_form,
                },
            );
        }
    }

    let requested_chain_forms = params.plan_params.chain_forms();
    match (release_compatibility_form, requested_chain_forms) {
        (
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            SuiteChainFormsIdentifier::Evm,
        ) => {
            return Err(
                PairingStageCompositionRefusal::ChainFormsExcludedByReleaseSet {
                    release_compatibility_form,
                    requested_chain_forms,
                },
            );
        }
        (
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            SuiteChainFormsIdentifier::Evm | SuiteChainFormsIdentifier::ChainPq,
        )
        | (
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            SuiteChainFormsIdentifier::ChainPq,
        ) => {}
    }

    for &credential_form in &params.required_credential_forms {
        let capability_choice = credential_form.capability_choice();
        let statement_form =
            CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
        let admitted_by_release = release_compatibility_form.admits_statement_form(statement_form);
        let admitted_by_chain = requested_chain_forms.admits_capability_choice(capability_choice);
        let covered_by_sync = params
            .plan_params
            .synced_recipient_secret_forms()
            .iter()
            .any(|secret_form| secret_form.admits_credential_form(credential_form));
        if !admitted_by_release || !admitted_by_chain || !covered_by_sync {
            return Err(PairingStageCompositionRefusal::UncoveredCredentialForm {
                credential_form,
            });
        }
    }

    Ok(())
}

fn check_execution_scope_and_commit_mode(
    effect_posture: PairingEffectPosture,
    execution_scope: IdempotencyScopeKind,
    single_use_commit_mode: SingleUseCommitMode,
) -> InternalAcceptanceCheckReturn {
    let narrowed_scope = match execution_scope {
        IdempotencyScopeKind::SagaRun => {
            return Err(PairingStageCompositionRefusal::SagaRunScopeForbiddenOnStageExecution);
        }
        IdempotencyScopeKind::StageExecution => ExecutionIdempotencyScopeKind::StageExecution,
        IdempotencyScopeKind::InnerFamilyCall => ExecutionIdempotencyScopeKind::InnerFamilyCall,
        IdempotencyScopeKind::SagaCompensation => ExecutionIdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer => ExecutionIdempotencyScopeKind::SagaFinalizer,
    };

    match (effect_posture, narrowed_scope) {
        (
            PairingEffectPosture::NonIrreversibleInProcess,
            ExecutionIdempotencyScopeKind::StageExecution
            | ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ) => {}
        (
            PairingEffectPosture::NonIrreversibleInProcess,
            ExecutionIdempotencyScopeKind::SagaCompensation
            | ExecutionIdempotencyScopeKind::SagaFinalizer,
        ) => {
            return Err(
                PairingStageCompositionRefusal::CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage {
                    actual_scope: execution_scope,
                },
            );
        }
    }

    match single_use_commit_mode {
        SingleUseCommitMode::OutputEmission => Ok(()),
        SingleUseCommitMode::DurableStoreCustody
        | SingleUseCommitMode::HolderAssistedGrantEmission => Err(
            PairingStageCompositionRefusal::ForbiddenSingleUseCommitMode {
                actual_mode: single_use_commit_mode,
            },
        ),
    }
}

fn check_admission_settlement_tier(
    declaration_minimum: VerifiedAdmissionSettlementTier,
    plan_minimum: VerifiedAdmissionSettlementTier,
    admission_settlement_tier: SettlementTierIdentifier,
) -> InternalAcceptanceCheckReturn {
    if !plan_minimum
        .into_settlement_tier()
        .satisfies_minimum(declaration_minimum.into_settlement_tier())
    {
        return Err(
            PairingStageCompositionRefusal::PlanAdmissionTierBelowDeclarationMinimum {
                declaration_minimum,
                plan_minimum,
            },
        );
    }

    if VerifiedAdmissionSettlementTier::try_from_settlement_tier(admission_settlement_tier).is_err()
    {
        return Err(PairingStageCompositionRefusal::UnverifiedIncludedAdmissionTierRefused);
    }

    if !admission_settlement_tier.satisfies_minimum(plan_minimum.into_settlement_tier()) {
        return Err(
            PairingStageCompositionRefusal::AdmissionTierBelowPlanMinimum {
                required_minimum: plan_minimum,
                actual_tier: admission_settlement_tier,
            },
        );
    }

    Ok(())
}

pub(super) fn evaluate_pairing_stage_composition(
    deps: &PairingStageAcceptanceDeps,
    params: PairingStageAcceptanceParams,
    payload: PairingStageAcceptancePayload,
) -> PairingStageAcceptanceReturn {
    let PairingStageAcceptanceDeps = *deps;
    check_wired_collaborators(&params)?;
    check_cryptographic_and_replay_policy(&params)?;
    check_declaration_accepted_sets(&params)?;
    check_release_set_and_credential_coverage(&params)?;
    check_execution_scope_and_commit_mode(
        params.declaration.effect_posture(),
        payload.execution_scope,
        payload.single_use_commit_mode,
    )?;
    check_admission_settlement_tier(
        params.declaration.minimum_admission_tier(),
        params.plan_params.minimum_admission_tier(),
        payload.admission_settlement_tier,
    )?;
    check_input_forms(&params.plan_params, payload.input_forms)?;
    Ok(params.plan_params.computed_output_forms())
}
