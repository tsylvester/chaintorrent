//! Member-declaration capability, closure-capacity, finality, crash-repetition, forward execution-scope, and required inner-collaborator admission checks for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    DependencyClosureMode, PublishStageCrashRepetitionBehavior, PublishStageInnerFamilyKind,
    PublishStageMemberDeclaration, PublishStageOperationKind, PublishStagePlanParams,
};

use super::interface::PublishStageCompositionRefusal;

const fn requires_inner_family(
    operation: PublishStageOperationKind,
    closure_mode: DependencyClosureMode,
    inner_family: PublishStageInnerFamilyKind,
) -> bool {
    match operation {
        PublishStageOperationKind::DerivePublisherKeys => match inner_family {
            PublishStageInnerFamilyKind::Kdf
            | PublishStageInnerFamilyKind::Kem
            | PublishStageInnerFamilyKind::Hashing
            | PublishStageInnerFamilyKind::Identity
            | PublishStageInnerFamilyKind::IdempotencyStore => true,
            PublishStageInnerFamilyKind::Cipher
            | PublishStageInnerFamilyKind::SidecarStage
            | PublishStageInnerFamilyKind::PublisherProof
            | PublishStageInnerFamilyKind::Chain
            | PublishStageInnerFamilyKind::Submission
            | PublishStageInnerFamilyKind::SeedHost
            | PublishStageInnerFamilyKind::Ingest => false,
        },
        PublishStageOperationKind::PublishDeployment => match inner_family {
            PublishStageInnerFamilyKind::Kdf
            | PublishStageInnerFamilyKind::Kem
            | PublishStageInnerFamilyKind::Hashing
            | PublishStageInnerFamilyKind::Cipher
            | PublishStageInnerFamilyKind::SidecarStage
            | PublishStageInnerFamilyKind::PublisherProof
            | PublishStageInnerFamilyKind::Identity
            | PublishStageInnerFamilyKind::Chain
            | PublishStageInnerFamilyKind::Submission
            | PublishStageInnerFamilyKind::SeedHost
            | PublishStageInnerFamilyKind::IdempotencyStore => true,
            PublishStageInnerFamilyKind::Ingest => match closure_mode {
                DependencyClosureMode::LeafPackageZeroDependencies => false,
                DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow => true,
            },
        },
        PublishStageOperationKind::BootstrapDependencyClosure => match inner_family {
            PublishStageInnerFamilyKind::Kdf
            | PublishStageInnerFamilyKind::Kem
            | PublishStageInnerFamilyKind::Hashing
            | PublishStageInnerFamilyKind::Cipher
            | PublishStageInnerFamilyKind::SidecarStage
            | PublishStageInnerFamilyKind::Identity
            | PublishStageInnerFamilyKind::Chain
            | PublishStageInnerFamilyKind::Submission
            | PublishStageInnerFamilyKind::SeedHost
            | PublishStageInnerFamilyKind::Ingest
            | PublishStageInnerFamilyKind::IdempotencyStore => true,
            PublishStageInnerFamilyKind::PublisherProof => false,
        },
        PublishStageOperationKind::SetDynamicPricingAndMint => match inner_family {
            PublishStageInnerFamilyKind::Kem
            | PublishStageInnerFamilyKind::PublisherProof
            | PublishStageInnerFamilyKind::Identity
            | PublishStageInnerFamilyKind::Chain
            | PublishStageInnerFamilyKind::Submission
            | PublishStageInnerFamilyKind::IdempotencyStore => true,
            PublishStageInnerFamilyKind::Kdf
            | PublishStageInnerFamilyKind::Hashing
            | PublishStageInnerFamilyKind::Cipher
            | PublishStageInnerFamilyKind::SidecarStage
            | PublishStageInnerFamilyKind::SeedHost
            | PublishStageInnerFamilyKind::Ingest => false,
        },
    }
}

pub(super) fn validate_member_and_finality(
    declaration: &PublishStageMemberDeclaration,
    plan_params: &PublishStagePlanParams,
) -> Result<(), PublishStageCompositionRefusal> {
    let operation = plan_params.operation();
    if !declaration.supported_operations().contains(&operation) {
        return Err(PublishStageCompositionRefusal::OperationNotAccepted { operation });
    }
    let chain_namespace = plan_params.chain_namespace();
    if !declaration
        .accepted_chain_namespaces()
        .contains(&chain_namespace)
    {
        return Err(PublishStageCompositionRefusal::ChainNamespaceNotAccepted { chain_namespace });
    }
    let pricing_tier = plan_params.catalog_pricing_tier();
    if !declaration.accepted_pricing_tiers().contains(&pricing_tier) {
        return Err(PublishStageCompositionRefusal::PricingTierNotAccepted { pricing_tier });
    }
    let lineage = plan_params.key_hierarchy_form().lineage();
    if !declaration.accepted_key_lineages().contains(&lineage) {
        return Err(PublishStageCompositionRefusal::KeyLineageNotAccepted { lineage });
    }
    let kdf_suite = plan_params.key_hierarchy_form().kdf_suite();
    if !declaration.accepted_kdf_suites().contains(&kdf_suite) {
        return Err(PublishStageCompositionRefusal::KdfSuiteNotAccepted { kdf_suite });
    }
    let content_terms_form = plan_params.content_terms_form();
    if !declaration
        .accepted_content_terms_forms()
        .contains(&content_terms_form)
    {
        return Err(
            PublishStageCompositionRefusal::ContentTermsFormNotAccepted { content_terms_form },
        );
    }
    let disclosure_mode = plan_params.plaintext_disclosure_mode();
    if !declaration
        .accepted_disclosure_modes()
        .contains(&disclosure_mode)
    {
        return Err(PublishStageCompositionRefusal::DisclosureModeNotAccepted { disclosure_mode });
    }
    let statement_form = plan_params.compatibility_statement_form();
    if !declaration
        .accepted_statement_forms()
        .contains(&statement_form)
    {
        return Err(PublishStageCompositionRefusal::StatementFormNotAccepted { statement_form });
    }
    let credential_form = plan_params.credential_form();
    if !declaration
        .accepted_credential_forms()
        .contains(&credential_form)
    {
        return Err(PublishStageCompositionRefusal::CredentialFormNotAccepted { credential_form });
    }
    let closure_mode = plan_params.dependency_closure_mode();
    if !declaration.accepted_closure_modes().contains(&closure_mode) {
        return Err(PublishStageCompositionRefusal::ClosureModeNotAccepted { closure_mode });
    }
    let declared_count = plan_params.declared_closure_dependency_count();
    let declaration_max_count = declaration.max_closure_dependencies();
    if declared_count > declaration_max_count {
        return Err(
            PublishStageCompositionRefusal::ClosureDependencyCountExceedsDeclarationCapacity {
                declared_count,
                declaration_max_count,
            },
        );
    }
    let finality_mode = plan_params.finality_mode();
    let Some(finality_decl) = declaration.finality_declaration_for(finality_mode) else {
        return Err(PublishStageCompositionRefusal::FinalityModeNotDeclared { finality_mode });
    };
    match finality_decl.crash_repetition() {
        PublishStageCrashRepetitionBehavior::DeduplicatedByIdempotencyKey => {}
        PublishStageCrashRepetitionBehavior::MayRepeatAfterCrashRequiresPlanAdmission => {
            if !plan_params.admit_crash_repetition() {
                return Err(PublishStageCompositionRefusal::CrashRepetitionNotAdmitted {
                    operation,
                    finality_mode,
                });
            }
        }
    }
    match finality_decl.execution_scope_kind() {
        ExecutionIdempotencyScopeKind::StageExecution
        | ExecutionIdempotencyScopeKind::InnerFamilyCall => {}
        actual_scope @ (ExecutionIdempotencyScopeKind::SagaCompensation
        | ExecutionIdempotencyScopeKind::SagaFinalizer) => {
            return Err(
                PublishStageCompositionRefusal::InvalidForwardExecutionScope {
                    finality_mode,
                    actual_scope,
                },
            );
        }
    }
    for inner_family in PublishStageInnerFamilyKind::ALL {
        if requires_inner_family(operation, closure_mode, inner_family)
            && !declaration.fixed_inner_families().contains(&inner_family)
        {
            return Err(PublishStageCompositionRefusal::RequiredInnerFamilyMissing {
                operation,
                inner_family,
            });
        }
    }
    Ok(())
}
