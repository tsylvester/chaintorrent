//! Private deterministic phase-validation helpers shared by [`super::accept_cas_forms`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    CasAdmittedFinalityMode, CasCrashRepetitionBehavior, CasCrossSlotRelation,
    CasEvictionFormDescriptor, CasFinalityModeNarrowing, CasInputSlotForms, CasInputSlotName,
    CasMemberDeclaration, CasOperationKind, CasQuotaFormDescriptor, CasRootFormDescriptor,
    CasTarballByteLimit, CasTarballByteLimitConstructorParams, MAX_CAS_TARBALL_BYTE_LENGTH,
    MIN_CAS_TARBALL_BYTE_LENGTH,
};

use super::interface::{
    CasAcceptanceParams, CasCompositionRefusal, InternalAcceptanceCheckReturn,
    InternalTarballLimitReturn, InternalValidatedRootReturn,
};

fn validate_effective_tarball_limit(params: &CasAcceptanceParams) -> InternalTarballLimitReturn {
    match params.plan_params.declared_tarball_byte_ceiling {
        Some(declared_bytes) => {
            if declared_bytes < MIN_CAS_TARBALL_BYTE_LENGTH {
                return Err(CasCompositionRefusal::ZeroDeclaredTarballByteCeiling);
            }
            let declared_limit =
                CasTarballByteLimit::try_new(CasTarballByteLimitConstructorParams {
                    max_tarball_bytes: declared_bytes,
                })
                .map_err(|_error| {
                    CasCompositionRefusal::DeclaredTarballCeilingExceedsProtocolMaximum {
                        declared_bytes,
                        protocol_max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
                    }
                })?;
            let member_limit = params.declaration.max_tarball_byte_length();
            if declared_limit.get() > member_limit.get() {
                return Err(
                    CasCompositionRefusal::DeclaredTarballCeilingExceedsMemberLimit {
                        declared_limit,
                        member_limit,
                    },
                );
            }
            Ok(declared_limit)
        }
        None => Ok(params.declaration.max_tarball_byte_length()),
    }
}

pub(super) fn validate_policy_and_bounds(
    params: &CasAcceptanceParams,
) -> InternalAcceptanceCheckReturn {
    if params.plan_params.symlink_policy != params.declaration.accepted_symlink_policy() {
        return Err(CasCompositionRefusal::SymlinkPolicyViolation {
            requested_policy: params.plan_params.symlink_policy,
        });
    }
    if params.plan_params.ciphertext_isolation != params.declaration.ciphertext_isolation() {
        return Err(CasCompositionRefusal::CiphertextStoreCoupling {
            requested_isolation: params.plan_params.ciphertext_isolation,
        });
    }
    if params.plan_params.hit_access_boundary != params.declaration.hit_access_boundary() {
        return Err(CasCompositionRefusal::HitRequiresRemoteOrAuthorization {
            requested_boundary: params.plan_params.hit_access_boundary,
        });
    }
    let requested_mode = params.plan_params.quota_form.mode();
    if !params
        .declaration
        .accepted_quota_modes()
        .contains(&requested_mode)
    {
        return Err(CasCompositionRefusal::UnacceptedQuotaMode { requested_mode });
    }
    if !params
        .declaration
        .accepted_eviction_forms()
        .contains(&params.plan_params.eviction_form)
    {
        return Err(CasCompositionRefusal::UnacceptedEvictionForm {
            requested_form: params.plan_params.eviction_form,
        });
    }
    let effective_tarball_limit = validate_effective_tarball_limit(params)?;
    match params.plan_params.quota_form {
        CasQuotaFormDescriptor::UnboundedRetention => Ok(()),
        CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => {
            let enforce_relation = params.plan_params.declared_tarball_byte_ceiling.is_some()
                || params
                    .declaration
                    .required_slot_relations()
                    .contains(&CasCrossSlotRelation::BoundedQuotaAdmitsDeclaredTarballCeiling);
            if enforce_relation && effective_tarball_limit.get() > max_retained_bytes.get() {
                return Err(CasCompositionRefusal::BoundedQuotaBelowTarballCeiling {
                    quota_bytes: max_retained_bytes,
                    tarball_ceiling: effective_tarball_limit,
                });
            }
            Ok(())
        }
    }
}

pub(super) fn validate_finality_and_scope(
    params: &CasAcceptanceParams,
    requested_execution_scope: Option<IdempotencyScopeKind>,
) -> InternalAcceptanceCheckReturn {
    let operation = params.plan_params.operation;
    let operation_decl = params.declaration.operation_declaration(operation);

    if !operation_decl.performs_irreversible_effect() {
        if let Some(requested_finality) = params.plan_params.requested_finality {
            return Err(CasCompositionRefusal::ReadOnlyOperationRequestsFinality {
                operation,
                requested_finality,
            });
        }
        if params.plan_params.finalizer_wired || params.plan_params.compensation_wired {
            return Err(CasCompositionRefusal::ReadOnlyOperationWiresSagaHandlers {
                operation,
                finalizer_wired: params.plan_params.finalizer_wired,
                compensation_wired: params.plan_params.compensation_wired,
            });
        }
    } else {
        let Some(finality_mode) = params.plan_params.requested_finality else {
            return Err(CasCompositionRefusal::MissingIrreversibleFinalityMode { operation });
        };
        let admitted_mode = match finality_mode.into_narrowing() {
            CasFinalityModeNarrowing::Admitted(mode) => mode,
            CasFinalityModeNarrowing::Terminal(requested_finality) => {
                return Err(CasCompositionRefusal::TerminalFinalityForbidden {
                    operation,
                    requested_finality,
                });
            }
        };
        if !operation_decl
            .admitted_finality_modes()
            .contains(&admitted_mode)
        {
            return Err(CasCompositionRefusal::UnacceptedOperationFinalityMode {
                operation,
                requested_finality: admitted_mode,
            });
        }
        if operation_decl.can_refuse_after_own_effect()
            && admitted_mode != CasAdmittedFinalityMode::Compensable
        {
            return Err(
                CasCompositionRefusal::PostEffectRefusalRequiresCompensableStage { operation },
            );
        }
        match admitted_mode {
            CasAdmittedFinalityMode::Compensable => {
                if !params.plan_params.finalizer_wired || !params.plan_params.compensation_wired {
                    return Err(CasCompositionRefusal::CompensableStageMissingSagaWiring {
                        operation,
                        finalizer_wired: params.plan_params.finalizer_wired,
                        compensation_wired: params.plan_params.compensation_wired,
                    });
                }
            }
            CasAdmittedFinalityMode::Resumable => {
                if params.plan_params.finalizer_wired || params.plan_params.compensation_wired {
                    return Err(
                        CasCompositionRefusal::ResumableStageWiresCompensableHandlers {
                            operation,
                            finalizer_wired: params.plan_params.finalizer_wired,
                            compensation_wired: params.plan_params.compensation_wired,
                        },
                    );
                }
            }
        }
        match operation_decl.crash_repetition() {
            CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey => {}
            CasCrashRepetitionBehavior::MayRepeatAfterCrash => {
                if !params.plan_params.admit_crash_repetition {
                    return Err(CasCompositionRefusal::UnadmittedCrashRepetition { operation });
                }
            }
        }
    }

    if let Some(requested_scope) = requested_execution_scope {
        let scope_admitted = match requested_scope {
            IdempotencyScopeKind::SagaRun => false,
            IdempotencyScopeKind::StageExecution => {
                !operation_decl.performs_irreversible_effect()
                    || operation_decl
                        .admitted_execution_scopes()
                        .contains(&ExecutionIdempotencyScopeKind::StageExecution)
            }
            IdempotencyScopeKind::InnerFamilyCall => {
                !operation_decl.performs_irreversible_effect()
                    || operation_decl
                        .admitted_execution_scopes()
                        .contains(&ExecutionIdempotencyScopeKind::InnerFamilyCall)
            }
            IdempotencyScopeKind::SagaCompensation => {
                operation_decl.performs_irreversible_effect()
                    && operation_decl
                        .admitted_execution_scopes()
                        .contains(&ExecutionIdempotencyScopeKind::SagaCompensation)
            }
            IdempotencyScopeKind::SagaFinalizer => {
                operation_decl.performs_irreversible_effect()
                    && operation_decl
                        .admitted_execution_scopes()
                        .contains(&ExecutionIdempotencyScopeKind::SagaFinalizer)
            }
        };
        if !scope_admitted {
            return Err(CasCompositionRefusal::UnacceptedExecutionScope {
                operation,
                requested_scope,
            });
        }
    }

    Ok(())
}

pub(super) fn validate_single_use_ticket(
    params: &CasAcceptanceParams,
    single_use_ticket_form: Option<SingleUseFormDescriptor>,
) -> InternalAcceptanceCheckReturn {
    let Some(single_use_form) = single_use_ticket_form else {
        return Ok(());
    };
    match single_use_form {
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            return Err(CasCompositionRefusal::SecretSingleUseTicketForbidden {
                single_use_form,
                secret_form,
            });
        }
        SingleUseFormDescriptor::PublicUnscoped {
            declared_byte_length,
            ..
        } => {
            if !(MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH)
                .contains(&declared_byte_length)
            {
                return Err(
                    CasCompositionRefusal::SingleUseTicketByteLengthOutOfBounds {
                        declared_byte_length,
                        min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
                        max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
                    },
                );
            }
        }
    }

    match params.plan_params.operation {
        CasOperationKind::ServeHit
        | CasOperationKind::InspectCachePolicy
        | CasOperationKind::FinalizeCommit
        | CasOperationKind::CompensateCommit => Err(CasCompositionRefusal::UnexpectedInputSlot {
            operation: params.plan_params.operation,
            slot: CasInputSlotName::SingleUseTicket,
        }),
        CasOperationKind::CommitArtifact
        | CasOperationKind::PinProject
        | CasOperationKind::UnpinProject
        | CasOperationKind::EnforceQuotaEviction => {
            if !params.declaration.admits_public_single_use_input() {
                return Err(
                    CasCompositionRefusal::PublicSingleUseTicketNotAdmittedByMember {
                        single_use_form,
                    },
                );
            }
            Ok(())
        }
    }
}

pub(super) fn reject_unexpected_non_ticket_slots(
    operation: CasOperationKind,
    input_forms: &CasInputSlotForms,
    forbid_target_root: bool,
    forbid_project_pin: bool,
) -> InternalAcceptanceCheckReturn {
    if forbid_target_root && input_forms.target_root_form.is_some() {
        return Err(CasCompositionRefusal::UnexpectedInputSlot {
            operation,
            slot: CasInputSlotName::TargetRoot,
        });
    }
    if input_forms.tarball_outboard_form.is_some() {
        return Err(CasCompositionRefusal::UnexpectedInputSlot {
            operation,
            slot: CasInputSlotName::TarballOutboard,
        });
    }
    if input_forms.tarball_verified_slice_form.is_some() {
        return Err(CasCompositionRefusal::UnexpectedInputSlot {
            operation,
            slot: CasInputSlotName::TarballVerifiedSlice,
        });
    }
    if input_forms.commit_provenance_form.is_some() {
        return Err(CasCompositionRefusal::UnexpectedInputSlot {
            operation,
            slot: CasInputSlotName::CommitProvenance,
        });
    }
    if forbid_project_pin && input_forms.project_pin_form.is_some() {
        return Err(CasCompositionRefusal::UnexpectedInputSlot {
            operation,
            slot: CasInputSlotName::ProjectPin,
        });
    }
    Ok(())
}

pub(super) fn validate_target_root(
    declaration: &CasMemberDeclaration,
    operation: CasOperationKind,
    actual_form: MerkleRootForm,
) -> InternalValidatedRootReturn {
    let root_form =
        CasRootFormDescriptor::try_from_merkle_root_form(actual_form).map_err(|_error| {
            CasCompositionRefusal::NonPlaintextPublicCtMerkle512RootForm {
                operation,
                actual_form,
            }
        })?;
    if !declaration.accepted_root_forms().contains(&root_form) {
        return Err(CasCompositionRefusal::UnacceptedRootForm {
            operation,
            root_form,
        });
    }
    Ok(root_form)
}

pub(super) fn validate_authorized_deployment_id_form(
    accepted_deployment_id_forms: &BTreeSet<DeploymentIdFormDescriptor>,
    deployment_id_form: DeploymentIdFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if !accepted_deployment_id_forms.contains(&deployment_id_form) {
        return Err(
            CasCompositionRefusal::UnacceptedAuthorizedDeploymentIdForm { deployment_id_form },
        );
    }
    Ok(())
}

pub(super) const fn eviction_form_exposes_warnings(
    eviction_form: CasEvictionFormDescriptor,
) -> bool {
    match eviction_form {
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning => true,
        CasEvictionFormDescriptor::RefuseOnQuotaExceeded
        | CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly => false,
    }
}
