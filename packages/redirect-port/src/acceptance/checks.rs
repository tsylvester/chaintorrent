//! Private validation passes implementing [`super::accept_redirect`].

use crate::declaration::{
    RedirectBackupSnapshotForm, RedirectConsentSlotForm, RedirectCrashRepetitionMode,
    RedirectCrossSlotRelation, RedirectIdentifier, RedirectInputSlotForms,
    RedirectMemberDeclaration, RedirectOperationKind, RedirectScopeForm,
    RedirectSnapshotLifecycleState,
};

use super::interface::{
    RedirectAcceptanceParams, RedirectCompositionRefusal, RedirectConsentOperationMismatch,
    RedirectPresenceNonceBoundsMismatch, RedirectPriorSnapshotMismatch, RedirectRootFormSlot,
    RedirectUnacceptedBackupPolicy, RedirectUnacceptedCommitmentScheme,
    RedirectUnacceptedMerkleCodec, RedirectUnacceptedPrincipalForm, RedirectUnacceptedScope,
    RedirectUnacceptedTargetBinding, RedirectUnexpectedPriorSnapshot,
};

pub(super) fn check_plan_wiring_and_execution_scope(
    params: RedirectAcceptanceParams<'_>,
) -> Result<(), RedirectCompositionRefusal> {
    let member = params.declaration.identifier();
    let declared_finality = params.declaration.finality_mode();
    if params.plan_params.finality_mode != declared_finality {
        return Err(RedirectCompositionRefusal::FinalityModeMismatch {
            member,
            declared_finality,
            requested_finality: params.plan_params.finality_mode,
        });
    }
    if declared_finality.requires_compensation_and_finalizer() {
        if !params.plan_params.compensation_wired {
            return Err(RedirectCompositionRefusal::MissingCompensationWiring {
                member,
                finality_mode: declared_finality,
            });
        }
        if !params.plan_params.finalizer_wired {
            return Err(RedirectCompositionRefusal::MissingFinalizerWiring {
                member,
                finality_mode: declared_finality,
            });
        }
    }
    match params.declaration.crash_repetition_mode() {
        RedirectCrashRepetitionMode::MayRepeatAfterCrash
            if !params.plan_params.allow_crash_repetition =>
        {
            return Err(RedirectCompositionRefusal::CrashRepetitionDisallowed {
                member,
                declared_mode: RedirectCrashRepetitionMode::MayRepeatAfterCrash,
            });
        }
        RedirectCrashRepetitionMode::MayRepeatAfterCrash
        | RedirectCrashRepetitionMode::IdempotentByRecordedIdentity => {}
    }
    if let Some(scope_kind) = params.execution_scope
        && !params
            .plan_params
            .operation
            .admits_execution_scope(scope_kind)
    {
        return Err(RedirectCompositionRefusal::DisallowedExecutionScope {
            member,
            operation: params.plan_params.operation,
            scope_kind,
        });
    }
    Ok(())
}

pub(super) fn check_scope_target_and_capabilities(
    params: RedirectAcceptanceParams<'_>,
    scope_target: RedirectScopeForm,
) -> Result<(), RedirectCompositionRefusal> {
    let member = params.declaration.identifier();
    if !params
        .declaration
        .accepted_scopes()
        .contains(&params.plan_params.scope)
    {
        return Err(RedirectCompositionRefusal::UnacceptedScope(Box::new(
            RedirectUnacceptedScope {
                member,
                requested_scope: params.plan_params.scope,
                accepted_scopes: params.declaration.accepted_scopes().clone(),
            },
        )));
    }
    if !params
        .declaration
        .accepted_backup_policies()
        .contains(&params.plan_params.backup_policy)
    {
        return Err(RedirectCompositionRefusal::UnacceptedBackupPolicy(
            Box::new(RedirectUnacceptedBackupPolicy {
                member,
                requested_backup_policy: params.plan_params.backup_policy,
                accepted_backup_policies: params.declaration.accepted_backup_policies().clone(),
            }),
        ));
    }
    let input_scope = scope_target.scoped_binding.scope();
    if input_scope != params.plan_params.scope {
        return Err(RedirectCompositionRefusal::ScopeTargetScopeMismatch {
            member,
            relation: RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams,
            planned_scope: params.plan_params.scope,
            input_scope,
        });
    }
    if scope_target.backup_policy != params.plan_params.backup_policy {
        return Err(
            RedirectCompositionRefusal::ScopeTargetBackupPolicyMismatch {
                member,
                relation: RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams,
                planned_backup_policy: params.plan_params.backup_policy,
                input_backup_policy: scope_target.backup_policy,
            },
        );
    }
    let requested_target_binding = scope_target.scoped_binding.target_binding_kind();
    if !params
        .declaration
        .accepted_target_bindings()
        .contains(&requested_target_binding)
    {
        return Err(RedirectCompositionRefusal::UnacceptedTargetBinding(
            Box::new(RedirectUnacceptedTargetBinding {
                member,
                scope: input_scope,
                requested_target_binding,
                accepted_target_bindings: params.declaration.accepted_target_bindings().clone(),
            }),
        ));
    }
    if !params
        .declaration
        .accepted_principal_forms()
        .contains(&scope_target.principal_form)
    {
        return Err(RedirectCompositionRefusal::UnacceptedPrincipalForm(
            Box::new(RedirectUnacceptedPrincipalForm {
                member,
                requested_principal_form: scope_target.principal_form,
                accepted_principal_forms: params.declaration.accepted_principal_forms().clone(),
            }),
        ));
    }
    check_root_forms(params.declaration, scope_target)
}

fn check_root_forms(
    declaration: &RedirectMemberDeclaration,
    scope_target: RedirectScopeForm,
) -> Result<(), RedirectCompositionRefusal> {
    let member = declaration.identifier();
    let applied_root = scope_target.applied_config_root_form;
    let directory_root = scope_target.scoped_binding.directory_root_form();

    let applied_scheme = applied_root.scheme_id();
    if !declaration
        .accepted_commitment_schemes()
        .contains(&applied_scheme)
    {
        return Err(RedirectCompositionRefusal::UnacceptedCommitmentScheme(
            Box::new(RedirectUnacceptedCommitmentScheme {
                member,
                slot: RedirectRootFormSlot::AppliedConfig,
                requested_scheme: applied_scheme,
                accepted_schemes: declaration.accepted_commitment_schemes().clone(),
            }),
        ));
    }
    if let Some(dir_root) = directory_root {
        let dir_scheme = dir_root.scheme_id();
        if !declaration
            .accepted_commitment_schemes()
            .contains(&dir_scheme)
        {
            return Err(RedirectCompositionRefusal::UnacceptedCommitmentScheme(
                Box::new(RedirectUnacceptedCommitmentScheme {
                    member,
                    slot: RedirectRootFormSlot::TargetDirectory,
                    requested_scheme: dir_scheme,
                    accepted_schemes: declaration.accepted_commitment_schemes().clone(),
                }),
            ));
        }
    }

    let applied_codec = applied_root.codec_kind();
    if !declaration
        .accepted_merkle_codecs()
        .contains(&applied_codec)
    {
        return Err(RedirectCompositionRefusal::UnacceptedMerkleCodec(Box::new(
            RedirectUnacceptedMerkleCodec {
                member,
                slot: RedirectRootFormSlot::AppliedConfig,
                requested_codec: applied_codec,
                accepted_codecs: declaration.accepted_merkle_codecs().clone(),
            },
        )));
    }
    if let Some(dir_root) = directory_root {
        let dir_codec = dir_root.codec_kind();
        if !declaration.accepted_merkle_codecs().contains(&dir_codec) {
            return Err(RedirectCompositionRefusal::UnacceptedMerkleCodec(Box::new(
                RedirectUnacceptedMerkleCodec {
                    member,
                    slot: RedirectRootFormSlot::TargetDirectory,
                    requested_codec: dir_codec,
                    accepted_codecs: declaration.accepted_merkle_codecs().clone(),
                },
            )));
        }
    }
    Ok(())
}

pub(super) fn check_consent_and_prior_snapshot(
    params: RedirectAcceptanceParams<'_>,
    payload: RedirectInputSlotForms,
) -> Result<(), RedirectCompositionRefusal> {
    let member = params.declaration.identifier();
    let operation = params.plan_params.operation;
    if payload
        .consent_nonce
        .validate_for_operation(operation)
        .is_err()
    {
        return Err(RedirectCompositionRefusal::ConsentFormOperationDisallowed(
            Box::new(RedirectConsentOperationMismatch {
                member,
                relation: RedirectCrossSlotRelation::ConsentSlotMatchesOperation,
                operation,
                consent_form: payload.consent_nonce,
            }),
        ));
    }
    match payload.consent_nonce {
        RedirectConsentSlotForm::PresenceConfirmed { nonce_length } => {
            let declared_min_bytes = params.declaration.min_presence_nonce_bytes();
            let declared_max_bytes = params.declaration.max_presence_nonce_bytes();
            if nonce_length < declared_min_bytes || nonce_length > declared_max_bytes {
                let received_descriptor = nonce_length.into_single_use_form_descriptor();
                let received_custody_class = received_descriptor.custody_class();
                return Err(RedirectCompositionRefusal::PresenceNonceBoundsExceeded(
                    Box::new(RedirectPresenceNonceBoundsMismatch {
                        member,
                        received_descriptor,
                        received_custody_class,
                        declared_min_bytes,
                        declared_max_bytes,
                    }),
                ));
            }
        }
        RedirectConsentSlotForm::SagaGoverned => {}
    }

    match (operation, payload.prior_snapshot) {
        (RedirectOperationKind::BackupAndApply, None) => Ok(()),
        (RedirectOperationKind::BackupAndApply, Some(prior_snapshot)) => {
            Err(RedirectCompositionRefusal::UnexpectedPriorSnapshotOnApply(
                Box::new(RedirectUnexpectedPriorSnapshot {
                    member,
                    relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget,
                    operation: RedirectOperationKind::BackupAndApply,
                    prior_snapshot,
                }),
            ))
        }
        (
            RedirectOperationKind::CompensateRestore | RedirectOperationKind::FinalizeRedirect,
            None,
        ) => Err(
            RedirectCompositionRefusal::MissingPriorSnapshotForTransition {
                member,
                relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget,
                operation,
            },
        ),
        (RedirectOperationKind::CompensateRestore, Some(prior_snapshot)) => {
            match prior_snapshot.lifecycle_state {
                RedirectSnapshotLifecycleState::CompensatedRestored => Err(
                    RedirectCompositionRefusal::DisallowedPriorSnapshotLifecycle {
                        member,
                        operation,
                        lifecycle_state: prior_snapshot.lifecycle_state,
                    },
                ),
                RedirectSnapshotLifecycleState::ProvisionalApplied
                | RedirectSnapshotLifecycleState::FinalizedActive => {
                    check_prior_snapshot_inheritance(member, payload.scope_target, prior_snapshot)
                }
            }
        }
        (RedirectOperationKind::FinalizeRedirect, Some(prior_snapshot)) => {
            match prior_snapshot.lifecycle_state {
                RedirectSnapshotLifecycleState::CompensatedRestored
                | RedirectSnapshotLifecycleState::FinalizedActive => Err(
                    RedirectCompositionRefusal::DisallowedPriorSnapshotLifecycle {
                        member,
                        operation,
                        lifecycle_state: prior_snapshot.lifecycle_state,
                    },
                ),
                RedirectSnapshotLifecycleState::ProvisionalApplied => {
                    check_prior_snapshot_inheritance(member, payload.scope_target, prior_snapshot)
                }
            }
        }
    }
}

fn check_prior_snapshot_inheritance(
    member: RedirectIdentifier,
    scope_target: RedirectScopeForm,
    prior_snapshot: RedirectBackupSnapshotForm,
) -> Result<(), RedirectCompositionRefusal> {
    let matches_scope_target = prior_snapshot.member == scope_target.member
        && prior_snapshot.scoped_binding == scope_target.scoped_binding
        && prior_snapshot.backup_policy == scope_target.backup_policy
        && prior_snapshot.principal_form == scope_target.principal_form
        && prior_snapshot.config_root_form == scope_target.applied_config_root_form;
    if !matches_scope_target {
        return Err(
            RedirectCompositionRefusal::PriorSnapshotScopeTargetMismatch(Box::new(
                RedirectPriorSnapshotMismatch {
                    member,
                    relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget,
                    scope_target,
                    prior_snapshot,
                },
            )),
        );
    }
    Ok(())
}
