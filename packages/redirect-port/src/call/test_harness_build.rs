//! Output synthesis and acceptance-refusal slot mapping helpers for [`super::test_harness`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::acceptance::RedirectCompositionRefusal;
use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParamsOverrides,
    RedirectBackupSnapshotForm, RedirectInput, RedirectOperationKind, RedirectOutput,
    RedirectPresentRootForm, RedirectScope, RedirectScopeForm, RedirectScopedBindingForm,
    RedirectSnapshotLifecycleState, build_redirect_backup_snapshot,
};
use crate::error::RedirectReceiptSlot;
use crate::port::RedirectPortParams;

use super::test_harness::TestPortBehavior;

pub(super) fn build_output_for_input(
    params: RedirectPortParams,
    originating_key: ExecutionStageIdempotencyKey,
    input: &RedirectInput,
    behavior: &TestPortBehavior,
) -> RedirectOutput {
    let operation = params.plan_params.operation;
    let base_scope_form = input.scope_form;
    let base_snapshot_form = RedirectBackupSnapshotForm {
        member: base_scope_form.member,
        scoped_binding: base_scope_form.scoped_binding,
        backup_policy: base_scope_form.backup_policy,
        principal_form: base_scope_form.principal_form,
        config_root_form: base_scope_form.applied_config_root_form,
        lifecycle_state: operation.emitted_lifecycle_state(),
    };
    let base_snapshot =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(base_snapshot_form),
            originating_key: Some(originating_key),
            authorizing_principal: Some(input.authorizing_principal.clone()),
            scoped_binding: Some(input.scoped_binding.clone()),
            loopback_port: Some(input.loopback_port),
            ..Default::default()
        });

    match behavior {
        TestPortBehavior::EmitMismatchedPlanScope => {
            let wrong_binding = match base_scope_form.scoped_binding.scope() {
                RedirectScope::User => RedirectScopedBindingForm::Project {
                    directory_root_form: RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                },
                RedirectScope::Project
                | RedirectScope::Workspace
                | RedirectScope::Proxy
                | RedirectScope::CustomRegistry => RedirectScopedBindingForm::User,
            };
            RedirectOutput {
                operation,
                active_scope_form: RedirectScopeForm {
                    scoped_binding: wrong_binding,
                    ..base_scope_form
                },
                backup_snapshot: base_snapshot,
            }
        }
        TestPortBehavior::EmitMismatchedPlanBackupPolicy => {
            let wrong_policy = match base_scope_form.backup_policy {
                RedirectBackupPolicy::FailClosedOnConfigDrift => {
                    RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift
                }
                RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift => {
                    RedirectBackupPolicy::FailClosedOnConfigDrift
                }
            };
            RedirectOutput {
                operation,
                active_scope_form: RedirectScopeForm {
                    backup_policy: wrong_policy,
                    ..base_scope_form
                },
                backup_snapshot: base_snapshot,
            }
        }
        TestPortBehavior::EmitMismatchedFreshInputScopeForm => {
            let wrong_principal = match base_scope_form.principal_form {
                PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdFormDescriptor::ProtocolBytes64,
                PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdFormDescriptor::EvmBytes20,
            };
            RedirectOutput {
                operation,
                active_scope_form: RedirectScopeForm {
                    principal_form: wrong_principal,
                    ..base_scope_form
                },
                backup_snapshot: base_snapshot,
            }
        }
        TestPortBehavior::EmitMismatchedOutputOperation => {
            let wrong_op = match operation {
                RedirectOperationKind::BackupAndApply => RedirectOperationKind::CompensateRestore,
                RedirectOperationKind::CompensateRestore
                | RedirectOperationKind::FinalizeRedirect => RedirectOperationKind::BackupAndApply,
            };
            RedirectOutput {
                operation: wrong_op,
                active_scope_form: base_scope_form,
                backup_snapshot: base_snapshot,
            }
        }
        TestPortBehavior::EmitMismatchedOutputSnapshot => {
            let wrong_lifecycle = match operation.emitted_lifecycle_state() {
                RedirectSnapshotLifecycleState::ProvisionalApplied => {
                    RedirectSnapshotLifecycleState::CompensatedRestored
                }
                RedirectSnapshotLifecycleState::CompensatedRestored
                | RedirectSnapshotLifecycleState::FinalizedActive => {
                    RedirectSnapshotLifecycleState::ProvisionalApplied
                }
            };
            let wrong_snapshot =
                build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
                    form: Some(RedirectBackupSnapshotForm {
                        lifecycle_state: wrong_lifecycle,
                        ..base_snapshot_form
                    }),
                    originating_key: Some(originating_key),
                    authorizing_principal: Some(input.authorizing_principal.clone()),
                    scoped_binding: Some(input.scoped_binding.clone()),
                    loopback_port: Some(input.loopback_port),
                    ..Default::default()
                });
            RedirectOutput {
                operation,
                active_scope_form: base_scope_form,
                backup_snapshot: wrong_snapshot,
            }
        }
        TestPortBehavior::Conformant
        | TestPortBehavior::YieldOnceConformant
        | TestPortBehavior::ReturnPreEffectMemberError
        | TestPortBehavior::ReturnPostCustodyMemberError
        | TestPortBehavior::ReturnReplayedFailure
        | TestPortBehavior::ReturnLiveLeaseConflict
        | TestPortBehavior::FailForwardApply
        | TestPortBehavior::FailProvisionalCompensate
        | TestPortBehavior::FailFinalizerTransition
        | TestPortBehavior::FailResumeByKeyReplay
        | TestPortBehavior::AcceptUnacceptedScope
        | TestPortBehavior::FailExactMinNonceBound
        | TestPortBehavior::AcceptOutOfBoundsNonce
        | TestPortBehavior::AcceptDisallowedConsent
        | TestPortBehavior::AcceptMalformedPrincipal
        | TestPortBehavior::DropSingleUseOnRefusal => RedirectOutput {
            operation,
            active_scope_form: base_scope_form,
            backup_snapshot: base_snapshot,
        },
    }
}

pub(super) fn build_synthesized_output(
    params: RedirectPortParams,
    originating_key: ExecutionStageIdempotencyKey,
    input: &RedirectInput,
) -> RedirectOutput {
    let operation = params.plan_params.operation;
    let active_scope_form = input.scope_form;
    let snapshot_form = RedirectBackupSnapshotForm {
        member: active_scope_form.member,
        scoped_binding: active_scope_form.scoped_binding,
        backup_policy: active_scope_form.backup_policy,
        principal_form: active_scope_form.principal_form,
        config_root_form: active_scope_form.applied_config_root_form,
        lifecycle_state: operation.emitted_lifecycle_state(),
    };
    let backup_snapshot: RedirectBackupSnapshot =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(snapshot_form),
            originating_key: Some(originating_key),
            loopback_port: Some(input.loopback_port),
            ..Default::default()
        });
    RedirectOutput {
        operation,
        active_scope_form,
        backup_snapshot,
    }
}

pub(super) fn map_acceptance_refusal_slot(
    refusal: &RedirectCompositionRefusal,
) -> RedirectReceiptSlot {
    match refusal {
        RedirectCompositionRefusal::DisallowedExecutionScope { .. } => {
            RedirectReceiptSlot::ExecutionIdempotencyScope
        }
        RedirectCompositionRefusal::ConsentFormOperationDisallowed(_)
        | RedirectCompositionRefusal::PresenceNonceBoundsExceeded(_) => {
            RedirectReceiptSlot::InputConsentNonce
        }
        RedirectCompositionRefusal::MissingPriorSnapshotForTransition { .. }
        | RedirectCompositionRefusal::DisallowedPriorSnapshotLifecycle { .. }
        | RedirectCompositionRefusal::UnexpectedPriorSnapshotOnApply(_)
        | RedirectCompositionRefusal::PriorSnapshotScopeTargetMismatch(_) => {
            RedirectReceiptSlot::InputPriorSnapshot
        }
        RedirectCompositionRefusal::FinalityModeMismatch { .. }
        | RedirectCompositionRefusal::MissingCompensationWiring { .. }
        | RedirectCompositionRefusal::MissingFinalizerWiring { .. }
        | RedirectCompositionRefusal::CrashRepetitionDisallowed { .. }
        | RedirectCompositionRefusal::ScopeTargetScopeMismatch { .. }
        | RedirectCompositionRefusal::ScopeTargetBackupPolicyMismatch { .. }
        | RedirectCompositionRefusal::UnacceptedScope(_)
        | RedirectCompositionRefusal::UnacceptedBackupPolicy(_)
        | RedirectCompositionRefusal::UnacceptedTargetBinding(_)
        | RedirectCompositionRefusal::UnacceptedPrincipalForm(_)
        | RedirectCompositionRefusal::UnacceptedCommitmentScheme(_)
        | RedirectCompositionRefusal::UnacceptedMerkleCodec(_) => {
            RedirectReceiptSlot::InputScopeTarget
        }
    }
}
