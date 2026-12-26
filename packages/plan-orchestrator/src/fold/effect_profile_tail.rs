//! Authoritative [`StageEffectProfile`] derivation helpers for `InstallStage` through `Submission` for [`super`].

use install_stage_port::acceptance::InstallStageOutputForms;
use install_stage_port::declaration::{
    InstallStageCrashRepetitionBehavior, InstallStageFinalityMode,
};
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleCrashRepetitionBehavior, LifecycleFinalityMode, LifecycleRefusalPosture,
};
use operator_escalation_port::acceptance::OperatorEscalationAcceptedForms;
use operator_escalation_port::declaration::{
    EscalationCrashRepetition, OperatorEscalationFinalityMode,
};
use payment_port::acceptance::PaymentAcceptedForms;
use payment_port::declaration::{PaymentCrashRepetitionPolicy, PaymentFinalityMode};
use publish_stage_port::declaration::{
    PublishStageCrashRepetitionBehavior, PublishStageFinalityMode,
};
use redirect_port::declaration::{RedirectCrashRepetitionMode, RedirectFinalityMode};
use resolution_stage_port::declaration::{
    ResolutionCrashRepetitionPolicy, ResolutionStageFinalityMode,
};
use seed_host_port::declaration::{SeedHostCrashRepetitionBehavior, SeedHostFinalityMode};
use storage_port::acceptance::StorageAcceptedForms;
use storage_port::declaration::{StorageCrashRepetitionBehavior, StorageFinalityMode};
use submission_port::acceptance::SubmissionAcceptedOutputForms;
use submission_port::declaration::{SubmissionCrashRepetitionPolicy, SubmissionFinalityMode};

use crate::declaration_graph::{MemberDeclarationRef, StaticMemberDeclaration};
use crate::error::StageFinalityMode;

use super::effect_profile::refusal_posture_from_flags;
use super::interface::{
    IrreversibleStageEffectParams, NonIrreversibleStageEffectParams,
    StageCrashRepetitionRequirement, StageEffectProfile, StageRefusalPosture,
};
use super::interface_stage_input::StageAcceptanceInput;

pub(super) fn derive_install_stage(
    decl_ref: MemberDeclarationRef<'_>,
    out: &InstallStageOutputForms,
) -> StageEffectProfile {
    let finality_mode = match out.finality_mode {
        InstallStageFinalityMode::Compensable => StageFinalityMode::Compensable,
        InstallStageFinalityMode::Resumable => StageFinalityMode::Resumable,
    };
    let crash_repetition = match out.crash_repetition {
        InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay => {
            StageCrashRepetitionRequirement::IdempotentOrDeduplicated
        }
    };
    let (can_refuse, follows_own) =
        if let MemberDeclarationRef::Static(StaticMemberDeclaration::InstallStage(decl)) = decl_ref
        {
            (
                decl.can_refuse_after_admission(),
                decl.refusal_can_follow_own_effect(),
            )
        } else {
            (true, false)
        };
    StageEffectProfile::irreversible(IrreversibleStageEffectParams {
        finality_mode,
        refusal_posture: refusal_posture_from_flags(can_refuse, follows_own),
        crash_repetition,
    })
}

pub(super) fn derive_lifecycle(out: &LifecycleAcceptedForms) -> StageEffectProfile {
    if let Some(stage_finality) = out.stage_finality {
        let finality_mode = match stage_finality.finality_mode() {
            LifecycleFinalityMode::Compensable => StageFinalityMode::Compensable,
            LifecycleFinalityMode::Resumable => StageFinalityMode::Resumable,
        };
        let refusal_posture = match stage_finality.refusal_posture() {
            LifecycleRefusalPosture::PreEffectOnly => StageRefusalPosture::PreEffectOnly,
            LifecycleRefusalPosture::MayFollowOwnEffect => StageRefusalPosture::MayFollowOwnEffect,
        };
        let crash_repetition = match out.crash_repetition_behavior {
            LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState => {
                StageCrashRepetitionRequirement::IdempotentOrDeduplicated
            }
            LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash => {
                StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
            }
        };
        StageEffectProfile::irreversible(IrreversibleStageEffectParams {
            finality_mode,
            refusal_posture,
            crash_repetition,
        })
    } else {
        StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
            can_raise_post_admission_refusal: true,
        })
    }
}

pub(super) fn derive_operator_escalation(
    out: &OperatorEscalationAcceptedForms,
) -> StageEffectProfile {
    let finality_mode = match out.finality_mode {
        OperatorEscalationFinalityMode::Compensable => StageFinalityMode::Compensable,
        OperatorEscalationFinalityMode::Resumable => StageFinalityMode::Resumable,
        OperatorEscalationFinalityMode::Terminal => StageFinalityMode::Terminal,
    };
    let crash_repetition = match out.crash_repetition {
        EscalationCrashRepetition::KeyDeduplicated => {
            StageCrashRepetitionRequirement::IdempotentOrDeduplicated
        }
        EscalationCrashRepetition::MayRepeatAfterCrash => {
            StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
        }
    };
    StageEffectProfile::irreversible(IrreversibleStageEffectParams {
        finality_mode,
        refusal_posture: StageRefusalPosture::NeverAfterAdmission,
        crash_repetition,
    })
}

pub(super) fn derive_payment(out: &PaymentAcceptedForms) -> StageEffectProfile {
    let finality_mode = match out.finality_mode {
        PaymentFinalityMode::Compensable => StageFinalityMode::Compensable,
        PaymentFinalityMode::Terminal => StageFinalityMode::Terminal,
    };
    let crash_repetition = match out.crash_repetition_policy {
        PaymentCrashRepetitionPolicy::ReconcileByKey
        | PaymentCrashRepetitionPolicy::IdempotentReplayOnly => {
            StageCrashRepetitionRequirement::IdempotentOrDeduplicated
        }
    };
    StageEffectProfile::irreversible(IrreversibleStageEffectParams {
        finality_mode,
        refusal_posture: StageRefusalPosture::PreEffectOnly,
        crash_repetition,
    })
}

pub(super) fn derive_publish_stage(
    decl_ref: MemberDeclarationRef<'_>,
    acceptance_input: &StageAcceptanceInput,
) -> StageEffectProfile {
    if let (
        MemberDeclarationRef::Static(StaticMemberDeclaration::PublishStage(decl)),
        StageAcceptanceInput::PublishStage { plan_params, .. },
    ) = (decl_ref, acceptance_input)
        && let Some(fdecl) = decl
            .finality_declarations()
            .get(&plan_params.finality_mode())
    {
        let finality_mode = match plan_params.finality_mode() {
            PublishStageFinalityMode::Compensable => StageFinalityMode::Compensable,
            PublishStageFinalityMode::Resumable => StageFinalityMode::Resumable,
            PublishStageFinalityMode::Terminal => StageFinalityMode::Terminal,
        };
        let crash_repetition = match fdecl.crash_repetition() {
            PublishStageCrashRepetitionBehavior::DeduplicatedByIdempotencyKey => {
                StageCrashRepetitionRequirement::IdempotentOrDeduplicated
            }
            PublishStageCrashRepetitionBehavior::MayRepeatAfterCrashRequiresPlanAdmission => {
                StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
            }
        };
        return StageEffectProfile::irreversible(IrreversibleStageEffectParams {
            finality_mode,
            refusal_posture: refusal_posture_from_flags(
                fdecl.refusal_profile().can_raise_post_admission_refusal(),
                fdecl.refusal_profile().refusal_can_follow_own_effect(),
            ),
            crash_repetition,
        });
    }
    StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
        can_raise_post_admission_refusal: true,
    })
}

pub(super) fn derive_redirect(
    decl_ref: MemberDeclarationRef<'_>,
    acceptance_input: &StageAcceptanceInput,
) -> StageEffectProfile {
    if let (
        MemberDeclarationRef::Static(StaticMemberDeclaration::Redirect(decl)),
        StageAcceptanceInput::Redirect { plan_params, .. },
    ) = (decl_ref, acceptance_input)
    {
        let finality_mode = match plan_params.finality_mode {
            RedirectFinalityMode::Compensable => StageFinalityMode::Compensable,
            RedirectFinalityMode::Resumable => StageFinalityMode::Resumable,
            RedirectFinalityMode::Terminal => StageFinalityMode::Terminal,
        };
        let crash_repetition = match decl.crash_repetition_mode() {
            RedirectCrashRepetitionMode::IdempotentByRecordedIdentity => {
                StageCrashRepetitionRequirement::IdempotentOrDeduplicated
            }
            RedirectCrashRepetitionMode::MayRepeatAfterCrash => {
                StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
            }
        };
        return StageEffectProfile::irreversible(IrreversibleStageEffectParams {
            finality_mode,
            refusal_posture: StageRefusalPosture::PreEffectOnly,
            crash_repetition,
        });
    }
    StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
        can_raise_post_admission_refusal: true,
    })
}

pub(super) fn derive_resolution_stage(
    decl_ref: MemberDeclarationRef<'_>,
    acceptance_input: &StageAcceptanceInput,
) -> StageEffectProfile {
    if let (
        MemberDeclarationRef::Static(StaticMemberDeclaration::ResolutionStage(decl)),
        StageAcceptanceInput::ResolutionStage {
            plan_parameters, ..
        },
    ) = (decl_ref, acceptance_input)
        && plan_parameters
            .operation_kind()
            .performs_irreversible_effect()
    {
        let finality_mode = match plan_parameters.finality_mode() {
            ResolutionStageFinalityMode::Compensable => StageFinalityMode::Compensable,
            ResolutionStageFinalityMode::Resumable => StageFinalityMode::Resumable,
        };
        let crash_repetition = match decl.crash_repetition_policy() {
            ResolutionCrashRepetitionPolicy::PureRetryableProbe
            | ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse => {
                StageCrashRepetitionRequirement::IdempotentOrDeduplicated
            }
        };
        return StageEffectProfile::irreversible(IrreversibleStageEffectParams {
            finality_mode,
            refusal_posture: StageRefusalPosture::PreEffectOnly,
            crash_repetition,
        });
    }
    StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
        can_raise_post_admission_refusal: true,
    })
}

pub(super) fn derive_seed_host(
    decl_ref: MemberDeclarationRef<'_>,
    acceptance_input: &StageAcceptanceInput,
) -> StageEffectProfile {
    if let (
        MemberDeclarationRef::Static(StaticMemberDeclaration::SeedHost(decl)),
        StageAcceptanceInput::SeedHost { plan_params, .. },
    ) = (decl_ref, acceptance_input)
        && let Some(mode) = plan_params.requested_finality()
    {
        let finality_mode = match mode {
            SeedHostFinalityMode::Compensable => StageFinalityMode::Compensable,
            SeedHostFinalityMode::Resumable => StageFinalityMode::Resumable,
        };
        let crash_repetition = match decl.finality().crash_repetition() {
            SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity => {
                StageCrashRepetitionRequirement::IdempotentOrDeduplicated
            }
            SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash => {
                StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
            }
        };
        return StageEffectProfile::irreversible(IrreversibleStageEffectParams {
            finality_mode,
            refusal_posture: refusal_posture_from_flags(
                decl.finality().can_refuse_after_admission(),
                decl.finality().can_refuse_after_own_effect(),
            ),
            crash_repetition,
        });
    }
    StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
        can_raise_post_admission_refusal: true,
    })
}

pub(super) fn derive_storage(out: &StorageAcceptedForms) -> StageEffectProfile {
    let (performs, maybe_mode, crash, can_refuse, follows_own) = match out {
        StorageAcceptedForms::Transaction(tx) => (
            tx.performs_irreversible_effect,
            tx.finality_mode,
            tx.crash_repetition,
            tx.can_raise_post_admission_refusal,
            tx.refusal_can_follow_own_effect,
        ),
        StorageAcceptedForms::Checkpoint(cp) => (
            cp.performs_irreversible_effect,
            cp.finality_mode,
            cp.crash_repetition,
            cp.can_raise_post_admission_refusal,
            cp.refusal_can_follow_own_effect,
        ),
    };
    if performs && let Some(mode) = maybe_mode {
        let finality_mode = match mode {
            StorageFinalityMode::Compensable => StageFinalityMode::Compensable,
            StorageFinalityMode::Resumable => StageFinalityMode::Resumable,
            StorageFinalityMode::Terminal => StageFinalityMode::Terminal,
        };
        let crash_repetition = match crash {
            StorageCrashRepetitionBehavior::ReadOnlyIdempotent
            | StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent => {
                StageCrashRepetitionRequirement::IdempotentOrDeduplicated
            }
        };
        StageEffectProfile::irreversible(IrreversibleStageEffectParams {
            finality_mode,
            refusal_posture: refusal_posture_from_flags(can_refuse, follows_own),
            crash_repetition,
        })
    } else {
        StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
            can_raise_post_admission_refusal: can_refuse,
        })
    }
}

pub(super) fn derive_submission(out: &SubmissionAcceptedOutputForms) -> StageEffectProfile {
    if out.performs_irreversible_effect {
        let finality_mode = match out.effective_finality_mode {
            SubmissionFinalityMode::Compensable => StageFinalityMode::Compensable,
            SubmissionFinalityMode::Resumable => StageFinalityMode::Resumable,
            SubmissionFinalityMode::Terminal => StageFinalityMode::Terminal,
        };
        let crash_repetition = match out.crash_repetition_policy {
            SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation
            | SubmissionCrashRepetitionPolicy::DirectIdempotentRetry => {
                StageCrashRepetitionRequirement::IdempotentOrDeduplicated
            }
        };
        StageEffectProfile::irreversible(IrreversibleStageEffectParams {
            finality_mode,
            refusal_posture: refusal_posture_from_flags(
                out.can_raise_post_admission_refusal,
                out.refusal_can_follow_own_effect,
            ),
            crash_repetition,
        })
    } else {
        StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
            can_raise_post_admission_refusal: out.can_raise_post_admission_refusal,
        })
    }
}
