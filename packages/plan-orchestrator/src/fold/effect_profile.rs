//! Authoritative [`StageEffectProfile`] derivation across all `46` upstream families from declarations, stage acceptance inputs, and accepted output forms for [`super`].

use at_rest_cipher_port::declaration::{
    AtRestCipherFinalityMode, AtRestCipherOperation, AtRestCrashRepetitionPolicy,
};
use cas_port::declaration::{CasCrashRepetitionBehavior, CasFinalityMode};
use claim_stage_port::declaration::{ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode};
use credential_store_port::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreFinalityMode,
};
use custody_port::declaration::{CustodyCrashRepetitionBehavior, CustodyFinalityMode};
use delivery_stage_port::declaration::{
    DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityMode, DeliveryStageRefusalCapability,
};
use filesystem_port::declaration::{FilesystemCrashRepetitionPolicy, FilesystemFinalityMode};
use firewall_port::declaration::{
    FirewallCrashRepetitionBehavior, FirewallFinalityMode, FirewallRefusalPosture,
    FirewallStageEffectMode,
};
use identity_stage_port::declaration::{
    CompensableRefusalProfile, IdentityStageCrashRepetitionBehavior,
    IdentityStageFinalityDeclaration, IdentityStageSideEffectDeclaration,
};

use crate::declaration_graph::{MemberDeclarationRef, StaticMemberDeclaration};
use crate::error::StageFinalityMode;

use super::effect_profile_tail as tail;
use super::interface::{
    IrreversibleStageEffectParams, NonIrreversibleStageEffectParams,
    StageCrashRepetitionRequirement, StageEffectProfile, StageRefusalPosture,
};
use super::interface_stage_input::StageAcceptanceInput;
use super::interface_stage_output::FoldedStageOutputForms;

pub(super) const fn refusal_posture_from_flags(
    can_refuse: bool,
    follows_own_effect: bool,
) -> StageRefusalPosture {
    if !can_refuse {
        StageRefusalPosture::NeverAfterAdmission
    } else if follows_own_effect {
        StageRefusalPosture::MayFollowOwnEffect
    } else {
        StageRefusalPosture::PreEffectOnly
    }
}

pub(super) fn derive_stage_effect_profile(
    decl_ref: MemberDeclarationRef<'_>,
    acceptance_input: &StageAcceptanceInput,
    accepted_output: &FoldedStageOutputForms,
) -> StageEffectProfile {
    match accepted_output {
        FoldedStageOutputForms::AtRestCipher(_) => {
            if let (
                MemberDeclarationRef::Static(StaticMemberDeclaration::AtRestCipher(decl)),
                StageAcceptanceInput::AtRestCipher { plan_params, .. },
            ) = (decl_ref, acceptance_input)
                && plan_params.operation == AtRestCipherOperation::Erase
                && decl.performs_irreversible_side_effect()
                && let Some(mode) = decl.finality_mode()
            {
                let finality_mode = match mode {
                    AtRestCipherFinalityMode::Compensable => StageFinalityMode::Compensable,
                    AtRestCipherFinalityMode::Resumable => StageFinalityMode::Resumable,
                    AtRestCipherFinalityMode::Terminal => StageFinalityMode::Terminal,
                };
                let crash_repetition = match decl.crash_repetition_policy() {
                    AtRestCrashRepetitionPolicy::FreshNoncePerSealIdempotentErase
                    | AtRestCrashRepetitionPolicy::StoreLeaseFenced => {
                        StageCrashRepetitionRequirement::IdempotentOrDeduplicated
                    }
                };
                return StageEffectProfile::irreversible(IrreversibleStageEffectParams {
                    finality_mode,
                    refusal_posture: refusal_posture_from_flags(
                        decl.can_raise_runtime_refusal_or_failure(),
                        decl.can_refuse_after_irreversible_effect(),
                    ),
                    crash_repetition,
                });
            }
            StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
                can_raise_post_admission_refusal: true,
            })
        }
        FoldedStageOutputForms::Cas(_) => {
            if let (
                MemberDeclarationRef::Static(StaticMemberDeclaration::Cas(decl)),
                StageAcceptanceInput::Cas { plan_params, .. },
            ) = (decl_ref, acceptance_input)
                && let Some(mode) = plan_params.requested_finality
            {
                let op_decl = decl.operation_declaration(plan_params.operation);
                if op_decl.performs_irreversible_effect() {
                    let finality_mode = match mode {
                        CasFinalityMode::Compensable => StageFinalityMode::Compensable,
                        CasFinalityMode::Resumable => StageFinalityMode::Resumable,
                        CasFinalityMode::Terminal => StageFinalityMode::Terminal,
                    };
                    let crash_repetition = match op_decl.crash_repetition() {
                        CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey => {
                            StageCrashRepetitionRequirement::IdempotentOrDeduplicated
                        }
                        CasCrashRepetitionBehavior::MayRepeatAfterCrash => {
                            StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
                        }
                    };
                    return StageEffectProfile::irreversible(IrreversibleStageEffectParams {
                        finality_mode,
                        refusal_posture: refusal_posture_from_flags(
                            op_decl.can_raise_post_admission_refusal(),
                            op_decl.can_refuse_after_own_effect(),
                        ),
                        crash_repetition,
                    });
                }
            }
            StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
                can_raise_post_admission_refusal: true,
            })
        }
        FoldedStageOutputForms::ClaimStage(out) => {
            let finality_mode = match out.finality_mode {
                ClaimStageFinalityMode::Compensable => StageFinalityMode::Compensable,
                ClaimStageFinalityMode::Resumable => StageFinalityMode::Resumable,
                ClaimStageFinalityMode::Terminal => StageFinalityMode::Terminal,
            };
            let crash_repetition = match out.crash_repetition_policy {
                ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay
                | ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry => {
                    StageCrashRepetitionRequirement::IdempotentOrDeduplicated
                }
            };
            StageEffectProfile::irreversible(IrreversibleStageEffectParams {
                finality_mode,
                refusal_posture: StageRefusalPosture::PreEffectOnly,
                crash_repetition,
            })
        }
        FoldedStageOutputForms::CredentialStore(_) => {
            if let (
                MemberDeclarationRef::Static(StaticMemberDeclaration::CredentialStore(decl)),
                StageAcceptanceInput::CredentialStore { plan_params, .. },
            ) = (decl_ref, acceptance_input)
                && let Some(mode) = plan_params.operation_kind().finality_mode()
            {
                let finality_mode = match mode {
                    CredentialStoreFinalityMode::Compensable => StageFinalityMode::Compensable,
                    CredentialStoreFinalityMode::Resumable => StageFinalityMode::Resumable,
                };
                let crash_repetition = match decl.crash_repetition_policy() {
                    CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId => {
                        StageCrashRepetitionRequirement::IdempotentOrDeduplicated
                    }
                    CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash => {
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
        FoldedStageOutputForms::Custody(_) => {
            if let (
                MemberDeclarationRef::Static(StaticMemberDeclaration::Custody(decl)),
                StageAcceptanceInput::Custody { plan_params, .. },
            ) = (decl_ref, acceptance_input)
                && let Some(mode) = plan_params.operation_kind().finality_mode()
            {
                let finality_mode = match mode {
                    CustodyFinalityMode::Compensable => StageFinalityMode::Compensable,
                    CustodyFinalityMode::Resumable => StageFinalityMode::Resumable,
                };
                let crash_repetition = match decl.crash_repetition_behavior() {
                    CustodyCrashRepetitionBehavior::DeduplicatedByKeyAndBlobIdentity => {
                        StageCrashRepetitionRequirement::IdempotentOrDeduplicated
                    }
                    CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission => {
                        StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
                    }
                };
                return StageEffectProfile::irreversible(IrreversibleStageEffectParams {
                    finality_mode,
                    refusal_posture: refusal_posture_from_flags(
                        plan_params
                            .operation_kind()
                            .can_raise_post_admission_refusal(),
                        plan_params.operation_kind().refusal_can_follow_own_effect(),
                    ),
                    crash_repetition,
                });
            }
            StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
                can_raise_post_admission_refusal: true,
            })
        }
        FoldedStageOutputForms::DeliveryStage(out) => {
            let finality_mode = match out.finality.finality_mode() {
                DeliveryStageFinalityMode::Compensable => StageFinalityMode::Compensable,
                DeliveryStageFinalityMode::Resumable => StageFinalityMode::Resumable,
                DeliveryStageFinalityMode::Terminal => StageFinalityMode::Terminal,
            };
            let crash_repetition = match out.finality.crash_repetition() {
                DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey
                | DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease
                | DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement => {
                    StageCrashRepetitionRequirement::IdempotentOrDeduplicated
                }
            };
            let refusal_posture = match out.finality.refusal_capability() {
                DeliveryStageRefusalCapability::NeverAfterAdmission => {
                    StageRefusalPosture::NeverAfterAdmission
                }
                DeliveryStageRefusalCapability::PreEffectOnly => StageRefusalPosture::PreEffectOnly,
                DeliveryStageRefusalCapability::MayFollowOwnEffect => {
                    StageRefusalPosture::MayFollowOwnEffect
                }
            };
            StageEffectProfile::irreversible(IrreversibleStageEffectParams {
                finality_mode,
                refusal_posture,
                crash_repetition,
            })
        }
        FoldedStageOutputForms::Filesystem(_) => {
            if let StageAcceptanceInput::Filesystem { plan_params, .. } = acceptance_input
                && let Some(finality) = plan_params.effect_declaration().finality()
            {
                let finality_mode = match finality.finality_mode() {
                    FilesystemFinalityMode::Compensable => StageFinalityMode::Compensable,
                    FilesystemFinalityMode::Resumable => StageFinalityMode::Resumable,
                };
                let crash_repetition = match finality.crash_repetition_policy() {
                    FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey
                    | FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence => {
                        StageCrashRepetitionRequirement::IdempotentOrDeduplicated
                    }
                };
                return StageEffectProfile::irreversible(IrreversibleStageEffectParams {
                    finality_mode,
                    refusal_posture: refusal_posture_from_flags(
                        finality.can_refuse_after_admission(),
                        finality.refusal_can_follow_effect(),
                    ),
                    crash_repetition,
                });
            }
            StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
                can_raise_post_admission_refusal: true,
            })
        }
        FoldedStageOutputForms::Firewall(out) => match out.effect_mode {
            FirewallStageEffectMode::IrreversibleMutation { finality_mode } => {
                let finality_mode = match finality_mode {
                    FirewallFinalityMode::Compensable => StageFinalityMode::Compensable,
                    FirewallFinalityMode::Resumable => StageFinalityMode::Resumable,
                };
                let refusal_posture = match out.refusal_posture {
                    FirewallRefusalPosture::NoPostAdmissionRefusal => {
                        StageRefusalPosture::NeverAfterAdmission
                    }
                    FirewallRefusalPosture::PreEffectRefusalOnly => {
                        StageRefusalPosture::PreEffectOnly
                    }
                    FirewallRefusalPosture::RefusalMayFollowProvisionalEffect => {
                        StageRefusalPosture::MayFollowOwnEffect
                    }
                };
                let crash_repetition = match out.crash_repetition_behavior {
                    FirewallCrashRepetitionBehavior::LeaseFencedIdempotent
                    | FirewallCrashRepetitionBehavior::ReadOnlySafeReplay => {
                        StageCrashRepetitionRequirement::IdempotentOrDeduplicated
                    }
                };
                StageEffectProfile::irreversible(IrreversibleStageEffectParams {
                    finality_mode,
                    refusal_posture,
                    crash_repetition,
                })
            }
            FirewallStageEffectMode::ReadOnlyInspection => {
                StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
                    can_raise_post_admission_refusal: !matches!(
                        out.refusal_posture,
                        FirewallRefusalPosture::NoPostAdmissionRefusal
                    ),
                })
            }
        },
        FoldedStageOutputForms::FirstFinderStage(_) => {
            let can_refuse = if let MemberDeclarationRef::Static(
                StaticMemberDeclaration::FirstFinderStage(decl),
            ) = decl_ref
            {
                decl.can_raise_post_admission_refusal()
            } else {
                true
            };
            StageEffectProfile::irreversible(IrreversibleStageEffectParams {
                finality_mode: StageFinalityMode::Terminal,
                refusal_posture: refusal_posture_from_flags(can_refuse, false),
                crash_repetition: StageCrashRepetitionRequirement::IdempotentOrDeduplicated,
            })
        }
        FoldedStageOutputForms::IdentityStage(_) => {
            if let (
                MemberDeclarationRef::Static(StaticMemberDeclaration::IdentityStage(decl)),
                StageAcceptanceInput::IdentityStage { plan_params, .. },
            ) = (decl_ref, acceptance_input)
                && let Some(side_effect) = decl
                    .operation_side_effects()
                    .get(&plan_params.operation_kind())
            {
                return match side_effect {
                    IdentityStageSideEffectDeclaration::NonIrreversible {
                        can_refuse_after_admission,
                    } => StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
                        can_raise_post_admission_refusal: *can_refuse_after_admission,
                    }),
                    IdentityStageSideEffectDeclaration::Irreversible(irrev) => {
                        let (finality_mode, refusal_posture) = match irrev.finality {
                            IdentityStageFinalityDeclaration::Compensable(profile) => {
                                let posture = match profile {
                                    CompensableRefusalProfile::NoPostAdmissionRefusal => {
                                        StageRefusalPosture::NeverAfterAdmission
                                    }
                                    CompensableRefusalProfile::RefusesBeforeOwnEffectOnly => {
                                        StageRefusalPosture::PreEffectOnly
                                    }
                                    CompensableRefusalProfile::RefusesAfterOwnEffect => {
                                        StageRefusalPosture::MayFollowOwnEffect
                                    }
                                };
                                (StageFinalityMode::Compensable, posture)
                            }
                            IdentityStageFinalityDeclaration::Terminal {
                                can_refuse_after_admission,
                            } => (
                                StageFinalityMode::Terminal,
                                refusal_posture_from_flags(can_refuse_after_admission, false),
                            ),
                            IdentityStageFinalityDeclaration::Resumable {
                                can_refuse_after_admission,
                            } => (
                                StageFinalityMode::Resumable,
                                refusal_posture_from_flags(can_refuse_after_admission, false),
                            ),
                        };
                        let crash_repetition = match irrev.crash_repetition {
                            IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity => {
                                StageCrashRepetitionRequirement::IdempotentOrDeduplicated
                            }
                            IdentityStageCrashRepetitionBehavior::MayRepeatAfterCrash => {
                                StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
                            }
                        };
                        StageEffectProfile::irreversible(IrreversibleStageEffectParams {
                            finality_mode,
                            refusal_posture,
                            crash_repetition,
                        })
                    }
                };
            }
            StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
                can_raise_post_admission_refusal: true,
            })
        }
        FoldedStageOutputForms::InstallStage(out) => tail::derive_install_stage(decl_ref, out),
        FoldedStageOutputForms::Lifecycle(out) => tail::derive_lifecycle(out),
        FoldedStageOutputForms::OperatorEscalation(out) => tail::derive_operator_escalation(out),
        FoldedStageOutputForms::Payment(out) => tail::derive_payment(out),
        FoldedStageOutputForms::PublishStage(_) => {
            tail::derive_publish_stage(decl_ref, acceptance_input)
        }
        FoldedStageOutputForms::Redirect(_) => tail::derive_redirect(decl_ref, acceptance_input),
        FoldedStageOutputForms::ResolutionStage(_) => {
            tail::derive_resolution_stage(decl_ref, acceptance_input)
        }
        FoldedStageOutputForms::SeedHost(_) => tail::derive_seed_host(decl_ref, acceptance_input),
        FoldedStageOutputForms::Storage(out) => tail::derive_storage(out),
        FoldedStageOutputForms::Submission(out) => tail::derive_submission(out),
        // Unconditionally non-irreversible 26 families
        FoldedStageOutputForms::ArtifactVerifier(_)
        | FoldedStageOutputForms::Chain(_)
        | FoldedStageOutputForms::ChainForms(_)
        | FoldedStageOutputForms::Cipher(_)
        | FoldedStageOutputForms::ClaimVerifier(_)
        | FoldedStageOutputForms::Clock(_)
        | FoldedStageOutputForms::ConsumptionStage(_)
        | FoldedStageOutputForms::Discovery(_)
        | FoldedStageOutputForms::Entropy(_)
        | FoldedStageOutputForms::Envelope(_)
        | FoldedStageOutputForms::Hashing(_)
        | FoldedStageOutputForms::IdempotencyStore(_)
        | FoldedStageOutputForms::Identity(_)
        | FoldedStageOutputForms::Ingest(_)
        | FoldedStageOutputForms::Ipc(_)
        | FoldedStageOutputForms::Kdf(_)
        | FoldedStageOutputForms::Kem(_)
        | FoldedStageOutputForms::PackageHost(_)
        | FoldedStageOutputForms::PairingStage(_)
        | FoldedStageOutputForms::PlatformPaths(_)
        | FoldedStageOutputForms::Proof(_)
        | FoldedStageOutputForms::PublisherProof(_)
        | FoldedStageOutputForms::SidecarStage(_)
        | FoldedStageOutputForms::Signature(_)
        | FoldedStageOutputForms::Transport(_)
        | FoldedStageOutputForms::Wallet(_) => {
            StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
                can_raise_post_admission_refusal: true,
            })
        }
    }
}
