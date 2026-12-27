//! Exhaustive error disposition and single-use move-recovery mappers for families `PackageHost`..=`Wallet` (`16` families).

use package_host_port::error::{
    PackageHostDisposition, PackageHostError, PackageHostErrorCause,
    PackageHostErrorConstructorParams, PackageHostRefusalDetailNarrowing,
    PostCustodyMemberErrorParams, PostCustodyPackageHostDisposition, PreEffectMemberErrorParams,
    PreEffectPackageHostDisposition, PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
};
use pairing_stage_port::declaration::PairingRecoverableSingleUseInputs;
use pairing_stage_port::error::{
    PairingPostCustodyDisposition, PairingPostCustodyMemberErrorParams,
    PairingPreEffectDisposition, PairingPreEffectMemberErrorParams, PairingPreEffectRefusalParams,
    PairingRefusalDetailNarrowing, PairingReplayOrClaimRefusalParams, PairingStageCause,
    PairingStageDisposition, PairingStageError,
};
use payment_port::error::{PaymentDisposition, PaymentError, PaymentRefusalDetail};
use platform_paths_port::error::{PlatformPathsDisposition, PlatformPathsError};
use proof_port::error::{DeliveryProofDisposition, DeliveryProofError};
use publish_stage_port::error::{
    PublishStageDisposition, PublishStageError, PublishStageRefusalDetail,
};
use publisher_proof_port::error::{PublisherProofDisposition, PublisherProofError};
use redirect_port::error::{RedirectDisposition, RedirectError, RedirectRefusalDetail};
use resolution_stage_port::error::{
    ResolutionStageDisposition, ResolutionStageError, ResolutionStageRefusalDetail,
};
use seed_host_port::error::{SeedHostDisposition, SeedHostError, SeedHostRefusalDetail};
use sidecar_stage_port::declaration::SidecarUnconsumedSingleUseItem;
use sidecar_stage_port::error::{
    SidecarStageDisposition, SidecarStageError, SidecarStageErrorConstructorParams,
};
use signature_port::error::{SignatureDisposition, SignatureError};

use crate::error::OrchestratorFailureDisposition;

use super::clock_and_custody::envelope_to_observed_settlement;
use super::dispatch::DispatchedStageFailure;
pub(super) use super::error_map_s_w::{
    map_storage_error, map_submission_error, map_transport_error, map_wallet_error,
};

pub(super) fn map_package_host_error(err: PackageHostError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        PackageHostDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        PackageHostDisposition::PreEffectFailure => {
            OrchestratorFailureDisposition::PreEffectFailure
        }
        PackageHostDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        PackageHostDisposition::AmbiguousInFlightFailure => {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        }
    };
    if !disposition.admits_triggering_stage_single_use_recovery() {
        return DispatchedStageFailure {
            disposition,
            observed_settlement: None,
            source: Box::new(err),
            recovered_wrappers: Vec::new(),
        };
    }
    let parts = err.into_parts();
    let recovered_wrappers: Vec<_> = parts.unconsumed_single_use_inputs.into_values().collect();
    let ctor_params = match (parts.disposition, parts.cause) {
        (
            PackageHostDisposition::ValueRefusal,
            PackageHostErrorCause::MemberSource { member, source },
        ) => PackageHostErrorConstructorParams::PreEffectMember(PreEffectMemberErrorParams {
            member,
            disposition: PreEffectPackageHostDisposition::ValueRefusal,
            source,
            unconsumed_single_use_inputs: std::collections::BTreeMap::new(),
        }),
        (
            PackageHostDisposition::PreEffectFailure,
            PackageHostErrorCause::MemberSource { member, source },
        ) => PackageHostErrorConstructorParams::PreEffectMember(PreEffectMemberErrorParams {
            member,
            disposition: PreEffectPackageHostDisposition::PreEffectFailure,
            source,
            unconsumed_single_use_inputs: std::collections::BTreeMap::new(),
        }),
        (
            PackageHostDisposition::SettledPostEffectFailure,
            PackageHostErrorCause::MemberSource { member, source },
        ) => PackageHostErrorConstructorParams::PostCustodyMember(PostCustodyMemberErrorParams {
            member,
            disposition: PostCustodyPackageHostDisposition::SettledPostEffect,
            source,
        }),
        (
            PackageHostDisposition::AmbiguousInFlightFailure,
            PackageHostErrorCause::MemberSource { member, source },
        ) => PackageHostErrorConstructorParams::PostCustodyMember(PostCustodyMemberErrorParams {
            member,
            disposition: PostCustodyPackageHostDisposition::AmbiguousInFlight,
            source,
        }),
        (
            PackageHostDisposition::ValueRefusal
            | PackageHostDisposition::PreEffectFailure
            | PackageHostDisposition::SettledPostEffectFailure
            | PackageHostDisposition::AmbiguousInFlightFailure,
            PackageHostErrorCause::RefusalDetail(detail),
        ) => match detail.into_narrowing() {
            PackageHostRefusalDetailNarrowing::ReplayedFailure(outcome) => {
                PackageHostErrorConstructorParams::ReplayedFailure(ReplayedFailureErrorParams {
                    outcome,
                })
            }
            PackageHostRefusalDetailNarrowing::PreEffect(pre_detail) => {
                PackageHostErrorConstructorParams::PreEffectRefusal(PreEffectRefusalErrorParams {
                    detail: pre_detail,
                    unconsumed_single_use_inputs: std::collections::BTreeMap::new(),
                })
            }
        },
    };
    let reconstructed = PackageHostError::new(ctor_params);
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}

pub(super) fn map_pairing_stage_error(err: PairingStageError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        PairingStageDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        PairingStageDisposition::PreEffectFailure => {
            OrchestratorFailureDisposition::PreEffectFailure
        }
        PairingStageDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        PairingStageDisposition::AmbiguousInFlightFailure => {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        }
    };
    if !disposition.admits_triggering_stage_single_use_recovery() {
        return DispatchedStageFailure {
            disposition,
            observed_settlement: None,
            source: Box::new(err),
            recovered_wrappers: Vec::new(),
        };
    }
    let parts = err.into_parts();
    let mut recovered_wrappers = Vec::new();
    match parts.recoverable_inputs {
        PairingRecoverableSingleUseInputs::QrRootWrap(qr) => {
            recovered_wrappers.push(qr.local_presence_nonce);
        }
        PairingRecoverableSingleUseInputs::CommitRevealRootWrap(cr) => {
            recovered_wrappers.push(cr.local_presence_nonce);
        }
        PairingRecoverableSingleUseInputs::ReaderUnwrap(ru) => {
            recovered_wrappers.push(ru.local_presence_nonce);
        }
        PairingRecoverableSingleUseInputs::NoneSupplied
        | PairingRecoverableSingleUseInputs::HedgedCoins(_) => {}
    }
    let reconstructed = match (parts.disposition, parts.cause) {
        (PairingStageDisposition::ValueRefusal, PairingStageCause::MemberSource(member_source)) => {
            PairingStageError::from_pre_effect_member_error(PairingPreEffectMemberErrorParams {
                disposition: PairingPreEffectDisposition::ValueRefusal,
                failed_capability: parts.failed_capability,
                recovery_action: parts.recovery_action,
                member_source,
                recoverable_inputs: PairingRecoverableSingleUseInputs::NoneSupplied,
            })
        }
        (
            PairingStageDisposition::PreEffectFailure,
            PairingStageCause::MemberSource(member_source),
        ) => PairingStageError::from_pre_effect_member_error(PairingPreEffectMemberErrorParams {
            disposition: PairingPreEffectDisposition::PreEffectFailure,
            failed_capability: parts.failed_capability,
            recovery_action: parts.recovery_action,
            member_source,
            recoverable_inputs: PairingRecoverableSingleUseInputs::NoneSupplied,
        }),
        (
            PairingStageDisposition::SettledPostEffectFailure,
            PairingStageCause::MemberSource(member_source),
        ) => {
            PairingStageError::from_post_custody_member_error(PairingPostCustodyMemberErrorParams {
                disposition: PairingPostCustodyDisposition::SettledPostEffect,
                failed_capability: parts.failed_capability,
                recovery_action: parts.recovery_action,
                member_source,
            })
        }
        (
            PairingStageDisposition::AmbiguousInFlightFailure,
            PairingStageCause::MemberSource(member_source),
        ) => {
            PairingStageError::from_post_custody_member_error(PairingPostCustodyMemberErrorParams {
                disposition: PairingPostCustodyDisposition::AmbiguousInFlight,
                failed_capability: parts.failed_capability,
                recovery_action: parts.recovery_action,
                member_source,
            })
        }
        (disp, PairingStageCause::RefusalDetail(detail)) => {
            let pre_disp = match disp {
                PairingStageDisposition::ValueRefusal => PairingPreEffectDisposition::ValueRefusal,
                PairingStageDisposition::PreEffectFailure
                | PairingStageDisposition::SettledPostEffectFailure
                | PairingStageDisposition::AmbiguousInFlightFailure => {
                    PairingPreEffectDisposition::PreEffectFailure
                }
            };
            match detail.into_narrowing() {
                PairingRefusalDetailNarrowing::NonRecoverableCustody(non_rec) => {
                    PairingStageError::from_settled_replay_or_claim_refusal(
                        PairingReplayOrClaimRefusalParams {
                            disposition: pre_disp,
                            detail: non_rec,
                        },
                    )
                }
                PairingRefusalDetailNarrowing::PreEffectRecoverable(rec) => {
                    PairingStageError::from_pre_effect_refusal(PairingPreEffectRefusalParams {
                        disposition: pre_disp,
                        detail: rec,
                        recoverable_inputs: PairingRecoverableSingleUseInputs::NoneSupplied,
                    })
                }
            }
        }
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}

pub(super) fn map_payment_error(err: PaymentError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(PaymentRefusalDetail::ReplayedFailure { outcome }) = err.refusal_detail() {
            Some(outcome.clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            PaymentDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            PaymentDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            PaymentDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            PaymentDisposition::AmbiguousInFlightFailure => {
                OrchestratorFailureDisposition::AmbiguousInFlightFailure
            }
        }
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement,
        source: Box::new(err),
        recovered_wrappers: Vec::new(),
    }
}

pub(super) fn map_platform_paths_error(err: PlatformPathsError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        PlatformPathsDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        PlatformPathsDisposition::PreEffectFailure => {
            OrchestratorFailureDisposition::PreEffectFailure
        }
        PlatformPathsDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        PlatformPathsDisposition::AmbiguousInFlightFailure => {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        }
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(err),
        recovered_wrappers: Vec::new(),
    }
}

pub(super) fn map_proof_error(err: DeliveryProofError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        DeliveryProofDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        DeliveryProofDisposition::PreEffectFailure => {
            OrchestratorFailureDisposition::PreEffectFailure
        }
        DeliveryProofDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        DeliveryProofDisposition::AmbiguousInFlightFailure => {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        }
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(err),
        recovered_wrappers: Vec::new(),
    }
}

pub(super) fn map_publish_stage_error(err: PublishStageError) -> DispatchedStageFailure {
    let observed_settlement = if let Some(PublishStageRefusalDetail::ReplayedFailure { outcome }) =
        err.refusal_detail()
    {
        Some(outcome.clone())
    } else {
        None
    };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            PublishStageDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            PublishStageDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            PublishStageDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            PublishStageDisposition::AmbiguousInFlightFailure => {
                OrchestratorFailureDisposition::AmbiguousInFlightFailure
            }
        }
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement,
        source: Box::new(err),
        recovered_wrappers: Vec::new(),
    }
}

pub(super) fn map_publisher_proof_error(err: PublisherProofError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        PublisherProofDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        PublisherProofDisposition::PreEffectFailure => {
            OrchestratorFailureDisposition::PreEffectFailure
        }
        PublisherProofDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        PublisherProofDisposition::AmbiguousInFlightFailure => {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        }
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(err),
        recovered_wrappers: Vec::new(),
    }
}

pub(super) fn map_redirect_error(err: RedirectError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(RedirectRefusalDetail::ReplayedFailure { outcome }) = err.refusal_detail() {
            Some(outcome.clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            RedirectDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            RedirectDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            RedirectDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            RedirectDisposition::AmbiguousInFlightFailure => {
                OrchestratorFailureDisposition::AmbiguousInFlightFailure
            }
        }
    };
    let split = err.take_unconsumed_single_use();
    let recovered_wrappers = if disposition.admits_triggering_stage_single_use_recovery() {
        split.unconsumed_single_use.into_iter().collect()
    } else {
        Vec::new()
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement,
        source: Box::new(split.error),
        recovered_wrappers,
    }
}

pub(super) fn map_resolution_stage_error(err: ResolutionStageError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(ResolutionStageRefusalDetail::ReplayedFailure { outcome }) =
            err.refusal_detail()
        {
            Some(outcome.clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            ResolutionStageDisposition::ValueRefusal => {
                OrchestratorFailureDisposition::ValueRefusal
            }
            ResolutionStageDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            ResolutionStageDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            ResolutionStageDisposition::AmbiguousInFlightFailure => {
                OrchestratorFailureDisposition::AmbiguousInFlightFailure
            }
        }
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement,
        source: Box::new(err),
        recovered_wrappers: Vec::new(),
    }
}

pub(super) fn map_seed_host_error(err: SeedHostError) -> DispatchedStageFailure {
    let observed_settlement = if let Some(SeedHostRefusalDetail::ReplayedFailure {
        outcome, ..
    }) = err.refusal_detail()
    {
        envelope_to_observed_settlement(outcome)
    } else {
        None
    };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            SeedHostDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            SeedHostDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            SeedHostDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            SeedHostDisposition::AmbiguousInFlightFailure => {
                OrchestratorFailureDisposition::AmbiguousInFlightFailure
            }
        }
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement,
        source: Box::new(err),
        recovered_wrappers: Vec::new(),
    }
}

pub(super) fn map_sidecar_stage_error(err: SidecarStageError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        SidecarStageDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        SidecarStageDisposition::PreEffectFailure => {
            OrchestratorFailureDisposition::PreEffectFailure
        }
        SidecarStageDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        SidecarStageDisposition::AmbiguousInFlightFailure => {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        }
    };
    if !disposition.admits_triggering_stage_single_use_recovery() {
        return DispatchedStageFailure {
            disposition,
            observed_settlement: None,
            source: Box::new(err),
            recovered_wrappers: Vec::new(),
        };
    }
    let parts = err.into_parts();
    let mut recovered_wrappers = Vec::new();
    let mut kept = Vec::new();
    for item in parts.unconsumed_single_use_inputs {
        match item {
            SidecarUnconsumedSingleUseItem::CapsuleCoins(wrapper) => {
                recovered_wrappers.push(wrapper);
            }
            SidecarUnconsumedSingleUseItem::PieceGroupKey(k) => {
                kept.push(SidecarUnconsumedSingleUseItem::PieceGroupKey(k));
            }
            SidecarUnconsumedSingleUseItem::EncapsulatedKey(k) => {
                kept.push(SidecarUnconsumedSingleUseItem::EncapsulatedKey(k));
            }
            SidecarUnconsumedSingleUseItem::DeploymentIdentity(id) => {
                kept.push(SidecarUnconsumedSingleUseItem::DeploymentIdentity(id));
            }
        }
    }
    let reconstructed = SidecarStageError::try_new(SidecarStageErrorConstructorParams {
        disposition: parts.disposition,
        operation: parts.operation,
        member_identifier: parts.member_identifier,
        cause: parts.cause,
        unconsumed_single_use_inputs: kept,
    })
    .unwrap_or_else(|_| {
        unreachable!("stripping CapsuleCoins preserves SidecarStageError invariants")
    });
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}

pub(super) fn map_signature_error(err: SignatureError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        SignatureDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        SignatureDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        SignatureDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        SignatureDisposition::AmbiguousInFlightFailure => {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        }
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(err),
        recovered_wrappers: Vec::new(),
    }
}
