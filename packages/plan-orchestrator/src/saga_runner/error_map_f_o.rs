//! Error and single-use wrapper recovery mapping for families `Filesystem`..=`OperatorEscalation`.

use filesystem_port::error::{FilesystemDisposition, FilesystemError, FilesystemRefusalDetail};
use firewall_port::error::{FirewallDisposition, FirewallError, FirewallRefusalDetail};
use first_finder_stage_port::error::{
    FirstFinderStageDisposition, FirstFinderStageError, FirstFinderStageRefusalDetail,
};
use hashing_port::error::{
    HashingDisposition, HashingError, HashingErrorCause, HashingErrorConstructorParams,
    HashingErrorOrigin, HashingPostCustodyDisposition, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail, HashingRefusalDetail,
};
use identity_port::error::{IdentityDisposition, IdentityError};
use identity_stage_port::error::{
    IdentityStageDisposition, IdentityStageError, IdentityStageRefusalDetail,
};
use ingest_port::error::{IngestDisposition, IngestError, IngestErrorConstructorParams};
use install_stage_port::error::{
    InstallStageDisposition, InstallStageError, InstallStageRefusalDetail,
};
use ipc_port::error::{IpcDisposition, IpcError};
use kdf_port::error::{
    KdfDisposition, KdfError, KdfErrorConstructorParams, KdfUnconsumedInputs, KdfUnconsumedKeyInput,
};
use kem_port::error::{KemDisposition, KemError};
use lifecycle_port::error::{LifecycleDisposition, LifecycleError, LifecycleRefusalDetail};
use operator_escalation_port::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationRefusalDetail,
};

use crate::error::OrchestratorFailureDisposition;

use super::dispatch::DispatchedStageFailure;

pub(super) fn map_filesystem_error(err: FilesystemError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(FilesystemRefusalDetail::ReplayedFailure { outcome }) = err.refusal_detail() {
            Some(outcome.clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            FilesystemDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            FilesystemDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            FilesystemDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            FilesystemDisposition::AmbiguousInFlightFailure => {
                OrchestratorFailureDisposition::AmbiguousInFlightFailure
            }
        }
    };
    if !disposition.admits_triggering_stage_single_use_recovery() {
        return DispatchedStageFailure {
            disposition,
            observed_settlement,
            source: Box::new(err),
            recovered_wrappers: Vec::new(),
        };
    }
    let parts = err.into_parts();
    let recovered_wrappers = parts
        .optional_recovered_inputs
        .map(|rec| rec.into_parts().single_use_wrappers)
        .unwrap_or_default();
    DispatchedStageFailure {
        disposition,
        observed_settlement,
        source: Box::new(parts.error_without_recovered_inputs),
        recovered_wrappers,
    }
}

pub(super) fn map_firewall_error(err: FirewallError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(FirewallRefusalDetail::ReplayedFailure { outcome }) = err.refusal_detail() {
            Some(outcome.clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            FirewallDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            FirewallDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            FirewallDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            FirewallDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_first_finder_stage_error(err: FirstFinderStageError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(FirstFinderStageRefusalDetail::ReplayedFailure { outcome }) =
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
            FirstFinderStageDisposition::ValueRefusal => {
                OrchestratorFailureDisposition::ValueRefusal
            }
            FirstFinderStageDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            FirstFinderStageDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            FirstFinderStageDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_hashing_error(err: HashingError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        HashingDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        HashingDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        HashingDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        HashingDisposition::AmbiguousInFlightFailure => {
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
    let recovered_wrappers = parts.unconsumed_single_use_inputs;
    let origin = match (parts.disposition, parts.cause) {
        (
            HashingDisposition::ValueRefusal,
            HashingErrorCause::MemberSource {
                member_identifier,
                source,
            },
        ) => HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier,
            source,
            unconsumed_single_use_inputs: Vec::new(),
        },
        (
            HashingDisposition::PreEffectFailure,
            HashingErrorCause::MemberSource {
                member_identifier,
                source,
            },
        ) => HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            member_identifier,
            source,
            unconsumed_single_use_inputs: Vec::new(),
        },
        (
            HashingDisposition::SettledPostEffectFailure,
            HashingErrorCause::MemberSource {
                member_identifier,
                source,
            },
        ) => HashingErrorOrigin::PostCustodyMember {
            disposition: HashingPostCustodyDisposition::SettledPostEffect,
            member_identifier,
            source,
        },
        (
            HashingDisposition::AmbiguousInFlightFailure,
            HashingErrorCause::MemberSource {
                member_identifier,
                source,
            },
        ) => HashingErrorOrigin::PostCustodyMember {
            disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
            member_identifier,
            source,
        },
        (
            disp,
            HashingErrorCause::RefusalDetail(HashingRefusalDetail::ReplayedFailure { outcome }),
        ) => HashingErrorOrigin::ReplayedSettlement {
            disposition: disp,
            outcome,
        },
        (
            disp,
            HashingErrorCause::RefusalDetail(HashingRefusalDetail::AlreadyClaimedSingleUseOutput),
        ) => HashingErrorOrigin::AlreadyClaimedOutput { disposition: disp },
        (disp, HashingErrorCause::RefusalDetail(detail)) => {
            let pre_disp = match disp {
                HashingDisposition::ValueRefusal => HashingRecoverableDisposition::ValueRefusal,
                HashingDisposition::PreEffectFailure
                | HashingDisposition::SettledPostEffectFailure
                | HashingDisposition::AmbiguousInFlightFailure => {
                    HashingRecoverableDisposition::PreEffectFailure
                }
            };
            let pre_detail = match detail {
                HashingRefusalDetail::ReceiptFormRefusal {
                    slot,
                    expected_form,
                    received_form,
                } => HashingRecoverableRefusalDetail::ReceiptForm {
                    slot,
                    expected_form,
                    received_form,
                },
                HashingRefusalDetail::UnselectedIdentifier { identifier } => {
                    HashingRecoverableRefusalDetail::UnselectedIdentifier { identifier }
                }
                HashingRefusalDetail::LiveLeaseConflict => {
                    HashingRecoverableRefusalDetail::LiveLeaseConflict
                }
                HashingRefusalDetail::KeyPayloadMismatch => {
                    HashingRecoverableRefusalDetail::KeyPayloadMismatch
                }
                HashingRefusalDetail::ReplayedFailure { .. }
                | HashingRefusalDetail::AlreadyClaimedSingleUseOutput => {
                    unreachable!("handled above")
                }
            };
            HashingErrorOrigin::PreEffectRefusal {
                disposition: pre_disp,
                detail: pre_detail,
                unconsumed_single_use_inputs: Vec::new(),
            }
        }
    };
    let reconstructed = HashingError::new(HashingErrorConstructorParams { origin });
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}

pub(super) fn map_identity_error(err: IdentityError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        IdentityDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        IdentityDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        IdentityDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        IdentityDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_identity_stage_error(err: IdentityStageError) -> DispatchedStageFailure {
    let observed_settlement = if let Some(IdentityStageRefusalDetail::ReplayedFailure { outcome }) =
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
            IdentityStageDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            IdentityStageDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            IdentityStageDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            IdentityStageDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_ingest_error(err: IngestError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        IngestDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        IngestDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        IngestDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        IngestDisposition::AmbiguousInFlightFailure => {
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
    let parts = err.decompose();
    let recovered_wrappers: Vec<_> = parts.unconsumed_single_use_inputs.into_values().collect();
    let reconstructed = IngestError::try_new(IngestErrorConstructorParams {
        source_id: parts.source_id,
        operation_kind: parts.operation_kind,
        stage_idempotency_key: parts.stage_idempotency_key,
        disposition: parts.disposition,
        failed_capability: parts.failed_capability,
        recovery_action: parts.recovery_action,
        cause: parts.cause,
        unconsumed_single_use_inputs: std::collections::BTreeMap::new(),
    })
    .unwrap_or_else(|_| {
        unreachable!("stripping single_use_inputs preserves IngestError invariants")
    });
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}

pub(super) fn map_install_stage_error(err: InstallStageError) -> DispatchedStageFailure {
    let observed_settlement = if let Some(InstallStageRefusalDetail::ReplayedFailure { outcome }) =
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
            InstallStageDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            InstallStageDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            InstallStageDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            InstallStageDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_ipc_error(err: IpcError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        IpcDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        IpcDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        IpcDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        IpcDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_kdf_error(err: KdfError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        KdfDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        KdfDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        KdfDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        KdfDisposition::AmbiguousInFlightFailure => {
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
    let primary_key = match parts.unconsumed_inputs.primary_key {
        Some(KdfUnconsumedKeyInput::SecretMaterial(wrapper)) => {
            recovered_wrappers.push(wrapper);
            None
        }
        Some(KdfUnconsumedKeyInput::EncapsulatedKey(key)) => {
            Some(KdfUnconsumedKeyInput::EncapsulatedKey(key))
        }
        None => None,
    };
    let secondary_key = match parts.unconsumed_inputs.secondary_key {
        Some(KdfUnconsumedKeyInput::SecretMaterial(wrapper)) => {
            recovered_wrappers.push(wrapper);
            None
        }
        Some(KdfUnconsumedKeyInput::EncapsulatedKey(key)) => {
            Some(KdfUnconsumedKeyInput::EncapsulatedKey(key))
        }
        None => None,
    };
    let reconstructed = KdfError::try_new(KdfErrorConstructorParams {
        disposition: parts.disposition,
        member: parts.member,
        domain_profile: parts.domain_profile,
        stage_key: parts.stage_key,
        cause: parts.cause,
        unconsumed_inputs: KdfUnconsumedInputs {
            primary_key,
            secondary_key,
        },
    })
    .unwrap_or_else(|_| unreachable!("stripping SecretMaterial preserves KdfError invariants"));
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}

pub(super) fn map_kem_error(err: KemError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        KemDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        KemDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        KemDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        KemDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_lifecycle_error(err: LifecycleError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(LifecycleRefusalDetail::ReplayedFailure { outcome }) = err.refusal_detail() {
            Some(outcome.clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            LifecycleDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            LifecycleDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            LifecycleDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            LifecycleDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_operator_escalation_error(
    err: OperatorEscalationError,
) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(OperatorEscalationRefusalDetail::ReplayedFailure { outcome }) =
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
            OperatorEscalationDisposition::ValueRefusal => {
                OrchestratorFailureDisposition::ValueRefusal
            }
            OperatorEscalationDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            OperatorEscalationDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            OperatorEscalationDisposition::AmbiguousInFlightFailure => {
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
