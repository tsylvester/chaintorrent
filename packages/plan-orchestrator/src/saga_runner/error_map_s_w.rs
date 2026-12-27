//! Exhaustive error disposition and single-use move-recovery mappers for families `Storage`..=`Wallet`.

use storage_port::error::{
    StorageDisposition, StorageError, StorageErrorConstructorParams, StorageRefusalDetail,
    StorageSingleUseInput,
};
use submission_port::error::{SubmissionDisposition, SubmissionError, SubmissionRefusalDetail};
use transport_port::error::{TransportDisposition, TransportError};
use wallet_port::error::{WalletDisposition, WalletError, WalletErrorConstructorParams};

use crate::error::OrchestratorFailureDisposition;

use super::clock_and_custody::envelope_to_observed_settlement;
use super::dispatch::DispatchedStageFailure;

pub(super) fn map_storage_error(err: StorageError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(StorageRefusalDetail::ReplayedFailure { outcome }) = err.refusal_detail() {
            envelope_to_observed_settlement(outcome)
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            StorageDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            StorageDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            StorageDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            StorageDisposition::AmbiguousInFlightFailure => {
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
    let mut recovered_wrappers = Vec::new();
    let mut kept = Vec::new();
    for item in parts.unconsumed_single_use_inputs {
        match item {
            StorageSingleUseInput::BoundaryWrapper(wrapper) => {
                recovered_wrappers.push(wrapper);
            }
            StorageSingleUseInput::CheckpointTicket(t) => {
                kept.push(StorageSingleUseInput::CheckpointTicket(t));
            }
            StorageSingleUseInput::DeploymentId(d) => {
                kept.push(StorageSingleUseInput::DeploymentId(d));
            }
        }
    }
    let reconstructed = StorageError::try_new(StorageErrorConstructorParams {
        disposition: parts.disposition,
        cause: parts.cause,
        context: parts.context,
        unconsumed_single_use_inputs: kept,
    })
    .unwrap_or_else(|_| {
        unreachable!("stripping BoundaryWrapper preserves StorageError invariants")
    });
    DispatchedStageFailure {
        disposition,
        observed_settlement,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}

pub(super) fn map_submission_error(err: SubmissionError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(SubmissionRefusalDetail::ReplayedFailure { outcome }) = err.refusal_detail() {
            Some((**outcome).clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            SubmissionDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            SubmissionDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            SubmissionDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            SubmissionDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_transport_error(err: TransportError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        TransportDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        TransportDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        TransportDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        TransportDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_wallet_error(err: WalletError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        WalletDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        WalletDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        WalletDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        WalletDisposition::AmbiguousInFlightFailure => {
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
    let recovered_wrappers: Vec<_> = parts.unconsumed_presence_ticket.into_iter().collect();
    let reconstructed = WalletError::try_new(WalletErrorConstructorParams {
        disposition: parts.disposition,
        failed_capability: parts.failed_capability,
        member_id: parts.member_id,
        recovery_action: parts.recovery_action,
        cause: parts.cause,
        unconsumed_presence_ticket: None,
    })
    .unwrap_or_else(|_| unreachable!("stripping presence ticket preserves WalletError invariants"));
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}
