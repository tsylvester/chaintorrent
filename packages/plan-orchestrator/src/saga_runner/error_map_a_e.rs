//! Error and single-use wrapper recovery mapping for families `ArtifactVerifier`..=`Envelope`.

use artifact_verifier_port::error::{ArtifactVerifierDisposition, ArtifactVerifierError};
use cas_port::error::{CasDisposition, CasError, CasRefusalDetail};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorParams,
    ChainFormsErrorParts, ChainFormsFailureClassification, ChainFormsPreEffectCause,
    ChainFormsPreEffectDisposition, ChainFormsRefusalDetail, ChainFormsSingleUseInput,
};
use chain_port::error::{ChainDisposition, ChainError};
use cipher_port::error::{CipherDisposition, CipherError};
use claim_stage_port::error::{ClaimStageDisposition, ClaimStageError, ClaimStageRefusalDetail};
use claim_verifier_port::error::{ClaimVerifierDisposition, ClaimVerifierError};
use clock_port::error::{ClockDisposition, ClockError};
use consumption_stage_port::error::{ConsumptionStageDisposition, ConsumptionStageError};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreError, CredentialStoreRefusalDetail,
};
use custody_port::error::{
    CustodyDisposition, CustodyError, CustodyErrorConstructorParams, CustodyRefusalDetail,
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use delivery_stage_port::error::{
    DeliveryStageDisposition, DeliveryStageError, DeliveryStageRefusalDetail,
};
use discovery_port::error::{DiscoveryDisposition, DiscoveryError};
use entropy_port::error::{EntropyDisposition, EntropyError};
use envelope_port::error::{EnvelopeDisposition, EnvelopeError};

use crate::error::OrchestratorFailureDisposition;

use super::dispatch::DispatchedStageFailure;

pub(super) fn map_artifact_verifier_error(err: ArtifactVerifierError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        ArtifactVerifierDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        ArtifactVerifierDisposition::PreEffectFailure => {
            OrchestratorFailureDisposition::PreEffectFailure
        }
        ArtifactVerifierDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        ArtifactVerifierDisposition::AmbiguousInFlightFailure => {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        }
    };
    let split = err.split_unconsumed_single_use_ticket();
    let recovered_wrappers = if disposition.admits_triggering_stage_single_use_recovery() {
        split.unconsumed_single_use_ticket.into_iter().collect()
    } else {
        Vec::new()
    };
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(split.error_without_ticket),
        recovered_wrappers,
    }
}

pub(super) fn map_cas_error(err: CasError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(CasRefusalDetail::ReplayedFailure { outcome }) = err.refusal_detail() {
            Some(outcome.clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            CasDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            CasDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
            CasDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            CasDisposition::AmbiguousInFlightFailure => {
                OrchestratorFailureDisposition::AmbiguousInFlightFailure
            }
        }
    };
    let split = err.into_recovery_split();
    let recovered_wrappers = if disposition.admits_triggering_stage_single_use_recovery() {
        split.unconsumed_single_use_ticket.into_iter().collect()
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

pub(super) fn map_chain_error(err: ChainError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        ChainDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        ChainDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        ChainDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        ChainDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_chain_forms_error(err: ChainFormsError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        ChainFormsDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        ChainFormsDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        ChainFormsDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        ChainFormsDisposition::AmbiguousInFlightFailure => {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        }
    };
    let parts: ChainFormsErrorParts = err.into_parts();
    let mut recovered_wrappers = Vec::new();
    let mut kept = Vec::new();
    if disposition.admits_triggering_stage_single_use_recovery() {
        for item in parts.unconsumed_inputs {
            match item {
                ChainFormsSingleUseInput::BoundaryWrapper(wrapper) => {
                    recovered_wrappers.push(wrapper);
                }
                ChainFormsSingleUseInput::SignedIntent(intent) => {
                    kept.push(ChainFormsSingleUseInput::SignedIntent(intent));
                }
                ChainFormsSingleUseInput::ClaimVoucher(voucher) => {
                    kept.push(ChainFormsSingleUseInput::ClaimVoucher(voucher));
                }
            }
        }
    }
    let classification = if kept.is_empty() {
        ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: parts.disposition,
            cause: parts.cause,
        }
    } else {
        let pre_disp = match parts.disposition {
            ChainFormsDisposition::ValueRefusal => ChainFormsPreEffectDisposition::ValueRefusal,
            ChainFormsDisposition::PreEffectFailure
            | ChainFormsDisposition::SettledPostEffectFailure
            | ChainFormsDisposition::AmbiguousInFlightFailure => {
                ChainFormsPreEffectDisposition::PreEffectFailure
            }
        };
        let rec_cause = match parts.cause {
            ChainFormsErrorCause::MemberSource(source) => {
                ChainFormsPreEffectCause::MemberSource(source)
            }
            ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::ReceiptFormRefusal {
                expected_slot,
            }) => ChainFormsPreEffectCause::ReceiptFormRefusal { expected_slot },
            ChainFormsErrorCause::RefusalDetail(
                ChainFormsRefusalDetail::UnselectedIdentifier { identifier },
            ) => ChainFormsPreEffectCause::UnselectedIdentifier { identifier },
            ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::LiveLeaseConflict) => {
                ChainFormsPreEffectCause::LiveLeaseConflict
            }
            ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch) => {
                ChainFormsPreEffectCause::KeyPayloadMismatch
            }
            ChainFormsErrorCause::RefusalDetail(
                ChainFormsRefusalDetail::ReplayedFailure { .. }
                | ChainFormsRefusalDetail::AlreadyClaimedSingleUseOutput,
            ) => {
                return DispatchedStageFailure {
                    disposition,
                    observed_settlement: None,
                    source: Box::new(ChainFormsError::new(ChainFormsErrorParams {
                        context: parts.context,
                        classification: ChainFormsFailureClassification::WithoutInputRecovery {
                            disposition: parts.disposition,
                            cause: parts.cause,
                        },
                    })),
                    recovered_wrappers,
                };
            }
        };
        ChainFormsFailureClassification::PreEffectRecovered {
            disposition: pre_disp,
            cause: rec_cause,
            unconsumed_inputs: kept,
        }
    };
    let reconstructed = ChainFormsError::new(ChainFormsErrorParams {
        context: parts.context,
        classification,
    });
    DispatchedStageFailure {
        disposition,
        observed_settlement: None,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}

pub(super) fn map_cipher_error(err: CipherError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        CipherDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        CipherDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        CipherDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        CipherDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_claim_stage_error(err: ClaimStageError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(ClaimStageRefusalDetail::ReplayedFailure { outcome }) = err.refusal_detail() {
            Some(outcome.clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            ClaimStageDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            ClaimStageDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            ClaimStageDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            ClaimStageDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_claim_verifier_error(err: ClaimVerifierError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        ClaimVerifierDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        ClaimVerifierDisposition::PreEffectFailure => {
            OrchestratorFailureDisposition::PreEffectFailure
        }
        ClaimVerifierDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        ClaimVerifierDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_clock_error(err: ClockError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        ClockDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        ClockDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        ClockDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        ClockDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_consumption_stage_error(err: ConsumptionStageError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        ConsumptionStageDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        ConsumptionStageDisposition::PreEffectFailure => {
            OrchestratorFailureDisposition::PreEffectFailure
        }
        ConsumptionStageDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        ConsumptionStageDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_credential_store_error(err: CredentialStoreError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(CredentialStoreRefusalDetail::ReplayedFailure { outcome }) =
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
            CredentialStoreDisposition::ValueRefusal => {
                OrchestratorFailureDisposition::ValueRefusal
            }
            CredentialStoreDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            CredentialStoreDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            CredentialStoreDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_custody_error(err: CustodyError) -> DispatchedStageFailure {
    let observed_settlement =
        if let Some(CustodyRefusalDetail::ReplayedFailure { outcome, .. }) = err.refusal_detail() {
            Some(outcome.clone())
        } else {
            None
        };
    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match err.disposition() {
            CustodyDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            CustodyDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            CustodyDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            CustodyDisposition::AmbiguousInFlightFailure => {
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
    let mut unconsumed_parts = parts.unconsumed_inputs.into_parts();
    let recovered_wrappers = std::mem::take(&mut unconsumed_parts.single_use_wrappers);
    let empty_unconsumed = CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    });
    let reconstructed = CustodyError::try_new(CustodyErrorConstructorParams {
        disposition: parts.disposition,
        member_identifier: parts.member_identifier,
        operation_kind: parts.operation_kind,
        cause: parts.cause,
        unconsumed_inputs: empty_unconsumed,
    })
    .unwrap_or_else(|_| {
        unreachable!("stripping single_use_wrappers preserves CustodyError invariants")
    });
    DispatchedStageFailure {
        disposition,
        observed_settlement,
        source: Box::new(reconstructed),
        recovered_wrappers,
    }
}

pub(super) fn map_delivery_stage_error(err: DeliveryStageError) -> DispatchedStageFailure {
    let observed_settlement = if let Some(DeliveryStageRefusalDetail::ReplayedFailure { outcome }) =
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
            DeliveryStageDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            DeliveryStageDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            DeliveryStageDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            DeliveryStageDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_discovery_error(err: DiscoveryError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        DiscoveryDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        DiscoveryDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        DiscoveryDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        DiscoveryDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_entropy_error(err: EntropyError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        EntropyDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        EntropyDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        EntropyDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        EntropyDisposition::AmbiguousInFlightFailure => {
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

pub(super) fn map_envelope_error(err: EnvelopeError) -> DispatchedStageFailure {
    let disposition = match err.disposition() {
        EnvelopeDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
        EnvelopeDisposition::PreEffectFailure => OrchestratorFailureDisposition::PreEffectFailure,
        EnvelopeDisposition::SettledPostEffectFailure => {
            OrchestratorFailureDisposition::SettledPostEffectFailure
        }
        EnvelopeDisposition::AmbiguousInFlightFailure => {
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
