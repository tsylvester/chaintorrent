//! Infallible [`super::SeedHostError::new`], [`super::SeedHostError::from_move_recovery`], and [`super::SeedHostInfallibleCause`] implementations for [`super`].

use std::error::Error;

use crate::declaration::{SeedHostIdentifier, SeedHostMoveRecoveryError};

use super::family_error::single_use_ticket_outer_eq;
use super::interface::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDisposition,
    SeedHostDispositionCustody, SeedHostError, SeedHostErrorCause, SeedHostErrorInner,
    SeedHostErrorParams, SeedHostInfallibleCause, SeedHostKeyPayloadMismatch,
    SeedHostLeaseTokenFailurePhase, SeedHostMoveRecoveryParams, SeedHostPreEffectDisposition,
    SeedHostPreEffectRefusal, SeedHostRecoverableValueRefusal, SeedHostRefusalDetail,
    SeedHostSlotBoundary,
};

impl SeedHostInfallibleCause {
    /// Boxes a concrete or adapter member error `E` with explicit member attribution and phase-gated ticket custody without `Arc` or `Rc`.
    #[must_use]
    pub fn from_member_source<E: Error + Send + Sync + 'static>(
        member_id: SeedHostIdentifier,
        member_error: E,
        custody: SeedHostDispositionCustody,
    ) -> Self {
        Self::MemberSource {
            member_id,
            source: Box::new(member_error),
            custody,
        }
    }
}

impl PartialEq for SeedHostDispositionCustody {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::PreEffect {
                    disposition: ld,
                    unconsumed_single_use_ticket: lt,
                },
                Self::PreEffect {
                    disposition: rd,
                    unconsumed_single_use_ticket: rt,
                },
            ) => ld == rd && single_use_ticket_outer_eq(lt, rt),
            (
                Self::PostOrInFlight { disposition: ld },
                Self::PostOrInFlight { disposition: rd },
            ) => ld == rd,
            (Self::PreEffect { .. }, Self::PostOrInFlight { .. })
            | (Self::PostOrInFlight { .. }, Self::PreEffect { .. }) => false,
        }
    }
}

impl Eq for SeedHostDispositionCustody {}

impl PartialEq for SeedHostLeaseTokenFailurePhase {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::PreEffect {
                unconsumed_single_use_ticket: lt,
            } => match other {
                Self::PreEffect {
                    unconsumed_single_use_ticket: rt,
                } => single_use_ticket_outer_eq(lt, rt),
                Self::SettledPostEffect | Self::AmbiguousInFlight => false,
            },
            Self::SettledPostEffect => match other {
                Self::SettledPostEffect => true,
                Self::PreEffect { .. } | Self::AmbiguousInFlight => false,
            },
            Self::AmbiguousInFlight => match other {
                Self::AmbiguousInFlight => true,
                Self::PreEffect { .. } | Self::SettledPostEffect => false,
            },
        }
    }
}

impl Eq for SeedHostLeaseTokenFailurePhase {}

impl PartialEq for SeedHostInfallibleCause {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::MemberSource {
                member_id: lm,
                source: _,
                custody: lc,
            } => match other {
                Self::MemberSource {
                    member_id: rm,
                    source: _,
                    custody: rc,
                } => lm == rm && lc == rc,
                Self::UnselectedIdentifier { .. }
                | Self::RecoverableValueRefusal { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. }
                | Self::ReplayedFailure { .. }
                | Self::PreEffectRefusal { .. }
                | Self::SupersededLeaseToken { .. }
                | Self::AnyDispositionRefusal { .. } => false,
            },
            Self::UnselectedIdentifier {
                identifier: li,
                attribute_member_id: la,
                unconsumed_single_use_ticket: lt,
            } => match other {
                Self::UnselectedIdentifier {
                    identifier: ri,
                    attribute_member_id: ra,
                    unconsumed_single_use_ticket: rt,
                } => li == ri && la == ra && single_use_ticket_outer_eq(lt, rt),
                Self::MemberSource { .. }
                | Self::RecoverableValueRefusal { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. }
                | Self::ReplayedFailure { .. }
                | Self::PreEffectRefusal { .. }
                | Self::SupersededLeaseToken { .. }
                | Self::AnyDispositionRefusal { .. } => false,
            },
            Self::RecoverableValueRefusal {
                member_id: lm,
                refusal: lr,
                unconsumed_single_use_ticket: lt,
            } => match other {
                Self::RecoverableValueRefusal {
                    member_id: rm,
                    refusal: rr,
                    unconsumed_single_use_ticket: rt,
                } => lm == rm && lr == rr && single_use_ticket_outer_eq(lt, rt),
                Self::MemberSource { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. }
                | Self::ReplayedFailure { .. }
                | Self::PreEffectRefusal { .. }
                | Self::SupersededLeaseToken { .. }
                | Self::AnyDispositionRefusal { .. } => false,
            },
            Self::AlreadyClaimedSingleUseOutput {
                member_id: lm,
                stage_key: lk,
                ticket_form: lf,
            } => match other {
                Self::AlreadyClaimedSingleUseOutput {
                    member_id: rm,
                    stage_key: rk,
                    ticket_form: rf,
                } => lm == rm && lk == rk && lf == rf,
                Self::MemberSource { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::RecoverableValueRefusal { .. }
                | Self::ReplayedFailure { .. }
                | Self::PreEffectRefusal { .. }
                | Self::SupersededLeaseToken { .. }
                | Self::AnyDispositionRefusal { .. } => false,
            },
            Self::ReplayedFailure {
                disposition: ld,
                member_id: lm,
                stage_key: lk,
                outcome: lo,
            } => match other {
                Self::ReplayedFailure {
                    disposition: rd,
                    member_id: rm,
                    stage_key: rk,
                    outcome: ro,
                } => ld == rd && lm == rm && lk == rk && lo == ro,
                Self::MemberSource { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::RecoverableValueRefusal { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. }
                | Self::PreEffectRefusal { .. }
                | Self::SupersededLeaseToken { .. }
                | Self::AnyDispositionRefusal { .. } => false,
            },
            Self::PreEffectRefusal {
                disposition: ld,
                member_id: lm,
                refusal: lr,
                unconsumed_single_use_ticket: lt,
            } => match other {
                Self::PreEffectRefusal {
                    disposition: rd,
                    member_id: rm,
                    refusal: rr,
                    unconsumed_single_use_ticket: rt,
                } => ld == rd && lm == rm && lr == rr && single_use_ticket_outer_eq(lt, rt),
                Self::MemberSource { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::RecoverableValueRefusal { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. }
                | Self::ReplayedFailure { .. }
                | Self::SupersededLeaseToken { .. }
                | Self::AnyDispositionRefusal { .. } => false,
            },
            Self::SupersededLeaseToken {
                member_id: lm,
                stage_key: lk,
                presented_token: lp,
                current_grant: lc,
                phase: lph,
            } => match other {
                Self::SupersededLeaseToken {
                    member_id: rm,
                    stage_key: rk,
                    presented_token: rp,
                    current_grant: rc,
                    phase: rph,
                } => lm == rm && lk == rk && lp == rp && lc == rc && lph == rph,
                Self::MemberSource { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::RecoverableValueRefusal { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. }
                | Self::ReplayedFailure { .. }
                | Self::PreEffectRefusal { .. }
                | Self::AnyDispositionRefusal { .. } => false,
            },
            Self::AnyDispositionRefusal {
                member_id: lm,
                refusal: lr,
                custody: lc,
            } => match other {
                Self::AnyDispositionRefusal {
                    member_id: rm,
                    refusal: rr,
                    custody: rc,
                } => lm == rm && lr == rr && lc == rc,
                Self::MemberSource { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::RecoverableValueRefusal { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. }
                | Self::ReplayedFailure { .. }
                | Self::PreEffectRefusal { .. }
                | Self::SupersededLeaseToken { .. } => false,
            },
        }
    }
}

impl Eq for SeedHostInfallibleCause {}

impl PartialEq for SeedHostErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation && self.cause == other.cause
    }
}

impl Eq for SeedHostErrorParams {}

impl SeedHostError {
    /// Constructs a [`SeedHostError`] infallibly from typed closed-sum state with zero runtime checks (`SW-03`, `SW-04`).
    #[must_use]
    pub fn new(params: SeedHostErrorParams) -> Self {
        let operation = params.operation;
        let inner = match params.cause {
            SeedHostInfallibleCause::MemberSource {
                member_id,
                source,
                custody,
            } => {
                let (disposition, unconsumed_single_use_ticket) = match custody {
                    SeedHostDispositionCustody::PreEffect {
                        disposition,
                        unconsumed_single_use_ticket,
                    } => (disposition.into_disposition(), unconsumed_single_use_ticket),
                    SeedHostDispositionCustody::PostOrInFlight { disposition } => {
                        (disposition.into_disposition(), None)
                    }
                };
                SeedHostErrorInner {
                    disposition,
                    member_id: Some(member_id),
                    operation,
                    cause: SeedHostErrorCause::MemberSource(source),
                    unconsumed_single_use_ticket,
                }
            }
            SeedHostInfallibleCause::UnselectedIdentifier {
                identifier,
                attribute_member_id,
                unconsumed_single_use_ticket,
            } => SeedHostErrorInner {
                disposition: SeedHostDisposition::ValueRefusal,
                member_id: if attribute_member_id {
                    Some(identifier)
                } else {
                    None
                },
                operation,
                cause: SeedHostErrorCause::from_refusal_detail(
                    SeedHostRefusalDetail::UnselectedIdentifier { identifier },
                ),
                unconsumed_single_use_ticket,
            },
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id,
                refusal,
                unconsumed_single_use_ticket,
            } => {
                let detail = match refusal {
                    SeedHostRecoverableValueRefusal::InputReceiptForm { slot } => {
                        SeedHostRefusalDetail::ReceiptFormRefusal {
                            slot: SeedHostSlotBoundary::Input(slot),
                        }
                    }
                    SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                        operation: denied_operation,
                        object_role,
                        holding_kind,
                        scheme_id,
                    } => SeedHostRefusalDetail::AuthorityScopeDenied {
                        operation: denied_operation,
                        object_role,
                        holding_kind,
                        scheme_id,
                    },
                    SeedHostRecoverableValueRefusal::KeyPayloadMismatch(mismatch) => {
                        let SeedHostKeyPayloadMismatch {
                            stage_key,
                            recorded_fingerprint,
                            presented_fingerprint,
                        } = *mismatch;
                        SeedHostRefusalDetail::KeyPayloadMismatch {
                            stage_key,
                            recorded_fingerprint,
                            presented_fingerprint,
                        }
                    }
                    SeedHostRecoverableValueRefusal::CapacityQuotaExceeded {
                        quota,
                        obligated_bytes,
                        voluntary_bytes,
                        requested_additional_bytes,
                    } => SeedHostRefusalDetail::CapacityQuotaExceeded {
                        quota,
                        obligated_bytes,
                        voluntary_bytes,
                        requested_additional_bytes,
                    },
                };
                SeedHostErrorInner {
                    disposition: SeedHostDisposition::ValueRefusal,
                    member_id,
                    operation,
                    cause: SeedHostErrorCause::from_refusal_detail(detail),
                    unconsumed_single_use_ticket,
                }
            }
            SeedHostInfallibleCause::AlreadyClaimedSingleUseOutput {
                member_id,
                stage_key,
                ticket_form,
            } => SeedHostErrorInner {
                disposition: SeedHostDisposition::ValueRefusal,
                member_id,
                operation,
                cause: SeedHostErrorCause::from_refusal_detail(
                    SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput {
                        stage_key,
                        ticket_form,
                    },
                ),
                unconsumed_single_use_ticket: None,
            },
            SeedHostInfallibleCause::ReplayedFailure {
                disposition,
                member_id,
                stage_key,
                outcome,
            } => SeedHostErrorInner {
                disposition: disposition.into_disposition(),
                member_id,
                operation,
                cause: SeedHostErrorCause::from_refusal_detail(
                    SeedHostRefusalDetail::ReplayedFailure {
                        stage_key,
                        outcome: *outcome,
                    },
                ),
                unconsumed_single_use_ticket: None,
            },
            SeedHostInfallibleCause::PreEffectRefusal {
                disposition,
                member_id,
                refusal,
                unconsumed_single_use_ticket,
            } => {
                let detail = match refusal {
                    SeedHostPreEffectRefusal::LiveLeaseConflict {
                        stage_key,
                        active_fencing_token,
                    } => SeedHostRefusalDetail::LiveLeaseConflict {
                        stage_key,
                        active_fencing_token,
                    },
                    SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key } => {
                        SeedHostRefusalDetail::ResumeCustodyNotFound { stage_key }
                    }
                };
                SeedHostErrorInner {
                    disposition: disposition.into_disposition(),
                    member_id,
                    operation,
                    cause: SeedHostErrorCause::from_refusal_detail(detail),
                    unconsumed_single_use_ticket,
                }
            }
            SeedHostInfallibleCause::SupersededLeaseToken {
                member_id,
                stage_key,
                presented_token,
                current_grant,
                phase,
            } => {
                let (disposition, unconsumed_single_use_ticket) = match phase {
                    SeedHostLeaseTokenFailurePhase::PreEffect {
                        unconsumed_single_use_ticket,
                    } => (
                        SeedHostDisposition::PreEffectFailure,
                        unconsumed_single_use_ticket,
                    ),
                    SeedHostLeaseTokenFailurePhase::SettledPostEffect => {
                        (SeedHostDisposition::SettledPostEffectFailure, None)
                    }
                    SeedHostLeaseTokenFailurePhase::AmbiguousInFlight => {
                        (SeedHostDisposition::AmbiguousInFlightFailure, None)
                    }
                };
                SeedHostErrorInner {
                    disposition,
                    member_id,
                    operation,
                    cause: SeedHostErrorCause::from_refusal_detail(
                        SeedHostRefusalDetail::SupersededLeaseToken {
                            stage_key,
                            presented_token,
                            current_grant,
                        },
                    ),
                    unconsumed_single_use_ticket,
                }
            }
            SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id,
                refusal,
                custody,
            } => {
                let (disposition, unconsumed_single_use_ticket) = match custody {
                    SeedHostDispositionCustody::PreEffect {
                        disposition,
                        unconsumed_single_use_ticket,
                    } => (disposition.into_disposition(), unconsumed_single_use_ticket),
                    SeedHostDispositionCustody::PostOrInFlight { disposition } => {
                        (disposition.into_disposition(), None)
                    }
                };
                let detail = match refusal {
                    SeedHostAnyDispositionRefusal::OutputReceiptForm { slot } => {
                        SeedHostRefusalDetail::ReceiptFormRefusal {
                            slot: SeedHostSlotBoundary::Output(slot),
                        }
                    }
                    SeedHostAnyDispositionRefusal::BoundaryValidation { slot, source } => {
                        SeedHostRefusalDetail::BoundaryValidation {
                            slot,
                            source: *source,
                        }
                    }
                    SeedHostAnyDispositionRefusal::HoldingStateConflict(conflict) => {
                        SeedHostRefusalDetail::HoldingStateConflict(*conflict)
                    }
                    SeedHostAnyDispositionRefusal::CustodyChallengeFailed(challenge) => {
                        SeedHostRefusalDetail::CustodyChallengeFailed(*challenge)
                    }
                };
                SeedHostErrorInner {
                    disposition,
                    member_id,
                    operation,
                    cause: SeedHostErrorCause::from_refusal_detail(detail),
                    unconsumed_single_use_ticket,
                }
            }
        };
        Self {
            inner: Box::new(inner),
        }
    }

    /// Translates a pre-effect [`SeedHostMoveRecoveryError`] into a `ValueRefusal` `BoundaryValidation(Declaration(reason))` [`SeedHostError`] infallibly while preserving any unconsumed single-use stage ticket (`SW-03`).
    #[must_use]
    pub fn from_move_recovery(params: SeedHostMoveRecoveryParams) -> Self {
        let parts = params.error.into_parts();
        Self::new(SeedHostErrorParams {
            operation: params.operation,
            cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: params.member_id,
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: params.slot,
                    source: Box::new(SeedHostBoundaryError::Declaration(parts.reason)),
                },
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: parts.unconsumed_ticket,
                },
            },
        })
    }
}

impl From<SeedHostMoveRecoveryError> for SeedHostError {
    fn from(error: SeedHostMoveRecoveryError) -> Self {
        Self::from_move_recovery(SeedHostMoveRecoveryParams {
            member_id: None,
            operation: None,
            slot: None,
            error,
        })
    }
}
