//! Narrowed replay-disposition projections, secret-free `Debug` and outer `PartialEq`/`Eq` on [`super::OperatorEscalationTypedFailure`], and infallible [`super::OperatorEscalationError::new`] construction.

use super::interface::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorCause,
    OperatorEscalationErrorParams, OperatorEscalationRefusalDetail,
    OperatorEscalationReplayDisposition, OperatorEscalationTypedFailure,
};

impl OperatorEscalationReplayDisposition {
    /// All closed [`OperatorEscalationReplayDisposition`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffectFailure];

    /// Returns the total canonical snake-case spelling for this replay failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
        }
    }

    /// Widens this narrowed replay failure disposition infallibly into [`OperatorEscalationDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> OperatorEscalationDisposition {
        match self {
            Self::ValueRefusal => OperatorEscalationDisposition::ValueRefusal,
            Self::SettledPostEffectFailure => {
                OperatorEscalationDisposition::SettledPostEffectFailure
            }
        }
    }
}

impl std::fmt::Debug for OperatorEscalationTypedFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource {
                disposition,
                source: _,
                member_identifier,
            } => f
                .debug_struct("MemberSource")
                .field("disposition", disposition)
                .field("source", &"<opaque_member_source>")
                .field("member_identifier", member_identifier)
                .finish(),
            Self::ReceiptFormRefusal {
                expected_slot,
                received_form,
                member_identifier,
            } => f
                .debug_struct("ReceiptFormRefusal")
                .field("expected_slot", expected_slot)
                .field("received_form", received_form)
                .field("member_identifier", member_identifier)
                .finish(),
            Self::UnselectedIdentifier { identifier } => f
                .debug_struct("UnselectedIdentifier")
                .field("identifier", identifier)
                .finish(),
            Self::ReplayedFailure {
                disposition,
                outcome,
                member_identifier,
            } => f
                .debug_struct("ReplayedFailure")
                .field("disposition", disposition)
                .field("outcome", outcome)
                .field("member_identifier", member_identifier)
                .finish(),
            Self::LiveLeaseConflict { member_identifier } => f
                .debug_struct("LiveLeaseConflict")
                .field("member_identifier", member_identifier)
                .finish(),
            Self::KeyPayloadMismatch { member_identifier } => f
                .debug_struct("KeyPayloadMismatch")
                .field("member_identifier", member_identifier)
                .finish(),
            Self::AlreadyClaimedSingleUseOutput {
                disposition,
                member_identifier,
            } => f
                .debug_struct("AlreadyClaimedSingleUseOutput")
                .field("disposition", disposition)
                .field("member_identifier", member_identifier)
                .finish(),
        }
    }
}

impl PartialEq for OperatorEscalationTypedFailure {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::MemberSource {
                    disposition: left_disposition,
                    source: _,
                    member_identifier: left_member,
                },
                Self::MemberSource {
                    disposition: right_disposition,
                    source: _,
                    member_identifier: right_member,
                },
            ) => left_disposition == right_disposition && left_member == right_member,
            (
                Self::ReceiptFormRefusal {
                    expected_slot: left_slot,
                    received_form: left_form,
                    member_identifier: left_member,
                },
                Self::ReceiptFormRefusal {
                    expected_slot: right_slot,
                    received_form: right_form,
                    member_identifier: right_member,
                },
            ) => left_slot == right_slot && left_form == right_form && left_member == right_member,
            (
                Self::UnselectedIdentifier {
                    identifier: left_identifier,
                },
                Self::UnselectedIdentifier {
                    identifier: right_identifier,
                },
            ) => left_identifier == right_identifier,
            (
                Self::ReplayedFailure {
                    disposition: left_disposition,
                    outcome: left_outcome,
                    member_identifier: left_member,
                },
                Self::ReplayedFailure {
                    disposition: right_disposition,
                    outcome: right_outcome,
                    member_identifier: right_member,
                },
            ) => {
                left_disposition == right_disposition
                    && left_outcome == right_outcome
                    && left_member == right_member
            }
            (
                Self::LiveLeaseConflict {
                    member_identifier: left_member,
                },
                Self::LiveLeaseConflict {
                    member_identifier: right_member,
                },
            ) => left_member == right_member,
            (
                Self::KeyPayloadMismatch {
                    member_identifier: left_member,
                },
                Self::KeyPayloadMismatch {
                    member_identifier: right_member,
                },
            ) => left_member == right_member,
            (
                Self::AlreadyClaimedSingleUseOutput {
                    disposition: left_disposition,
                    member_identifier: left_member,
                },
                Self::AlreadyClaimedSingleUseOutput {
                    disposition: right_disposition,
                    member_identifier: right_member,
                },
            ) => left_disposition == right_disposition && left_member == right_member,
            (
                Self::MemberSource { .. },
                Self::ReceiptFormRefusal { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::ReplayedFailure { .. }
                | Self::LiveLeaseConflict { .. }
                | Self::KeyPayloadMismatch { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::ReceiptFormRefusal { .. },
                Self::MemberSource { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::ReplayedFailure { .. }
                | Self::LiveLeaseConflict { .. }
                | Self::KeyPayloadMismatch { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::UnselectedIdentifier { .. },
                Self::MemberSource { .. }
                | Self::ReceiptFormRefusal { .. }
                | Self::ReplayedFailure { .. }
                | Self::LiveLeaseConflict { .. }
                | Self::KeyPayloadMismatch { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::ReplayedFailure { .. },
                Self::MemberSource { .. }
                | Self::ReceiptFormRefusal { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::LiveLeaseConflict { .. }
                | Self::KeyPayloadMismatch { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::LiveLeaseConflict { .. },
                Self::MemberSource { .. }
                | Self::ReceiptFormRefusal { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::ReplayedFailure { .. }
                | Self::KeyPayloadMismatch { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::KeyPayloadMismatch { .. },
                Self::MemberSource { .. }
                | Self::ReceiptFormRefusal { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::ReplayedFailure { .. }
                | Self::LiveLeaseConflict { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::AlreadyClaimedSingleUseOutput { .. },
                Self::MemberSource { .. }
                | Self::ReceiptFormRefusal { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::ReplayedFailure { .. }
                | Self::LiveLeaseConflict { .. }
                | Self::KeyPayloadMismatch { .. },
            ) => false,
        }
    }
}

impl Eq for OperatorEscalationTypedFailure {}

impl OperatorEscalationError {
    /// Constructs a validated [`OperatorEscalationError`] infallibly from closed [`OperatorEscalationErrorParams`] with zero runtime checks.
    #[must_use]
    pub fn new(params: OperatorEscalationErrorParams) -> Self {
        let (disposition, cause, member_identifier) = match params.failure {
            OperatorEscalationTypedFailure::MemberSource {
                disposition,
                source,
                member_identifier,
            } => (
                disposition,
                OperatorEscalationErrorCause::MemberSource(source),
                member_identifier,
            ),
            OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot,
                received_form,
                member_identifier,
            } => (
                OperatorEscalationDisposition::ValueRefusal,
                OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::ReceiptFormRefusal {
                        expected_slot,
                        received_form,
                    },
                ),
                member_identifier,
            ),
            OperatorEscalationTypedFailure::UnselectedIdentifier { identifier } => (
                OperatorEscalationDisposition::PreEffectFailure,
                OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::UnselectedIdentifier { identifier },
                ),
                None,
            ),
            OperatorEscalationTypedFailure::ReplayedFailure {
                disposition,
                outcome,
                member_identifier,
            } => (
                disposition.into_disposition(),
                OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::ReplayedFailure { outcome },
                ),
                member_identifier,
            ),
            OperatorEscalationTypedFailure::LiveLeaseConflict { member_identifier } => (
                OperatorEscalationDisposition::PreEffectFailure,
                OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::LiveLeaseConflict,
                ),
                member_identifier,
            ),
            OperatorEscalationTypedFailure::KeyPayloadMismatch { member_identifier } => (
                OperatorEscalationDisposition::ValueRefusal,
                OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::KeyPayloadMismatch,
                ),
                member_identifier,
            ),
            OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput {
                disposition,
                member_identifier,
            } => (
                disposition.into_disposition(),
                OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::AlreadyClaimedSingleUseOutput,
                ),
                member_identifier,
            ),
        };
        Self {
            disposition,
            cause,
            degraded_dependency: params.degraded_dependency,
            recovery_action: params.recovery_action,
            member_identifier,
            idempotency_key: params.idempotency_key,
            escalated_capability: params.escalated_capability,
        }
    }
}
