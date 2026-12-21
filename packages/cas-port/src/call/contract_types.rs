//! Closed-set `ALL` slices, total `name()` mappings, secret-free `Display`, and `Error::source` implementations for `test-support` contract types in [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    CasConsumerContractCheck, CasConsumerContractError, CasConsumerRegressionExpectation,
    CasProducerContractCheck, CasProducerContractError,
};

impl CasProducerContractCheck {
    /// All seven closed producer-contract check identifiers in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::AcceptedInvocation,
        Self::OperationAlignment,
        Self::SlotFormsMatch,
        Self::FencingTokenPresence,
        Self::ReceiptConformance,
        Self::ServedHitIntegrity,
        Self::PinSetMembership,
    ];

    /// Total canonical lowercase snake-case spelling for this producer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedInvocation => "accepted_invocation",
            Self::OperationAlignment => "operation_alignment",
            Self::SlotFormsMatch => "slot_forms_match",
            Self::FencingTokenPresence => "fencing_token_presence",
            Self::ReceiptConformance => "receipt_conformance",
            Self::ServedHitIntegrity => "served_hit_integrity",
            Self::PinSetMembership => "pin_set_membership",
        }
    }
}

impl CasConsumerContractCheck {
    /// All seven closed consumer-contract check identifiers in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::AcceptedFormSucceeds,
        Self::UnacceptedDescriptorRefused,
        Self::AtDeclaredBoundHolds,
        Self::OutsideDeclaredBoundFails,
        Self::MalformedEncodingValueRefusal,
        Self::MismatchedStreamNotServed,
        Self::SingleUseTicketRecoveredOnPreEffectError,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormSucceeds => "accepted_form_succeeds",
            Self::UnacceptedDescriptorRefused => "unaccepted_descriptor_refused",
            Self::AtDeclaredBoundHolds => "at_declared_bound_holds",
            Self::OutsideDeclaredBoundFails => "outside_declared_bound_fails",
            Self::MalformedEncodingValueRefusal => "malformed_encoding_value_refusal",
            Self::MismatchedStreamNotServed => "mismatched_stream_not_served",
            Self::SingleUseTicketRecoveredOnPreEffectError => {
                "single_use_ticket_recovered_on_pre_effect_error"
            }
        }
    }
}

impl CasConsumerRegressionExpectation {
    /// Both closed consumer regression expectations in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::AcceptedSuccess, Self::PreEffectValueRefusal];

    /// Total canonical lowercase snake-case spelling for this regression expectation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedSuccess => "accepted_success",
            Self::PreEffectValueRefusal => "pre_effect_value_refusal",
        }
    }
}

impl Display for CasProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnregisteredTargetMember { identifier } => write!(
                f,
                "cas producer contract target member '{}' is not registered",
                identifier.name()
            ),
            Self::EmptyVerifiedTarballFixtures => {
                write!(
                    f,
                    "cas producer contract payload verified_tarball_fixtures must be non-empty"
                )
            }
            Self::ZeroSeededCaseCount => {
                write!(
                    f,
                    "cas producer contract params seeded_cases must be at least 1"
                )
            }
            Self::MissingAcceptedCodecFixture { codec_kind } => write!(
                f,
                "cas producer contract missing verified tarball fixture for accepted codec '{}'",
                codec_kind.name()
            ),
            Self::ProptestRunner { reason } => {
                write!(f, "cas producer contract proptest runner failed: {reason}")
            }
            Self::CheckViolation {
                check,
                operation,
                detail,
            } => write!(
                f,
                "cas producer contract violation ({}) on operation '{}': {detail}",
                check.name(),
                operation.name()
            ),
        }
    }
}

impl std::error::Error for CasProducerContractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

impl Display for CasConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnregisteredTargetMember { identifier } => write!(
                f,
                "cas consumer contract target member '{}' is not registered",
                identifier.name()
            ),
            Self::EmptyVerifiedTarballFixtures => {
                write!(
                    f,
                    "cas consumer contract payload verified_tarball_fixtures must be non-empty"
                )
            }
            Self::ZeroSeededCaseCount => {
                write!(
                    f,
                    "cas consumer contract params seeded_cases must be at least 1"
                )
            }
            Self::MissingAcceptedCodecFixture { codec_kind } => write!(
                f,
                "cas consumer contract missing verified tarball fixture for accepted codec '{}'",
                codec_kind.name()
            ),
            Self::ProptestRunner { reason } => {
                write!(f, "cas consumer contract proptest runner failed: {reason}")
            }
            Self::CheckViolation {
                check,
                operation,
                detail,
            } => write!(
                f,
                "cas consumer contract violation ({}) on operation '{}': {detail}",
                check.name(),
                operation.name()
            ),
        }
    }
}

impl std::error::Error for CasConsumerContractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}
