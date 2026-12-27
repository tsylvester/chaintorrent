//! Secret-free `Debug`, `Display`, `std::error::Error`, `PartialEq`, and `Eq` trait implementations for [`super::RelayerSubmissionError`] and its outcome, params, and recovery split types.

use std::error::Error;
use std::fmt;

use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use super::interface::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams, RelayerSubmissionErrorRecoverySplit,
};

fn optional_signed_intents_equal(
    left: Option<&SignedIntentProduct>,
    right: Option<&SignedIntentProduct>,
) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        left.map(SignedIntentProduct::form_descriptor)
            == right.map(SignedIntentProduct::form_descriptor)
    }
}

impl fmt::Debug for RelayerSubmissionErrorOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent,
            } => formatter
                .debug_struct("ValueRefusal")
                .field("recovery_action", recovery_action)
                .field(
                    "unconsumed_signed_intent_form",
                    &unconsumed_signed_intent
                        .as_ref()
                        .map(SignedIntentProduct::form_descriptor),
                )
                .finish(),
            Self::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent,
            } => formatter
                .debug_struct("PreEffectFailure")
                .field("recovery_action", recovery_action)
                .field(
                    "unconsumed_signed_intent_form",
                    &unconsumed_signed_intent
                        .as_ref()
                        .map(SignedIntentProduct::form_descriptor),
                )
                .finish(),
            Self::SettledPostEffectFailure { recovery_action } => formatter
                .debug_struct("SettledPostEffectFailure")
                .field("recovery_action", recovery_action)
                .finish(),
            Self::AmbiguousInFlightFailure { recovery_action } => formatter
                .debug_struct("AmbiguousInFlightFailure")
                .field("recovery_action", recovery_action)
                .finish(),
        }
    }
}

impl PartialEq for RelayerSubmissionErrorOutcome {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent,
            } => {
                if let Self::ValueRefusal {
                    recovery_action: other_action,
                    unconsumed_signed_intent: other_intent,
                } = other
                {
                    recovery_action == other_action
                        && optional_signed_intents_equal(
                            unconsumed_signed_intent.as_ref(),
                            other_intent.as_ref(),
                        )
                } else {
                    false
                }
            }
            Self::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent,
            } => {
                if let Self::PreEffectFailure {
                    recovery_action: other_action,
                    unconsumed_signed_intent: other_intent,
                } = other
                {
                    recovery_action == other_action
                        && optional_signed_intents_equal(
                            unconsumed_signed_intent.as_ref(),
                            other_intent.as_ref(),
                        )
                } else {
                    false
                }
            }
            Self::SettledPostEffectFailure { recovery_action } => {
                if let Self::SettledPostEffectFailure {
                    recovery_action: other_action,
                } = other
                {
                    recovery_action == other_action
                } else {
                    false
                }
            }
            Self::AmbiguousInFlightFailure { recovery_action } => {
                if let Self::AmbiguousInFlightFailure {
                    recovery_action: other_action,
                } = other
                {
                    recovery_action == other_action
                } else {
                    false
                }
            }
        }
    }
}

impl Eq for RelayerSubmissionErrorOutcome {}

impl fmt::Debug for RelayerSubmissionErrorParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayerSubmissionErrorParams")
            .field("operation", &self.operation)
            .field("stage_idempotency_key", &self.stage_idempotency_key)
            .field("cause", &self.cause)
            .field("outcome", &self.outcome)
            .finish()
    }
}

impl PartialEq for RelayerSubmissionErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.stage_idempotency_key == other.stage_idempotency_key
            && self.cause == other.cause
            && self.outcome == other.outcome
    }
}

impl Eq for RelayerSubmissionErrorParams {}

impl fmt::Debug for RelayerSubmissionErrorRecoverySplit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayerSubmissionErrorRecoverySplit")
            .field("error_without_input", &self.error_without_input)
            .field(
                "unconsumed_signed_intent_form",
                &self
                    .unconsumed_signed_intent
                    .as_ref()
                    .map(SignedIntentProduct::form_descriptor),
            )
            .finish()
    }
}

impl PartialEq for RelayerSubmissionErrorRecoverySplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_input == other.error_without_input
            && optional_signed_intents_equal(
                self.unconsumed_signed_intent.as_ref(),
                other.unconsumed_signed_intent.as_ref(),
            )
    }
}

impl Eq for RelayerSubmissionErrorRecoverySplit {}

impl fmt::Debug for RelayerSubmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayerSubmissionError")
            .field("operation", &self.operation())
            .field("stage_idempotency_key", &self.stage_idempotency_key())
            .field("disposition", &self.disposition())
            .field("recovery_action", &self.recovery_action())
            .field("category", &self.category())
            .field("cause", self.cause())
            .field(
                "unconsumed_signed_intent_form",
                &self.unconsumed_signed_intent_form(),
            )
            .finish()
    }
}

impl fmt::Display for RelayerSubmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "relayer submission error (operation=`{}`, disposition=`{}`, recovery_action=`{}`, category=`{}`): {}",
            self.operation().name(),
            self.disposition().name(),
            self.recovery_action().name(),
            self.category().name(),
            self.cause()
        )
    }
}

impl Error for RelayerSubmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            RelayerSubmissionCause::TlsChannelRejected { .. }
            | RelayerSubmissionCause::TransportFault { .. }
            | RelayerSubmissionCause::WireResponseRejected { .. }
            | RelayerSubmissionCause::NonzeroPaidIntentRefused { .. }
            | RelayerSubmissionCause::UnsponsorableActionRefused { .. }
            | RelayerSubmissionCause::LiabilityCeilingBreached { .. }
            | RelayerSubmissionCause::NonceReplayRejected { .. }
            | RelayerSubmissionCause::SponsorshipFormRejected { .. } => None,
            RelayerSubmissionCause::DeclarationMismatch(error) => Some(error),
            RelayerSubmissionCause::ClockPort { source, .. } => Some(source.as_ref()),
            RelayerSubmissionCause::IdempotencyStorePort { source, .. } => Some(source.as_ref()),
            RelayerSubmissionCause::SignaturePort { source, .. } => Some(source.as_ref()),
            RelayerSubmissionCause::ChainFormsPort { source, .. } => Some(source.as_ref()),
            RelayerSubmissionCause::ChainPort { source, .. } => Some(source.as_ref()),
        }
    }
}

impl PartialEq for RelayerSubmissionError {
    fn eq(&self, other: &Self) -> bool {
        self.operation() == other.operation()
            && self.stage_idempotency_key() == other.stage_idempotency_key()
            && self.disposition() == other.disposition()
            && self.recovery_action() == other.recovery_action()
            && self.cause() == other.cause()
            && optional_signed_intents_equal(
                self.inner.unconsumed_signed_intent.as_deref(),
                other.inner.unconsumed_signed_intent.as_deref(),
            )
    }
}

impl Eq for RelayerSubmissionError {}
