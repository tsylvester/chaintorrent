//! Canonical `ALL` ordering, snake-case `name`, `Display`, fail-closed `try_from_name` / `TryFrom<&str>`, and build-error trait implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::error_traits::optional_signed_intent_eq;
use super::interface::{
    PaymasterErrorBuildError, PaymasterErrorBuildReason, PaymasterErrorDomain,
    PaymasterErrorDomainAdmissionReturn, PaymasterFailureCategory,
    PaymasterFailureCategoryAdmissionReturn, PaymasterInnerFamily,
    PaymasterInnerFamilyAdmissionReturn, PaymasterSponsorshipPolicyFault,
    PaymasterSponsorshipPolicyFaultAdmissionReturn, PaymasterWireFaultKind,
    PaymasterWireFaultKindAdmissionReturn,
};

impl PaymasterErrorDomain {
    /// All closed [`PaymasterErrorDomain`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::FailureCategory,
        Self::WireFault,
        Self::SponsorshipPolicyFault,
        Self::InnerFamily,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::FailureCategory => "failure_category",
            Self::WireFault => "wire_fault",
            Self::SponsorshipPolicyFault => "sponsorship_policy_fault",
            Self::InnerFamily => "inner_family",
        }
    }

    /// Admits boundary text into [`PaymasterErrorDomain`] fail-closed.
    pub fn try_from_name(name: &str) -> PaymasterErrorDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymasterErrorBuildReason::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl Display for PaymasterErrorDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for PaymasterErrorDomain {
    type Error = PaymasterErrorBuildReason;

    fn try_from(value: &str) -> PaymasterErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PaymasterFailureCategory {
    /// All closed [`PaymasterFailureCategory`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Declaration,
        Self::SponsorshipPolicy,
        Self::TlsChannel,
        Self::WireTransport,
        Self::InnerFamily,
    ];

    /// Returns the canonical lowercase snake-case spelling of this failure category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Declaration => "declaration",
            Self::SponsorshipPolicy => "sponsorship_policy",
            Self::TlsChannel => "tls_channel",
            Self::WireTransport => "wire_transport",
            Self::InnerFamily => "inner_family",
        }
    }

    /// Admits boundary text into [`PaymasterFailureCategory`] fail-closed.
    pub fn try_from_name(name: &str) -> PaymasterFailureCategoryAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymasterErrorBuildReason::UnknownIdentifierName {
            domain: PaymasterErrorDomain::FailureCategory,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl Display for PaymasterFailureCategory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for PaymasterFailureCategory {
    type Error = PaymasterErrorBuildReason;

    fn try_from(value: &str) -> PaymasterFailureCategoryAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PaymasterWireFaultKind {
    /// All closed [`PaymasterWireFaultKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::ConnectionRefused,
        Self::TlsHandshakeFailed,
        Self::ZeroRttAttempted,
        Self::ResponseExceedsByteLimit,
        Self::MalformedWireFrame,
        Self::HttpStatusRejected,
        Self::RequestTimedOut,
        Self::AmbiguousBroadcastOutcome,
    ];

    /// Returns the canonical lowercase snake-case spelling of this wire fault kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConnectionRefused => "connection_refused",
            Self::TlsHandshakeFailed => "tls_handshake_failed",
            Self::ZeroRttAttempted => "zero_rtt_attempted",
            Self::ResponseExceedsByteLimit => "response_exceeds_byte_limit",
            Self::MalformedWireFrame => "malformed_wire_frame",
            Self::HttpStatusRejected => "http_status_rejected",
            Self::RequestTimedOut => "request_timed_out",
            Self::AmbiguousBroadcastOutcome => "ambiguous_broadcast_outcome",
        }
    }

    /// Admits boundary text into [`PaymasterWireFaultKind`] fail-closed.
    pub fn try_from_name(name: &str) -> PaymasterWireFaultKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymasterErrorBuildReason::UnknownIdentifierName {
            domain: PaymasterErrorDomain::WireFault,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl Display for PaymasterWireFaultKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for PaymasterWireFaultKind {
    type Error = PaymasterErrorBuildReason;

    fn try_from(value: &str) -> PaymasterWireFaultKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PaymasterSponsorshipPolicyFault {
    /// All closed [`PaymasterSponsorshipPolicyFault`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::NonzeroPaidIntent,
        Self::UnsponsorableLockAction,
        Self::SponsorBudgetExceeded,
        Self::QuotaAllowanceExhausted,
        Self::SponsorSignatureInvalid,
        Self::IntentNonceReplayed,
        Self::ChainNamespaceUnsupported,
    ];

    /// Returns the canonical lowercase snake-case spelling of this sponsorship policy fault.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NonzeroPaidIntent => "nonzero_paid_intent",
            Self::UnsponsorableLockAction => "unsponsorable_lock_action",
            Self::SponsorBudgetExceeded => "sponsor_budget_exceeded",
            Self::QuotaAllowanceExhausted => "quota_allowance_exhausted",
            Self::SponsorSignatureInvalid => "sponsor_signature_invalid",
            Self::IntentNonceReplayed => "intent_nonce_replayed",
            Self::ChainNamespaceUnsupported => "chain_namespace_unsupported",
        }
    }

    /// Admits boundary text into [`PaymasterSponsorshipPolicyFault`] fail-closed.
    pub fn try_from_name(name: &str) -> PaymasterSponsorshipPolicyFaultAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymasterErrorBuildReason::UnknownIdentifierName {
            domain: PaymasterErrorDomain::SponsorshipPolicyFault,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl Display for PaymasterSponsorshipPolicyFault {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for PaymasterSponsorshipPolicyFault {
    type Error = PaymasterErrorBuildReason;

    fn try_from(value: &str) -> PaymasterSponsorshipPolicyFaultAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PaymasterInnerFamily {
    /// All closed [`PaymasterInnerFamily`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Clock,
        Self::IdempotencyStore,
        Self::Signature,
        Self::ChainForms,
        Self::Chain,
    ];

    /// Returns the canonical lowercase snake-case spelling of this inner family identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Clock => "clock",
            Self::IdempotencyStore => "idempotency_store",
            Self::Signature => "signature",
            Self::ChainForms => "chain_forms",
            Self::Chain => "chain",
        }
    }

    /// Admits boundary text into [`PaymasterInnerFamily`] fail-closed.
    pub fn try_from_name(name: &str) -> PaymasterInnerFamilyAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymasterErrorBuildReason::UnknownIdentifierName {
            domain: PaymasterErrorDomain::InnerFamily,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl Display for PaymasterInnerFamily {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for PaymasterInnerFamily {
    type Error = PaymasterErrorBuildReason;

    fn try_from(value: &str) -> PaymasterInnerFamilyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for PaymasterErrorBuildReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized paymaster error identifier `{unrecognized_name}` in domain `{}`",
                domain.name()
            ),
            Self::SingleUseInputDisallowedForDisposition { disposition } => write!(
                f,
                "unconsumed single-use signed intent is disallowed for disposition `{}`",
                disposition.name()
            ),
            Self::RecoveryActionDispositionMismatch {
                recovery_action,
                disposition,
            } => write!(
                f,
                "recovery action `{}` is not admitted for disposition `{}`",
                recovery_action.name(),
                disposition.name()
            ),
        }
    }
}

impl Error for PaymasterErrorBuildReason {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for PaymasterErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymasterErrorBuildError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_signed_intent",
                &self.unconsumed_signed_intent_form(),
            )
            .finish()
    }
}

impl Display for PaymasterErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.unconsumed_signed_intent_form() {
            Some(form) => write!(
                f,
                "paymaster error build failed (unconsumed_signed_intent={}): {}",
                form.name(),
                self.reason
            ),
            None => write!(f, "paymaster error build failed: {}", self.reason),
        }
    }
}

impl Error for PaymasterErrorBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl PartialEq for PaymasterErrorBuildError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && optional_signed_intent_eq(
                self.unconsumed_signed_intent.as_deref(),
                other.unconsumed_signed_intent.as_deref(),
            )
    }
}

impl Eq for PaymasterErrorBuildError {}
