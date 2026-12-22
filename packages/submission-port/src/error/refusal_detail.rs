//! [`SubmissionRefusalDetail`] policy methods and `Display`, plus [`SubmissionErrorConstructionReason`] and [`SubmissionErrorConstructionError`] accessors and trait implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};

use super::interface::{
    SubmissionDisposition, SubmissionErrorConstructionError, SubmissionErrorConstructionReason,
    SubmissionRecoveryAction, SubmissionRefusalDetail,
};
use super::submission_error::optional_signed_intent_eq;

impl SubmissionRefusalDetail {
    /// Returns the total canonical lowercase snake-case identifier for structured `tracing` events without relying on `Debug` text.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal { .. } => "receipt_form_refusal",
            Self::UnselectedIdentifier { .. } => "unselected_identifier",
            Self::ReplayedFailure { .. } => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::NonzeroPaidSponsorshipRefused { .. } => "nonzero_paid_sponsorship_refused",
            Self::UnsponsorableActionRefused { .. } => "unsponsorable_action_refused",
            Self::SponsorshipBudgetOrQuotaRefused { .. } => "sponsorship_budget_or_quota_refused",
            Self::ReplayPolicyRefused { .. } => "replay_policy_refused",
            Self::TlsProfileRefused { .. } => "tls_profile_refused",
            Self::DeclarationValidation(_) => "declaration_validation",
        }
    }

    /// Returns `true` when `disposition` is admitted for this family-level refusal detail.
    #[must_use]
    pub const fn admits_disposition(&self, disposition: SubmissionDisposition) -> bool {
        match self {
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => match disposition
            {
                SubmissionDisposition::SettledPostEffectFailure => true,
                SubmissionDisposition::ValueRefusal
                | SubmissionDisposition::PreEffectFailure
                | SubmissionDisposition::AmbiguousInFlightFailure => false,
            },
            Self::LiveLeaseConflict => match disposition {
                SubmissionDisposition::PreEffectFailure
                | SubmissionDisposition::AmbiguousInFlightFailure => true,
                SubmissionDisposition::ValueRefusal
                | SubmissionDisposition::SettledPostEffectFailure => false,
            },
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch
            | Self::NonzeroPaidSponsorshipRefused { .. }
            | Self::UnsponsorableActionRefused { .. }
            | Self::SponsorshipBudgetOrQuotaRefused { .. }
            | Self::ReplayPolicyRefused { .. }
            | Self::TlsProfileRefused { .. }
            | Self::DeclarationValidation(_) => match disposition {
                SubmissionDisposition::ValueRefusal | SubmissionDisposition::PreEffectFailure => {
                    true
                }
                SubmissionDisposition::SettledPostEffectFailure
                | SubmissionDisposition::AmbiguousInFlightFailure => false,
            },
        }
    }

    /// Returns the deterministic `XA-04` [`SubmissionRecoveryAction`] guaranteed to be admitted by every disposition `self` admits.
    #[must_use]
    pub const fn recovery_action(&self) -> SubmissionRecoveryAction {
        match self {
            Self::NonzeroPaidSponsorshipRefused { .. }
            | Self::UnsponsorableActionRefused { .. } => {
                SubmissionRecoveryAction::FundSelfFundedRoute
            }
            Self::SponsorshipBudgetOrQuotaRefused { .. } => {
                SubmissionRecoveryAction::QueueUntilSponsorshipReturns
            }
            Self::ReplayedFailure { .. } => SubmissionRecoveryAction::InspectObservedSettlement,
            Self::LiveLeaseConflict => SubmissionRecoveryAction::AwaitActiveLeaseResolution,
            Self::KeyPayloadMismatch | Self::AlreadyClaimedSingleUseOutput => {
                SubmissionRecoveryAction::UseFreshIdempotencyKey
            }
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::ReplayPolicyRefused { .. }
            | Self::TlsProfileRefused { .. }
            | Self::DeclarationValidation(_) => SubmissionRecoveryAction::CorrectInputAndRetry,
        }
    }

    /// Projects [`Self::NonzeroPaidSponsorshipRefused`] through `payment_class.payment_asset_form()` onto [`PaymentAssetIdFormDescriptor`], returning `None` on all other variants.
    #[must_use]
    pub const fn required_payment_asset_form(&self) -> Option<PaymentAssetIdFormDescriptor> {
        match self {
            Self::NonzeroPaidSponsorshipRefused { payment_class, .. } => {
                payment_class.payment_asset_form()
            }
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput
            | Self::UnsponsorableActionRefused { .. }
            | Self::SponsorshipBudgetOrQuotaRefused { .. }
            | Self::ReplayPolicyRefused { .. }
            | Self::TlsProfileRefused { .. }
            | Self::DeclarationValidation(_) => None,
        }
    }
}

impl Display for SubmissionRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { slot } => {
                write!(
                    f,
                    "submission receipt or form validation refused on slot {}",
                    slot.name()
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "submission route identifier {} is not selected in the bound call dependencies or active plan",
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => {
                write!(
                    f,
                    "replayed settled failure observation (record_version={}, fencing_token={}, settled_at_unix_millis={}, fact_kind={})",
                    outcome.record_version().name(),
                    outcome.fencing_token(),
                    outcome.settled_at_unix_millis(),
                    outcome.observation().fact_kind().name(),
                )
            }
            Self::LiveLeaseConflict => {
                write!(
                    f,
                    "active lease conflict on submission idempotency key; await lease resolution"
                )
            }
            Self::KeyPayloadMismatch => {
                write!(
                    f,
                    "submission idempotency key reused with a mismatched payload fingerprint"
                )
            }
            Self::AlreadyClaimedSingleUseOutput => {
                write!(
                    f,
                    "single-use settled submission output was already claimed once and erased"
                )
            }
            Self::NonzeroPaidSponsorshipRefused {
                funding_mode,
                payment_class,
            } => {
                write!(
                    f,
                    "funding mode {} refused nonzero paid payment class {}; route directly via self_funded",
                    funding_mode.name(),
                    payment_class.name(),
                )
            }
            Self::UnsponsorableActionRefused { action_kind } => {
                write!(
                    f,
                    "free-path sponsorship refused unsponsorable paid-escrow action {}; route via self_funded",
                    action_kind.name(),
                )
            }
            Self::SponsorshipBudgetOrQuotaRefused { funding_mode } => {
                write!(
                    f,
                    "funding mode {} refused submission because sponsorship budget or quota is exhausted or denied",
                    funding_mode.name(),
                )
            }
            Self::ReplayPolicyRefused { replay_mode } => {
                write!(
                    f,
                    "explicit monotonic IntentNonce replay policy refused replay mode {}",
                    replay_mode.name(),
                )
            }
            Self::TlsProfileRefused { form_descriptor } => {
                write!(
                    f,
                    "0-RTT-rejecting TLS 1.3 profile policy refused descriptor form {}",
                    form_descriptor.name(),
                )
            }
            Self::DeclarationValidation(decl_err) => {
                write!(f, "submission declaration validation refused: {decl_err}")
            }
        }
    }
}

impl Display for SubmissionErrorConstructionReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => {
                write!(
                    f,
                    "unrecognized {} identifier name {:?}",
                    domain.name(),
                    unrecognized_name,
                )
            }
            Self::SingleUseInputDisallowedForDisposition { disposition } => {
                write!(
                    f,
                    "unconsumed single-use signed intent is disallowed for disposition {}",
                    disposition.name(),
                )
            }
            Self::RefusalDetailDispositionMismatch {
                detail,
                disposition,
            } => {
                write!(
                    f,
                    "refusal detail {} ({detail}) does not admit disposition {}",
                    detail.name(),
                    disposition.name(),
                )
            }
            Self::RecoveryActionDispositionMismatch {
                recovery_action,
                disposition,
            } => {
                write!(
                    f,
                    "recovery action {} does not admit disposition {}",
                    recovery_action.name(),
                    disposition.name(),
                )
            }
            Self::UnselectedIdentifierContextMismatch {
                expected_identifier,
                actual_identifier,
            } => {
                write!(
                    f,
                    "unselected identifier context mismatch: detail named {} but outer identifier was {}",
                    expected_identifier.name(),
                    actual_identifier.name(),
                )
            }
            Self::NonzeroPaidRefusalPolicyInvalid {
                funding_mode,
                payment_class,
            } => {
                write!(
                    f,
                    "invalid nonzero-paid sponsorship refusal for funding_mode={} and payment_class={}",
                    funding_mode.name(),
                    payment_class.name(),
                )
            }
            Self::UnsponsorableActionIsSponsorable { action_kind } => {
                write!(
                    f,
                    "action {} is sponsorable on the free path and cannot populate UnsponsorableActionRefused",
                    action_kind.name(),
                )
            }
            Self::SponsorshipBudgetRefusalRequiresSponsoredMode { funding_mode } => {
                write!(
                    f,
                    "sponsorship budget or quota refusal requires sponsored funding mode, got {}",
                    funding_mode.name(),
                )
            }
            Self::ReplayPolicyRefusalDisallowsIntentCounter { replay_mode } => {
                write!(
                    f,
                    "replay mode {} is admitted by IntentNonce policy and cannot populate ReplayPolicyRefused",
                    replay_mode.name(),
                )
            }
        }
    }
}

impl Error for SubmissionErrorConstructionReason {}

impl SubmissionErrorConstructionError {
    /// Borrows the secret-free [`SubmissionErrorConstructionReason`] explaining why boundary construction failed.
    #[must_use]
    pub const fn reason(&self) -> &SubmissionErrorConstructionReason {
        &self.reason
    }

    /// Inspects the [`SignedIntentFormDescriptor`] of any preserved unconsumed [`SignedIntentProduct`] without consuming `self` or reading payload bytes.
    #[must_use]
    pub fn unconsumed_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor> {
        self.unconsumed_signed_intent
            .as_deref()
            .map(SignedIntentProduct::form_descriptor)
    }

    /// Consumes `self` and returns any preserved unconsumed move-only [`SignedIntentProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_signed_intent(self) -> Option<SignedIntentProduct> {
        self.unconsumed_signed_intent.map(|boxed| *boxed)
    }
}

impl Debug for SubmissionErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionErrorConstructionError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_signed_intent",
                &self.unconsumed_signed_intent_form(),
            )
            .finish()
    }
}

impl Display for SubmissionErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.unconsumed_signed_intent_form() {
            Some(form) => write!(
                f,
                "submission error construction refused (unconsumed_signed_intent={}): {}",
                form.name(),
                self.reason,
            ),
            None => write!(f, "submission error construction refused: {}", self.reason),
        }
    }
}

impl Error for SubmissionErrorConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl PartialEq for SubmissionErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && optional_signed_intent_eq(
                self.unconsumed_signed_intent.as_deref(),
                other.unconsumed_signed_intent.as_deref(),
            )
    }
}

impl Eq for SubmissionErrorConstructionError {}
