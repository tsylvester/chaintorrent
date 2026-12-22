//! Compile-time narrowed closed-set subsets (`ALL`, `name()`, `Display`, and exhaustive widenings) plus [`PreEffectSubmissionRefusalDetail::into_refusal_detail`] for [`super`].

use std::fmt::{Display, Formatter};

use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{SubmissionFundingMode, SubmissionIdentifier, SubmissionPaymentClassForm};

use super::interface::{
    AmbiguousInFlightRecoveryAction, NonIntentCounterReplayMode, NonzeroPaidPaymentClassForm,
    PreEffectRecoveryAction, PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
    SettledPostEffectRecoveryAction, SponsoredSubmissionFundingMode, SubmissionDisposition,
    SubmissionRecoveryAction, SubmissionRefusalDetail, UnselectedIdentifierAttribution,
    UnsponsorableIntentAction, ValueRefusalRecoveryAction,
};

impl PreEffectSubmissionDisposition {
    /// All closed [`PreEffectSubmissionDisposition`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Widens this narrowed pre-effect disposition into [`SubmissionDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> SubmissionDisposition {
        match self {
            Self::ValueRefusal => SubmissionDisposition::ValueRefusal,
            Self::PreEffectFailure => SubmissionDisposition::PreEffectFailure,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this narrowed disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }
}

impl Display for PreEffectSubmissionDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl ValueRefusalRecoveryAction {
    /// All closed [`ValueRefusalRecoveryAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::CorrectInputAndRetry,
        Self::FundSelfFundedRoute,
        Self::QueueUntilSponsorshipReturns,
        Self::UseFreshIdempotencyKey,
        Self::InspectMemberDiagnostics,
    ];

    /// Widens this narrowed recovery action into [`SubmissionRecoveryAction`].
    #[must_use]
    pub const fn into_recovery_action(self) -> SubmissionRecoveryAction {
        match self {
            Self::CorrectInputAndRetry => SubmissionRecoveryAction::CorrectInputAndRetry,
            Self::FundSelfFundedRoute => SubmissionRecoveryAction::FundSelfFundedRoute,
            Self::QueueUntilSponsorshipReturns => {
                SubmissionRecoveryAction::QueueUntilSponsorshipReturns
            }
            Self::UseFreshIdempotencyKey => SubmissionRecoveryAction::UseFreshIdempotencyKey,
            Self::InspectMemberDiagnostics => SubmissionRecoveryAction::InspectMemberDiagnostics,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this narrowed recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_recovery_action().name()
    }
}

impl Display for ValueRefusalRecoveryAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl PreEffectRecoveryAction {
    /// All closed [`PreEffectRecoveryAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::CorrectInputAndRetry,
        Self::FundSelfFundedRoute,
        Self::QueueUntilSponsorshipReturns,
        Self::UseFreshIdempotencyKey,
        Self::AwaitActiveLeaseResolution,
        Self::InspectMemberDiagnostics,
    ];

    /// Widens this narrowed recovery action into [`SubmissionRecoveryAction`].
    #[must_use]
    pub const fn into_recovery_action(self) -> SubmissionRecoveryAction {
        match self {
            Self::CorrectInputAndRetry => SubmissionRecoveryAction::CorrectInputAndRetry,
            Self::FundSelfFundedRoute => SubmissionRecoveryAction::FundSelfFundedRoute,
            Self::QueueUntilSponsorshipReturns => {
                SubmissionRecoveryAction::QueueUntilSponsorshipReturns
            }
            Self::UseFreshIdempotencyKey => SubmissionRecoveryAction::UseFreshIdempotencyKey,
            Self::AwaitActiveLeaseResolution => {
                SubmissionRecoveryAction::AwaitActiveLeaseResolution
            }
            Self::InspectMemberDiagnostics => SubmissionRecoveryAction::InspectMemberDiagnostics,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this narrowed recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_recovery_action().name()
    }
}

impl Display for PreEffectRecoveryAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl SettledPostEffectRecoveryAction {
    /// All closed [`SettledPostEffectRecoveryAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::UseFreshIdempotencyKey,
        Self::InspectObservedSettlement,
        Self::InspectMemberDiagnostics,
    ];

    /// Widens this narrowed recovery action into [`SubmissionRecoveryAction`].
    #[must_use]
    pub const fn into_recovery_action(self) -> SubmissionRecoveryAction {
        match self {
            Self::UseFreshIdempotencyKey => SubmissionRecoveryAction::UseFreshIdempotencyKey,
            Self::InspectObservedSettlement => SubmissionRecoveryAction::InspectObservedSettlement,
            Self::InspectMemberDiagnostics => SubmissionRecoveryAction::InspectMemberDiagnostics,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this narrowed recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_recovery_action().name()
    }
}

impl Display for SettledPostEffectRecoveryAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl AmbiguousInFlightRecoveryAction {
    /// All closed [`AmbiguousInFlightRecoveryAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::ReconcileInFlightSubmission,
        Self::AwaitActiveLeaseResolution,
        Self::InspectMemberDiagnostics,
    ];

    /// Widens this narrowed recovery action into [`SubmissionRecoveryAction`].
    #[must_use]
    pub const fn into_recovery_action(self) -> SubmissionRecoveryAction {
        match self {
            Self::ReconcileInFlightSubmission => {
                SubmissionRecoveryAction::ReconcileInFlightSubmission
            }
            Self::AwaitActiveLeaseResolution => {
                SubmissionRecoveryAction::AwaitActiveLeaseResolution
            }
            Self::InspectMemberDiagnostics => SubmissionRecoveryAction::InspectMemberDiagnostics,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this narrowed recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_recovery_action().name()
    }
}

impl Display for AmbiguousInFlightRecoveryAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl UnselectedIdentifierAttribution {
    /// All closed [`UnselectedIdentifierAttribution`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::Unattributed, Self::Matched];

    /// Returns the total canonical lowercase snake-case spelling for this attribution policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unattributed => "unattributed",
            Self::Matched => "matched",
        }
    }

    /// Maps `Unattributed` to `None` and `Matched` to `Some(identifier)` so contradictory `UnselectedIdentifier` attribution is unrepresentable.
    #[must_use]
    pub const fn apply(self, identifier: SubmissionIdentifier) -> Option<SubmissionIdentifier> {
        match self {
            Self::Unattributed => None,
            Self::Matched => Some(identifier),
        }
    }
}

impl Display for UnselectedIdentifierAttribution {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl SponsoredSubmissionFundingMode {
    /// All closed [`SponsoredSubmissionFundingMode`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 1] = [Self::Sponsored];

    /// Widens this narrowed funding mode into [`SubmissionFundingMode::Sponsored`].
    #[must_use]
    pub const fn into_funding_mode(self) -> SubmissionFundingMode {
        match self {
            Self::Sponsored => SubmissionFundingMode::Sponsored,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling (`"sponsored"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_funding_mode().name()
    }
}

impl Display for SponsoredSubmissionFundingMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl NonzeroPaidPaymentClassForm {
    /// All closed [`NonzeroPaidPaymentClassForm`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [Self::Native, Self::ContractAsset, Self::Digest];

    /// Widens this narrowed nonzero paid payment class into [`SubmissionPaymentClassForm`].
    #[must_use]
    pub const fn into_payment_class(self) -> SubmissionPaymentClassForm {
        match self {
            Self::Native => SubmissionPaymentClassForm::NonzeroPaidNative,
            Self::ContractAsset => SubmissionPaymentClassForm::NonzeroPaidContractAsset,
            Self::Digest => SubmissionPaymentClassForm::NonzeroPaidDigest,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this narrowed payment class.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_payment_class().name()
    }
}

impl Display for NonzeroPaidPaymentClassForm {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl UnsponsorableIntentAction {
    /// All closed [`UnsponsorableIntentAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 1] = [Self::Lock];

    /// Widens this narrowed unsponsorable action into [`IntentActionKind::Lock`].
    #[must_use]
    pub const fn into_action_kind(self) -> IntentActionKind {
        match self {
            Self::Lock => IntentActionKind::Lock,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling (`"lock"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_action_kind().name()
    }
}

impl Display for UnsponsorableIntentAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl NonIntentCounterReplayMode {
    /// All closed [`NonIntentCounterReplayMode`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::VoucherIdentifier, Self::RotationCounter];

    /// Widens this narrowed non-`IntentCounter` replay mode into [`ReplayKeyingModeIdentifier`].
    #[must_use]
    pub const fn into_replay_mode(self) -> ReplayKeyingModeIdentifier {
        match self {
            Self::VoucherIdentifier => ReplayKeyingModeIdentifier::VoucherIdentifier,
            Self::RotationCounter => ReplayKeyingModeIdentifier::RotationCounter,
        }
    }

    /// Returns the total canonical lowercase snake-case spelling for this narrowed replay mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_replay_mode().name()
    }
}

impl Display for NonIntentCounterReplayMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl PreEffectSubmissionRefusalDetail {
    /// Widens this policy-valid narrowed pre-effect refusal detail exhaustively into [`SubmissionRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> SubmissionRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { slot } => {
                SubmissionRefusalDetail::ReceiptFormRefusal { slot }
            }
            Self::KeyPayloadMismatch => SubmissionRefusalDetail::KeyPayloadMismatch,
            Self::TlsProfileRefused { form_descriptor } => {
                SubmissionRefusalDetail::TlsProfileRefused { form_descriptor }
            }
            Self::DeclarationValidation(err) => SubmissionRefusalDetail::DeclarationValidation(err),
            Self::NonzeroPaidSponsorshipRefused {
                funding_mode,
                payment_class,
            } => SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
                funding_mode: funding_mode.into_funding_mode(),
                payment_class: payment_class.into_payment_class(),
            },
            Self::UnsponsorableActionRefused { action_kind } => {
                SubmissionRefusalDetail::UnsponsorableActionRefused {
                    action_kind: action_kind.into_action_kind(),
                }
            }
            Self::SponsorshipBudgetOrQuotaRefused { funding_mode } => {
                SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
                    funding_mode: funding_mode.into_funding_mode(),
                }
            }
            Self::ReplayPolicyRefused { replay_mode } => {
                SubmissionRefusalDetail::ReplayPolicyRefused {
                    replay_mode: replay_mode.into_replay_mode(),
                }
            }
        }
    }
}
