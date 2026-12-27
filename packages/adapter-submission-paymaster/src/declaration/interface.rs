//! Public member-policy constants, four-slot declaration signature types, and secret-free error type for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};
use submission_port::declaration::{
    SubmissionDeclarationError, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionMemberDeclaration, SubmissionOperationKind,
    SubmissionPaymentClassForm,
};

use crate::settings::PaymasterSubmissionSettings;

/// Fixed paymaster submission member identifier (`RO-01`, zero separate `bundler` family).
pub const PAYMASTER_SUBMISSION_IDENTIFIER: SubmissionIdentifier = SubmissionIdentifier::Paymaster;

/// Fixed paymaster funding mode (`RO-01`, sponsored free-path submission).
pub const PAYMASTER_FUNDING_MODE: SubmissionFundingMode = SubmissionFundingMode::Sponsored;

/// Fixed paymaster payment class (`RO-02`, refusing every `NonzeroPaid*` payment class).
pub const PAYMASTER_PAYMENT_CLASS: SubmissionPaymentClassForm =
    SubmissionPaymentClassForm::ZeroPricedFreePath;

/// Fixed paymaster replay-keying mode (`X33`, explicit monotonic `IntentNonce`, never signature bytes).
pub const PAYMASTER_REPLAY_KEYING_MODE: ReplayKeyingModeIdentifier =
    ReplayKeyingModeIdentifier::IntentCounter;

/// Supported paymaster `XA-11` TLS 1.3 profile forms (`0-RTT`-rejecting TLS 1.3 over pinned pure `ML-DSA-87` or WebPKI hybrid endpoints, in ascending `Ord` / `wire_code` order).
pub const PAYMASTER_SUPPORTED_TLS_PROFILE_FORMS: [TlsProfileDescriptorFormDescriptor; 2] = [
    TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
    TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
];

/// Supported confirmation tiers for sponsored zero-priced free-path paymaster submission (`Included`, `Soft`, `Hard`, `Settled`).
pub const PAYMASTER_SUPPORTED_CONFIRMATION_TIERS: [SettlementTierIdentifier; 4] =
    SettlementTierIdentifier::ALL;

/// Fixed paymaster additive-versioned outcome record schema version.
pub const PAYMASTER_EMITTED_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion =
    SettlementOutcomeRecordVersion::V1;

/// Fixed paymaster `0-RTT` policy (`XA-11`, `0-RTT` early data disabled).
pub const PAYMASTER_REQUIRES_ZERO_RTT_DISABLED: bool = true;

/// Fixed leaf-adapter inner-family selection flag (`false`; inner families are wired solely by the composition root).
pub const PAYMASTER_HAS_FIXED_INNER_FAMILY_SELECTIONS: bool = false;

/// Finality modes supported by `adapter-submission-paymaster` (`Compensable` primary submission and `Resumable` receipt queries; `Terminal` refused).
pub const PAYMASTER_SUPPORTED_FINALITY_MODES: [SubmissionFinalityMode; 2] = [
    SubmissionFinalityMode::Compensable,
    SubmissionFinalityMode::Resumable,
];

/// Operations supported under `SubmissionFinalityMode::Compensable`.
pub const PAYMASTER_COMPENSABLE_OPERATIONS: [SubmissionOperationKind; 4] = [
    SubmissionOperationKind::SubmitIntent,
    SubmissionOperationKind::QueryReceipt,
    SubmissionOperationKind::CompensateProvisional,
    SubmissionOperationKind::FinalizeProvisional,
];

/// Operations supported under `SubmissionFinalityMode::Resumable`.
pub const PAYMASTER_RESUMABLE_OPERATIONS: [SubmissionOperationKind; 1] =
    [SubmissionOperationKind::QueryReceipt];

/// Stateless collaborator slot for [`super::declare_paymaster_submission_member`] (pure pre-fold validation with zero external ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymasterDeclarationDeps {}

/// Pre-fold finality selection parameter for [`super::declare_paymaster_submission_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymasterDeclarationParams {
    /// Requested submission finality mode (`Compensable` or `Resumable`; `Terminal` is refused).
    pub finality_mode: SubmissionFinalityMode,
}

/// Borrowed validated pre-fold settings payload for [`super::declare_paymaster_submission_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymasterDeclarationPayload<'a> {
    /// Validated pre-fold paymaster submission settings from [`crate::settings`].
    pub settings: &'a PaymasterSubmissionSettings,
}

/// Two-arm return type for [`super::declare_paymaster_submission_member`].
pub type PaymasterDeclarationReturn =
    Result<SubmissionMemberDeclaration, PaymasterDeclarationError>;

/// Standalone function signature for [`super::declare_paymaster_submission_member`].
pub type DeclarePaymasterSubmissionMemberFn = fn(
    &PaymasterDeclarationDeps,
    PaymasterDeclarationParams,
    PaymasterDeclarationPayload<'_>,
) -> PaymasterDeclarationReturn;

/// Secret-free uniquely owned refusal returned when building `adapter-submission-paymaster`'s [`SubmissionMemberDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymasterDeclarationError {
    /// Requested finality mode is not supported by the sponsored paymaster adapter (`Terminal` refused; `RO-01`, `LC-13`).
    UnsupportedFinalityMode {
        /// The unsupported finality mode supplied in [`PaymasterDeclarationParams`].
        finality_mode: SubmissionFinalityMode,
    },
    /// Upstream [`submission_port::declaration`] member-declaration validation or `XA-11` TLS profile check failed.
    SubmissionDeclaration(SubmissionDeclarationError),
}
