//! Public member-policy constants, four-slot declaration signature types, and secret-free error type for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};
use submission_port::declaration::{
    SubmissionDeclarationError, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionMemberDeclaration, SubmissionOperationKind,
    SubmissionPaymentClassForm,
};

use crate::settings::RelayerSubmissionSettings;

/// Fixed relayer submission member identifier (`RO-01`, zero separate `bundler` family).
pub const RELAYER_SUBMISSION_IDENTIFIER: SubmissionIdentifier = SubmissionIdentifier::Relayer;

/// Fixed relayer funding mode (`RO-01`, sponsored free-path submission).
pub const RELAYER_FUNDING_MODE: SubmissionFundingMode = SubmissionFundingMode::Sponsored;

/// Fixed relayer payment class (`RO-02`, refusing every `NonzeroPaid*` payment class).
pub const RELAYER_PAYMENT_CLASS: SubmissionPaymentClassForm =
    SubmissionPaymentClassForm::ZeroPricedFreePath;

/// Fixed relayer replay-keying mode (`X33`, explicit monotonic `IntentNonce`, never signature bytes).
pub const RELAYER_REPLAY_KEYING_MODE: ReplayKeyingModeIdentifier =
    ReplayKeyingModeIdentifier::IntentCounter;

/// Fixed relayer `XA-11` TLS 1.3 profile form (`0-RTT`-rejecting TLS 1.3 with pinned pure `ML-DSA-87`).
pub const RELAYER_TLS_PROFILE_FORM: TlsProfileDescriptorFormDescriptor =
    TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel;

/// Fixed relayer additive-versioned outcome record schema version.
pub const RELAYER_EMITTED_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion =
    SettlementOutcomeRecordVersion::V1;

/// Fixed relayer `0-RTT` policy (`XA-11`, `0-RTT` early data disabled).
pub const RELAYER_REQUIRES_ZERO_RTT_DISABLED: bool = true;

/// Fixed leaf-adapter inner-family selection flag (`false`; inner families are wired solely by the composition root).
pub const RELAYER_HAS_FIXED_INNER_FAMILY_SELECTIONS: bool = false;

/// Finality modes supported by `adapter-submission-relayer` (`Compensable` primary submission and `Resumable` receipt queries; `Terminal` refused).
pub const RELAYER_SUPPORTED_FINALITY_MODES: [SubmissionFinalityMode; 2] = [
    SubmissionFinalityMode::Compensable,
    SubmissionFinalityMode::Resumable,
];

/// Operations supported under `SubmissionFinalityMode::Compensable`.
pub const RELAYER_COMPENSABLE_OPERATIONS: [SubmissionOperationKind; 4] = [
    SubmissionOperationKind::SubmitIntent,
    SubmissionOperationKind::QueryReceipt,
    SubmissionOperationKind::CompensateProvisional,
    SubmissionOperationKind::FinalizeProvisional,
];

/// Operations supported under `SubmissionFinalityMode::Resumable`.
pub const RELAYER_RESUMABLE_OPERATIONS: [SubmissionOperationKind; 1] =
    [SubmissionOperationKind::QueryReceipt];

/// Stateless collaborator slot for [`super::declare_relayer_submission_member`] (pure pre-fold validation with zero external ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayerDeclarationDeps {}

/// Pre-fold finality selection parameter for [`super::declare_relayer_submission_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayerDeclarationParams {
    /// Requested submission finality mode (`Compensable` or `Resumable`; `Terminal` is refused).
    pub finality_mode: SubmissionFinalityMode,
}

/// Borrowed validated pre-fold settings payload for [`super::declare_relayer_submission_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayerDeclarationPayload<'a> {
    /// Validated pre-fold relayer submission settings from [`crate::settings`].
    pub settings: &'a RelayerSubmissionSettings,
}

/// Two-arm return type for [`super::declare_relayer_submission_member`].
pub type RelayerDeclarationReturn = Result<SubmissionMemberDeclaration, RelayerDeclarationError>;

/// Standalone function signature for [`super::declare_relayer_submission_member`].
pub type DeclareRelayerSubmissionMemberFn = fn(
    &RelayerDeclarationDeps,
    RelayerDeclarationParams,
    RelayerDeclarationPayload<'_>,
) -> RelayerDeclarationReturn;

/// Secret-free uniquely owned refusal returned when building `adapter-submission-relayer`'s [`SubmissionMemberDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayerDeclarationError {
    /// Requested finality mode is not supported by the sponsored relayer adapter (`Terminal` refused; `RO-01`, `LC-13`).
    UnsupportedFinalityMode {
        /// The unsupported finality mode supplied in [`RelayerDeclarationParams`].
        finality_mode: SubmissionFinalityMode,
    },
    /// Upstream [`submission_port::declaration`] member-declaration validation or `XA-11` TLS profile check failed.
    SubmissionDeclaration(SubmissionDeclarationError),
}
