//! Public input form descriptor bundle, computed output form descriptor bundle, composition refusal error, and acceptance function aliases for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    SubmissionCrashRepetitionPolicy, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionMemberDeclaration, SubmissionOperationKind,
    SubmissionOutputFieldInheritance, SubmissionPaymentClassForm, SubmissionPlanParameters,
    SubmissionReceiptFormDescriptor, SubmissionSlotIdentifier,
};

/// Declared or received input slot form descriptors for the four [`crate::declaration::SubmissionSlotIdentifier`] slots (`IC-05`, `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubmissionInputFormDescriptors {
    /// Chain-namespace signed-intent form descriptor (`EvmEip712` or `PqNativeMlDsa87`).
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Move-only single-use custody form presented at the `SignedIntent` slot (`Some` on `SubmitIntent`; `None` on non-submission operations).
    pub signed_intent_single_use_form: Option<SingleUseFormDescriptor>,
    /// Declared signed-intent action kind checked against member capabilities and free-path sponsorship policy.
    pub intent_action: IntentActionKind,
    /// Replay-keying mode of the `SignedIntent` slot (must equal `ReplayKeyingModeIdentifier::IntentCounter`, `X33`).
    pub replay_keying_mode: ReplayKeyingModeIdentifier,
    /// Transport endpoint `XA-11` TLS 1.3 profile form descriptor.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Transport endpoint `0-RTT` early-data rejection flag (`true` required, `XA-11`).
    pub tls_zero_rtt_disabled: bool,
    /// Optional fee-sponsorship envelope form descriptor (`None` on `SelfFunded` and non-`SubmitIntent` operations).
    pub sponsorship_envelope_form: Option<SponsorshipEnvelopeFormDescriptor>,
    /// Optional quota-allowance form descriptor (`None` on `SelfFunded` and non-`SubmitIntent` operations).
    pub quota_allowance_form: Option<QuotaAllowanceFormDescriptor>,
}

/// Computed output form descriptor bundle returned directly on admission by [`super::admit_submission_composition`] (`IC-05`, `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionAcceptedOutputForms {
    /// Admitted submission member identifier from the member declaration.
    pub identifier: SubmissionIdentifier,
    /// Admitted orthogonal funding mode from the member declaration.
    pub funding_mode: SubmissionFundingMode,
    /// Target `CAIP-2` chain identifier from plan parameters.
    pub target_chain_id: Caip2ChainId,
    /// Admitted chain-namespace signed-intent form descriptor.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Principal identifier form descriptor projected from `signed_intent_form.principal_form()`.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Admitted signed-intent action kind.
    pub intent_action: IntentActionKind,
    /// Admitted submission operation kind from plan parameters.
    pub operation_kind: SubmissionOperationKind,
    /// Admitted payment class form from plan parameters.
    pub payment_class: SubmissionPaymentClassForm,
    /// Payment asset identifier form descriptor projected from `payment_class.payment_asset_form()`.
    pub payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    /// Admitted `XA-11` TLS 1.3 profile form descriptor.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// TLS peer-authentication mode projected from `tls_profile_form.peer_authentication_mode()`.
    pub tls_peer_auth_mode: TlsPeerAuthenticationMode,
    /// Projected sponsorship envelope input slot form (`None` on `SelfFunded` and non-`SubmitIntent` operations).
    pub sponsorship_envelope_form: Option<SponsorshipEnvelopeFormDescriptor>,
    /// Projected quota allowance input slot form (`None` on `SelfFunded` and non-`SubmitIntent` operations).
    pub quota_allowance_form: Option<QuotaAllowanceFormDescriptor>,
    /// Consumed single-use signed-intent form descriptor (`Some` on `SubmitIntent`; `None` on non-submission operations, `X33`).
    pub consumed_single_use_signed_intent_form: Option<SingleUseFormDescriptor>,
    /// Minimum settlement confirmation tier from plan parameters.
    pub minimum_confirmation_tier: SettlementTierIdentifier,
    /// Deterministic receipt form descriptor projected from `effective_finality_mode`.
    pub receipt_form: SubmissionReceiptFormDescriptor,
    /// Emitted additive-versioned durable settlement outcome-record schema versions from the member declaration.
    pub emitted_outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
    /// Effective finality mode from plan parameters.
    pub effective_finality_mode: SubmissionFinalityMode,
    /// Whether the admitted operation performs an irreversible external effect.
    pub performs_irreversible_effect: bool,
    /// Whether the admitted operation requires idempotent compensation and finalizer wiring.
    pub requires_compensation_and_finalizer: bool,
    /// Crash-repetition recovery policy derived from `effective_finality_mode`.
    pub crash_repetition_policy: SubmissionCrashRepetitionPolicy,
    /// Whether the member can raise post-admission refusals.
    pub can_raise_post_admission_refusal: bool,
    /// Whether a post-admission refusal can follow the stage's own irreversible effect.
    pub refusal_can_follow_own_effect: bool,
    /// Effective maximum call payload bytes from plan parameters.
    pub effective_max_call_payload_bytes: usize,
    /// Effective maximum sponsorship units from plan parameters.
    pub effective_max_sponsor_units: u64,
    /// Bounded operational deadline in milliseconds from plan parameters.
    pub deadline_millis: u64,
    /// Complete canonical receipt output-field inheritance bindings from the member declaration.
    pub output_field_inheritance: BTreeSet<SubmissionOutputFieldInheritance>,
}

/// Distinct pre-run composition refusal error returned by [`super::admit_submission_composition`] (`IC-05`, `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, RO-02, XA-11, X33, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: SubmissionCompositionRefusal renders secret-free diagnostic text from closed identifier names and returns None from std::error::Error::source.
/// // Arrange: InvalidReplayKeyingMode, TlsZeroRttMustBeDisabled, and NonzeroPaidRequiresSelfFunded refusal values.
/// // Act: format each refusal via Display and query std::error::Error::source.
/// // Assert: Display text contains canonical snake-case names and the 0-RTT token, and Error::source returns None for each variant.
/// use std::error::Error;
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
/// use submission_port::acceptance::SubmissionCompositionRefusal;
/// use submission_port::declaration::{SubmissionFundingMode, SubmissionPaymentClassForm};
///
/// // Arrange
/// let replay = SubmissionCompositionRefusal::InvalidReplayKeyingMode {
///     actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
/// };
/// let zero_rtt = SubmissionCompositionRefusal::TlsZeroRttMustBeDisabled;
/// let paid = SubmissionCompositionRefusal::NonzeroPaidRequiresSelfFunded {
///     funding_mode: SubmissionFundingMode::Sponsored,
///     payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
/// };
///
/// // Act
/// let replay_text = replay.to_string();
/// let zero_rtt_text = zero_rtt.to_string();
/// let paid_text = paid.to_string();
///
/// // Assert
/// assert!(replay_text.contains("voucher_identifier"));
/// assert!(zero_rtt_text.contains("0-RTT"));
/// assert!(paid_text.contains("sponsored"));
/// assert!(paid_text.contains("nonzero_paid_native"));
/// assert!(replay.source().is_none());
/// assert!(zero_rtt.source().is_none());
/// assert!(paid.source().is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionCompositionRefusal {
    /// Incoming `SignedIntent` slot declared a replay-keying mode other than `IntentCounter` (`X33`).
    InvalidReplayKeyingMode {
        /// Refused replay-keying mode identifier.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// Transport endpoint advertised `0-RTT` early data instead of disabling it (`XA-11`).
    TlsZeroRttMustBeDisabled,
    /// Incoming `TlsProfile` slot form disagreed with the planned TLS 1.3 profile form (`XA-11`).
    TlsProfileFormPlanMismatch {
        /// Planned `XA-11` TLS 1.3 profile form descriptor.
        plan_form: TlsProfileDescriptorFormDescriptor,
        /// Received input slot `XA-11` TLS 1.3 profile form descriptor.
        input_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Member declaration does not accept the requested `XA-11` TLS 1.3 profile form (`XA-11`).
    TlsProfileFormNotAccepted {
        /// Unaccepted TLS 1.3 profile form descriptor.
        form_descriptor: TlsProfileDescriptorFormDescriptor,
    },
    /// Nonzero paid intent routed to a member whose funding mode does not admit nonzero paid routes (`RO-02`).
    NonzeroPaidRequiresSelfFunded {
        /// Member funding mode that refused nonzero paid routing.
        funding_mode: SubmissionFundingMode,
        /// Nonzero paid payment class form from plan parameters.
        payment_class: SubmissionPaymentClassForm,
    },
    /// Plan funding mode disagreed with the member declaration's funding mode (`RO-01`, `RO-02`).
    FundingModeMismatch {
        /// Funding mode declared by the member.
        declaration_mode: SubmissionFundingMode,
        /// Funding mode requested by the plan.
        plan_mode: SubmissionFundingMode,
    },
    /// Member declaration does not accept the planned payment class form (`RO-02`).
    PaymentClassNotAccepted {
        /// Unaccepted payment class form.
        payment_class: SubmissionPaymentClassForm,
    },
    /// Sponsored route received an intent action excluded from the free sponsorship path (`RO-01`, `RO-02`, `LC07`).
    UnsponsorableActionRefused {
        /// Excluded signed-intent action kind.
        action_kind: IntentActionKind,
    },
    /// Member declaration does not accept the declared intent action (`LC-13`, `RO-01`).
    IntentActionNotAccepted {
        /// Unaccepted signed-intent action kind.
        action_kind: IntentActionKind,
    },
    /// Member declaration does not accept the target chain's `CAIP-2` namespace (`LC-13`).
    ChainNamespaceNotAccepted {
        /// Unaccepted `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
    },
    /// Incoming `SignedIntent` slot form disagreed with the planned signed-intent form (`LC-13`).
    SignedIntentFormPlanMismatch {
        /// Planned signed-intent form descriptor.
        plan_form: SignedIntentFormDescriptor,
        /// Received input slot signed-intent form descriptor.
        input_form: SignedIntentFormDescriptor,
    },
    /// Member declaration does not accept the signed-intent form descriptor (`LC-13`).
    SignedIntentFormNotAccepted {
        /// Unaccepted signed-intent form descriptor.
        form_descriptor: SignedIntentFormDescriptor,
    },
    /// `SubmitIntent` omitted the required move-only single-use `SignedIntent` slot descriptor (`X33`).
    MissingSingleUseSignedIntentSlot,
    /// `SubmitIntent` presented a single-use form descriptor disagreeing with the expected public `SignedIntent` descriptor (`X33`).
    SignedIntentSingleUseFormMismatch {
        /// Expected public single-use signed-intent form descriptor.
        expected_form: SingleUseFormDescriptor,
        /// Actual presented single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Non-submission operation unexpectedly attached a single-use `SignedIntent` slot descriptor (`X33`).
    UnexpectedSingleUseSignedIntentSlot {
        /// Non-submission operation kind (`QueryReceipt`, `CompensateProvisional`, or `FinalizeProvisional`).
        operation_kind: SubmissionOperationKind,
        /// Unexpectedly attached single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// `SelfFunded` route attached a sponsorship-envelope or quota-allowance input slot (`RO-02`).
    SelfFundedForbidsSponsorship,
    /// Planned sponsorship units exceeded the member declaration's ceiling (`RO-01`, `LC07`).
    SponsorUnitsExceedDeclaration {
        /// Planned sponsorship units.
        plan_units: u64,
        /// Member declaration's maximum sponsorship units.
        declaration_max_units: u64,
    },
    /// Member declaration does not accept the planned `SponsorshipEnvelope` form (`RO-01`, `LC07`).
    SponsorshipEnvelopeFormNotAccepted {
        /// Unaccepted sponsorship envelope form descriptor.
        form_descriptor: SponsorshipEnvelopeFormDescriptor,
    },
    /// Member declaration does not accept the planned `QuotaAllowance` form (`LC07`).
    QuotaAllowanceFormNotAccepted {
        /// Unaccepted quota allowance form descriptor.
        form_descriptor: QuotaAllowanceFormDescriptor,
    },
    /// `SubmitIntent` sponsorship-envelope input slot disagreed with plan parameters (`RO-01`, `LC07`).
    SponsorshipEnvelopeSlotPlanMismatch {
        /// Planned optional sponsorship envelope form descriptor.
        plan_form: Option<SponsorshipEnvelopeFormDescriptor>,
        /// Received input slot optional sponsorship envelope form descriptor.
        input_form: Option<SponsorshipEnvelopeFormDescriptor>,
    },
    /// `SubmitIntent` quota-allowance input slot disagreed with plan parameters (`LC07`).
    QuotaAllowanceSlotPlanMismatch {
        /// Planned optional quota allowance form descriptor.
        plan_form: Option<QuotaAllowanceFormDescriptor>,
        /// Received input slot optional quota allowance form descriptor.
        input_form: Option<QuotaAllowanceFormDescriptor>,
    },
    /// Non-submission operation unexpectedly attached a sponsorship or quota input slot (`RO-01`, `LC07`).
    UnexpectedSponsorshipSlotForOperation {
        /// Non-submission operation kind (`QueryReceipt`, `CompensateProvisional`, or `FinalizeProvisional`).
        operation_kind: SubmissionOperationKind,
        /// Unexpectedly populated slot identifier (`SponsorshipEnvelope` or `QuotaAllowance`).
        slot: SubmissionSlotIdentifier,
    },
    /// Planned maximum call payload bytes exceeded the member declaration's ceiling (`LC-13`).
    CallPayloadBoundExceedsDeclaration {
        /// Planned maximum call payload bytes.
        plan_max_bytes: usize,
        /// Member declaration's maximum call payload bytes.
        declaration_max_bytes: usize,
    },
    /// Member declaration does not support the planned minimum confirmation tier (`LC-13`, `RO-02`).
    ConfirmationTierNotSupported {
        /// Unsupported settlement confirmation tier.
        tier: SettlementTierIdentifier,
    },
    /// Member declaration does not support the planned submission operation (`IC-05`, `LC-13`).
    OperationNotSupported {
        /// Unsupported submission operation kind.
        operation_kind: SubmissionOperationKind,
    },
    /// `SubmitIntent` planned finality mode disagreed with the member declaration's finality mode (`IC-05`).
    MemberFinalityMismatch {
        /// Finality mode declared by the member.
        declaration_mode: SubmissionFinalityMode,
        /// Finality mode requested by the plan.
        plan_mode: SubmissionFinalityMode,
    },
}

/// Direct two-arm return type for [`super::admit_submission_composition`] with zero per-function return wrapper (`IC-05`).
pub type SubmissionAcceptanceReturn =
    Result<SubmissionAcceptedOutputForms, SubmissionCompositionRefusal>;

/// Standalone acceptance function-pointer type for [`super::admit_submission_composition`] (`IC-05`).
pub type SubmissionAcceptanceFn = fn(
    &SubmissionMemberDeclaration,
    &SubmissionPlanParameters,
    SubmissionInputFormDescriptors,
) -> SubmissionAcceptanceReturn;
