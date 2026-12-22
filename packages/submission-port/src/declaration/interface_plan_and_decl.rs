//! Public pre-run `SubmissionPlanParameters`, `SubmissionMemberDeclaration`, return aliases, and `test-support` conformance runner and `proptest` strategy types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView,
};

use super::interface_error::SubmissionDeclarationError;
use super::interface_identifiers::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    SubmissionCrashRepetitionPolicy, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionOperationKind, SubmissionOutputFieldInheritance,
    SubmissionPaymentClassForm,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    QuotaAllowance, SponsorshipEnvelope, SubmissionOutcomeRecord, SubmissionReceipt,
};

/// Constructor parameters for [`SubmissionPlanParameters::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionPlanParametersConstructorParams {
    /// Orthogonal funding policy (`SelfFunded` vs `Sponsored`, `RO-01`, `RO-02`).
    pub funding_mode: SubmissionFundingMode,
    /// Target `CAIP-2` chain identifier (`LC-13`).
    pub target_chain_id: Caip2ChainId,
    /// Required signed-intent form descriptor aligned with `target_chain_id.namespace()`.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Planned submission operation kind.
    pub operation_kind: SubmissionOperationKind,
    /// Payment class form (`ZeroPricedFreePath` vs `NonzeroPaid*`, `RO-02`).
    pub payment_class: SubmissionPaymentClassForm,
    /// Optional sponsorship envelope form descriptor (`None` under `SelfFunded`).
    pub sponsorship_envelope_form: Option<SponsorshipEnvelopeFormDescriptor>,
    /// Optional quota allowance form descriptor (`None` under `SelfFunded`).
    pub quota_allowance_form: Option<QuotaAllowanceFormDescriptor>,
    /// Required `XA-11` TLS 1.3 transport profile form descriptor.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Minimum confirmation tier (`>= Soft` on nonzero paid intents, `RO-02`).
    pub minimum_confirmation_tier: SettlementTierIdentifier,
    /// Planned finality mode compatible with `operation_kind`.
    pub finality_mode: SubmissionFinalityMode,
    /// Explicit replay-keying mode (`ReplayKeyingModeIdentifier::IntentCounter`, `X33`).
    pub replay_keying_mode: ReplayKeyingModeIdentifier,
    /// Maximum call payload bytes (`MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`).
    pub max_call_payload_bytes: usize,
    /// Operational deadline in milliseconds (`MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS`).
    pub deadline_millis: u64,
    /// Maximum sponsorship units (`0` under `SelfFunded`; `MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS` under `Sponsored`).
    pub max_sponsor_units: u64,
}

/// Two-arm return type for [`SubmissionPlanParameters::try_new`].
pub type SubmissionPlanParametersTryNewReturn =
    Result<SubmissionPlanParameters, SubmissionDeclarationError>;

/// Immutable validated pre-run plan parameters computable from plan and declarations alone (`RO-01`, `RO-02`, `LC07`, `LC-13`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: RO-02, LC-13, XA-11, X33, BRANCH-PLAN-VALID, BRANCH-PLAN-PAYMENT-OR-SPONSORSHIP-POLICY-INVALID
/// // Contract: SubmissionPlanParameters::try_new admits nonzero paid intents under SelfFunded with Soft-or-higher tier and refuses Sponsored funding for nonzero paid intents.
/// // Arrange: Base Caip2ChainId (8453) with NonzeroPaidNative payment class under SelfFunded and under Sponsored.
/// // Act: call SubmissionPlanParameters::try_new for both configurations.
/// // Assert: SelfFunded succeeds with exact accessors and Sponsored fails with NonzeroPaidRequiresSelfFunded.
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
/// };
/// use submission_port::declaration::{
///     SponsorshipEnvelopeFormDescriptor, SubmissionDeclarationError, SubmissionFinalityMode,
///     SubmissionFundingMode, SubmissionOperationKind, SubmissionPaymentClassForm,
///     SubmissionPlanParameters, SubmissionPlanParametersConstructorParams,
/// };
///
/// // Arrange
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8_453,
/// })
/// .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
/// let self_funded_params = SubmissionPlanParametersConstructorParams {
///     funding_mode: SubmissionFundingMode::SelfFunded,
///     target_chain_id: chain_id.clone(),
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     operation_kind: SubmissionOperationKind::SubmitIntent,
///     payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
///     sponsorship_envelope_form: None,
///     quota_allowance_form: None,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     minimum_confirmation_tier: SettlementTierIdentifier::Soft,
///     finality_mode: SubmissionFinalityMode::Terminal,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     max_call_payload_bytes: 4_096,
///     deadline_millis: 5_000,
///     max_sponsor_units: 0,
/// };
/// let mut sponsored_paid_params = self_funded_params.clone();
/// sponsored_paid_params.funding_mode = SubmissionFundingMode::Sponsored;
/// sponsored_paid_params.sponsorship_envelope_form =
///     Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster);
/// sponsored_paid_params.max_sponsor_units = 1_000;
///
/// // Act
/// let plan = SubmissionPlanParameters::try_new(self_funded_params)?;
/// let refused = SubmissionPlanParameters::try_new(sponsored_paid_params);
///
/// // Assert
/// assert_eq!(plan.funding_mode(), SubmissionFundingMode::SelfFunded);
/// assert_eq!(plan.target_chain_id(), &chain_id);
/// assert_eq!(plan.minimum_confirmation_tier(), SettlementTierIdentifier::Soft);
/// assert_eq!(
///     refused,
///     Err(SubmissionDeclarationError::NonzeroPaidRequiresSelfFunded {
///         funding_mode: SubmissionFundingMode::Sponsored,
///         payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
///     })
/// );
/// # Ok::<(), SubmissionDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionPlanParameters {
    pub(super) funding_mode: SubmissionFundingMode,
    pub(super) target_chain_id: Caip2ChainId,
    pub(super) signed_intent_form: SignedIntentFormDescriptor,
    pub(super) operation_kind: SubmissionOperationKind,
    pub(super) payment_class: SubmissionPaymentClassForm,
    pub(super) sponsorship_envelope_form: Option<SponsorshipEnvelopeFormDescriptor>,
    pub(super) quota_allowance_form: Option<QuotaAllowanceFormDescriptor>,
    pub(super) tls_profile_form: TlsProfileDescriptorFormDescriptor,
    pub(super) minimum_confirmation_tier: SettlementTierIdentifier,
    pub(super) finality_mode: SubmissionFinalityMode,
    pub(super) replay_keying_mode: ReplayKeyingModeIdentifier,
    pub(super) max_call_payload_bytes: usize,
    pub(super) deadline_millis: u64,
    pub(super) max_sponsor_units: u64,
}

/// Constructor parameters for [`SubmissionMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionMemberDeclarationConstructorParams {
    /// Owning submission member identifier.
    pub identifier: SubmissionIdentifier,
    /// Orthogonal funding policy (`SelfFunded` vs `Sponsored`).
    pub funding_mode: SubmissionFundingMode,
    /// Non-empty set of accepted `CAIP-2` chain namespaces.
    pub accepted_chain_namespaces: BTreeSet<Caip2ChainNamespace>,
    /// Non-empty set of accepted signed-intent form descriptors.
    pub accepted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor>,
    /// Non-empty set of accepted `XA-11` TLS 1.3 profile form descriptors.
    pub accepted_tls_profile_forms: BTreeSet<TlsProfileDescriptorFormDescriptor>,
    /// Accepted sponsorship envelope forms (empty under `SelfFunded`).
    pub accepted_sponsorship_envelope_forms: BTreeSet<SponsorshipEnvelopeFormDescriptor>,
    /// Accepted quota allowance forms (empty under `SelfFunded`).
    pub accepted_quota_allowance_forms: BTreeSet<QuotaAllowanceFormDescriptor>,
    /// Non-empty set of accepted payment classes (`ZeroPricedFreePath` only under `Sponsored`).
    pub accepted_payment_classes: BTreeSet<SubmissionPaymentClassForm>,
    /// Non-empty set of accepted signed-intent action kinds (no `Lock` under `Sponsored`).
    pub accepted_actions: BTreeSet<IntentActionKind>,
    /// Non-empty set of supported submission operations.
    pub supported_operations: BTreeSet<SubmissionOperationKind>,
    /// Non-empty set of supported settlement confirmation tiers.
    pub supported_confirmation_tiers: BTreeSet<SettlementTierIdentifier>,
    /// Non-empty set of emitted durable outcome-record schema versions.
    pub emitted_outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
    /// Output-field inheritance bindings (must contain all of `SUBMISSION_RECEIPT_FIELD_INHERITANCE`).
    pub output_field_inheritance: BTreeSet<SubmissionOutputFieldInheritance>,
    /// Explicit replay-keying mode (`ReplayKeyingModeIdentifier::IntentCounter`, `X33`).
    pub replay_keying_mode: ReplayKeyingModeIdentifier,
    /// Must be `true` to enforce TLS 1.3 `0-RTT` disabled (`XA-11`).
    pub requires_zero_rtt_disabled: bool,
    /// Maximum admitted call payload bytes.
    pub max_call_payload_bytes: usize,
    /// Maximum sponsorship units (`0` under `SelfFunded`; bounded positive under `Sponsored`).
    pub max_sponsor_units: u64,
    /// Leaf submission adapters must set this to `false`.
    pub has_fixed_inner_family_selections: bool,
    /// Whether this member performs an irreversible external effect (`true` on `Compensable`/`Terminal`, `false` on `Resumable`).
    pub performs_irreversible_effect: bool,
    /// Declared primary-submission finality mode.
    pub finality_mode: SubmissionFinalityMode,
    /// Whether this member exposes an idempotent finalizer (`true` iff `Compensable`).
    pub supports_idempotent_finalizer: bool,
    /// Whether this member exposes idempotent compensation (`true` iff `Compensable`).
    pub supports_idempotent_compensation: bool,
    /// Declared crash-repetition policy matching `finality_mode.default_crash_repetition_policy()`.
    pub crash_repetition_policy: SubmissionCrashRepetitionPolicy,
    /// Whether post-admission refusals can be raised.
    pub can_raise_post_admission_refusal: bool,
    /// Whether a post-admission refusal can follow the member's own effect (`true` only if `can_raise_post_admission_refusal && Compensable`).
    pub refusal_can_follow_own_effect: bool,
}

/// Two-arm return type for [`SubmissionMemberDeclaration::try_new`].
pub type SubmissionMemberDeclarationTryNewReturn =
    Result<SubmissionMemberDeclaration, SubmissionDeclarationError>;

/// Two-arm return type for [`SubmissionMemberDeclaration::admits_tls_profile`].
pub type TlsProfileAdmissionReturn = Result<TlsProfileDescriptorView, SubmissionDeclarationError>;

/// Validated submission-adapter capability declaration (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionMemberDeclaration {
    pub(super) identifier: SubmissionIdentifier,
    pub(super) funding_mode: SubmissionFundingMode,
    pub(super) accepted_chain_namespaces: BTreeSet<Caip2ChainNamespace>,
    pub(super) accepted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor>,
    pub(super) accepted_tls_profile_forms: BTreeSet<TlsProfileDescriptorFormDescriptor>,
    pub(super) accepted_sponsorship_envelope_forms: BTreeSet<SponsorshipEnvelopeFormDescriptor>,
    pub(super) accepted_quota_allowance_forms: BTreeSet<QuotaAllowanceFormDescriptor>,
    pub(super) accepted_payment_classes: BTreeSet<SubmissionPaymentClassForm>,
    pub(super) accepted_actions: BTreeSet<IntentActionKind>,
    pub(super) supported_operations: BTreeSet<SubmissionOperationKind>,
    pub(super) supported_confirmation_tiers: BTreeSet<SettlementTierIdentifier>,
    pub(super) emitted_outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
    pub(super) output_field_inheritance: BTreeSet<SubmissionOutputFieldInheritance>,
    pub(super) replay_keying_mode: ReplayKeyingModeIdentifier,
    pub(super) requires_zero_rtt_disabled: bool,
    pub(super) max_call_payload_bytes: usize,
    pub(super) max_sponsor_units: u64,
    pub(super) has_fixed_inner_family_selections: bool,
    pub(super) performs_irreversible_effect: bool,
    pub(super) finality_mode: SubmissionFinalityMode,
    pub(super) supports_idempotent_finalizer: bool,
    pub(super) supports_idempotent_compensation: bool,
    pub(super) crash_repetition_policy: SubmissionCrashRepetitionPolicy,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
}

/// Named `proptest` boxed strategy return alias for [`SponsorshipEnvelope`].
#[cfg(any(test, feature = "test-support"))]
pub type SponsorshipEnvelopeStrategy = BoxedStrategy<SponsorshipEnvelope>;

/// Named `proptest` boxed strategy return alias for [`QuotaAllowance`].
#[cfg(any(test, feature = "test-support"))]
pub type QuotaAllowanceStrategy = BoxedStrategy<QuotaAllowance>;

/// Named `proptest` boxed strategy return alias for [`SubmissionReceipt`].
#[cfg(any(test, feature = "test-support"))]
pub type SubmissionReceiptStrategy = BoxedStrategy<SubmissionReceipt>;

/// Named `proptest` boxed strategy return alias for [`SubmissionOutcomeRecord`].
#[cfg(any(test, feature = "test-support"))]
pub type SubmissionOutcomeRecordStrategy = BoxedStrategy<SubmissionOutcomeRecord>;

/// Named `proptest` boxed strategy return alias for malformed canonical byte encodings.
#[cfg(any(test, feature = "test-support"))]
pub type MalformedSubmissionBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Closed conformance-check identifier for [`super::run_submission_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionDeclarationConformanceCheck {
    /// Valid [`SponsorshipEnvelope`] encode/decode round-trip.
    SponsorshipValidRoundTrip,
    /// [`super::SponsorshipEnvelopeView::encode_unsigned_envelope_frame`] signature-byte invariance (`X33`).
    SponsorshipUnsignedFrameInvariance,
    /// Malformed [`SponsorshipEnvelope`] fail-closed refusal.
    SponsorshipMalformedRefusal,
    /// Valid [`QuotaAllowance`] encode/decode round-trip.
    QuotaValidRoundTrip,
    /// Malformed [`QuotaAllowance`] fail-closed refusal.
    QuotaMalformedRefusal,
    /// Valid [`SubmissionReceipt`] encode/decode round-trip.
    ReceiptValidRoundTrip,
    /// Malformed [`SubmissionReceipt`] fail-closed refusal.
    ReceiptMalformedRefusal,
    /// [`super::SubmissionDeduplicationKey::from_signed_intent_view`] signature-byte invariance (`X33`).
    DedupKeySignatureInvariance,
    /// Valid [`SubmissionOutcomeRecord`] encode/decode round-trip.
    OutcomeRecordValidRoundTrip,
    /// Malformed [`SubmissionOutcomeRecord`] fail-closed refusal.
    OutcomeRecordMalformedRefusal,
}

/// Closed sample payload replayed inside a [`SubmissionDeclarationRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionDeclarationSample {
    /// Owned [`SponsorshipEnvelope`] sample.
    SponsorshipEnvelope(SponsorshipEnvelope),
    /// Owned [`QuotaAllowance`] sample.
    QuotaAllowance(QuotaAllowance),
    /// Owned [`SubmissionReceipt`] sample.
    SubmissionReceipt(SubmissionReceipt),
    /// Owned [`SubmissionOutcomeRecord`] sample.
    SubmissionOutcomeRecord(Box<SubmissionOutcomeRecord>),
    /// Raw canonical bytes replayed against malformed-input decoders.
    MalformedOutcomeBytes(Vec<u8>),
}

/// Persisted conformance regression fixture replayed ahead of seeded `proptest` generation.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionDeclarationRegressionCase {
    /// Target [`SubmissionDeclarationConformanceCheck`].
    pub check: SubmissionDeclarationConformanceCheck,
    /// Replayed sample payload.
    pub sample: SubmissionDeclarationSample,
}

/// Persisted fuzz-reduced regression fixture replayed by unit tests against all boundary decoders.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionDeclarationFuzzRegressionCase {
    /// Descriptive label identifying the minimized fuzz finding.
    pub label: &'static str,
    /// Reduced raw untrusted input bytes.
    pub raw_input: Vec<u8>,
}

/// Stateless collaborator slot for [`super::run_submission_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionDeclarationConformanceDeps;

/// Seed and sample-count parameters for [`super::run_submission_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionDeclarationConformanceParams {
    /// Number of seeded `proptest` cases executed per strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Regression-replay payload for [`super::run_submission_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionDeclarationConformancePayload {
    /// Persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<SubmissionDeclarationRegressionCase>,
}

/// Success return value of [`super::run_submission_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionDeclarationConformanceSuccessReturn {
    /// Total number of persisted regressions and seeded samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_submission_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionDeclarationConformanceError {
    /// A valid-form sample failed `decode_receipt` or `decode_canonical`.
    ValidSampleDecodeFailed {
        /// Failing conformance check.
        check: SubmissionDeclarationConformanceCheck,
        /// Underlying validation error.
        error: SubmissionDeclarationError,
    },
    /// Deterministic canonical re-encoding produced differing byte lengths or contents.
    NonDeterministicReencode {
        /// Failing conformance check.
        check: SubmissionDeclarationConformanceCheck,
        /// First canonical byte length.
        first_byte_length: usize,
        /// Re-encoded canonical byte length.
        second_byte_length: usize,
    },
    /// Mutating signature bytes altered an unsigned transcript or deduplication key (`X33`).
    UnsignedTranscriptMutatedBySignature {
        /// Failing conformance check.
        check: SubmissionDeclarationConformanceCheck,
    },
    /// A malformed boundary encoding was unexpectedly accepted.
    MalformedSampleAccepted {
        /// Failing conformance check.
        check: SubmissionDeclarationConformanceCheck,
        /// Byte length of the accepted malformed encoding.
        byte_length: usize,
    },
}

/// Two-arm return type for [`super::run_submission_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type SubmissionDeclarationConformanceReturn =
    Result<SubmissionDeclarationConformanceSuccessReturn, SubmissionDeclarationConformanceError>;

/// Standalone function type for [`super::run_submission_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type SubmissionDeclarationConformanceFn = fn(
    &SubmissionDeclarationConformanceDeps,
    SubmissionDeclarationConformanceParams,
    SubmissionDeclarationConformancePayload,
) -> SubmissionDeclarationConformanceReturn;
