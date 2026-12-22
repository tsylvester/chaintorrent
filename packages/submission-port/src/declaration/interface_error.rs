//! Secret-free uniquely owned validation error [`SubmissionDeclarationError`] and identifier/form admission return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, ReplayKeyingModeIdentifier, SignatureSchemeId,
    TlsProfileDescriptorFormDescriptor,
};

use super::interface_identifiers::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    SubmissionCrashRepetitionPolicy, SubmissionDeclarationDomain, SubmissionDeclarationSetKind,
    SubmissionEncodingVersion, SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionOperationKind, SubmissionOutputProperty, SubmissionPaymentClassForm,
    SubmissionReceiptFormDescriptor, SubmissionSettlementStatus, SubmissionSlotIdentifier,
};

/// Secret-free uniquely owned validation error returned across [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionDeclarationError {
    /// Upstream [`SecretWrapperError`] propagated from `keyed_digest`.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`IdempotencyPrimitiveError`] propagated from fingerprinting or settlement primitives.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream [`DeploymentIdentityError`] propagated from principal or settlement-tier primitives.
    DeploymentIdentity(DeploymentIdentityError),
    /// Upstream [`KeyCommitmentError`] propagated from TLS profile or signature-scheme primitives.
    KeyCommitment(KeyCommitmentError),
    /// Upstream [`IntentAndVoucherFormsError`] propagated from `CAIP-2`, action, or `IntentNonce` primitives.
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Input canonical byte slice was empty.
    EmptyCanonicalEncoding,
    /// Leading encoding-version wire byte did not match an admitted [`SubmissionEncodingVersion`].
    UnsupportedEncodingVersion {
        /// Unrecognized leading wire byte.
        wire_code: u8,
    },
    /// Input canonical frame ended before all declared fields were read.
    TruncatedCanonicalFrame {
        /// Minimum number of bytes required at the failing cursor position.
        expected_min_bytes: usize,
        /// Actual total byte length of the frame.
        actual_bytes: usize,
    },
    /// Input canonical frame carried unconsumed trailing bytes past its final field.
    TrailingCanonicalBytes {
        /// Exact byte count consumed by the canonical frame.
        consumed_bytes: usize,
        /// Actual total byte length of the frame.
        actual_bytes: usize,
    },
    /// Wire boolean flag carried a byte other than `0_u8` or `1_u8`.
    InvalidBooleanWireByte {
        /// Offending wire byte.
        byte: u8,
    },
    /// Boundary string did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed domain whose spelling table refused the input.
        domain: SubmissionDeclarationDomain,
        /// Unrecognized boundary string.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code did not match any closed variant in `domain`.
    UnknownWireCode {
        /// Closed domain whose wire-code table refused the input.
        domain: SubmissionDeclarationDomain,
        /// Unrecognized boundary wire code.
        wire_code: u8,
    },
    /// Caller-supplied `keyed_digest` context exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Actual context byte length.
        actual_bytes: usize,
        /// Inclusive maximum context byte length.
        max_bytes: usize,
    },
    /// Checked transcript-length accounting overflowed `usize` or `u32`.
    DigestTranscriptLengthOverflow {
        /// Caller context byte length.
        context_bytes: usize,
        /// Product canonical encoding byte length.
        encoding_bytes: usize,
    },
    /// Principal form disagreed with the expected chain namespace principal form.
    PrincipalFormNamespaceMismatch {
        /// Expected principal form for the target namespace.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual principal form supplied.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Expiry or validity timestamp was zero.
    ZeroExpiryTimestamp,
    /// Unsigned intent commitment or digest was all-zero.
    ZeroUnsignedIntentCommitment,
    /// Replay-keying mode did not equal [`ReplayKeyingModeIdentifier::IntentCounter`] (`X33`).
    InvalidReplayKeyingMode {
        /// Actual replay-keying mode supplied.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// Sponsorship envelope form descriptor disagreed with expected or accepted form.
    SponsorshipFormMismatch {
        /// Expected sponsorship envelope form descriptor.
        expected_form: SponsorshipEnvelopeFormDescriptor,
        /// Actual sponsorship envelope form descriptor.
        actual_form: SponsorshipEnvelopeFormDescriptor,
    },
    /// Sponsorship envelope chain namespace disagreed with form descriptor or declaration namespaces.
    SponsorshipNamespaceMismatch {
        /// Expected `CAIP-2` chain namespace.
        expected_namespace: Caip2ChainNamespace,
        /// Actual `CAIP-2` chain namespace.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Sponsor principal equaled beneficiary principal (`LC07`).
    SponsorMatchesBeneficiary,
    /// Sponsorship units fell outside `min_units..=max_units`.
    SponsorUnitsOutOfBounds {
        /// Actual sponsorship units supplied.
        actual_units: u64,
        /// Inclusive minimum admitted sponsorship units.
        min_units: u64,
        /// Inclusive maximum admitted sponsorship units.
        max_units: u64,
    },
    /// Sponsor signature scheme was not admitted by `form_descriptor`.
    SponsorSchemeDisallowed {
        /// Owning sponsorship envelope form descriptor.
        form_descriptor: SponsorshipEnvelopeFormDescriptor,
        /// Refused signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// Sponsor key commitment was all-zero.
    ZeroSponsorKeyCommitment,
    /// Sponsor signature byte length fell outside `signature_byte_bounds_for_scheme(scheme_id)`.
    SponsorSignatureLengthOutOfBounds {
        /// Sponsor signature scheme.
        scheme_id: SignatureSchemeId,
        /// Inclusive minimum signature byte length.
        min_bytes: usize,
        /// Inclusive maximum signature byte length.
        max_bytes: usize,
        /// Actual signature byte length.
        actual_bytes: usize,
    },
    /// Sponsor signature bytes were all-zero.
    ZeroSponsorSignatureBytes {
        /// Sponsor signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// Quota allowance form descriptor disagreed with view or accepted form.
    QuotaFormMismatch {
        /// Expected quota allowance form descriptor.
        expected_form: QuotaAllowanceFormDescriptor,
        /// Actual quota allowance form descriptor.
        actual_form: QuotaAllowanceFormDescriptor,
    },
    /// Quota granter principal equaled grantee principal (`LC07`).
    GranterMatchesGrantee,
    /// Quota allowance spend units fell outside `min_units..=max_units`.
    QuotaUnitsOutOfBounds {
        /// Actual quota units supplied.
        actual_units: u64,
        /// Inclusive minimum admitted quota units.
        min_units: u64,
        /// Inclusive maximum admitted quota units.
        max_units: u64,
    },
    /// Remaining quota units exceeded the corresponding spend limit.
    QuotaRemainingExceedsLimit {
        /// Actual remaining units.
        remaining_units: u64,
        /// Corresponding spend limit.
        limit_units: u64,
    },
    /// Quota periodic window duration fell outside `min_seconds..=max_seconds`.
    QuotaPeriodDurationOutOfBounds {
        /// Actual period duration in seconds.
        actual_seconds: u64,
        /// Inclusive minimum duration in seconds.
        min_seconds: u64,
        /// Inclusive maximum duration in seconds.
        max_seconds: u64,
    },
    /// Periodic window spend limit exceeded total allowance spend limit.
    QuotaPeriodLimitExceedsTotal {
        /// Periodic spend limit.
        period_limit_units: u64,
        /// Total allowance spend limit.
        total_limit_units: u64,
    },
    /// Periodic window reset timestamp was zero.
    ZeroQuotaPeriodResetTimestamp,
    /// Periodic window was absent on a form requiring a periodic window.
    MissingQuotaPeriodicWindow,
    /// Periodic window was present on a form forbidding a periodic window.
    UnexpectedQuotaPeriodicWindow,
    /// Allowed action set was empty on an action-scoped quota form.
    EmptyQuotaAllowedActions,
    /// Allowed action set was non-empty on a form forbidding an action allowlist.
    UnexpectedQuotaAllowedActions,
    /// Allowed action count exceeded `MAX_QUOTA_ALLOWED_ACTIONS`.
    QuotaAllowedActionCountExceedsMaximum {
        /// Actual action count.
        actual_count: usize,
        /// Inclusive maximum action count.
        max_count: usize,
    },
    /// Wire-encoded quota allowed action codes were not strictly ascending.
    NonAscendingQuotaActionWireCode {
        /// Previous action wire code.
        previous_wire_code: u8,
        /// Offending subsequent wire code (`<= previous_wire_code`).
        offending_wire_code: u8,
    },
    /// Action kind is excluded from free-path sponsorship (such as `IntentActionKind::Lock`, `RO-02`).
    UnsponsorableActionRefused {
        /// Refused action kind.
        action_kind: IntentActionKind,
    },
    /// Action kind was not admitted by the quota allowance's action allowlist.
    ActionNotAdmittedByQuota {
        /// Excluded action kind.
        action_kind: IntentActionKind,
    },
    /// Quota allowance had already expired at `now_unix_seconds`.
    QuotaExpired {
        /// Caller-supplied current Unix timestamp in seconds.
        now_unix_seconds: u64,
        /// Allowance expiration Unix timestamp in seconds.
        expires_at_unix_seconds: u64,
    },
    /// Requested quota debit units were zero.
    ZeroQuotaDebitUnits,
    /// Requested quota debit units exceeded available remaining units.
    InsufficientQuotaUnits {
        /// Requested debit units.
        requested_units: u64,
        /// Available remaining units.
        available_units: u64,
    },
    /// Submission receipt form descriptor disagreed with accepted or wire form.
    ReceiptFormMismatch {
        /// Expected receipt form descriptor.
        expected_form: SubmissionReceiptFormDescriptor,
        /// Actual receipt form descriptor.
        actual_form: SubmissionReceiptFormDescriptor,
    },
    /// Submission receipt finality mode disagreed with its form descriptor's finality mode.
    ReceiptFinalityMismatch {
        /// Expected finality mode.
        expected_mode: SubmissionFinalityMode,
        /// Actual finality mode.
        actual_mode: SubmissionFinalityMode,
    },
    /// Submission receipt settlement status was not admitted by its form descriptor.
    ReceiptStatusDisallowedForForm {
        /// Owning receipt form descriptor.
        form_descriptor: SubmissionReceiptFormDescriptor,
        /// Disallowed settlement status.
        status: SubmissionSettlementStatus,
    },
    /// Submission receipt `tx_or_operation_id` was all-zero (`X33`).
    ZeroTxOrOperationId,
    /// Submission receipt `settled_at_unix_millis` was zero.
    ZeroSettlementTimestamp,
    /// `SelfFunded` receipt carried non-zero `sponsorship_units_consumed`.
    SelfFundedSponsorshipUnitsNonzero {
        /// Non-zero sponsorship units reported on a self-funded receipt.
        actual_units: u64,
    },
    /// Decoded product failed byte-for-byte canonical re-encoding equality.
    NonCanonicalReencoding,
    /// Outcome record `identifier` disagreed with the embedded `SettledReceipt` identifier.
    OutcomeIdentifierMismatch {
        /// Expected submission member identifier on the outcome record.
        expected_identifier: SubmissionIdentifier,
        /// Actual identifier decoded from the receipt.
        actual_identifier: SubmissionIdentifier,
    },
    /// Outcome record `deduplication_key` disagreed with the embedded `SettledReceipt` deduplication key.
    OutcomeDeduplicationKeyMismatch,
    /// Outcome record `record_version` disagreed with the embedded `ObservedSettlementOutcome` record version.
    OutcomeRecordVersionMismatch {
        /// Expected additive record version.
        expected_version: SettlementOutcomeRecordVersion,
        /// Actual embedded record version.
        actual_version: SettlementOutcomeRecordVersion,
    },
    /// `OutputProducts` outcome envelope did not carry exactly `1` output slot.
    OutcomeEnvelopeSlotCountInvalid {
        /// Actual number of output slots.
        actual_count: usize,
    },
    /// `OutputProducts` outcome envelope slot did not carry `slot_index == 0`.
    OutcomeEnvelopeSlotIndexInvalid {
        /// Actual slot index.
        actual_slot_index: u16,
    },
    /// `OutputProducts` outcome envelope slot did not carry `OutputSlotCustodyMode::PublicMultiUse`.
    OutcomeEnvelopeSlotCustodyInvalid {
        /// Actual custody mode on slot `0`.
        actual_mode: OutputSlotCustodyMode,
    },
    /// Signed-intent form namespace disagreed with target chain or declaration namespaces (`LC-13`).
    SignedIntentNamespaceMismatch {
        /// Expected `CAIP-2` chain namespace.
        expected_namespace: Caip2ChainNamespace,
        /// Actual signed-intent form `CAIP-2` namespace.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Operation kind was incompatible with the declared finality mode.
    OperationFinalityMismatch {
        /// Offending operation kind.
        operation_kind: SubmissionOperationKind,
        /// Declared finality mode.
        finality_mode: SubmissionFinalityMode,
    },
    /// Nonzero paid intent was paired with non-`SelfFunded` funding (`RO-02`).
    NonzeroPaidRequiresSelfFunded {
        /// Actual funding mode supplied.
        funding_mode: SubmissionFundingMode,
        /// Nonzero paid payment class form.
        payment_class: SubmissionPaymentClassForm,
    },
    /// Nonzero paid submission specified a confirmation tier below `SettlementTierIdentifier::Soft` (`RO-02`).
    PricedSubmissionTierBelowSoft {
        /// Actual confirmation tier supplied.
        actual_tier: SettlementTierIdentifier,
    },
    /// `SelfFunded` plan or member declaration declared sponsorship/quota forms or nonzero `max_sponsor_units`.
    SelfFundedForbidsSponsorship,
    /// `Sponsored` plan or member declaration omitted both sponsorship envelope and quota allowance mechanisms (`RO-01`, `LC07`).
    SponsoredPlanRequiresMechanism,
    /// Call payload ceiling fell outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
    CallPayloadBoundOutOfBounds {
        /// Actual call payload bound in bytes.
        actual_bytes: usize,
        /// Inclusive minimum bound in bytes.
        min_bytes: usize,
        /// Inclusive maximum bound in bytes.
        max_bytes: usize,
    },
    /// Operational deadline fell outside `MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS`.
    DeadlineMillisOutOfBounds {
        /// Actual deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum deadline in milliseconds.
        max_millis: u64,
    },
    /// Required declaration `BTreeSet` was empty.
    EmptyDeclarationSet {
        /// Closed identifier of the empty set.
        set_kind: SubmissionDeclarationSetKind,
    },
    /// Member declaration did not enforce `0-RTT` disabled (`XA-11`).
    ZeroRttMustBeDisabled,
    /// Leaf submission member declaration illegally declared fixed inner-family selections.
    UnexpectedInnerFamilySelection,
    /// Primary-submission irreversible-effect flag or required operation set violated the finality contract.
    InvalidIrreversibleOperationSet,
    /// `Compensable` declaration lacked `supports_idempotent_finalizer` or `supports_idempotent_compensation`.
    MissingCompensableHooks,
    /// Non-`Compensable` declaration set provisional finalizer or compensation hook flags.
    UnexpectedCompensableHooks {
        /// Declared finality mode forbidding provisional hooks.
        finality_mode: SubmissionFinalityMode,
    },
    /// `refusal_can_follow_own_effect` was set without `can_raise_post_admission_refusal && Compensable`.
    InvalidPostEffectRefusalDeclaration,
    /// Declared `crash_repetition_policy` disagreed with `finality_mode.default_crash_repetition_policy()`.
    CrashRepetitionPolicyMismatch {
        /// Required crash-repetition policy for `finality_mode`.
        expected_policy: SubmissionCrashRepetitionPolicy,
        /// Actual crash-repetition policy supplied.
        actual_policy: SubmissionCrashRepetitionPolicy,
    },
    /// Member declaration omitted one or more entries of `SUBMISSION_RECEIPT_FIELD_INHERITANCE`.
    IncompleteOutputFieldInheritance {
        /// Missing output property.
        missing_property: SubmissionOutputProperty,
    },
    /// Presented `TlsProfileDescriptor` form was not in `accepted_tls_profile_forms` (`XA-11`).
    TlsProfileFormNotAccepted {
        /// Presented TLS profile form descriptor.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
}

/// Boundary admission return type for [`SubmissionDeclarationDomain`].
pub type SubmissionDeclarationDomainAdmissionReturn =
    Result<SubmissionDeclarationDomain, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionEncodingVersion`].
pub type SubmissionEncodingVersionAdmissionReturn =
    Result<SubmissionEncodingVersion, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionIdentifier`].
pub type SubmissionIdentifierAdmissionReturn =
    Result<SubmissionIdentifier, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionFundingMode`].
pub type SubmissionFundingModeAdmissionReturn =
    Result<SubmissionFundingMode, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionDeclarationSetKind`].
pub type SubmissionDeclarationSetKindAdmissionReturn =
    Result<SubmissionDeclarationSetKind, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionFinalityMode`].
pub type SubmissionFinalityModeAdmissionReturn =
    Result<SubmissionFinalityMode, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionOperationKind`].
pub type SubmissionOperationKindAdmissionReturn =
    Result<SubmissionOperationKind, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionSlotIdentifier`].
pub type SubmissionSlotIdentifierAdmissionReturn =
    Result<SubmissionSlotIdentifier, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionPaymentClassForm`].
pub type SubmissionPaymentClassFormAdmissionReturn =
    Result<SubmissionPaymentClassForm, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionCrashRepetitionPolicy`].
pub type SubmissionCrashRepetitionPolicyAdmissionReturn =
    Result<SubmissionCrashRepetitionPolicy, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionSettlementStatus`].
pub type SubmissionSettlementStatusAdmissionReturn =
    Result<SubmissionSettlementStatus, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionOutputProperty`].
pub type SubmissionOutputPropertyAdmissionReturn =
    Result<SubmissionOutputProperty, SubmissionDeclarationError>;
/// Boundary admission return type for [`super::SubmissionInheritanceSource`].
pub type SubmissionInheritanceSourceAdmissionReturn =
    Result<super::interface_identifiers::SubmissionInheritanceSource, SubmissionDeclarationError>;
/// Boundary admission return type for [`SponsorshipEnvelopeFormDescriptor`].
pub type SponsorshipEnvelopeFormDescriptorAdmissionReturn =
    Result<SponsorshipEnvelopeFormDescriptor, SubmissionDeclarationError>;
/// Boundary admission return type for [`QuotaAllowanceFormDescriptor`].
pub type QuotaAllowanceFormDescriptorAdmissionReturn =
    Result<QuotaAllowanceFormDescriptor, SubmissionDeclarationError>;
/// Boundary admission return type for [`SubmissionReceiptFormDescriptor`].
pub type SubmissionReceiptFormDescriptorAdmissionReturn =
    Result<SubmissionReceiptFormDescriptor, SubmissionDeclarationError>;
