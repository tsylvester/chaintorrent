//! Public domain-separation, budget-ceiling, and canonical wire-size constants, closed submission identifiers, closed bounded form descriptors, output-field inheritance declarations, and standalone helper function types for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentFormDescriptor};

/// Domain-separation prefix (`26` bytes) framing unsigned sponsorship envelope preimages (`LC07`, `X33`).
pub const SPONSORSHIP_ENVELOPE_DOMAIN_TAG: &[u8] = b"CT-SPONSORSHIP-ENVELOPE-V1";

/// `NIST SP 800-185` `KMAC256` customization string (`45` bytes) for `keyed_digest` across owned submission products.
pub const SUBMISSION_DECLARATION_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.submission-declaration.digest.v1";

/// `NIST SP 800-185` `KMAC256` customization string (`37` bytes) for [`super::SubmissionDeduplicationKey::input_fingerprint`].
pub const SUBMISSION_DEDUP_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.submission-port.dedup.v1";

/// `NIST SP 800-185` `KMAC256` customization string (`41` bytes) for [`super::SubmissionOutcomeRecord::input_fingerprint`].
pub const SUBMISSION_OUTCOME_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.submission-outcome.digest.v1";

/// Inclusive minimum operational deadline in milliseconds (`100 ms`), refusing sub-handshake deadlines (`XA-11`).
pub const MIN_SUBMISSION_DEADLINE_MILLIS: u64 = 100;

/// Inclusive maximum operational deadline in milliseconds (`300_000 ms`, 5 minutes).
pub const MAX_SUBMISSION_DEADLINE_MILLIS: u64 = 300_000;

/// Inclusive minimum per-intent sponsorship units (`1`, `RO-01`, `LC07`).
pub const MIN_SPONSOR_UNITS: u64 = 1;

/// Inclusive maximum per-intent sponsorship units (`1_000_000_000_000`, `RO-01`, `LC07`).
pub const MAX_SPONSOR_UNITS: u64 = 1_000_000_000_000_u64;

/// Inclusive minimum account-level `QuotaAllowance` spend units (`1`, `LC07`).
pub const MIN_QUOTA_ALLOWANCE_UNITS: u64 = 1;

/// Inclusive maximum account-level `QuotaAllowance` spend units (`100_000_000_000_000`, `LC07`).
pub const MAX_QUOTA_ALLOWANCE_UNITS: u64 = 100_000_000_000_000_u64;

/// Inclusive minimum periodic quota window duration in seconds (`1`, `LC07`).
pub const MIN_QUOTA_PERIOD_DURATION_SECONDS: u64 = 1;

/// Inclusive maximum periodic quota window duration in seconds (`31_536_000`, 365 days, `LC07`).
pub const MAX_QUOTA_PERIOD_DURATION_SECONDS: u64 = 31_536_000_u64;

/// Inclusive maximum free-path sponsorable actions in [`super::QuotaAllowance`] (`25`, excluding `IntentActionKind::Lock`, `RO-02`).
pub const MAX_QUOTA_ALLOWED_ACTIONS: usize = 25;

/// Inclusive minimum canonical `V1` byte length of a `Base` [`super::SponsorshipEnvelope`] (`275`).
pub const MIN_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES: usize = 275;

/// Inclusive maximum canonical `V1` byte length of a `Base` [`super::SponsorshipEnvelope`] (`4_942`).
pub const MAX_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES: usize = 4_942;

/// Exact canonical `V1` byte length of a `Chain_PQ` [`super::SponsorshipEnvelope`] (`4_926`).
pub const PQ_SPONSORSHIP_ENVELOPE_ENCODED_BYTES: usize = 4_926;

/// Inclusive maximum canonical `V1` byte length across all [`super::SponsorshipEnvelope`] forms (`4_942`).
pub const MAX_SPONSORSHIP_ENVELOPE_ENCODED_BYTES: usize = 4_942;

/// Exact unsigned sponsorship-envelope preimage byte length on `Base` (`166`).
pub const BASE_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES: usize = 166;

/// Exact unsigned sponsorship-envelope preimage byte length on `Chain_PQ` (`254`).
pub const PQ_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES: usize = 254;

/// Inclusive minimum canonical `V1` byte length of a [`super::QuotaAllowance`] (`80`).
pub const MIN_QUOTA_ALLOWANCE_ENCODED_BYTES: usize = 80;

/// Inclusive maximum canonical `V1` byte length of a [`super::QuotaAllowance`] (`224`).
pub const MAX_QUOTA_ALLOWANCE_ENCODED_BYTES: usize = 224;

/// Exact canonical byte length of a `Base` [`super::SubmissionDeduplicationKey`] (`132`).
pub const BASE_DEDUP_KEY_ENCODED_BYTES: usize = 132;

/// Exact canonical byte length of a `Chain_PQ` [`super::SubmissionDeduplicationKey`] (`220`).
pub const PQ_DEDUP_KEY_ENCODED_BYTES: usize = 220;

/// Exact canonical `V1` byte length of a `Base` [`super::SubmissionReceipt`] (`219`).
pub const BASE_SUBMISSION_RECEIPT_ENCODED_BYTES: usize = 219;

/// Exact canonical `V1` byte length of a `Chain_PQ` [`super::SubmissionReceipt`] (`307`).
pub const PQ_SUBMISSION_RECEIPT_ENCODED_BYTES: usize = 307;

/// Inclusive maximum canonical `V1` byte length across all [`super::SubmissionReceipt`] forms (`307`).
pub const MAX_SUBMISSION_RECEIPT_ENCODED_BYTES: usize = 307;

/// Inclusive minimum canonical byte length of a [`super::SubmissionOutcomeRecord`] (`164`).
pub const MIN_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES: usize = 164;

/// Inclusive maximum canonical byte length of a [`super::SubmissionOutcomeRecord`] (`65_788`).
pub const MAX_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES: usize = 65_788;

/// Closed identifier typing every identifier and form-descriptor domain in [`super`] for boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionDeclarationDomain {
    /// Domain of [`SubmissionDeclarationDomain`] itself (`"domain"`, `1`).
    Domain,
    /// Domain of [`SubmissionEncodingVersion`] (`"encoding_version"`, `2`).
    EncodingVersion,
    /// Domain of [`SubmissionIdentifier`] (`"submission_member"`, `3`).
    SubmissionMember,
    /// Domain of [`SubmissionFundingMode`] (`"funding_mode"`, `4`).
    FundingMode,
    /// Domain of [`SubmissionDeclarationSetKind`] (`"declaration_set_kind"`, `5`).
    DeclarationSetKind,
    /// Domain of [`SubmissionFinalityMode`] (`"finality_mode"`, `6`).
    FinalityMode,
    /// Domain of [`SubmissionOperationKind`] (`"operation_kind"`, `7`).
    OperationKind,
    /// Domain of [`SubmissionSlotIdentifier`] (`"slot"`, `8`).
    Slot,
    /// Domain of [`SubmissionPaymentClassForm`] (`"payment_class_form"`, `9`).
    PaymentClassForm,
    /// Domain of [`SubmissionCrashRepetitionPolicy`] (`"crash_repetition_policy"`, `10`).
    CrashRepetitionPolicy,
    /// Domain of [`SponsorshipEnvelopeFormDescriptor`] (`"sponsorship_envelope_form"`, `11`).
    SponsorshipEnvelopeForm,
    /// Domain of [`QuotaAllowanceFormDescriptor`] (`"quota_allowance_form"`, `12`).
    QuotaAllowanceForm,
    /// Domain of [`SubmissionReceiptFormDescriptor`] (`"receipt_form"`, `13`).
    ReceiptForm,
    /// Domain of [`SubmissionSettlementStatus`] (`"settlement_status"`, `14`).
    SettlementStatus,
    /// Domain of [`SubmissionOutputProperty`] (`"output_property"`, `15`).
    OutputProperty,
    /// Domain of [`SubmissionInheritanceSource`] (`"inheritance_source"`, `16`).
    InheritanceSource,
}

/// Closed additive canonical binary encoding version prepended ahead of every owned submission product frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionEncodingVersion {
    /// Initial `1`-byte versioned big-endian canonical binary framing (`"v1"`, `1`).
    V1,
}

/// Closed submission-family member identifier (`RO-01`, `RO-02`, zero `Bundler` variant, zero mock variant).
///
/// # Examples
///
/// ```
/// // Covers: RO-01, RO-02, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
/// // Contract: SubmissionIdentifier enumerates self_funded, paymaster, and relayer in ascending wire-code order and refuses "bundler" and 0_u8.
/// // Arrange: all variants in SubmissionIdentifier::ALL plus invalid spelling "bundler" and reserved wire code 0_u8.
/// // Act: round-trip name and wire_code for every variant and attempt admission of "bundler" and 0_u8.
/// // Assert: every declared variant round-trips with ascending wire codes 1..=3, while "bundler" and 0_u8 fail closed.
/// use submission_port::declaration::{
///     SubmissionDeclarationDomain, SubmissionDeclarationError, SubmissionIdentifier,
/// };
///
/// // Arrange
/// let all = SubmissionIdentifier::ALL;
///
/// // Act
/// let names: Vec<&str> = all.iter().map(|v| v.name()).collect();
/// let codes: Vec<u8> = all.iter().map(|v| v.wire_code()).collect();
/// let bundler_refused = SubmissionIdentifier::try_from_name("bundler");
/// let zero_refused = SubmissionIdentifier::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(names, vec!["self_funded", "paymaster", "relayer"]);
/// assert_eq!(codes, vec![1_u8, 2_u8, 3_u8]);
/// assert_eq!(
///     SubmissionIdentifier::try_from_name("paymaster"),
///     Ok(SubmissionIdentifier::Paymaster)
/// );
/// assert_eq!(
///     SubmissionIdentifier::try_from_wire_code(3_u8),
///     Ok(SubmissionIdentifier::Relayer)
/// );
/// assert_eq!(
///     bundler_refused,
///     Err(SubmissionDeclarationError::UnknownIdentifierName {
///         domain: SubmissionDeclarationDomain::SubmissionMember,
///         unrecognized_name: "bundler".to_owned(),
///     })
/// );
/// assert_eq!(
///     zero_refused,
///     Err(SubmissionDeclarationError::UnknownWireCode {
///         domain: SubmissionDeclarationDomain::SubmissionMember,
///         wire_code: 0_u8,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionIdentifier {
    /// Direct self-funded submission member (`"self_funded"`, `1`).
    SelfFunded,
    /// Sponsored paymaster submission member (`"paymaster"`, `2`).
    Paymaster,
    /// Sponsored relayer submission member (`"relayer"`, `3`).
    Relayer,
}

/// Closed orthogonal submission funding-policy identifier (`RO-01`, `RO-02`, `LC07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionFundingMode {
    /// Direct account-funded submission admitting nonzero paid intents (`"self_funded"`, `1`).
    SelfFunded,
    /// Free-path sponsored submission refusing nonzero paid intents (`"sponsored"`, `2`).
    Sponsored,
}

/// Closed identifier typing empty required-set refusals on [`super::SubmissionMemberDeclaration::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionDeclarationSetKind {
    /// `accepted_chain_namespaces` (`"chain_namespaces"`, `1`).
    ChainNamespaces,
    /// `accepted_signed_intent_forms` (`"signed_intent_forms"`, `2`).
    SignedIntentForms,
    /// `accepted_tls_profile_forms` (`"tls_profile_forms"`, `3`).
    TlsProfileForms,
    /// `accepted_payment_classes` (`"payment_classes"`, `4`).
    PaymentClasses,
    /// `accepted_actions` (`"accepted_actions"`, `5`).
    AcceptedActions,
    /// `supported_operations` (`"supported_operations"`, `6`).
    SupportedOperations,
    /// `supported_confirmation_tiers` (`"confirmation_tiers"`, `7`).
    ConfirmationTiers,
    /// `emitted_outcome_record_versions` (`"outcome_record_versions"`, `8`).
    OutcomeRecordVersions,
}

/// Closed declared finality mode governing compensation, finalizer, refusal ordering, and crash repetition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionFinalityMode {
    /// Provisional reservation requiring both compensation and finalizer (`"compensable"`, `1`).
    Compensable,
    /// Irreversible on-chain broadcast commit without provisional hooks (`"terminal"`, `2`).
    Terminal,
    /// Read-only idempotent receipt confirmation (`"resumable"`, `3`).
    Resumable,
}

/// Closed submission operation classification (`LC-13`, `RO-01`, `RO-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionOperationKind {
    /// Submit a signed intent (`"submit_intent"`, `1`).
    SubmitIntent,
    /// Read-only receipt query (`"query_receipt"`, `2`).
    QueryReceipt,
    /// Compensate a provisional sponsorship reservation (`"compensate_provisional"`, `3`).
    CompensateProvisional,
    /// Finalize a provisional sponsorship reservation (`"finalize_provisional"`, `4`).
    FinalizeProvisional,
}

/// Closed submission call input-slot identifier (`X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionSlotIdentifier {
    /// Single-use signed-intent slot (`"signed_intent"`, `1`).
    SignedIntent,
    /// TLS 1.3 profile descriptor slot (`"tls_profile"`, `2`).
    TlsProfile,
    /// Sponsorship envelope slot (`"sponsorship_envelope"`, `3`).
    SponsorshipEnvelope,
    /// Quota allowance slot (`"quota_allowance"`, `4`).
    QuotaAllowance,
}

/// Closed payment-class form distinguishing zero-priced free path from nonzero paid intents (`RO-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionPaymentClassForm {
    /// Zero-priced free-path submission eligible for sponsorship (`"zero_priced_free_path"`, `1`).
    ZeroPricedFreePath,
    /// Nonzero paid intent settled in a native chain asset (`"nonzero_paid_native"`, `2`).
    NonzeroPaidNative,
    /// Nonzero paid intent settled in a contract token asset (`"nonzero_paid_contract_asset"`, `3`).
    NonzeroPaidContractAsset,
    /// Nonzero paid intent settled in a digest-identified asset (`"nonzero_paid_digest"`, `4`).
    NonzeroPaidDigest,
}

/// Closed crash-repetition recovery policy paired with [`SubmissionFinalityMode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionCrashRepetitionPolicy {
    /// Keyed durable lease and chain-state reconciliation (`"keyed_lease_reconciliation"`, `1`).
    KeyedLeaseReconciliation,
    /// Direct idempotent read-only retry (`"direct_idempotent_retry"`, `2`).
    DirectIdempotentRetry,
}

/// Closed objective chain/service settlement status carrying zero error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionSettlementStatus {
    /// Provisional sponsorship lock reserved (`"provisional_reserved"`, `1`).
    ProvisionalReserved,
    /// Transaction or operation broadcast committed (`"broadcast_committed"`, `2`).
    BroadcastCommitted,
    /// Transaction confirmed at target settlement tier (`"confirmed_at_tier"`, `3`).
    ConfirmedAtTier,
    /// Provisional reservation compensated (`"compensated"`, `4`).
    Compensated,
    /// Provisional reservation finalized (`"finalized"`, `5`).
    Finalized,
    /// Objective non-positive observed refusal state (`"observed_refusal"`, `6`).
    ObservedRefusal,
}

/// Closed submission receipt output-property identifier for output-field inheritance declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionOutputProperty {
    /// Target chain identifier (`"chain_id"`, `1`).
    ChainId,
    /// Authorizing acting identity (`"acting_identity"`, `2`).
    ActingIdentity,
    /// Explicit monotonic `IntentNonce` (`"intent_nonce"`, `3`).
    IntentNonce,
    /// Unsigned intent digest (`"unsigned_intent_digest"`, `4`).
    UnsignedIntentDigest,
    /// Selected submission route identifier (`"route_identifier"`, `5`).
    RouteIdentifier,
    /// Plan funding mode (`"funding_mode"`, `6`).
    FundingMode,
    /// Plan finality mode (`"finality_mode"`, `7`).
    FinalityMode,
    /// Achieved settlement tier (`"settlement_tier"`, `8`).
    SettlementTier,
}

/// Closed source identifier declaring where each [`SubmissionOutputProperty`] originates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionInheritanceSource {
    /// Inherited from the `SignedIntent` input slot (`"signed_intent_slot"`, `1`).
    SignedIntentSlot,
    /// Inherited from the `TlsProfile` input slot (`"tls_profile_slot"`, `2`).
    TlsProfileSlot,
    /// Inherited from the `SponsorshipEnvelope` input slot (`"sponsorship_envelope_slot"`, `3`).
    SponsorshipEnvelopeSlot,
    /// Inherited from the `QuotaAllowance` input slot (`"quota_allowance_slot"`, `4`).
    QuotaAllowanceSlot,
    /// Inherited from fixed pre-run plan parameters (`"plan_parameter"`, `5`).
    PlanParameter,
    /// Inherited from the selected member identifier (`"member_selection"`, `6`).
    MemberSelection,
}

/// Closed bounded form descriptor for [`super::SponsorshipEnvelope`] (`RO-01`, `LC07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SponsorshipEnvelopeFormDescriptor {
    /// Stage-1 `Base` `ERC-4337` paymaster sponsorship form (`"sponsorship_envelope_base_erc4337_paymaster"`, `1`).
    BaseErc4337Paymaster,
    /// Stage-2 `Chain_PQ` native `ML-DSA-87` sponsorship form (`"sponsorship_envelope_chain_pq_native_ml_dsa_87"`, `2`).
    ChainPqNativeMlDsa87,
}

/// Closed bounded form descriptor for [`super::QuotaAllowance`] (`LC07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuotaAllowanceFormDescriptor {
    /// Periodic spend-window quota form (`"quota_allowance_periodic_window"`, `1`).
    PeriodicWindow,
    /// Action-allowlist quota form (`"quota_allowance_allowed_actions"`, `2`).
    AllowedActions,
    /// Combined periodic-window and action-allowlist quota form (`"quota_allowance_periodic_allowed_actions"`, `3`).
    PeriodicAllowedActions,
}

/// Closed bounded form descriptor for [`super::SubmissionReceipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionReceiptFormDescriptor {
    /// Compensable provisional reservation receipt (`"submission_receipt_provisional_reservation"`, `1`).
    ProvisionalReservation,
    /// Terminal on-chain broadcast commit receipt (`"submission_receipt_on_chain_commit"`, `2`).
    OnChainCommit,
    /// Resumable confirmed settlement receipt (`"submission_receipt_confirmed_settlement"`, `3`).
    ConfirmedSettlement,
}

/// Binding between one receipt [`SubmissionOutputProperty`] and its [`SubmissionInheritanceSource`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubmissionOutputFieldInheritance {
    /// Output property emitted on [`super::SubmissionReceipt`].
    pub output_property: SubmissionOutputProperty,
    /// Declared source supplying `output_property`.
    pub source: SubmissionInheritanceSource,
}

/// Complete canonical receipt output-field inheritance bindings required on every [`super::SubmissionMemberDeclaration`].
pub const SUBMISSION_RECEIPT_FIELD_INHERITANCE: [SubmissionOutputFieldInheritance; 8] = [
    SubmissionOutputFieldInheritance {
        output_property: SubmissionOutputProperty::ChainId,
        source: SubmissionInheritanceSource::SignedIntentSlot,
    },
    SubmissionOutputFieldInheritance {
        output_property: SubmissionOutputProperty::ActingIdentity,
        source: SubmissionInheritanceSource::SignedIntentSlot,
    },
    SubmissionOutputFieldInheritance {
        output_property: SubmissionOutputProperty::IntentNonce,
        source: SubmissionInheritanceSource::SignedIntentSlot,
    },
    SubmissionOutputFieldInheritance {
        output_property: SubmissionOutputProperty::UnsignedIntentDigest,
        source: SubmissionInheritanceSource::SignedIntentSlot,
    },
    SubmissionOutputFieldInheritance {
        output_property: SubmissionOutputProperty::RouteIdentifier,
        source: SubmissionInheritanceSource::MemberSelection,
    },
    SubmissionOutputFieldInheritance {
        output_property: SubmissionOutputProperty::FundingMode,
        source: SubmissionInheritanceSource::PlanParameter,
    },
    SubmissionOutputFieldInheritance {
        output_property: SubmissionOutputProperty::FinalityMode,
        source: SubmissionInheritanceSource::PlanParameter,
    },
    SubmissionOutputFieldInheritance {
        output_property: SubmissionOutputProperty::SettlementTier,
        source: SubmissionInheritanceSource::PlanParameter,
    },
];

/// Standalone function type for [`super::signed_intent_single_use_form_descriptor`].
pub type SignedIntentSingleUseFormDescriptorFn =
    fn(SignedIntentFormDescriptor) -> SingleUseFormDescriptor;

/// Standalone function type for [`super::is_action_sponsorable_on_free_path`].
pub type IsActionSponsorableOnFreePathFn = fn(IntentActionKind) -> bool;
