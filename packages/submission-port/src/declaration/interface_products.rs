//! Public deduplication key, owned boundary products (`SponsorshipEnvelope`, `QuotaAllowance`, `SubmissionReceipt`), additive-versioned data-only `SubmissionOutcomeRecord`, typed views, parameter records, and return aliases for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, ObservedSettlementOutcome, SettledOutputSlot, SettlementOutcomeEnvelope,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, IntentActionKind, IntentNonce};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface_error::SubmissionDeclarationError;
use super::interface_identifiers::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionReceiptFormDescriptor,
    SubmissionSettlementStatus,
};

/// Borrowed `KMAC256` keying parameters for [`SubmissionDeduplicationKey::input_fingerprint`] and [`SubmissionOutcomeRecord::input_fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionFingerprintParams<'a> {
    /// Keying material slice delegated to [`InputFingerprint::from_components`].
    pub digest_key: &'a [u8],
}

/// Two-arm `InputFingerprint` return alias for deduplication keys and outcome records.
pub type SubmissionFingerprintReturn = Result<InputFingerprint, SubmissionDeclarationError>;

/// Two-arm `64`-byte `KMAC256` keyed-digest return alias for owned submission boundary products.
pub type SubmissionKeyedDigestReturn = Result<KeyedDigest, SubmissionDeclarationError>;

/// Two-arm canonical binary encoding return alias for deduplication keys and outcome records.
pub type SubmissionCanonicalBytesReturn = Result<Vec<u8>, SubmissionDeclarationError>;

/// Constructor parameters for [`SubmissionDeduplicationKey::try_new`] (`X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubmissionDeduplicationKeyConstructorParams {
    /// Target `CAIP-2` chain identifier (`eip155:<id>` or `chainpq:<id>`).
    pub chain_id: Caip2ChainId,
    /// Authorizing acting identity principal matching `chain_id.namespace()`.
    pub acting_identity: PrincipalId,
    /// Target contract principal matching `chain_id.namespace()`.
    pub target_contract: PrincipalId,
    /// Closed signed-intent action kind (`LC-13`).
    pub action_kind: IntentActionKind,
    /// Explicit monotonic account `IntentNonce` (`X33`, never signature bytes).
    pub intent_nonce: IntentNonce,
    /// Non-zero intent expiration timestamp in Unix seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Non-zero `64`-byte signature-independent unsigned intent commitment.
    pub unsigned_intent_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Two-arm return type for [`SubmissionDeduplicationKey::try_new`], [`SubmissionDeduplicationKey::from_signed_intent_view`], and [`SubmissionDeduplicationKey::decode_canonical`].
pub type SubmissionDeduplicationKeyTryNewReturn =
    Result<SubmissionDeduplicationKey, SubmissionDeclarationError>;

/// Signature-byte-independent explicit-`IntentNonce` deduplication identity (`X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, X33, BRANCH-DEDUP-KEY-VALID, BRANCH-DEDUP-KEY-ENCODE-CANONICAL, BRANCH-DEDUP-KEY-DECODE-VALID, BRANCH-DEDUP-KEY-FINGERPRINT
/// // Contract: SubmissionDeduplicationKey::from_signed_intent_view produces identical keys across distinct signatures, round-trips canonically at 132 bytes on Base, and derives an InputFingerprint.
/// // Arrange: two EvmSignedIntentView instances identical in unsigned fields with distinct signature_bytes.
/// // Act: derive SubmissionDeduplicationKey for both views, encode_canonical, decode_canonical, and compute input_fingerprint.
/// // Assert: both keys are equal, canonical encoding length is BASE_DEDUP_KEY_ENCODED_BYTES (132), decode_canonical equals the original key, and input_fingerprint matches across both keys.
/// use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
/// use protocol_products::intent_and_voucher_forms::{
///     EIP712_HASH_BYTES, EvmSignedIntentView, IntentActionKind, IntentNonce,
///     IntentNonceConstructorParams, MAX_SECP256K1_SIGNATURE_BYTES, SignedIntentView,
/// };
/// use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
/// use submission_port::declaration::{
///     BASE_DEDUP_KEY_ENCODED_BYTES, SubmissionDeclarationError, SubmissionDeduplicationKey,
///     SubmissionFingerprintParams,
/// };
///
/// // Arrange
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 17,
/// })
/// .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
/// let first_evm = EvmSignedIntentView {
///     chain_id: 8_453,
///     target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     action_kind: IntentActionKind::Grant,
///     intent_nonce,
///     expires_at_unix_seconds: 1_900_000_600,
///     eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
///     eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
///     call_payload: vec![0xAA, 0xBB],
///     signer_scheme: SignatureSchemeId::Secp256k1,
///     signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
/// };
/// let mut second_evm = first_evm.clone();
/// second_evm.signature_bytes = vec![0x99_u8; MAX_SECP256K1_SIGNATURE_BYTES];
///
/// // Act
/// let first_key =
///     SubmissionDeduplicationKey::from_signed_intent_view(&SignedIntentView::EvmEip712(first_evm))?;
/// let second_key =
///     SubmissionDeduplicationKey::from_signed_intent_view(&SignedIntentView::EvmEip712(second_evm))?;
/// let encoded = first_key.encode_canonical()?;
/// let decoded = SubmissionDeduplicationKey::decode_canonical(&encoded)?;
/// let fp = first_key.input_fingerprint(SubmissionFingerprintParams {
///     digest_key: b"chaintorrent-doc-dedup-key",
/// })?;
/// let fp_second = second_key.input_fingerprint(SubmissionFingerprintParams {
///     digest_key: b"chaintorrent-doc-dedup-key",
/// })?;
///
/// // Assert
/// assert_eq!(first_key, second_key);
/// assert_eq!(encoded.len(), BASE_DEDUP_KEY_ENCODED_BYTES);
/// assert_eq!(decoded, first_key);
/// assert_eq!(fp, fp_second);
/// # Ok::<(), SubmissionDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubmissionDeduplicationKey {
    pub(super) chain_id: Caip2ChainId,
    pub(super) acting_identity: PrincipalId,
    pub(super) target_contract: PrincipalId,
    pub(super) action_kind: IntentActionKind,
    pub(super) intent_nonce: IntentNonce,
    pub(super) expires_at_unix_seconds: u64,
    pub(super) unsigned_intent_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Decoded typed view for [`SponsorshipEnvelope`] (`RO-01`, `LC07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SponsorshipEnvelopeView {
    /// Target `CAIP-2` chain identifier aligned with [`SponsorshipEnvelopeFormDescriptor::caip2_namespace`].
    pub chain_id: Caip2ChainId,
    /// Fee-sponsor principal distinct from `beneficiary_principal` (`LC07`).
    pub sponsor_principal: PrincipalId,
    /// Authorizing beneficiary principal distinct from `sponsor_principal` (`LC07`).
    pub beneficiary_principal: PrincipalId,
    /// Explicit monotonic account `IntentNonce` (`X33`).
    pub intent_nonce: IntentNonce,
    /// Non-zero `64`-byte unsigned intent digest bound by this sponsorship envelope.
    pub unsigned_intent_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Bounded sponsorship spend ceiling (`MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS`).
    pub max_sponsor_units: u64,
    /// Non-zero sponsorship expiration timestamp in Unix seconds (`>= 1`).
    pub valid_until_unix_seconds: u64,
    /// Sponsor signature scheme admitted by the form descriptor.
    pub sponsor_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte sponsor public-key commitment.
    pub sponsor_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero sponsor signature bytes sized within `signature_byte_bounds_for_scheme(sponsor_scheme)`.
    pub sponsor_signature: Vec<u8>,
}

/// Form-encoder constructor parameters for [`SponsorshipEnvelope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SponsorshipEnvelopeConstructorParams {
    /// Target closed sponsorship envelope form descriptor.
    pub form_descriptor: SponsorshipEnvelopeFormDescriptor,
    /// Typed sponsorship envelope view validated and canonically encoded.
    pub view: SponsorshipEnvelopeView,
}

/// Receipt-decoder conformance parameters for [`SponsorshipEnvelope::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SponsorshipEnvelopeReceiptParams {
    /// Expected sponsorship envelope form descriptor accepted by the consumer.
    pub accepted_form: SponsorshipEnvelopeFormDescriptor,
}

/// Two-arm form-encoder return type for [`SponsorshipEnvelope::try_new`].
pub type SponsorshipEnvelopeTryNewReturn = Result<SponsorshipEnvelope, SubmissionDeclarationError>;
/// Two-arm receipt-decoder return type for [`SponsorshipEnvelope::decode_receipt`].
pub type SponsorshipEnvelopeDecodeReceiptReturn =
    Result<SponsorshipEnvelopeView, SubmissionDeclarationError>;
/// Two-arm unsigned sponsorship-envelope preimage return type for [`SponsorshipEnvelopeView::encode_unsigned_envelope_frame`].
pub type UnsignedSponsorshipFrameReturn = Result<Vec<u8>, SubmissionDeclarationError>;

/// Owned canonical sponsorship-envelope boundary product (`RO-01`, `LC07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SponsorshipEnvelope {
    pub(super) form_descriptor: SponsorshipEnvelopeFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Periodic spend-window configuration embedded in periodic [`QuotaAllowance`] forms (`LC07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuotaPeriodicWindow {
    /// Period duration in seconds (`MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS`).
    pub period_duration_seconds: u64,
    /// Periodic spend limit (`MIN_QUOTA_ALLOWANCE_UNITS..=total_spend_limit_units`).
    pub period_spend_limit_units: u64,
    /// Remaining periodic spend units (`<= period_spend_limit_units`).
    pub period_remaining_units: u64,
    /// Non-zero periodic reset timestamp in Unix seconds (`>= 1`).
    pub period_reset_at_unix_seconds: u64,
}

/// Typed view variant for [`QuotaAllowanceFormDescriptor::PeriodicWindow`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeriodicWindowQuotaView {
    /// Target `CAIP-2` chain identifier.
    pub chain_id: Caip2ChainId,
    /// Fee-allowance granter principal distinct from `grantee_principal`.
    pub granter_principal: PrincipalId,
    /// Fee-allowance grantee principal distinct from `granter_principal`.
    pub grantee_principal: PrincipalId,
    /// Total spend limit (`MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS`).
    pub total_spend_limit_units: u64,
    /// Remaining total spend units (`<= total_spend_limit_units`).
    pub remaining_units: u64,
    /// Non-zero quota expiration timestamp in Unix seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Periodic spend window parameters.
    pub periodic_window: QuotaPeriodicWindow,
}

/// Typed view variant for [`QuotaAllowanceFormDescriptor::AllowedActions`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AllowedActionsQuotaView {
    /// Target `CAIP-2` chain identifier.
    pub chain_id: Caip2ChainId,
    /// Fee-allowance granter principal distinct from `grantee_principal`.
    pub granter_principal: PrincipalId,
    /// Fee-allowance grantee principal distinct from `granter_principal`.
    pub grantee_principal: PrincipalId,
    /// Total spend limit (`MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS`).
    pub total_spend_limit_units: u64,
    /// Remaining total spend units (`<= total_spend_limit_units`).
    pub remaining_units: u64,
    /// Non-zero quota expiration timestamp in Unix seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Non-empty free-path sponsorable action allowlist (`1..=MAX_QUOTA_ALLOWED_ACTIONS`, excluding `Lock`).
    pub allowed_actions: BTreeSet<IntentActionKind>,
}

/// Typed view variant for [`QuotaAllowanceFormDescriptor::PeriodicAllowedActions`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeriodicAllowedActionsQuotaView {
    /// Target `CAIP-2` chain identifier.
    pub chain_id: Caip2ChainId,
    /// Fee-allowance granter principal distinct from `grantee_principal`.
    pub granter_principal: PrincipalId,
    /// Fee-allowance grantee principal distinct from `granter_principal`.
    pub grantee_principal: PrincipalId,
    /// Total spend limit (`MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS`).
    pub total_spend_limit_units: u64,
    /// Remaining total spend units (`<= total_spend_limit_units`).
    pub remaining_units: u64,
    /// Non-zero quota expiration timestamp in Unix seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Periodic spend window parameters.
    pub periodic_window: QuotaPeriodicWindow,
    /// Non-empty free-path sponsorable action allowlist (`1..=MAX_QUOTA_ALLOWED_ACTIONS`, excluding `Lock`).
    pub allowed_actions: BTreeSet<IntentActionKind>,
}

/// Closed typed view projected from or encoded into a [`QuotaAllowance`] (`LC07`, `RO-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum QuotaAllowanceView {
    /// Periodic spend-window quota view ([`QuotaAllowanceFormDescriptor::PeriodicWindow`]).
    PeriodicWindow(PeriodicWindowQuotaView),
    /// Action-allowlist quota view ([`QuotaAllowanceFormDescriptor::AllowedActions`]).
    AllowedActions(AllowedActionsQuotaView),
    /// Combined periodic-window and action-allowlist quota view ([`QuotaAllowanceFormDescriptor::PeriodicAllowedActions`]).
    PeriodicAllowedActions(PeriodicAllowedActionsQuotaView),
}

/// Form-encoder constructor parameters for [`QuotaAllowance::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct QuotaAllowanceConstructorParams {
    /// Target closed quota allowance form descriptor.
    pub form_descriptor: QuotaAllowanceFormDescriptor,
    /// Typed quota allowance view matching `form_descriptor`.
    pub view: QuotaAllowanceView,
}

/// Receipt-decoder conformance parameters for [`QuotaAllowance::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuotaAllowanceReceiptParams {
    /// Expected quota allowance form descriptor accepted by the consumer.
    pub accepted_form: QuotaAllowanceFormDescriptor,
}

/// Action-eligibility check parameters for [`QuotaAllowance::admits_action`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuotaActionCheckParams {
    /// Action kind checked against free-path policy and any quota allowlist.
    pub action_kind: IntentActionKind,
}

/// Checked-debit parameters for [`QuotaAllowance::checked_debit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuotaDebitParams {
    /// Action kind being debited.
    pub action_kind: IntentActionKind,
    /// Positive sponsorship units to debit (`>= 1`).
    pub units: u64,
    /// Current caller Unix timestamp in seconds (`< expires_at_unix_seconds`).
    pub now_unix_seconds: u64,
}

/// Two-arm form-encoder and debit return type for [`QuotaAllowance`].
pub type QuotaAllowanceTryNewReturn = Result<QuotaAllowance, SubmissionDeclarationError>;
/// Two-arm receipt-decoder return type for [`QuotaAllowance::decode_receipt`].
pub type QuotaAllowanceDecodeReceiptReturn = Result<QuotaAllowanceView, SubmissionDeclarationError>;
/// Two-arm action-admission return type for [`QuotaAllowance::admits_action`].
pub type QuotaActionAdmitReturn = Result<bool, SubmissionDeclarationError>;

/// Owned canonical `LC07` `QuotaAllowance` boundary product (`LC07`, `RO-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct QuotaAllowance {
    pub(super) form_descriptor: QuotaAllowanceFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`SubmissionReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionReceiptView {
    /// Selected submission route member identifier.
    pub identifier: SubmissionIdentifier,
    /// Plan funding mode (`SelfFunded` vs `Sponsored`).
    pub funding_mode: SubmissionFundingMode,
    /// Declared finality mode matching [`SubmissionReceiptFormDescriptor::finality_mode`].
    pub finality_mode: SubmissionFinalityMode,
    /// Objective positive settlement status admitted by the receipt form descriptor.
    pub settlement_status: SubmissionSettlementStatus,
    /// Achieved settlement confirmation tier.
    pub settlement_tier: SettlementTierIdentifier,
    /// Signature-byte-independent deduplication key (`X33`).
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Non-zero `64`-byte signature-independent transaction or operation identifier (`X33`).
    pub tx_or_operation_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero settlement timestamp in Unix milliseconds (`>= 1`).
    pub settled_at_unix_millis: u64,
    /// Consumed sponsorship units (`0` under `SelfFunded`, `<= MAX_SPONSOR_UNITS` under `Sponsored`).
    pub sponsorship_units_consumed: u64,
}

/// Form-encoder constructor parameters for [`SubmissionReceipt::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionReceiptConstructorParams {
    /// Target closed submission receipt form descriptor.
    pub form_descriptor: SubmissionReceiptFormDescriptor,
    /// Typed submission receipt view validated and canonically encoded.
    pub view: SubmissionReceiptView,
}

/// Receipt-decoder conformance parameters for [`SubmissionReceipt::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionReceiptReceiptParams {
    /// Expected submission receipt form descriptor accepted by the consumer.
    pub accepted_form: SubmissionReceiptFormDescriptor,
}

/// Output-slot wrapping parameters for [`SubmissionReceipt::to_settled_output_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReceiptOutputSlotParams {
    /// Zero-based output slot index for [`SettledOutputSlot`].
    pub slot_index: u16,
}

/// Two-arm form-encoder return type for [`SubmissionReceipt::try_new`].
pub type SubmissionReceiptTryNewReturn = Result<SubmissionReceipt, SubmissionDeclarationError>;
/// Two-arm receipt-decoder return type for [`SubmissionReceipt::decode_receipt`].
pub type SubmissionReceiptDecodeReceiptReturn =
    Result<SubmissionReceiptView, SubmissionDeclarationError>;
/// Two-arm output-slot conversion return type for [`SubmissionReceipt::to_settled_output_slot`].
pub type SettledOutputSlotReturn = Result<SettledOutputSlot, SubmissionDeclarationError>;

/// Owned canonical positive-settlement submission receipt boundary product.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionReceipt {
    pub(super) form_descriptor: SubmissionReceiptFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Closed two-arm data-only payload embedded in [`SubmissionOutcomeRecord`] (zero stored errors or codes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionOutcomePayload {
    /// Positive settled submission receipt.
    SettledReceipt(SubmissionReceipt),
    /// Objective external-service settlement observation (`ObservedSettlementOutcome`).
    ObservedSettlement(ObservedSettlementOutcome),
}

/// Constructor parameters for [`SubmissionOutcomeRecord::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionOutcomeRecordConstructorParams {
    /// Additive settlement outcome-record schema version.
    pub record_version: SettlementOutcomeRecordVersion,
    /// Selected submission route member identifier.
    pub identifier: SubmissionIdentifier,
    /// Signature-byte-independent deduplication key (`X33`).
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Strictly data-only settlement outcome payload.
    pub payload: SubmissionOutcomePayload,
}

/// Envelope-narrowing constructor parameters for [`SubmissionOutcomeRecord::from_outcome_envelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionOutcomeFromEnvelopeParams {
    /// Selected submission route member identifier.
    pub identifier: SubmissionIdentifier,
    /// Signature-byte-independent deduplication key (`X33`).
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Expected [`SubmissionReceiptFormDescriptor`] when narrowing `OutputProducts`.
    pub receipt_form: SubmissionReceiptFormDescriptor,
    /// Validated durable [`SettlementOutcomeEnvelope`] narrowed via `into_narrowing`.
    pub envelope: SettlementOutcomeEnvelope,
}

/// Two-arm return type for [`SubmissionOutcomeRecord::try_new`], [`SubmissionOutcomeRecord::from_outcome_envelope`], and [`SubmissionOutcomeRecord::decode_canonical`].
pub type SubmissionOutcomeRecordTryNewReturn =
    Result<SubmissionOutcomeRecord, SubmissionDeclarationError>;

/// Additive-versioned, strictly data-only submission settlement outcome record (`X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionOutcomeRecord {
    pub(super) record_version: SettlementOutcomeRecordVersion,
    pub(super) identifier: SubmissionIdentifier,
    pub(super) deduplication_key: SubmissionDeduplicationKey,
    pub(super) payload: SubmissionOutcomePayload,
}
