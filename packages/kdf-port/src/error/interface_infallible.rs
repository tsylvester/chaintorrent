//! Narrowed pre-effect, post-custody, and protocol-refusal closed subsets and dedicated infallible-constructor parameter structs for [`super::KdfError`].

use boundary_wrappers::idempotency_primitives::{ObservedSettlementOutcome, StageIdempotencyKey};

use crate::declaration::{KdfDomainProfile, KdfIdentifier, KdfInputSlot};

use super::interface::{
    KdfDisposition, KdfReceiptFormMismatch, KdfUnconsumedInputs, OpaqueKdfMemberError,
};

/// Closed narrowed pre-effect subset of [`KdfDisposition`] where single-use secret inputs remain unconsumed (`CR-05@v2`, `CR-07@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-INFALLIBLE-UNSELECTED-IDENTIFIER, BRANCH-KDF-ERROR-INFALLIBLE-PRE-EFFECT-FAMILY-REFUSAL
/// // Contract: KdfPreEffectDisposition and KdfPreEffectProtocolRefusalKind enforce pre-effect lifecycle invariants at compile time across infallible KdfError::unselected_identifier and KdfError::pre_effect_protocol_refusal constructors.
/// // Arrange: KdfPreEffectDisposition::ValueRefusal, KdfPreEffectProtocolRefusalKind::LiveLeaseConflict, and empty KdfUnconsumedInputs.
/// // Act: construct unselected-identifier and protocol-refusal KdfError values infallibly and inspect disposition, member, suite projection, and refusal_kind.
/// // Assert: unselected_identifier fixes member() to None while projecting Blake3Keyed suite identifier, and pre_effect_protocol_refusal maps LiveLeaseConflict onto ValueRefusal.
/// use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier};
/// use kdf_port::error::{
///     KdfDisposition, KdfError, KdfPreEffectDisposition, KdfPreEffectProtocolRefusalKind,
///     KdfPreEffectProtocolRefusalParams, KdfRefusalKind, KdfUnconsumedInputs,
///     KdfUnselectedIdentifierErrorParams,
/// };
/// use protocol_products::compatibility_suite::SuiteKdfIdentifier;
///
/// // Arrange
/// let pre_effect = KdfPreEffectDisposition::ValueRefusal;
/// let protocol_kind = KdfPreEffectProtocolRefusalKind::LiveLeaseConflict;
///
/// // Act
/// let unselected = KdfError::unselected_identifier(KdfUnselectedIdentifierErrorParams {
///     disposition: pre_effect,
///     identifier: KdfIdentifier::Blake3Keyed,
///     domain_profile: None,
///     stage_key: None,
///     unconsumed_inputs: KdfUnconsumedInputs::empty(),
/// });
/// let conflict = KdfError::pre_effect_protocol_refusal(KdfPreEffectProtocolRefusalParams {
///     disposition: pre_effect,
///     member: Some(KdfIdentifier::Kmac256),
///     domain_profile: Some(KdfDomainProfile::PublisherRoot),
///     stage_key: None,
///     refusal_kind: protocol_kind,
///     unconsumed_inputs: KdfUnconsumedInputs::empty(),
/// });
///
/// // Assert
/// assert_eq!(pre_effect.name(), "value_refusal");
/// assert_eq!(unselected.disposition(), KdfDisposition::ValueRefusal);
/// assert_eq!(unselected.member(), None);
/// assert_eq!(
///     unselected.suite_kdf_identifier(),
///     Some(SuiteKdfIdentifier::Blake3Keyed)
/// );
/// assert_eq!(
///     unselected.refusal_kind(),
///     Some(KdfRefusalKind::UnselectedIdentifier)
/// );
/// assert_eq!(protocol_kind.name(), "live_lease_conflict");
/// assert_eq!(
///     conflict.refusal_kind(),
///     Some(KdfRefusalKind::LiveLeaseConflict)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfPreEffectDisposition {
    /// Payload or receipt refusal with zero irreversible side effects performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible side effect enters in-flight durable store custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Closed narrowed post-custody subset of [`KdfDisposition`] where single-use secret custody has already transferred (`CR-05@v2`, `CR-07@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfPostCustodyDisposition {
    /// Observed failure after an effect settled in durable store custody (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Closed narrowed subset of [`super::KdfRefusalKind`] admitting pre-effect single-use recovery with optional member attribution (`CR-05@v2`, `CR-07@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfPreEffectProtocolRefusalKind {
    /// Stage idempotency key is currently leased in flight by another holder (`"live_lease_conflict"`).
    LiveLeaseConflict,
    /// Retry under an existing stage idempotency key carried mismatched input fingerprints (`"key_payload_mismatch"`).
    KeyPayloadMismatch,
    /// Retry attempted to claim a single-use output product already delivered and erased (`"already_claimed_single_use_output"`).
    AlreadyClaimedSingleUseOutput,
}

/// Move-only infallible-constructor parameters for [`super::KdfError::unselected_identifier`] (`CR-05@v2`, `CR-07@v2`).
#[derive(Debug)]
pub struct KdfUnselectedIdentifierErrorParams {
    /// Narrowed pre-effect failure disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: KdfPreEffectDisposition,
    /// Unselected closed KDF member identifier (`member` is fixed to `None` on [`super::KdfError`]).
    pub identifier: KdfIdentifier,
    /// Optional KDF domain profile context.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional stage or inner-call idempotency key context.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Move-only unconsumed single-use key inputs returned on pre-effect refusal.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Move-only infallible-constructor parameters for [`super::KdfError::receipt_form_refusal`] (`CR-05@v2`, `CR-07@v2`).
#[derive(Debug)]
pub struct KdfReceiptFormRefusalErrorParams {
    /// Narrowed pre-effect failure disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: KdfPreEffectDisposition,
    /// Optional active KDF member identifier.
    pub member: Option<KdfIdentifier>,
    /// Optional KDF domain profile context.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional stage or inner-call idempotency key context.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Input slot against which the receipt-form refusal was raised.
    pub expected_slot: KdfInputSlot,
    /// Structured receipt-form mismatch diagnostic.
    pub mismatch: KdfReceiptFormMismatch,
    /// Move-only unconsumed single-use key inputs returned on pre-effect refusal.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Move-only infallible-constructor parameters for [`super::KdfError::pre_effect_protocol_refusal`] (`CR-05@v2`, `CR-07@v2`).
#[derive(Debug)]
pub struct KdfPreEffectProtocolRefusalParams {
    /// Narrowed pre-effect failure disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: KdfPreEffectDisposition,
    /// Optional active KDF member identifier.
    pub member: Option<KdfIdentifier>,
    /// Optional KDF domain profile context.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional stage or inner-call idempotency key context.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Narrowed pre-effect protocol refusal kind (`LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`).
    pub refusal_kind: KdfPreEffectProtocolRefusalKind,
    /// Move-only unconsumed single-use key inputs returned on pre-effect refusal.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Move-only infallible-constructor parameters for [`super::KdfError::replayed_failure`] (`CR-05@v2`, `CR-07@v2`).
#[derive(Debug)]
pub struct KdfReplayedFailureErrorParams {
    /// Concrete-independent failure disposition associated with the replayed outcome record.
    pub disposition: KdfDisposition,
    /// Optional active KDF member identifier.
    pub member: Option<KdfIdentifier>,
    /// Optional KDF domain profile context.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional stage or inner-call idempotency key context.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Narrowed data-only observed-settlement outcome record (`unconsumed_inputs` is fixed to empty).
    pub outcome: ObservedSettlementOutcome,
}

/// Move-only infallible-constructor parameters for [`super::KdfError::pre_effect_member_source`] (`CR-05@v2`, `CR-07@v2`).
#[derive(Debug)]
pub struct KdfPreEffectMemberErrorParams {
    /// Narrowed pre-effect failure disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: KdfPreEffectDisposition,
    /// Required active KDF member identifier that raised the concrete member error.
    pub member: KdfIdentifier,
    /// Optional KDF domain profile context.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional stage or inner-call idempotency key context.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Uniquely owned thread-safe opaque concrete member error source.
    pub source: OpaqueKdfMemberError,
    /// Move-only unconsumed single-use key inputs returned on pre-effect failure.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Move-only infallible-constructor parameters for [`super::KdfError::post_custody_member_source`] (`CR-05@v2`, `CR-07@v2`).
#[derive(Debug)]
pub struct KdfPostCustodyMemberErrorParams {
    /// Narrowed post-custody failure disposition (`SettledPostEffect` or `AmbiguousInFlight`).
    pub disposition: KdfPostCustodyDisposition,
    /// Required active KDF member identifier that raised the concrete member error.
    pub member: KdfIdentifier,
    /// Optional KDF domain profile context.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional stage or inner-call idempotency key context.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Uniquely owned thread-safe opaque concrete member error source (`unconsumed_inputs` is fixed to empty).
    pub source: OpaqueKdfMemberError,
}
