//! Concrete-independent failure dispositions, refusal kinds and details, opaque member-source aliases, closed causes, move-only single-use recovery payloads, and family error types for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;
use protocol_products::capsule_and_key_forms::SingleUseEncapsulatedKeyProduct;
use protocol_products::credential_forms::{
    IssuanceSecretProduct, ReissueWitnessProduct, SingleUseCredentialProduct,
};

use crate::declaration::{KemIdentifier, KemInputSlot, KemOperation};

/// Concrete-independent failure disposition classifying every [`KemError`] by side-effect custody and pre-effect single-use input recovery eligibility.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-CLASSIFICATION-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-DISPOSITION-PRE-EFFECT-ADMITS-RECOVERY, BRANCH-DISPOSITION-POST-OR-IN-FLIGHT-NO-RECOVERY, BRANCH-CLOSED-SET-ORDER
/// // Contract: KemDisposition orders ALL strictly ascending, formats canonical snake-case spellings via Display, and admits pre-effect single-use recovery exclusively on ValueRefusal and PreEffectFailure.
/// // Arrange: all four closed KemDisposition variants from KemDisposition::ALL.
/// // Act: inspect name(), Display text, is_pre_effect(), admits_single_use_recovery(), and pairwise Ord ordering.
/// // Assert: spellings match canonical literals, ValueRefusal and PreEffectFailure return true, SettledPostEffectFailure and AmbiguousInFlightFailure return false, and ALL is strictly ascending.
/// use kem_port::error::KemDisposition;
///
/// // Arrange
/// let [value_refusal, pre_effect, settled_post, ambiguous_in_flight] = KemDisposition::ALL;
///
/// // Act
/// let names = KemDisposition::ALL.map(KemDisposition::name);
/// let pre_flags = KemDisposition::ALL.map(KemDisposition::is_pre_effect);
/// let recovery_flags = KemDisposition::ALL.map(KemDisposition::admits_single_use_recovery);
///
/// // Assert
/// assert_eq!(
///     names,
///     [
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// assert_eq!(value_refusal.to_string(), "value_refusal");
/// assert_eq!(pre_flags, [true, true, false, false]);
/// assert_eq!(recovery_flags, [true, true, false, false]);
/// assert!(value_refusal < pre_effect);
/// assert!(pre_effect < settled_post);
/// assert!(settled_post < ambiguous_in_flight);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemDisposition {
    /// Payload, receipt, or Stage-level refusal with zero irreversible side effects performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure occurring before any irreversible side effect enters in-flight store custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure occurring after an irreversible side effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure occurring while an irreversible side effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Closed family-level refusal-detail classification identifier without wire codes or stored error persistence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemRefusalKind {
    /// Pre-decode receipt form or stage-scope refusal (`"receipt_form_refusal"`, admits single-use recovery).
    ReceiptFormRefusal,
    /// Family call requested a [`KemIdentifier`] absent from wired port members (`"unselected_identifier"`, admits single-use recovery).
    UnselectedIdentifier,
    /// Replayed data-only settled failure outcome record (`"replayed_failure"`, no single-use wrapper remaining).
    ReplayedFailure,
    /// Concurrent active idempotency lease conflict (`"live_lease_conflict"`, admits single-use recovery).
    LiveLeaseConflict,
    /// Reused idempotency key arrived with a mismatched input fingerprint (`"key_payload_mismatch"`, admits single-use recovery).
    KeyPayloadMismatch,
    /// Committed single-use claim-once output was already delivered and erased (`"already_claimed_single_use_output"`, no single-use wrapper remaining).
    AlreadyClaimedSingleUseOutput,
}

/// Closed two-arm classifier naming whether a [`KemErrorCause`] carries an opaque member error source or a [`KemRefusalDetail`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemErrorCauseKind {
    /// Uniquely owned opaque concrete member error source (`"member_source"`).
    MemberSource,
    /// Closed family-level refusal detail where no live member error exists (`"refusal_detail"`).
    RefusalDetail,
}

/// Closed identifier classifying the four move-only single-use product wrappers recoverable inside [`KemUnconsumedInput`].
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-CLASSIFICATION-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-SINGLE-USE-PRODUCT-KIND-CUSTODY-PROTECTED, BRANCH-SINGLE-USE-PRODUCT-KIND-MEMORY-ONLY
/// // Contract: KemSingleUseProductKind maps IssuanceSecret onto CustodyProtected IssuanceSecret material and maps Credential, ReissueWitness, and EncapsulatedKey onto MemoryOnly secret material kinds.
/// // Arrange: all four closed KemSingleUseProductKind variants from KemSingleUseProductKind::ALL.
/// // Act: project name(), secret_material_kind(), and secret_custody_class() across all four variants.
/// // Assert: IssuanceSecret resolves to CustodyProtected while Credential, ReissueWitness, and EncapsulatedKey resolve to MemoryOnly with their canonical SecretMaterialKind mappings.
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use kem_port::error::KemSingleUseProductKind;
///
/// // Arrange
/// let [issuance_secret, credential, witness, encapsulated_key] = KemSingleUseProductKind::ALL;
///
/// // Act
/// let materials = KemSingleUseProductKind::ALL.map(KemSingleUseProductKind::secret_material_kind);
/// let classes = KemSingleUseProductKind::ALL.map(KemSingleUseProductKind::secret_custody_class);
///
/// // Assert
/// assert_eq!(issuance_secret.name(), "issuance_secret");
/// assert_eq!(credential.name(), "single_use_credential");
/// assert_eq!(witness.name(), "reissue_witness");
/// assert_eq!(encapsulated_key.name(), "single_use_encapsulated_key");
/// assert_eq!(
///     materials,
///     [
///         SecretMaterialKind::IssuanceSecret,
///         SecretMaterialKind::DecryptedCredential,
///         SecretMaterialKind::ProtocolWitness,
///         SecretMaterialKind::DerivedKeyMaterial,
///     ]
/// );
/// assert_eq!(
///     classes,
///     [
///         SecretCustodyClass::CustodyProtected,
///         SecretCustodyClass::MemoryOnly,
///         SecretCustodyClass::MemoryOnly,
///         SecretCustodyClass::MemoryOnly,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemSingleUseProductKind {
    /// Move-only custody-protected [`IssuanceSecretProduct`] (`"issuance_secret"`).
    IssuanceSecret,
    /// Move-only memory-only [`SingleUseCredentialProduct`] (`"single_use_credential"`).
    Credential,
    /// Move-only memory-only [`ReissueWitnessProduct`] (`"reissue_witness"`).
    ReissueWitness,
    /// Move-only memory-only [`SingleUseEncapsulatedKeyProduct`] (`"single_use_encapsulated_key"`).
    EncapsulatedKey,
}

/// Closed family-level refusal detail where a `kem-port` failure originates without a live concrete member error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KemRefusalDetail {
    /// Pre-decode receipt form or stage-level scope/purpose refusal (`CD-08`).
    ReceiptFormRefusal {
        /// Target cohesive [`KemOperation`] whose receipt or stage parameters were refused.
        operation: KemOperation,
        /// Specific [`KemInputSlot`] whose received form descriptor failed pre-decode acceptance, or `None` for stage-level scope/purpose refusals.
        expected_slot: Option<KemInputSlot>,
    },
    /// Family call requested a [`KemIdentifier`] not wired in the active family dependencies.
    UnselectedIdentifier {
        /// Requested unwired [`KemIdentifier`].
        identifier: KemIdentifier,
    },
    /// Replayed data-only settled failure outcome record carrying zero stored errors, error strings, or error codes.
    ReplayedFailure {
        /// Data-only [`SettlementOutcomeEnvelope`] recorded on settlement.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Active idempotency lease conflict prevented execution before store custody transfer.
    LiveLeaseConflict,
    /// Reused idempotency key carried a payload fingerprint differing from the recorded stage fingerprint.
    KeyPayloadMismatch,
    /// Single-use claim-once settled output was already claimed once and erased from durable custody.
    AlreadyClaimedSingleUseOutput,
}

/// Uniquely owned thread-safe opaque concrete member error source (`Box<dyn std::error::Error + Send + Sync + 'static>`).
pub type KemOpaqueMemberSource = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Shared reference to an opaque thread-safe concrete member error source.
pub type KemBorrowedMemberSource<'a> = &'a (dyn std::error::Error + Send + Sync + 'static);

/// Shared reference returned by [`std::error::Error::source`] on [`KemError`].
pub type KemStdErrorSource<'a> = &'a (dyn std::error::Error + 'static);

/// Closed two-arm family-level cause pairing either a uniquely owned [`KemOpaqueMemberSource`] or a closed [`KemRefusalDetail`].
#[derive(Debug)]
pub enum KemErrorCause {
    /// Concrete member error carried unchanged behind [`KemOpaqueMemberSource`] for typed reference downcasting.
    MemberSource(KemOpaqueMemberSource),
    /// Closed family-level [`KemRefusalDetail`] where no live concrete member error exists.
    RefusalDetail(KemRefusalDetail),
}

/// Two-arm consuming extractor return type for [`KemUnconsumedInput::try_into_issuance_secret`].
pub type KemExtractIssuanceSecretReturn = Result<IssuanceSecretProduct, KemUnconsumedInput>;

/// Two-arm consuming extractor return type for [`KemUnconsumedInput::try_into_credential`].
pub type KemExtractSingleUseCredentialReturn =
    Result<SingleUseCredentialProduct, KemUnconsumedInput>;

/// Two-arm consuming extractor return type for [`KemUnconsumedInput::try_into_reissue_witness`].
pub type KemExtractReissueWitnessReturn = Result<ReissueWitnessProduct, KemUnconsumedInput>;

/// Two-arm consuming extractor return type for [`KemUnconsumedInput::try_into_encapsulated_key`].
pub type KemExtractSingleUseEncapsulatedKeyReturn =
    Result<SingleUseEncapsulatedKeyProduct, KemUnconsumedInput>;

/// Move-only single-use input wrapper returned unconsumed by move on pre-effect `kem-port` failures (`!Clone`, `!Copy`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, BRANCH-UNCONSUMED-INPUT-PROJECTIONS-AND-ASSET-GRANT, BRANCH-UNCONSUMED-INPUT-TRY-EXTRACT-MISMATCH-PRESERVES-CUSTODY, BRANCH-UNCONSUMED-INPUT-TRY-EXTRACT-MATCH, BRANCH-UNCONSUMED-INPUT-FORM-DESCRIPTOR-FORMATTING
/// // Contract: KemUnconsumedInput projects asset-scoped single-use metadata, formats form-descriptor-only diagnostics without secret bytes, preserves move-only custody on a mismatched extractor probe, and extracts the wrapped product by move on match.
/// // Arrange: encode an asset-scoped IssuanceSecretProduct carrying distinct secret bytes and wrap it in KemUnconsumedInput::IssuanceSecret.
/// // Act: inspect projections, format Display text, probe mismatched try_into_credential, and extract via try_into_issuance_secret.
/// // Assert: projections match Asset scope admitting holder-assisted grants, Display text omits raw secret text, mismatched probe returns Err preserving custody, and matching probe returns Ok(IssuanceSecretProduct).
/// use boundary_wrappers::secret_wrapper::{
///     SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
///     SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::SingleUseScope;
/// use kem_port::error::{KemSingleUseProductKind, KemUnconsumedInput};
/// use protocol_products::credential_forms::{
///     BonehBoyenIssuanceSecretMaterialView, CredentialForm, IdentityScope,
///     IssuanceSecretFormDescriptor, IssuanceSecretProduct,
///     IssuanceSecretProductConstructorParams, IssuanceSecretView, PAIRING_SCALAR_BYTES,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView,
/// };
///
/// // Arrange
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let alpha = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IssuanceSecret {
///         declared_byte_length: PAIRING_SCALAR_BYTES,
///     },
///     secret_bytes: b"SECRET_ALPHA_CANARY_MATERIAL_32!".to_vec(),
/// })?;
/// let product = IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
///     form_descriptor: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
///     view: IssuanceSecretView::BonehBoyenBls12_381Asset(BonehBoyenIssuanceSecretMaterialView {
///         parameter_set_digest: digest,
///         master_scalar_alpha: alpha,
///     }),
/// })?;
/// let unconsumed = KemUnconsumedInput::IssuanceSecret(product);
///
/// // Act
/// let kind = unconsumed.kind();
/// let credential_form = unconsumed.credential_form();
/// let scope = unconsumed.identity_scope();
/// let single_use_scope = unconsumed.single_use_scope();
/// let grant_admitted = unconsumed.admits_holder_assisted_grant();
/// let material_kind = unconsumed.secret_material_kind();
/// let custody_class = unconsumed.secret_custody_class();
/// let rendered = unconsumed.to_string();
/// let preserved = unconsumed
///     .try_into_credential()
///     .err()
///     .ok_or("mismatched probe must preserve custody")?;
/// let recovered = preserved
///     .try_into_issuance_secret()
///     .map_err(|_| "matching probe must extract IssuanceSecretProduct")?;
///
/// // Assert
/// assert_eq!(kind, KemSingleUseProductKind::IssuanceSecret);
/// assert_eq!(credential_form, CredentialForm::BonehBoyenBls12_381Asset);
/// assert_eq!(scope, IdentityScope::Asset);
/// assert_eq!(single_use_scope, SingleUseScope::AssetScope);
/// assert!(grant_admitted);
/// assert_eq!(material_kind, SecretMaterialKind::IssuanceSecret);
/// assert_eq!(custody_class, SecretCustodyClass::CustodyProtected);
/// assert!(!rendered.contains("SECRET_ALPHA_CANARY_MATERIAL_32!"));
/// assert_eq!(
///     recovered.form_descriptor(),
///     IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub enum KemUnconsumedInput {
    /// Unconsumed move-only custody-protected [`IssuanceSecretProduct`].
    IssuanceSecret(IssuanceSecretProduct),
    /// Unconsumed move-only memory-only [`SingleUseCredentialProduct`].
    Credential(SingleUseCredentialProduct),
    /// Unconsumed move-only memory-only [`ReissueWitnessProduct`].
    ReissueWitness(ReissueWitnessProduct),
    /// Unconsumed move-only memory-only [`SingleUseEncapsulatedKeyProduct`].
    EncapsulatedKey(SingleUseEncapsulatedKeyProduct),
}

/// Move-only dismantled parts of a [`KemError`] yielded by [`KemError::into_parts`].
pub struct KemErrorParts {
    /// Concrete-independent [`KemDisposition`] of the dismantled failure.
    pub disposition: KemDisposition,
    /// Uniquely owned [`KemErrorCause`] (opaque member source or family refusal detail).
    pub cause: KemErrorCause,
    /// Unconsumed move-only single-use input wrapper, if any.
    pub unconsumed_single_use: Option<KemUnconsumedInput>,
}

/// Uniquely owned thread-safe `kem-port` family error isolating callers from concrete member vocabularies while preserving typed reference downcasting and pre-effect single-use input recovery.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-KEM-ERROR-CONSTRUCT-PRE-EFFECT-MEMBER-OR-REFUSAL, BRANCH-KEM-ERROR-INSPECT-PRE-EFFECT-AND-RECOVERY-CONSISTENCY, BRANCH-KEM-ERROR-STD-ERROR-SOURCE-MEMBER, BRANCH-KEM-ERROR-SECRET-FREE-DEBUG-AND-DISPLAY, BRANCH-KEM-ERROR-EXTRACT-NONE-WHEN-ABSENT-OR-POST-EFFECT
/// // Contract: KemError wraps a concrete member error in opaque thread-safe custody, exposes typed reference downcasting and std::error::Error::source, and renders secret-free diagnostics.
/// // Arrange: define a concrete-local error type LocalMemberError and wrap it via KemError::from_value_refusal_member with None unconsumed input.
/// // Act: inspect disposition, cause_kind, recovery consistency, typed reference downcast, std::error::Error::source, Display formatting, and into_unconsumed_single_use.
/// // Assert: disposition is ValueRefusal, cause_kind is MemberSource, downcast and Error::source recover &LocalMemberError, Display includes "value_refusal" and the member message, and into_unconsumed_single_use yields None.
/// use std::error::Error;
/// use kem_port::error::{KemDisposition, KemError, KemErrorCauseKind};
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct LocalMemberError;
///
/// impl std::fmt::Display for LocalMemberError {
///     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         f.write_str("lattice syndrome norm exceeded")
///     }
/// }
///
/// impl Error for LocalMemberError {}
///
/// // Arrange
/// let err = KemError::from_value_refusal_member(LocalMemberError, None);
///
/// // Act
/// let disposition = err.disposition();
/// let cause_kind = err.cause_kind();
/// let consistent = err.is_recovery_consistent();
/// let downcast_hit = err.downcast_member_source_ref::<LocalMemberError>() == Some(&LocalMemberError);
/// let std_source_hit = err
///     .source()
///     .and_then(|src| src.downcast_ref::<LocalMemberError>())
///     == Some(&LocalMemberError);
/// let display_text = err.to_string();
/// let extracted = err.into_unconsumed_single_use();
///
/// // Assert
/// assert_eq!(disposition, KemDisposition::ValueRefusal);
/// assert_eq!(cause_kind, KemErrorCauseKind::MemberSource);
/// assert!(consistent);
/// assert!(downcast_hit);
/// assert!(std_source_hit);
/// assert!(display_text.contains("value_refusal"));
/// assert!(display_text.contains("lattice syndrome norm exceeded"));
/// assert!(extracted.is_none());
/// ```
pub enum KemError {
    /// Pre-effect payload, receipt, or member refusal carrying any unconsumed single-use input wrapper by move.
    ValueRefusal {
        /// Closed [`KemErrorCause`] (opaque member source or family refusal detail).
        cause: KemErrorCause,
        /// Optional unconsumed move-only single-use input wrapper returned to the caller.
        unconsumed_single_use: Option<KemUnconsumedInput>,
    },
    /// Pre-custody failure occurring before an irreversible side effect enters store custody, carrying any unconsumed single-use input wrapper by move.
    PreEffectFailure {
        /// Closed [`KemErrorCause`] (opaque member source or family refusal detail).
        cause: KemErrorCause,
        /// Optional unconsumed move-only single-use input wrapper returned to the caller.
        unconsumed_single_use: Option<KemUnconsumedInput>,
    },
    /// Observed failure after an irreversible side effect settled, carrying zero pre-effect single-use wrappers at compile time.
    SettledPostEffectFailure {
        /// Closed [`KemErrorCause`] explaining the post-settlement failure.
        cause: KemErrorCause,
    },
    /// Failure while an irreversible side effect is in flight and unsettled, carrying zero pre-effect single-use wrappers at compile time.
    AmbiguousInFlightFailure {
        /// Closed [`KemErrorCause`] explaining the ambiguous in-flight failure.
        cause: KemErrorCause,
    },
}
