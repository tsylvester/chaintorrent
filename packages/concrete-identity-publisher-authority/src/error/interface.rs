//! Public closed error-classification identifiers, boundary identifier refusal, closed member cause sum, compile-time-valid outcome classification, constructor parameters, recovery split, and uniquely owned pointer-sized [`PublisherAuthorityIdentityError`] for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use chain_forms_port::declaration::ChainFormsOperationKind;
use chain_forms_port::error::ChainFormsError;
use chain_port::declaration::ChainOperation;
use chain_port::error::ChainError;
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::HashingError;
use identity_port::acceptance::IdentityCompositionRefusal;
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityOperationKind,
};
use identity_port::error::{
    IdentityDispositionNarrowing, IdentityNonRecoverableDisposition,
    IdentityRecoverableDisposition, IdentityRecoveryAction,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::DidDocumentAnchorFormDescriptor;
use signature_port::declaration::SignatureOperationKind;
use signature_port::error::SignatureError;

use crate::declaration::PublisherAuthorityIdentityDeclarationError;

/// Closed identifier naming every error-classification domain in [`super`] for typed boundary intake refusals (`1_u8..=5_u8`, `0_u8` reserved).
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, XA-04, S42, BRANCH-IDENTITY-ERROR-IDENTIFIER-ORDER-SPELLING-AND-CODE, BRANCH-IDENTITY-ERROR-IDENTIFIER-ADMIT-KNOWN, BRANCH-IDENTITY-ERROR-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: PublisherAuthorityErrorDomain exposes strictly ascending ALL/Ord/wire_code order, canonical snake-case names, and fail-closed text and wire-code boundary admission.
/// // Arrange: iterate PublisherAuthorityErrorDomain::ALL alongside reserved wire code 0 and an unknown spelling.
/// // Act: verify round-trip try_from_name and try_from_wire_code on every variant and invoke both on invalid boundary inputs.
/// // Assert: ALL is strictly ascending in Ord and wire_code, every variant round-trips losslessly, and invalid inputs return typed PublisherAuthorityErrorIdentifierRefusal values.
/// use concrete_identity_publisher_authority::error::{
///     PublisherAuthorityErrorDomain, PublisherAuthorityErrorIdentifierRefusal,
/// };
///
/// // Arrange
/// let all = PublisherAuthorityErrorDomain::ALL;
///
/// // Act
/// let strictly_ascending = all
///     .windows(2)
///     .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code());
/// let round_trips: Vec<(Result<PublisherAuthorityErrorDomain, _>, Result<PublisherAuthorityErrorDomain, _>)> = all
///     .iter()
///     .map(|&domain| {
///         (
///             PublisherAuthorityErrorDomain::try_from_name(domain.name()),
///             PublisherAuthorityErrorDomain::try_from_wire_code(domain.wire_code()),
///         )
///     })
///     .collect();
/// let bad_name = PublisherAuthorityErrorDomain::try_from_name("DOMAIN");
/// let bad_code = PublisherAuthorityErrorDomain::try_from_wire_code(0);
///
/// // Assert
/// assert!(strictly_ascending);
/// for (idx, (by_name, by_code)) in round_trips.into_iter().enumerate() {
///     assert_eq!(by_name, Ok(all[idx]));
///     assert_eq!(by_code, Ok(all[idx]));
/// }
/// assert_eq!(
///     bad_name,
///     Err(PublisherAuthorityErrorIdentifierRefusal::UnrecognizedName {
///         domain: PublisherAuthorityErrorDomain::Domain,
///         unrecognized_name: "DOMAIN".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(PublisherAuthorityErrorIdentifierRefusal::InvalidWireCode {
///         domain: PublisherAuthorityErrorDomain::Domain,
///         wire_code: 0,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherAuthorityErrorDomain {
    /// Domain of [`PublisherAuthorityErrorDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`PublisherAuthorityFailureCategory`] (`"failure_category"`, wire code `2_u8`).
    FailureCategory,
    /// Domain of [`PublisherAuthorityInnerPortFamily`] (`"inner_port_family"`, wire code `3_u8`).
    InnerPortFamily,
    /// Domain of [`DidAnchorRejectionReason`] (`"did_rejection"`, wire code `4_u8`).
    DidRejection,
    /// Domain of [`AuthorityBindingRejectionReason`] (`"binding_violation"`, wire code `5_u8`).
    BindingViolation,
}

/// Two-arm boundary admission return type for [`PublisherAuthorityErrorDomain`].
pub type PublisherAuthorityErrorDomainAdmissionReturn =
    Result<PublisherAuthorityErrorDomain, PublisherAuthorityErrorIdentifierRefusal>;

/// Copyable closed failure classification for diagnostics without cloning error payloads (`1_u8..=7_u8`, `0_u8` reserved).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherAuthorityFailureCategory {
    /// Pre-fold static declaration invariant failure (`"declaration_invariant"`, wire code `1_u8`).
    DeclarationInvariant,
    /// Pre-run or pre-decode composition acceptance refusal (`"composition_admission"`, wire code `2_u8`).
    CompositionAdmission,
    /// Product receipt-decoder or declaration-encoding refusal (`"receipt_decode"`, wire code `3_u8`).
    ReceiptDecode,
    /// `W3C CID v1.0` `RFC 9964` `AKP` or JCS `bytes64` DID anchor conflict (`"did_anchor_conflict"`, wire code `4_u8`).
    DidAnchorConflict,
    /// `IW-01` capability-layer key reuse refusal (`"capability_layer_reuse"`, wire code `5_u8`).
    CapabilityLayerReuse,
    /// Explicit-publisher authority, PQ anchor, PoP, handshake, or on-chain verification refusal (`"authority_verification"`, wire code `6_u8`).
    AuthorityVerification,
    /// Failure raised by a declared inner family port (`"inner_port_failure"`, wire code `7_u8`).
    InnerPortFailure,
}

/// Two-arm boundary admission return type for [`PublisherAuthorityFailureCategory`].
pub type PublisherAuthorityFailureCategoryAdmissionReturn =
    Result<PublisherAuthorityFailureCategory, PublisherAuthorityErrorIdentifierRefusal>;

/// Closed identifier naming which declared inner family port raised a preserved inner family error (`1_u8..=4_u8`, `0_u8` reserved).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherAuthorityInnerPortFamily {
    /// Inner `hashing-port` family (`"hashing"`, wire code `1_u8`).
    Hashing,
    /// Inner `signature-port` family (`"signature"`, wire code `2_u8`).
    Signature,
    /// Inner `chain-forms-port` family (`"transcript_forms"`, wire code `3_u8`).
    TranscriptForms,
    /// Inner `chain-port` family (`"chain_ledger"`, wire code `4_u8`).
    ChainLedger,
}

/// Two-arm boundary admission return type for [`PublisherAuthorityInnerPortFamily`].
pub type PublisherAuthorityInnerPortFamilyAdmissionReturn =
    Result<PublisherAuthorityInnerPortFamily, PublisherAuthorityErrorIdentifierRefusal>;

/// Closed classification of `W3C CID v1.0` `RFC 9964` `AKP` and `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID anchor rejections (`IW-01`, `IW-03`, `PC-01`, `S42`, `1_u8..=6_u8`, `0_u8` reserved).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DidAnchorRejectionReason {
    /// Forbidden `priv` member encountered in an `RFC 9964` `AKP` JWK (`"forbidden_private_key"`, wire code `1_u8`).
    ForbiddenPrivateKey,
    /// Mixed `publicKeyJwk` and `publicKeyMultibase` verification methods in one DID document (`"mixed_verification_methods"`, wire code `2_u8`).
    MixedVerificationMethods,
    /// `SHA-512` `RFC 9964` `AKP` thumbprint diverged from the declared anchor commitment (`"akp_thumbprint_divergence"`, wire code `3_u8`).
    AkpThumbprintDivergence,
    /// `RFC 8785` JCS `bytes64` digest conflicted with the expected on-chain anchor digest (`"jcs_digest_conflict"`, wire code `4_u8`).
    JcsDigestConflict,
    /// Bound DID principal diverged from the expected `PrincipalId` (`"principal_binding_mismatch"`, wire code `5_u8`).
    PrincipalBindingMismatch,
    /// Embedded `ChainTorrentModuleLweEnvelopeKey2026` envelope key disagreed with the declared commitment (`"envelope_key_discrepancy"`, wire code `6_u8`).
    EnvelopeKeyDiscrepancy,
}

/// Two-arm boundary admission return type for [`DidAnchorRejectionReason`].
pub type DidAnchorRejectionReasonAdmissionReturn =
    Result<DidAnchorRejectionReason, PublisherAuthorityErrorIdentifierRefusal>;

/// Closed classification of explicit-publisher authority, Day-1 `ML-DSA-87` PQ anchor, recipient-delivery PoP, handshake policy, and on-chain authority verification rejections (`IW-01`, `IW-03`, `PC-01`, `S42`, `1_u8..=5_u8`, `0_u8` reserved).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthorityBindingRejectionReason {
    /// Non-explicit-publisher authority posture refused (`"unsupported_authority_posture"`, wire code `1_u8`).
    UnsupportedAuthorityPosture,
    /// Day-1 `ML-DSA-87` post-quantum anchor commitment failed verification (`"pq_anchor_commitment_invalid"`, wire code `2_u8`).
    PqAnchorCommitmentInvalid,
    /// Recipient-delivery envelope key proof-of-possession failed verification (`"recipient_pop_rejected"`, wire code `3_u8`).
    RecipientPopRejected,
    /// Handshake key-commitment violated chain-forms policy (`"handshake_policy_violation"`, wire code `4_u8`).
    HandshakePolicyViolation,
    /// On-chain authority ledger state diverged from the presented binding (`"on_chain_authority_divergence"`, wire code `5_u8`).
    OnChainAuthorityDivergence,
}

/// Two-arm boundary admission return type for [`AuthorityBindingRejectionReason`].
pub type AuthorityBindingRejectionReasonAdmissionReturn =
    Result<AuthorityBindingRejectionReason, PublisherAuthorityErrorIdentifierRefusal>;

/// Secret-free uniquely owned boundary identifier refusal returned when text or wire-code admission fails (`Send + Sync + 'static`, zero `Arc`/`Rc`, `Error::source` returns `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherAuthorityErrorIdentifierRefusal {
    /// Boundary text matched no declared closed variant in `domain`.
    UnrecognizedName {
        /// Closed domain rejecting `unrecognized_name`.
        domain: PublisherAuthorityErrorDomain,
        /// Unrecognized boundary spelling supplied by the caller.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no declared closed variant in `domain` (including reserved `0_u8`).
    InvalidWireCode {
        /// Closed domain rejecting `wire_code`.
        domain: PublisherAuthorityErrorDomain,
        /// Unrecognized or reserved `u8` wire code.
        wire_code: u8,
    },
}

/// Closed move-only member cause sum preserving local refusal reasons and all seven inner error types unchanged (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero vendor types).
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, S42, BRANCH-IDENTITY-CAUSE-CLASSIFICATION
/// // Contract: PublisherAuthorityIdentityCause::category and inner_port_family classify every local and inner-port cause arm without cloning.
/// // Arrange: a local DidAnchor cause and a local CapabilityLayerReuse cause.
/// // Act: evaluate category() and inner_port_family() on both causes.
/// // Assert: each cause projects its exact PublisherAuthorityFailureCategory and yields None for inner_port_family().
/// use concrete_identity_publisher_authority::error::{
///     DidAnchorRejectionReason, PublisherAuthorityFailureCategory, PublisherAuthorityIdentityCause,
/// };
/// use identity_port::declaration::IdentityCapabilityLayer;
/// use protocol_products::key_commitment::DidDocumentAnchorFormDescriptor;
///
/// // Arrange
/// let did_cause = PublisherAuthorityIdentityCause::DidAnchor {
///     reason: DidAnchorRejectionReason::ForbiddenPrivateKey,
///     did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
/// };
/// let reuse_cause = PublisherAuthorityIdentityCause::CapabilityLayerReuse {
///     first_layer: IdentityCapabilityLayer::RecipientEnvelopeKey,
///     second_layer: IdentityCapabilityLayer::PostQuantumAnchor,
/// };
///
/// // Act
/// let did_category = did_cause.category();
/// let did_family = did_cause.inner_port_family();
/// let reuse_category = reuse_cause.category();
/// let reuse_family = reuse_cause.inner_port_family();
///
/// // Assert
/// assert_eq!(
///     did_category,
///     PublisherAuthorityFailureCategory::DidAnchorConflict
/// );
/// assert_eq!(did_family, None);
/// assert_eq!(
///     reuse_category,
///     PublisherAuthorityFailureCategory::CapabilityLayerReuse
/// );
/// assert_eq!(reuse_family, None);
/// ```
#[derive(Debug)]
pub enum PublisherAuthorityIdentityCause {
    /// Preserved pre-fold static declaration error from [`crate::declaration`].
    Declaration(PublisherAuthorityIdentityDeclarationError),
    /// Preserved pre-run or pre-decode composition refusal from [`identity_port::acceptance`].
    Composition(IdentityCompositionRefusal),
    /// Preserved product receipt-decoder or declaration error from [`identity_port::declaration`].
    Receipt(IdentityDeclarationError),
    /// Local `W3C CID v1.0` `RFC 9964` `AKP` or JCS `bytes64` DID anchor refusal (`IW-03`, `S42`).
    DidAnchor {
        /// Closed DID anchor rejection reason.
        reason: DidAnchorRejectionReason,
        /// Closed DID document anchor form descriptor from [`protocol_products::key_commitment`].
        did_anchor_form: DidDocumentAnchorFormDescriptor,
    },
    /// Local `IW-01` capability-layer key reuse violation.
    CapabilityLayerReuse {
        /// First `IW-01` capability layer involved in key reuse.
        first_layer: IdentityCapabilityLayer,
        /// Second `IW-01` capability layer involved in key reuse.
        second_layer: IdentityCapabilityLayer,
    },
    /// Local explicit-publisher authority, PQ anchor, PoP, handshake, or ledger-divergence refusal (`IW-01`, `IW-03`, `PC-01`, `S42`).
    AuthorityBinding {
        /// Closed authority-binding rejection reason.
        reason: AuthorityBindingRejectionReason,
        /// Closed chain-forms profile identifier from [`protocol_products::compatibility_suite`].
        chain_forms: SuiteChainFormsIdentifier,
        /// Closed principal-id form descriptor from [`protocol_products::deployment_identity`].
        principal_form: PrincipalIdFormDescriptor,
        /// Optional recipient-delivery envelope public-key form descriptor from [`protocol_products::envelope_and_pop_forms`].
        envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
        /// Optional recipient-delivery PoP statement form descriptor from [`protocol_products::envelope_and_pop_forms`].
        pop_statement_form: Option<PopStatementFormDescriptor>,
    },
    /// Preserved inner `hashing-port` family error (boxed to keep enum arms uniform and compact).
    Hashing {
        /// Inner hashing operation kind from [`hashing_port::declaration`].
        operation: HashingOperationKind,
        /// Preserved uniquely owned [`HashingError`] from [`hashing_port::error`].
        source: Box<HashingError>,
    },
    /// Preserved inner `signature-port` family error (boxed to keep enum arms uniform and compact).
    Signature {
        /// Inner signature operation kind from [`signature_port::declaration`].
        operation: SignatureOperationKind,
        /// Preserved uniquely owned [`SignatureError`] from [`signature_port::error`].
        source: Box<SignatureError>,
    },
    /// Preserved inner `chain-forms-port` family error (boxed to keep enum arms uniform and compact).
    ChainForms {
        /// Inner chain-forms operation kind from [`chain_forms_port::declaration`].
        operation: ChainFormsOperationKind,
        /// Preserved uniquely owned [`ChainFormsError`] from [`chain_forms_port::error`].
        source: Box<ChainFormsError>,
    },
    /// Preserved inner `chain-port` family error (boxed to keep enum arms uniform and compact).
    Ledger {
        /// Inner chain ledger operation from [`chain_port::declaration`].
        operation: ChainOperation,
        /// Preserved uniquely owned [`ChainError`] from [`chain_port::error`].
        source: Box<ChainError>,
    },
}

/// Compile-time-valid outcome classification enforcing pre-effect [`SingleUseWrapper`] recovery eligibility by construction (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`).
pub enum PublisherAuthorityIdentityErrorOutcome {
    /// Recoverable pre-effect or value refusal (`ValueRefusal` or `PreEffectFailure`) admitting move-only [`SingleUseWrapper`] recovery.
    Recoverable {
        /// Narrowed recoverable disposition from [`identity_port::error`].
        disposition: IdentityRecoverableDisposition,
        /// Unconsumed move-only single-use inputs returned by move on pre-effect refusal.
        unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
    },
    /// Settled post-effect or ambiguous in-flight failure carrying zero unconsumed single-use inputs by type.
    SettledOrAmbiguous {
        /// Narrowed non-recoverable disposition from [`identity_port::error`].
        disposition: IdentityNonRecoverableDisposition,
    },
}

/// Total infallible constructor parameters for [`PublisherAuthorityIdentityError::new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`).
pub struct PublisherAuthorityIdentityErrorParams {
    /// Failed `identity-port` operation kind.
    pub operation: IdentityOperationKind,
    /// Failed `IW-01` identity capability layer.
    pub capability_layer: IdentityCapabilityLayer,
    /// Closed secret-free, bypass-free recovery action (`XA-04`).
    pub recovery_action: IdentityRecoveryAction,
    /// Optional stage idempotency key from [`boundary_wrappers::idempotency_primitives`].
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Closed local or preserved inner-port cause.
    pub cause: PublisherAuthorityIdentityCause,
    /// Compile-time-valid outcome carrying disposition and any recoverable single-use inputs.
    pub outcome: PublisherAuthorityIdentityErrorOutcome,
}

/// Consuming recovery split returned by [`PublisherAuthorityIdentityError::into_recovery_split`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`).
pub struct PublisherAuthorityIdentityErrorRecoverySplit {
    /// Member error with all metadata and causes intact and zero remaining unconsumed single-use inputs.
    pub error_without_inputs: PublisherAuthorityIdentityError,
    /// Unconsumed move-only single-use inputs extracted by move without cloning.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

pub(super) struct PublisherAuthorityIdentityErrorInner {
    pub(super) disposition_narrowing: IdentityDispositionNarrowing,
    pub(super) operation: IdentityOperationKind,
    pub(super) capability_layer: IdentityCapabilityLayer,
    pub(super) recovery_action: IdentityRecoveryAction,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) cause: PublisherAuthorityIdentityCause,
    pub(super) unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Uniquely owned, pointer-sized, thread-safe, move-only member error for `concrete-identity-publisher-authority` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes).
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, XA-04, S42, BRANCH-IDENTITY-ERROR-NEW-RECOVERABLE, BRANCH-IDENTITY-ERROR-METADATA-ACCESSORS, BRANCH-IDENTITY-ERROR-SINGLE-USE-FORM-INSPECTION, BRANCH-IDENTITY-ERROR-INTO-IDENTITY-ERROR-RECOVERABLE, BRANCH-IDENTITY-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-IDENTITY-ERROR-SOURCE-CHAIN
/// // Contract: PublisherAuthorityIdentityError is pointer-sized, preserves single-use inputs on recoverable outcomes, renders secret-free diagnostics, and converts infallibly into IdentityError with downcastable member source and move-recovered single-use inputs.
/// // Arrange: a secret-backed SingleUseWrapper carrying sentinel bytes and a recoverable PublisherAuthorityIdentityErrorParams for DidAnchor.
/// // Act: construct PublisherAuthorityIdentityError, inspect size/metadata/forms/Display/Debug/source, and convert via into_identity_error().
/// // Assert: size equals usize, metadata and form descriptors match, Display/Debug omit sentinel secret bytes, source() is None for local DidAnchor, and IdentityError recovers both &PublisherAuthorityIdentityError and the moved SingleUseWrapper.
/// use std::error::Error as StdError;
/// use boundary_wrappers::secret_wrapper::{
///     SecretCustodyClass, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use concrete_identity_publisher_authority::declaration::PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER;
/// use concrete_identity_publisher_authority::error::{
///     DidAnchorRejectionReason, PublisherAuthorityFailureCategory, PublisherAuthorityIdentityCause,
///     PublisherAuthorityIdentityError, PublisherAuthorityIdentityErrorOutcome,
///     PublisherAuthorityIdentityErrorParams,
/// };
/// use identity_port::declaration::{IdentityCapabilityLayer, IdentityOperationKind};
/// use identity_port::error::{
///     IdentityDisposition, IdentityRecoverableDisposition, IdentityRecoveryAction,
/// };
/// use protocol_products::key_commitment::DidDocumentAnchorFormDescriptor;
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::PostQuantumAnchorKey {
///     declared_byte_length: 32,
/// };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: b"SENTINEL_SECRET_BYTES_32_CHARS!!".to_vec(),
/// })?;
/// let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(secret),
/// })?;
/// let member_error = PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
///     operation: IdentityOperationKind::VerifyDidAnchor,
///     capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
///     recovery_action: IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
///     stage_idempotency_key: None,
///     cause: PublisherAuthorityIdentityCause::DidAnchor {
///         reason: DidAnchorRejectionReason::ForbiddenPrivateKey,
///         did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
///     },
///     outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
///         disposition: IdentityRecoverableDisposition::ValueRefusal,
///         unconsumed_single_use_inputs: vec![wrapper],
///     },
/// });
///
/// // Act
/// let display_text = member_error.to_string();
/// let debug_text = format!("{member_error:?}");
/// let forms = member_error.unconsumed_single_use_forms();
/// let has_source = member_error.source().is_some();
/// let identity_error = member_error.into_identity_error();
/// let downcast_ok = identity_error
///     .downcast_member_source_ref::<PublisherAuthorityIdentityError>()
///     .is_some();
/// let recovered = identity_error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<PublisherAuthorityIdentityError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert_eq!(forms, vec![single_use_form]);
/// assert!(!has_source);
/// assert!(!display_text.contains("SENTINEL_SECRET_BYTES"));
/// assert!(!debug_text.contains("SENTINEL_SECRET_BYTES"));
/// assert!(display_text.contains("forbidden_private_key"));
/// assert!(downcast_ok);
/// assert_eq!(recovered.len(), 1);
/// assert_eq!(recovered[0].form_descriptor(), single_use_form);
/// assert_eq!(
///     PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER.name(),
///     "publisher_authority"
/// );
/// assert_eq!(
///     IdentityCapabilityLayer::PostQuantumAnchor.custody_class(),
///     Some(SecretCustodyClass::CustodyProtected)
/// );
/// assert_eq!(
///     PublisherAuthorityFailureCategory::DidAnchorConflict.name(),
///     "did_anchor_conflict"
/// );
/// assert_eq!(IdentityDisposition::ValueRefusal.name(), "value_refusal");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct PublisherAuthorityIdentityError {
    pub(super) inner: Box<PublisherAuthorityIdentityErrorInner>,
}
