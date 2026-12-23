//! Public closed error identifiers, signing-key encoding narrowings, move-only `MlDsa87ErrorReason`, conversion parameters, and uniquely owned thread-safe [`MlDsa87Error`] for [`super`] (`CR-03`).

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, StageIdempotencyKey};
use entropy_port::acceptance::EntropyCompositionRefusal;
use entropy_port::declaration::{EntropyDeclarationError, EntropyDrawFormDescriptor};
use entropy_port::error::EntropyError;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, MlDsa87SigningKeyForm, SignatureContextPolicy,
    SignatureDeclarationError, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureOperationKind, SigningKeyFormDescriptor, SingleUseSigningMaterial,
    VerifyingKeyFormDescriptor,
};

use crate::declaration::MlDsa87Declaration;

/// Closed identifier domain typing unknown-spelling boundary refusals in [`super`] without holding domain names as text (`CR-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY@v2, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMISSION-ERROR-CONSTRUCT-AND-INSPECT, BRANCH-CLOSED-SET-AND-NARROWING-ORDER@v2
/// // Contract: MlDsa87IdentifierDomain::ALL and MlDsa87ErrorKind::ALL are strictly ascending, map each variant to its canonical spelling and Display output, admit known names round-trip (including "key_commitment_mismatch"), and refuse unknown text with MlDsa87IdentifierAdmissionError.
/// // Arrange: MlDsa87IdentifierDomain::ALL, known spellings "error_kind" and "key_commitment_mismatch", and unrecognized spelling "unknown_domain".
/// // Act: inspect ALL order, name(), Display, try_from_name("error_kind"), try_from_name("key_commitment_mismatch"), and try_from_name("unknown_domain").
/// // Assert: ALL is strictly ascending, spellings match canonical names, "error_kind" admits ErrorKind, "key_commitment_mismatch" admits KeyCommitmentMismatch, and "unknown_domain" returns Err(MlDsa87IdentifierAdmissionError) carrying Domain and "unknown_domain" with Error::source() == None.
/// use std::error::Error;
///
/// use concrete_signature_ml_dsa_87::error::{
///     MlDsa87ErrorKind, MlDsa87IdentifierAdmissionError,
///     MlDsa87IdentifierAdmissionErrorParams, MlDsa87IdentifierDomain,
/// };
///
/// // Arrange
/// let all = MlDsa87IdentifierDomain::ALL;
///
/// // Act
/// let spellings: Vec<&'static str> = all.into_iter().map(MlDsa87IdentifierDomain::name).collect();
/// let admitted = MlDsa87IdentifierDomain::try_from_name("error_kind")?;
/// let admitted_kind = MlDsa87ErrorKind::try_from_name("key_commitment_mismatch")?;
/// let refused = MlDsa87IdentifierDomain::try_from_name("unknown_domain");
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(MlDsa87ErrorKind::ALL.len(), 22);
/// assert!(MlDsa87ErrorKind::ALL.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     spellings,
///     vec![
///         "domain",
///         "seed_signing_key_form",
///         "expanded_signing_key_form",
///         "error_kind",
///     ],
/// );
/// assert_eq!(format!("{admitted}"), "error_kind");
/// assert_eq!(admitted, MlDsa87IdentifierDomain::ErrorKind);
/// assert_eq!(admitted_kind, MlDsa87ErrorKind::KeyCommitmentMismatch);
/// assert_eq!(format!("{admitted_kind}"), "key_commitment_mismatch");
/// let expected_err = MlDsa87IdentifierAdmissionError::new(MlDsa87IdentifierAdmissionErrorParams {
///     domain: MlDsa87IdentifierDomain::Domain,
///     unrecognized_name: "unknown_domain".to_owned(),
/// });
/// assert_eq!(refused, Err(expected_err.clone()));
/// assert_eq!(expected_err.domain(), MlDsa87IdentifierDomain::Domain);
/// assert_eq!(expected_err.unrecognized_name(), "unknown_domain");
/// assert!(expected_err.source().is_none());
/// # Ok::<(), MlDsa87IdentifierAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87IdentifierDomain {
    /// Domain of [`MlDsa87IdentifierDomain`] itself (`"domain"`).
    Domain,
    /// Domain of [`MlDsa87SeedSigningKeyForm`] (`"seed_signing_key_form"`).
    SeedSigningKeyForm,
    /// Domain of [`MlDsa87ExpandedSigningKeyForm`] (`"expanded_signing_key_form"`).
    ExpandedSigningKeyForm,
    /// Domain of [`MlDsa87ErrorKind`] (`"error_kind"`).
    ErrorKind,
}

/// Two-arm boundary text-admission return type for [`MlDsa87IdentifierDomain`].
pub type MlDsa87IdentifierDomainAdmissionReturn =
    Result<MlDsa87IdentifierDomain, MlDsa87IdentifierAdmissionError>;

/// Narrowed closed identifier for `32`-byte `FIPS 204` `ML-DSA-87` seed signing-key forms (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87SeedSigningKeyForm {
    /// `32`-byte `ML-DSA-87` identity seed (`"ml_dsa_87_identity_seed"`).
    Identity,
    /// `32`-byte `ML-DSA-87` post-quantum anchor seed (`"ml_dsa_87_pq_anchor_seed"`).
    PqAnchor,
}

/// Two-arm boundary text-admission return type for [`MlDsa87SeedSigningKeyForm`].
pub type MlDsa87SeedSigningKeyFormAdmissionReturn =
    Result<MlDsa87SeedSigningKeyForm, MlDsa87IdentifierAdmissionError>;

/// Narrowed closed identifier for `4,896`-byte `FIPS 204` `ML-DSA-87` expanded signing-key forms, making `32`-byte seed forms unrepresentable on expanded private-key deserialization failures (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87ExpandedSigningKeyForm {
    /// `4,896`-byte `ML-DSA-87` identity expanded signing key (`"ml_dsa_87_identity_expanded"`).
    Identity,
    /// `4,896`-byte `ML-DSA-87` post-quantum anchor expanded signing key (`"ml_dsa_87_pq_anchor_expanded"`).
    PqAnchor,
}

/// Two-arm boundary text-admission return type for [`MlDsa87ExpandedSigningKeyForm`].
pub type MlDsa87ExpandedSigningKeyFormAdmissionReturn =
    Result<MlDsa87ExpandedSigningKeyForm, MlDsa87IdentifierAdmissionError>;

/// Narrowed `ML-DSA-87` signing-key encoding sum separating `32`-byte seed forms from `4,896`-byte expanded forms (`CR-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-SIGNING-KEY-ENCODING-SEED-NARROW-AND-PROJECT, BRANCH-SIGNING-KEY-ENCODING-EXPANDED-NARROW-AND-PROJECT, BRANCH-SIGNING-KEY-DESCRIPTOR-DISALLOWED-FOREIGN-SCHEME
/// // Contract: MlDsa87SigningKeyEncoding narrows ML-DSA-87 seed and expanded descriptors to 32-byte Seed and 4,896-byte Expanded forms and refuses foreign-scheme SigningKeyFormDescriptor values unchanged.
/// // Arrange: MlDsa87IdentitySeed, MlDsa87PqAnchorExpanded, and Ed25519IdentitySeed descriptors.
/// // Act: evaluate narrow_descriptor, expected_key_bytes, into_signing_key_form, and into_form_descriptor.
/// // Assert: Seed yields 32 bytes, Expanded yields 4,896 bytes, widening round-trips, and Ed25519IdentitySeed yields Disallowed(Ed25519IdentitySeed).
/// use concrete_signature_ml_dsa_87::error::{
///     MlDsa87ExpandedSigningKeyForm, MlDsa87SeedSigningKeyForm,
///     MlDsa87SigningKeyDescriptorNarrowing, MlDsa87SigningKeyEncoding,
/// };
/// use signature_port::declaration::{MlDsa87SigningKeyForm, SigningKeyFormDescriptor};
///
/// // Arrange
/// let seed_desc = SigningKeyFormDescriptor::MlDsa87IdentitySeed;
/// let expanded_desc = SigningKeyFormDescriptor::MlDsa87PqAnchorExpanded;
/// let foreign_desc = SigningKeyFormDescriptor::Ed25519IdentitySeed;
///
/// // Act
/// let seed_narrow = MlDsa87SigningKeyEncoding::narrow_descriptor(seed_desc);
/// let expanded_narrow = MlDsa87SigningKeyEncoding::narrow_descriptor(expanded_desc);
/// let foreign_narrow = MlDsa87SigningKeyEncoding::narrow_descriptor(foreign_desc);
///
/// // Assert
/// let seed_enc = MlDsa87SigningKeyEncoding::Seed(MlDsa87SeedSigningKeyForm::Identity);
/// let expanded_enc = MlDsa87SigningKeyEncoding::Expanded(MlDsa87ExpandedSigningKeyForm::PqAnchor);
/// assert_eq!(
///     seed_narrow,
///     MlDsa87SigningKeyDescriptorNarrowing::Admitted(seed_enc),
/// );
/// assert_eq!(seed_enc.expected_key_bytes(), 32);
/// assert_eq!(seed_enc.into_signing_key_form(), MlDsa87SigningKeyForm::IdentitySeed);
/// assert_eq!(seed_enc.into_form_descriptor(), seed_desc);
/// assert_eq!(
///     expanded_narrow,
///     MlDsa87SigningKeyDescriptorNarrowing::Admitted(expanded_enc),
/// );
/// assert_eq!(expanded_enc.expected_key_bytes(), 4_896);
/// assert_eq!(
///     expanded_enc.into_signing_key_form(),
///     MlDsa87SigningKeyForm::PqAnchorExpanded,
/// );
/// assert_eq!(expanded_enc.into_form_descriptor(), expanded_desc);
/// assert_eq!(
///     foreign_narrow,
///     MlDsa87SigningKeyDescriptorNarrowing::Disallowed(foreign_desc),
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87SigningKeyEncoding {
    /// `32`-byte `FIPS 204` `ξ` seed signing-key encoding.
    Seed(MlDsa87SeedSigningKeyForm),
    /// `4,896`-byte `FIPS 204` expanded signing-key encoding.
    Expanded(MlDsa87ExpandedSigningKeyForm),
}

/// Exhaustive consuming narrowing outcome returned by [`MlDsa87SigningKeyEncoding::narrow_descriptor`] (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87SigningKeyDescriptorNarrowing {
    /// Descriptor belongs to `ML-DSA-87` and narrowed into [`MlDsa87SigningKeyEncoding`].
    Admitted(MlDsa87SigningKeyEncoding),
    /// Descriptor belongs to a foreign signature scheme, returned unchanged.
    Disallowed(SigningKeyFormDescriptor),
}

/// Closed failure-kind identifier indexing all twenty-two [`MlDsa87ErrorReason`] variants (`CR-03@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87ErrorKind {
    /// Inner `entropy-port` failure (`"entropy"`).
    Entropy,
    /// Deterministic child stage-idempotency-key derivation failure (`"idempotency_primitive"`).
    IdempotencyPrimitive,
    /// Inner `entropy-port` declaration, handle-scope, request-encoding, or draw-receipt decoding failure (`"entropy_declaration"`).
    EntropyDeclaration,
    /// Inner `entropy-port` `accept_entropy` form-acceptance refusal (`"entropy_acceptance"`).
    EntropyAcceptance,
    /// `signature-port` declaration, boundary-product decoding/encoding, or single-use commit failure (`"signature_declaration"`).
    SignatureDeclaration,
    /// `signature-port` `accept_signature_forms` provenance or form-acceptance refusal (`"signature_acceptance"`).
    SignatureAcceptance,
    /// Inner `entropy-port` draw output carried an unexpected [`EntropyDrawFormDescriptor`] (`"unexpected_entropy_draw_form"`).
    UnexpectedEntropyDrawForm,
    /// Inner `entropy-port` draw output carried an unexpected byte width (`"entropy_draw_byte_width"`).
    EntropyDrawByteWidth,
    /// Message transcript layer role is not admitted by `ML-DSA-87` (`"disallowed_layer_role"`).
    DisallowedLayerRole,
    /// Message transcript form descriptor is not admitted by `ML-DSA-87` (`"disallowed_message_form"`).
    DisallowedMessageForm,
    /// Signing-key form descriptor is not admitted by `ML-DSA-87` (`"disallowed_signing_key_form"`).
    DisallowedSigningKeyForm,
    /// Verifying-key form descriptor is not admitted by `ML-DSA-87` (`"disallowed_verifying_key_form"`).
    DisallowedVerifyingKeyForm,
    /// Digital-signature form descriptor is not admitted by `ML-DSA-87` (`"disallowed_digital_signature_form"`).
    DisallowedDigitalSignatureForm,
    /// `ML-DSA-87` signing-key byte length disagreed with its declared seed (`32`) or expanded (`4,896`) width (`"signing_key_byte_width"`).
    SigningKeyByteWidth,
    /// `4,896`-byte `ML-DSA-87` expanded signing key failed canonical `FIPS 204` deserialization (`"malformed_expanded_signing_key"`).
    MalformedExpandedSigningKey,
    /// `ML-DSA-87` verifying-key byte length disagreed with `2,592` bytes (`"verifying_key_byte_width"`).
    VerifyingKeyByteWidth,
    /// `2,592`-byte `ML-DSA-87` verifying key failed canonical `FIPS 204` deserialization (`"malformed_verifying_key"`).
    MalformedVerifyingKey,
    /// Domain-separation context byte length violated `SignatureContextPolicy` bounds (`"domain_context_length_out_of_bounds"`).
    DomainContextLengthOutOfBounds,
    /// Confined `FIPS 204` Algorithm 2 hedged signing refusal (`"hedged_signing_rejected"`).
    HedgedSigningRejected,
    /// `ML-DSA-87` digital-signature byte length disagreed with `4,627` bytes (`"signature_byte_width"`).
    SignatureByteWidth,
    /// Confined `FIPS 204` Algorithm 3 cryptographic verification refusal (`"cryptographic_verification_failed"`).
    CryptographicVerificationFailed,
    /// Confined `CT-KEY-COMMIT-V1` verifying-key commitment mismatch (`"key_commitment_mismatch"`).
    KeyCommitmentMismatch,
}

/// Two-arm boundary text-admission return type for [`MlDsa87ErrorKind`].
pub type MlDsa87ErrorKindAdmissionReturn =
    Result<MlDsa87ErrorKind, MlDsa87IdentifierAdmissionError>;

/// Infallible constructor parameters for [`MlDsa87IdentifierAdmissionError::new`] (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsa87IdentifierAdmissionErrorParams {
    /// Closed identifier domain rejecting `unrecognized_name`.
    pub domain: MlDsa87IdentifierDomain,
    /// Unrecognized boundary spelling supplied by the caller.
    pub unrecognized_name: String,
}

/// Owned thread-safe boundary refusal returned when text matches no closed identifier spelling in [`super`] (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsa87IdentifierAdmissionError {
    pub(super) domain: MlDsa87IdentifierDomain,
    pub(super) unrecognized_name: String,
}

/// Closed move-only failure reason sum preserving inner collaborator errors unchanged and confining `FIPS 204` and `CT-KEY-COMMIT-V1` refusals with zero vendor type leakage (`CR-03@v2`).
#[derive(Debug, PartialEq, Eq)]
pub enum MlDsa87ErrorReason {
    /// Inner `entropy-port` call failure preserved unchanged.
    Entropy(EntropyError),
    /// Deterministic `IdempotencyScopeKind::InnerFamilyCall` child-key derivation failure preserved unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Inner `entropy-port` handle-scope, request-encoding, or draw-receipt decoding failure preserved unchanged.
    EntropyDeclaration(EntropyDeclarationError),
    /// Inner `entropy-port` `accept_entropy` refusal preserved unchanged.
    EntropyAcceptance(EntropyCompositionRefusal),
    /// `signature-port` boundary-product decode/encode or single-use commit failure preserved unchanged.
    SignatureDeclaration(SignatureDeclarationError),
    /// `signature-port` `accept_signature_forms` provenance or form-acceptance refusal preserved unchanged.
    SignatureAcceptance(SignatureCompositionRefusal),
    /// Inner `entropy-port` draw emitted a form descriptor other than `SecretRandomBytes { draw_byte_length: 32 }`.
    UnexpectedEntropyDrawForm {
        /// Actual [`EntropyDrawFormDescriptor`] received from `entropy-port`.
        actual_form: EntropyDrawFormDescriptor,
    },
    /// Inner `entropy-port` draw emitted a byte length other than `32`.
    EntropyDrawByteWidth {
        /// Actual byte length received from `entropy-port`.
        actual_bytes: usize,
    },
    /// Input message transcript declared a [`SignatureLayerRole`] not admitted by `ML-DSA-87`.
    DisallowedLayerRole {
        /// Rejected [`SignatureLayerRole`].
        layer_role: SignatureLayerRole,
    },
    /// Input message transcript declared a [`SignatureMessageFormDescriptor`] not admitted by `ML-DSA-87`.
    DisallowedMessageForm {
        /// Rejected [`SignatureMessageFormDescriptor`].
        message_form: SignatureMessageFormDescriptor,
    },
    /// Input signing key declared a [`SigningKeyFormDescriptor`] belonging to a foreign scheme.
    DisallowedSigningKeyForm {
        /// Rejected [`SigningKeyFormDescriptor`].
        key_form: SigningKeyFormDescriptor,
    },
    /// Input verifying key declared a [`VerifyingKeyFormDescriptor`] belonging to a foreign scheme.
    DisallowedVerifyingKeyForm {
        /// Rejected [`VerifyingKeyFormDescriptor`].
        key_form: VerifyingKeyFormDescriptor,
    },
    /// Input digital signature declared a [`DigitalSignatureFormDescriptor`] belonging to a foreign scheme.
    DisallowedDigitalSignatureForm {
        /// Rejected [`DigitalSignatureFormDescriptor`].
        signature_form: DigitalSignatureFormDescriptor,
    },
    /// `ML-DSA-87` signing key carried a byte width disagreeing with its seed (`32`) or expanded (`4,896`) form.
    SigningKeyByteWidth {
        /// Narrowed `ML-DSA-87` signing-key form whose expected width was violated.
        key_form: MlDsa87SigningKeyForm,
        /// Actual signing-key byte length observed.
        actual_bytes: usize,
    },
    /// `4,896`-byte `ML-DSA-87` expanded signing key failed canonical `FIPS 204` private-key deserialization.
    MalformedExpandedSigningKey {
        /// Narrowed `ML-DSA-87` expanded signing-key form (`32`-byte seed forms unrepresentable).
        key_form: MlDsa87ExpandedSigningKeyForm,
    },
    /// `ML-DSA-87` verifying key carried a byte width other than `2,592`.
    VerifyingKeyByteWidth {
        /// Actual verifying-key byte length observed.
        actual_bytes: usize,
    },
    /// `2,592`-byte `ML-DSA-87` verifying key failed canonical `FIPS 204` public-key deserialization.
    MalformedVerifyingKey,
    /// Domain-separation context byte length fell outside `context_policy.context_byte_bounds()`.
    DomainContextLengthOutOfBounds {
        /// Active [`SignatureContextPolicy`] governing the call.
        context_policy: SignatureContextPolicy,
        /// Actual domain-separation context byte length observed.
        actual_bytes: usize,
    },
    /// Confined `FIPS 204` Algorithm 2 hedged signing refusal.
    HedgedSigningRejected {
        /// Narrowed `ML-DSA-87` signing-key form supplied to hedged signing.
        key_form: MlDsa87SigningKeyForm,
        /// Active [`SignatureContextPolicy`] governing the signing call.
        context_policy: SignatureContextPolicy,
        /// Byte length of the domain-separation context passed to signing.
        context_bytes: usize,
    },
    /// `ML-DSA-87` digital signature carried a byte width other than `4,627`.
    SignatureByteWidth {
        /// Actual digital-signature byte length observed.
        actual_bytes: usize,
    },
    /// Confined `FIPS 204` Algorithm 3 cryptographic signature verification refusal.
    CryptographicVerificationFailed {
        /// Protocol layer role under which verification failed.
        layer_role: SignatureLayerRole,
        /// Active [`SignatureContextPolicy`] governing verification.
        context_policy: SignatureContextPolicy,
    },
    /// Confined `CT-KEY-COMMIT-V1` key-commitment mismatch between declared commitment and derived verifying key.
    KeyCommitmentMismatch {
        /// Signature operation (`Sign` or `Verify`) during which commitment validation failed.
        operation: SignatureOperationKind,
    },
}

/// Move-only infallible constructor parameters for [`MlDsa87Error::new`] (`CR-03`).
#[derive(Debug, PartialEq, Eq)]
pub struct MlDsa87ErrorParams {
    /// Uniquely owned concrete failure reason sealed inside [`MlDsa87Error`].
    pub reason: MlDsa87ErrorReason,
}

/// Move-only conversion parameters for [`MlDsa87Error::into_sign_signature_error`] (`CR-03`).
#[derive(Debug)]
pub struct MlDsa87SignErrorConversionParams<'a> {
    /// Static `ML-DSA-87` declaration supplying `SignatureIdentifier::MlDsa87`.
    pub declaration: &'a MlDsa87Declaration,
    /// Optional stage or inner-call idempotency key forwarded into `SignatureError`.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional unconsumed move-only signing material returned on pre-effect `Sign` refusals.
    pub unconsumed_signing_material: Option<SingleUseSigningMaterial>,
}

/// Conversion parameters for [`MlDsa87Error::into_verify_signature_error`] (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlDsa87VerifyErrorConversionParams<'a> {
    /// Static `ML-DSA-87` declaration supplying `SignatureIdentifier::MlDsa87`.
    pub declaration: &'a MlDsa87Declaration,
    /// Optional stage or inner-call idempotency key forwarded into `SignatureError`.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
}

/// Uniquely owned, move-only, thread-safe member error for Category 5 `FIPS 204` `ML-DSA-87` (`CR-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-ERROR-CONSTRUCT-KIND-AND-REASON-PROJECTIONS@v2, BRANCH-ERROR-PRESERVE-INNER-ENTROPY-ERROR, BRANCH-DISPOSITION-COLLABORATOR-PRE-EFFECT-FAILURE, BRANCH-INTO-SIGN-SIGNATURE-ERROR-WITH-SINGLE-USE-RECOVERY, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-AND-VENDOR-FREE@v2
/// // Contract: MlDsa87Error preserves an inner PreEffectFailure EntropyError unchanged, classifies it as PreEffectFailure, converts into SignPreEffect SignatureError with move-recovered SingleUseSigningMaterial, and renders secret-free vendor-free diagnostics.
/// // Arrange: MlDsa87Declaration, PreEffectFailure EntropyError, and valid 32-byte MlDsa87IdentitySeed SingleUseSigningMaterial alongside independent expected MlDsa87Error and SignatureError values.
/// // Act: construct MlDsa87Error::new, inspect projections and Display, convert via into_sign_signature_error, downcast SignatureError, and take unconsumed_signing_material.
/// // Assert: member_identifier is MlDsa87, inner_entropy_identifier is Os, kind is Entropy, pre_effect_disposition is PreEffectFailure, entropy_error and Error::source preserve the inner error, Display omits raw secret bytes and vendor names, SignatureError equals the expected whole SignatureError and downcasts to the equal MlDsa87Error with nested EntropyDeclarationError, and recovered SingleUseSigningMaterial carries MlDsa87IdentitySeed.
/// use std::error::Error;
///
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use concrete_signature_ml_dsa_87::declaration::{MlDsa87Declaration, MlDsa87DeclarationParams};
/// use concrete_signature_ml_dsa_87::error::{
///     MlDsa87Error, MlDsa87ErrorKind, MlDsa87ErrorParams, MlDsa87ErrorReason,
///     MlDsa87SignErrorConversionParams,
/// };
/// use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
/// use entropy_port::error::{EntropyDisposition, EntropyError, EntropyMemberSourceParams};
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{
///     ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureIdentifier, SignatureKeyUsageIsolation,
///     SigningKeyConstructorParams, SigningKeyFormDescriptor, SigningKeyView,
///     SingleUseSigningMaterial,
/// };
/// use signature_port::error::{
///     SignatureError, SignatureErrorClassification, SignatureErrorParams,
///     SignaturePreEffectDisposition, SignatureRecoverableSignCause,
/// };
///
/// // Arrange
/// let declaration = MlDsa87Declaration::new(MlDsa87DeclarationParams {});
/// let inner_entropy = EntropyError::from_member_source(EntropyMemberSourceParams {
///     disposition: EntropyDisposition::PreEffectFailure,
///     source: EntropyDeclarationError::ZeroDrawByteLength,
/// });
/// let raw_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///         declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
///     },
///     secret_bytes: b"SECRET-SEED-NEVER-IN-MLDSA87-ERR".to_vec(),
/// })?;
/// let material = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
///     view: SigningKeyView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         public_key_commitment: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
///         composite_component_commitments: None,
///         signing_key_material: raw_secret,
///     },
/// })?;
/// let expected_member = MlDsa87Error::new(MlDsa87ErrorParams {
///     reason: MlDsa87ErrorReason::Entropy(EntropyError::from_member_source(
///         EntropyMemberSourceParams {
///             disposition: EntropyDisposition::PreEffectFailure,
///             source: EntropyDeclarationError::ZeroDrawByteLength,
///         },
///     )),
/// });
/// let expected_material = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
///     view: SigningKeyView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         public_key_commitment: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
///         composite_component_commitments: None,
///         signing_key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///                 declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
///             },
///             secret_bytes: b"SECRET-SEED-NEVER-IN-MLDSA87-ERR".to_vec(),
///         })?,
///     },
/// })?;
/// let expected_sig_err = SignatureError::new(SignatureErrorParams {
///     member_identifier: SignatureIdentifier::MlDsa87,
///     stage_idempotency_key: None,
///     classification: SignatureErrorClassification::SignPreEffect {
///         disposition: SignaturePreEffectDisposition::PreEffectFailure,
///         cause: SignatureRecoverableSignCause::MemberSource(Box::new(MlDsa87Error::new(
///             MlDsa87ErrorParams {
///                 reason: MlDsa87ErrorReason::Entropy(EntropyError::from_member_source(
///                     EntropyMemberSourceParams {
///                         disposition: EntropyDisposition::PreEffectFailure,
///                         source: EntropyDeclarationError::ZeroDrawByteLength,
///                     },
///                 )),
///             },
///         ))),
///         unconsumed_signing_material: Some(expected_material),
///     },
/// });
///
/// // Act
/// let err = MlDsa87Error::new(MlDsa87ErrorParams {
///     reason: MlDsa87ErrorReason::Entropy(inner_entropy),
/// });
/// let member_id = err.member_identifier();
/// let inner_entropy_id = err.inner_entropy_identifier();
/// let kind = err.kind();
/// let pre_effect_disposition = err.pre_effect_disposition();
/// let has_entropy_error = err.entropy_error().is_some();
/// let has_error_source = err.source().is_some();
/// let rendered = format!("{err}");
/// let mut sig_err = err.into_sign_signature_error(MlDsa87SignErrorConversionParams {
///     declaration: &declaration,
///     stage_idempotency_key: None,
///     unconsumed_signing_material: Some(material),
/// });
///
/// // Assert
/// assert_eq!(member_id, SignatureIdentifier::MlDsa87);
/// assert_eq!(inner_entropy_id, EntropyIdentifier::Os);
/// assert_eq!(kind, MlDsa87ErrorKind::Entropy);
/// assert_eq!(
///     pre_effect_disposition,
///     SignaturePreEffectDisposition::PreEffectFailure,
/// );
/// assert!(has_entropy_error);
/// assert!(has_error_source);
/// assert!(!rendered.contains("SECRET-SEED-NEVER-IN-MLDSA87-ERR"));
/// assert!(!rendered.contains("fips204"));
/// assert!(!rendered.contains("tiny-keccak"));
/// assert!(!rendered.contains("tiny_keccak"));
/// assert_eq!(sig_err, expected_sig_err);
/// let recovered_member = sig_err.downcast_member_source::<MlDsa87Error>();
/// assert_eq!(recovered_member, Some(&expected_member));
/// assert_eq!(
///     recovered_member
///         .and_then(MlDsa87Error::entropy_error)
///         .and_then(EntropyError::downcast_member_source::<EntropyDeclarationError>),
///     Some(&EntropyDeclarationError::ZeroDrawByteLength),
/// );
/// let recovered_material = sig_err.take_unconsumed_signing_material();
/// assert_eq!(
///     recovered_material.map(|item| item.form_descriptor()),
///     Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct MlDsa87Error {
    pub(super) reason: MlDsa87ErrorReason,
}
