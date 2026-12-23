//! Uniquely owned thread-safe [`SignatureDeclarationError`] surface and `test-support` strategy, conformance, and regression types for [`super`].

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::{
    KeyCommitmentError, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::interface::{
    DigitalSignatureFormDescriptor, SignatureCollaboratorSet, SignatureContextPolicy,
    SignatureDeclarationDomain, SignatureInputSlot, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMessageFormDescriptor, SignatureReplayBindingKind,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    DigitalSignatureProduct, SignatureMessageProduct, SignatureVerificationProduct,
    SigningKeyProduct, SingleUseSigningMaterial, VerifyingKeyProduct,
};

/// Uniquely owned thread-safe secret-free error surface for [`super`].
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v4, X33@v2, BRANCH-IDENTIFIER-SPELLING
/// // Contract: Display on SignatureDeclarationError renders canonical scheme and layer-role spellings without raw secret bytes.
/// // Arrange: SignatureDeclarationError::SchemeDisallowedForLayerRole for Secp256k1 on PqAnchorRotationAndMigration.
/// // Act: format the error via std::fmt::Display.
/// // Assert: rendered message names "secp256k1" and "pq_anchor_rotation_and_migration".
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{SignatureDeclarationError, SignatureLayerRole};
///
/// // Arrange
/// let err = SignatureDeclarationError::SchemeDisallowedForLayerRole {
///     scheme_id: SignatureSchemeId::Secp256k1,
///     layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
/// };
///
/// // Act
/// let message = err.to_string();
///
/// // Assert
/// assert!(message.contains("secp256k1"));
/// assert!(message.contains("pq_anchor_rotation_and_migration"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureDeclarationError {
    /// Underlying [`SecretWrapperError`] carried unchanged.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`SingleUseWrapperError`] carried unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`KeyCommitmentError`] surfaced unchanged from `SignatureSchemeId` wire admission or commitment-preimage validation.
    KeyCommitment(KeyCommitmentError),
    /// Underlying [`IntentAndVoucherFormsError`] surfaced unchanged from `IntentNonce` or `VoucherNonce` validation.
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Product wrapper carried zero encoded bytes.
    EmptyProductEncoding,
    /// Product wrapper carried an unrecognized or unsupported leading `SignatureEncodingVersion` wire byte.
    UnsupportedEncodingVersion {
        /// Unrecognized leading `u8` encoding-version wire code.
        wire_code: u8,
    },
    /// Product frame ended before all required fixed-header or length-prefixed payload bytes were read.
    TruncatedProductFrame {
        /// Minimum expected byte count required at the failing read cursor.
        expected_min_bytes: usize,
        /// Actual byte length of the product frame.
        actual_bytes: usize,
    },
    /// Product frame left trailing unconsumed bytes after its canonical payload.
    TrailingUnconsumedBytes {
        /// Exact canonical byte count consumed.
        expected_bytes: usize,
        /// Actual byte length of the product frame.
        actual_bytes: usize,
    },
    /// Decoded product re-encoded to bytes differing from the received wire frame or carried non-canonical presence/padding bytes.
    NonCanonicalProductEncoding,
    /// Checked `u32::try_from` or `usize::checked_add` overflowed while sizing a product frame.
    ProductFrameLengthOverflow,
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Closed declaration domain owning the target identifier or form-descriptor set.
        domain: SignatureDeclarationDomain,
        /// Unrecognized boundary text supplied by the caller.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownU8WireCode {
        /// Closed declaration domain owning the target `u8` wire-code set.
        domain: SignatureDeclarationDomain,
        /// Unrecognized `u8` wire code (including `0_u8`).
        wire_code: u8,
    },
    /// Caller-supplied `keyed_digest` context exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Actual caller context byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted context byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` overflowed while sizing a `keyed_digest` transcript.
    DigestTranscriptLengthOverflow {
        /// Caller context byte length.
        context_bytes: usize,
        /// Product encoding byte length.
        encoding_bytes: usize,
    },
    /// [`super::SignatureByteWidthBounds::try_new`] rejected `min_bytes > max_bytes`.
    InvalidByteWidthBounds {
        /// Lower bound supplied.
        min_bytes: usize,
        /// Upper bound supplied (`< min_bytes`).
        max_bytes: usize,
    },
    /// Signing-key form descriptor disagreed with `accepted_form`.
    SigningKeyFormMismatch {
        /// Expected signing-key form descriptor.
        expected_form: SigningKeyFormDescriptor,
        /// Actual signing-key form descriptor.
        actual_form: SigningKeyFormDescriptor,
    },
    /// Verifying-key form descriptor disagreed with `accepted_form`.
    VerifyingKeyFormMismatch {
        /// Expected verifying-key form descriptor.
        expected_form: VerifyingKeyFormDescriptor,
        /// Actual verifying-key form descriptor.
        actual_form: VerifyingKeyFormDescriptor,
    },
    /// Message-transcript form descriptor disagreed with `accepted_form`.
    SignatureMessageFormMismatch {
        /// Expected message-transcript form descriptor.
        expected_form: SignatureMessageFormDescriptor,
        /// Actual message-transcript form descriptor.
        actual_form: SignatureMessageFormDescriptor,
    },
    /// Digital-signature form descriptor disagreed with `accepted_form`.
    DigitalSignatureFormMismatch {
        /// Expected digital-signature form descriptor.
        expected_form: DigitalSignatureFormDescriptor,
        /// Actual digital-signature form descriptor.
        actual_form: DigitalSignatureFormDescriptor,
    },
    /// Verification-receipt form descriptor disagreed with `accepted_form`.
    SignatureVerificationFormMismatch {
        /// Expected verification-receipt form descriptor.
        expected_form: SignatureVerificationFormDescriptor,
        /// Actual verification-receipt form descriptor.
        actual_form: SignatureVerificationFormDescriptor,
    },
    /// View or frame `SignatureSchemeId` disagreed with the form descriptor's scheme.
    SchemeMismatch {
        /// Scheme required by the form descriptor.
        expected_scheme: SignatureSchemeId,
        /// Actual scheme observed on the view or frame.
        actual_scheme: SignatureSchemeId,
    },
    /// `SignatureKeyUsageIsolation` disagreed with `SignatureKeyUsageIsolation::for_scheme` (`S40`).
    KeyUsageIsolationMismatch {
        /// Expected key-usage isolation for the scheme.
        expected_isolation: SignatureKeyUsageIsolation,
        /// Actual key-usage isolation observed.
        actual_isolation: SignatureKeyUsageIsolation,
    },
    /// `SecretMaterialKind` carried on a signing-key wrapper disagreed with `SigningKeyFormDescriptor::material_kind`.
    SecretMaterialKindMismatch {
        /// Expected secret material kind (`IdentitySigningKey` or `PostQuantumAnchorKey`).
        expected_kind: SecretMaterialKind,
        /// Actual secret material kind observed.
        actual_kind: SecretMaterialKind,
    },
    /// Private signing-key byte slice length disagreed with the target `SigningKeyFormDescriptor` or scheme's discrete widths.
    SigningKeyLengthInvalid {
        /// Target signature scheme.
        scheme_id: SignatureSchemeId,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Public verifying-key byte slice length disagreed with the target `VerifyingKeyFormDescriptor` discrete point/key widths.
    VerifyingKeyLengthInvalid {
        /// Target signature scheme.
        scheme_id: SignatureSchemeId,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Digital-signature byte slice length fell outside `[min_bytes, max_bytes]` for `scheme_id`.
    SignatureLengthOutOfBounds {
        /// Target signature scheme.
        scheme_id: SignatureSchemeId,
        /// Inclusive minimum signature byte length for `scheme_id`.
        min_bytes: usize,
        /// Inclusive maximum signature byte length for `scheme_id`.
        max_bytes: usize,
        /// Actual signature byte length supplied.
        actual_bytes: usize,
    },
    /// All-zero secret signing-key payload was refused for `scheme_id`.
    ZeroSigningKeyBytes {
        /// Signature scheme whose signing-key bytes were all zero.
        scheme_id: SignatureSchemeId,
    },
    /// All-zero public verifying-key payload was refused for `scheme_id`.
    ZeroVerifyingKeyBytes {
        /// Signature scheme whose verifying-key bytes were all zero.
        scheme_id: SignatureSchemeId,
    },
    /// All-zero digital-signature payload was refused for `scheme_id`.
    ZeroSignatureBytes {
        /// Signature scheme whose signature bytes were all zero.
        scheme_id: SignatureSchemeId,
    },
    /// All-zero `64`-byte outer public-key, signer-key, or verified-key commitment was refused.
    ZeroPublicKeyCommitment,
    /// `CompositeExclusiveNoComponentReuse` key omitted required `CompositeComponentKeyCommitments` (`S40`).
    MissingCompositeComponentCommitments {
        /// Composite signature scheme requiring component commitments.
        scheme_id: SignatureSchemeId,
    },
    /// `SingleSchemeIsolated` key carried unexpected `CompositeComponentKeyCommitments` (`S40`).
    UnexpectedCompositeComponentCommitments {
        /// Standalone signature scheme forbidding component commitments.
        scheme_id: SignatureSchemeId,
    },
    /// At least one `64`-byte `ML-DSA` or `P-384` component commitment was all-zero (`S40`).
    ZeroCompositeComponentCommitment {
        /// Composite signature scheme carrying a zero component commitment.
        scheme_id: SignatureSchemeId,
    },
    /// Component commitments collided with each other or with the outer composite commitment (`S40`).
    DuplicateCompositeComponentCommitment {
        /// Composite signature scheme carrying colliding commitments.
        scheme_id: SignatureSchemeId,
    },
    /// Message-transcript `SignatureLayerRole` disagreed with `SignatureMessageFormDescriptor::layer_role`.
    LayerRoleMismatch {
        /// Layer role required by the message form descriptor.
        expected_role: SignatureLayerRole,
        /// Actual layer role observed.
        actual_role: SignatureLayerRole,
    },
    /// Message-transcript `SignatureContextPolicy` disagreed with `SignatureMessageFormDescriptor::context_policy`.
    ContextPolicyMismatch {
        /// Context policy required by the message form descriptor.
        expected_policy: SignatureContextPolicy,
        /// Actual context policy observed.
        actual_policy: SignatureContextPolicy,
    },
    /// `SignatureSchemeId` is disallowed on `layer_role` (`LC08`, `S40`, `X33`).
    SchemeDisallowedForLayerRole {
        /// Rejected signature scheme.
        scheme_id: SignatureSchemeId,
        /// Target protocol, chain, rotation, or ingest layer role.
        layer_role: SignatureLayerRole,
    },
    /// `SignatureContextPolicy` is disallowed for `(scheme_id, layer_role)` (`CR-03`).
    ContextPolicyDisallowedForLayerAndScheme {
        /// Target signature scheme.
        scheme_id: SignatureSchemeId,
        /// Target signature layer role.
        layer_role: SignatureLayerRole,
        /// Rejected context policy.
        context_policy: SignatureContextPolicy,
    },
    /// Domain-context length or declared bounds fell outside `context_policy.context_byte_bounds()` (`CR-03`).
    DomainContextLengthOutOfBounds {
        /// Governing domain-context policy (`RequiredNonEmpty` `1..=255` or `EmptyExternalStandard` `0..=0`).
        context_policy: SignatureContextPolicy,
        /// Inclusive minimum permitted domain-context byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted domain-context byte length.
        max_bytes: usize,
        /// Actual or offending declared byte length.
        actual_bytes: usize,
    },
    /// Unsigned message-transcript byte length fell outside `form_descriptor.message_byte_bounds()` (exact `32..=32` on `BaseChainEip712DigestIntent`, or `MIN_SIGNATURE_MESSAGE_BYTES..=MAX_SIGNATURE_MESSAGE_BYTES` on the other nine message forms).
    MessageLengthOutOfBounds {
        /// Inclusive minimum message byte length (`32` on `BaseChainEip712DigestIntent`, `1` on the other nine message forms).
        min_bytes: usize,
        /// Inclusive maximum message byte length (`32` on `BaseChainEip712DigestIntent`, `2_097_152` on the other nine message forms).
        max_bytes: usize,
        /// Actual message byte length supplied.
        actual_bytes: usize,
    },
    /// Replay-binding mode disagreed with `layer_role.required_replay_keying_mode()` (`X33`).
    ReplayBindingDisallowedForLayer {
        /// Target signature layer role.
        layer_role: SignatureLayerRole,
        /// Mandatory explicit replay-keying mode for `layer_role` (`None` on non-counter layers).
        expected_mode: Option<ReplayKeyingModeIdentifier>,
        /// Actual replay-binding kind supplied.
        actual_kind: SignatureReplayBindingKind,
    },
    /// `SignatureReplayBinding::ExplicitRotationCounter(0)` was refused (`X33`).
    ZeroExplicitRotationNonce,
    /// `SignatureStagePlanParamsInput::disallowed_component_commitments` exceeded `MAX_DECLARED_COMPONENT_EXCLUSIONS` (`S40`).
    TooManyDeclaredComponentExclusions {
        /// Actual number of excluded commitments supplied.
        actual_count: usize,
        /// Maximum permitted exclusions (`64`).
        max_count: usize,
    },
    /// `SignatureStagePlanParamsInput::disallowed_component_commitments` included `[0_u8; 64]` (`S40`).
    ZeroDeclaredComponentExclusion,
    /// `SignatureMemberDeclarationParams::collaborator_set` disagreed with `SignatureCollaboratorSet::for_scheme` (`CR-03`, `S40`).
    CollaboratorSetMismatch {
        /// Scheme declared on the member declaration.
        declared_scheme: SignatureSchemeId,
        /// Required collaborator set for `declared_scheme`.
        expected_set: SignatureCollaboratorSet,
        /// Actual collaborator set supplied.
        actual_set: SignatureCollaboratorSet,
    },
    /// `SignatureMemberDeclarationParams::has_pq_rotation_and_migration_authority` disagreed with `declared_scheme.has_pq_rotation_and_migration_authority()` (`X33`).
    PqRotationAuthorityMismatch {
        /// Scheme declared on the member declaration.
        declared_scheme: SignatureSchemeId,
        /// Expected rotation/migration authority (`true` solely for `MlDsa87`).
        expected_authority: bool,
        /// Actual authority flag supplied.
        actual_authority: bool,
    },
    /// `SignatureMemberDeclarationParams::exposes_address_derivation` was set to `true` (`CR-03`).
    AddressDerivationForbiddenOnSignaturePort,
    /// `SignatureMemberDeclarationParams::exposes_public_key_recovery` was set to `true` (`CR-03`).
    SubsetPublicKeyRecoveryForbiddenOnSignaturePort,
    /// Member declaration left an accepted input-slot form set empty.
    EmptyAcceptedSlotForms {
        /// Input slot whose accepted form set was empty.
        slot: SignatureInputSlot,
    },
    /// Member declaration included an input form belonging to a foreign `SignatureSchemeId`.
    ForeignSchemeFormInMemberDeclaration {
        /// Scheme declared by the member.
        declared_scheme: SignatureSchemeId,
        /// Input slot holding a foreign-scheme form descriptor.
        slot: SignatureInputSlot,
    },
    /// Member declaration included a `SignatureMessageFormDescriptor` disallowing `declared_scheme` (`CR-03`, `LC08`, `X33`).
    DisallowedMessageFormInMemberDeclaration {
        /// Scheme declared by the member.
        declared_scheme: SignatureSchemeId,
        /// Message form disallowing `declared_scheme`.
        message_form: SignatureMessageFormDescriptor,
    },
    /// Member declaration `emitted_signature_form` or `emitted_verification_form` disagreed with `for_scheme(declared_scheme)`.
    EmittedFormMismatchForScheme {
        /// Scheme declared by the member.
        declared_scheme: SignatureSchemeId,
    },
}

/// Named `proptest` strategy type for [`SigningKeyProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type SigningKeyProductStrategy = BoxedStrategy<SigningKeyProduct>;

/// Named `proptest` strategy type for move-only [`SingleUseSigningMaterial`].
#[cfg(any(test, feature = "test-support"))]
pub type SingleUseSigningMaterialStrategy = BoxedStrategy<SingleUseSigningMaterial>;

/// Named `proptest` strategy type for [`VerifyingKeyProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type VerifyingKeyProductStrategy = BoxedStrategy<VerifyingKeyProduct>;

/// Named `proptest` strategy type for [`SignatureMessageProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type SignatureMessageProductStrategy = BoxedStrategy<SignatureMessageProduct>;

/// Named `proptest` strategy type for [`DigitalSignatureProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type DigitalSignatureProductStrategy = BoxedStrategy<DigitalSignatureProduct>;

/// Named `proptest` strategy type for [`SignatureVerificationProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type SignatureVerificationProductStrategy = BoxedStrategy<SignatureVerificationProduct>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalByteVecStrategy = BoxedStrategy<Vec<u8>>;

/// Closed identifier naming every valid round-trip, deterministic canonical re-encoding, and malformed-refusal conformance check across [`super`]'s six boundary products.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureDeclarationConformanceCheck {
    /// Valid product `decode_receipt` round-trip (and single-use `commit`) conformance check.
    ValidRoundTrip,
    /// Deterministic canonical re-encoding byte-equality check.
    DeterministicReencode,
    /// Malformed product `decode_receipt` fail-closed refusal check.
    MalformedRejected,
}

/// Closed cloneable boundary-product sample carried inside a [`SignatureDeclarationRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureDeclarationProductSample {
    /// Owned [`SigningKeyProduct`] fixture.
    SigningKey(SigningKeyProduct),
    /// Reconstructible move-only [`SingleUseSigningMaterial`] fixture replayed across each pass.
    SingleUseSigningMaterial {
        /// Signing-key form descriptor carried on [`SingleUseSigningMaterial`].
        form_descriptor: SigningKeyFormDescriptor,
        /// Underlying [`SingleUseFormDescriptor`] carried on the inner `SingleUseWrapper`.
        single_use_form_descriptor: SingleUseFormDescriptor,
        /// Wrapped versioned canonical byte payload reconstructed into `!Clone` custody.
        encoding: Vec<u8>,
    },
    /// Owned [`VerifyingKeyProduct`] fixture.
    VerifyingKey(VerifyingKeyProduct),
    /// Owned [`SignatureMessageProduct`] fixture.
    SignatureMessage(SignatureMessageProduct),
    /// Owned [`DigitalSignatureProduct`] fixture.
    DigitalSignature(DigitalSignatureProduct),
    /// Owned [`SignatureVerificationProduct`] fixture.
    SignatureVerification(SignatureVerificationProduct),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation in [`super::run_signature_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureDeclarationRegressionCase {
    /// Target [`SignatureDeclarationConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: SignatureDeclarationConformanceCheck,
    /// Cloneable boundary-product sample replayed against `check`.
    pub sample: SignatureDeclarationProductSample,
}

/// Reduced fuzz-persisted regression input replayed by unit tests against untrusted [`super`] boundary intakes.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureDeclarationFuzzRegressionCase {
    /// Reduced raw fuzz input byte vector replayed by the unit tests.
    pub raw_input: Vec<u8>,
}

/// Stateless collaborator dependencies slot for [`super::run_signature_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureDeclarationConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_signature_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureDeclarationConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_signature_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureDeclarationConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<SignatureDeclarationRegressionCase>,
}

/// Success return value of [`super::run_signature_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureDeclarationConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_signature_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureDeclarationConformanceError {
    /// A valid-form sample failed `decode_receipt` or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`SignatureDeclarationConformanceCheck`].
        check: SignatureDeclarationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: SignatureDeclarationRegressionCase,
        /// Underlying [`SignatureDeclarationError`] returned during verification.
        error: SignatureDeclarationError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`SignatureDeclarationConformanceCheck`].
        check: SignatureDeclarationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: SignatureDeclarationRegressionCase,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt`.
    MalformedSampleAccepted {
        /// Violated [`SignatureDeclarationConformanceCheck`].
        check: SignatureDeclarationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: SignatureDeclarationRegressionCase,
    },
}

/// Two-arm return type for [`super::run_signature_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type SignatureDeclarationConformanceReturn =
    Result<SignatureDeclarationConformanceSuccessReturn, SignatureDeclarationConformanceError>;

/// Four-slot standalone function type for [`super::run_signature_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type SignatureDeclarationConformanceFn = fn(
    &SignatureDeclarationConformanceDeps,
    SignatureDeclarationConformanceParams,
    SignatureDeclarationConformancePayload,
) -> SignatureDeclarationConformanceReturn;
