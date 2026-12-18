//! Four-slot `derive_context_material` collaborator, request, parameter, move-only payload, two-arm return, and error types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind, SecretWrapper};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use hashing_port::acceptance::HashingCompositionRefusal;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingDeclarationError, HashingIdentifier, HashingSecurityTier,
};
use hashing_port::error::HashingError;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

#[cfg(any(test, feature = "test-support"))]
use super::interface::NonceDisjointnessClassification;
use super::interface::{DerivationContext, DerivationContextForm};
use super::interface_error::DerivationContextError;

/// Collaborator bundle for [`super::derive_context_material`] holding strictly [`HashingCallDeps`] with zero production `Default`.
#[derive(Clone, Debug)]
pub struct DeriveContextMaterialDeps {
    /// Registered `hashing-port` members dispatched via [`hashing_port::call::call_hashing`].
    pub hashing: HashingCallDeps,
}

/// Closed transcript derivation request selecting `64`-byte digest vs `XOF` stream and public vs secret output custody.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, FF-04, BRANCH-REQUEST-AND-SOURCE-CUSTODY-PROJECTIONS
/// // Contract: DerivationTranscriptRequest classifies public vs confidential source requirements and target SecretFormDescriptor projections.
/// // Arrange: PublicDigest64 and SecretXofMaterial(PieceGroupKey { declared_byte_length: 32 }).
/// // Act: query requires_confidential_source and target_secret_form on both requests.
/// // Assert: PublicDigest64 yields (false, None) and SecretXofMaterial yields (true, Some(secret_form)).
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use sidecar_stage_port::derivation_context::DerivationTranscriptRequest;
///
/// // Arrange
/// let public_req = DerivationTranscriptRequest::PublicDigest64;
/// let secret_form = SecretFormDescriptor::PieceGroupKey {
///     declared_byte_length: 32,
/// };
/// let secret_req = DerivationTranscriptRequest::SecretXofMaterial {
///     output_secret_form: secret_form,
/// };
///
/// // Act
/// let public_proj = (
///     public_req.requires_confidential_source(),
///     public_req.target_secret_form(),
/// );
/// let secret_proj = (
///     secret_req.requires_confidential_source(),
///     secret_req.target_secret_form(),
/// );
///
/// // Assert
/// assert_eq!(public_proj, (false, None));
/// assert_eq!(secret_proj, (true, Some(secret_form)));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DerivationTranscriptRequest {
    /// Public `64`-byte non-scalar digest (`HashingOperationKind::DigestBytes64`).
    PublicDigest64,
    /// Public extendable-output byte stream (`1..=MAX_HASHING_XOF_OUTPUT_BYTES`).
    PublicXofStream {
        /// Requested public `XOF` output length in bytes.
        output_byte_length: u32,
    },
    /// Secret-wrapped `64`-byte non-scalar digest governed by `MemoryOnly` `output_secret_form`.
    SecretDigest64 {
        /// Closed `MemoryOnly` secret form descriptor declaring `BYTES64_DIGEST_BYTE_LENGTH` (`64`) bytes.
        output_secret_form: SecretFormDescriptor,
    },
    /// Secret-wrapped extendable-output material governed by `MemoryOnly` `output_secret_form`.
    SecretXofMaterial {
        /// Closed `MemoryOnly` secret form descriptor (`1..=MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`).
        output_secret_form: SecretFormDescriptor,
    },
}

/// Plan and form parameters for [`super::derive_context_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeriveContextMaterialParams {
    /// Selected [`HashingIdentifier`] member in `deps.hashing.members`.
    pub hashing_identifier: HashingIdentifier,
    /// Expected validated [`DerivationContextForm`] enforced against `payload.context.form()`.
    pub expected_context_form: DerivationContextForm,
    /// Closed public/secret `64`-byte digest or `XOF` derivation request.
    pub request: DerivationTranscriptRequest,
}

/// Move-only derivation input source pairing public transcript evaluation with confidential secret or single-use custody.
pub enum DerivationHashingSource {
    /// Public transcript evaluation carrying zero confidential seed or single-use material.
    TranscriptOnly,
    /// Multi-use confidential seed wrapped in zeroize-on-drop [`SecretWrapper`] custody.
    ConfidentialSeed(SecretWrapper),
    /// Move-only single-use input wrapped in non-cloneable [`SingleUseWrapper`] custody.
    SingleUseInput(SingleUseWrapper),
}

/// Move-only invocation payload for [`super::derive_context_material`].
pub struct DeriveContextMaterialPayload {
    /// Stage or inner-call execution idempotency key forwarded to [`hashing_port::call::call_hashing`].
    pub idempotency_key: StageIdempotencyKey,
    /// Validated domain-separated [`DerivationContext`].
    pub context: DerivationContext,
    /// Move-only public, secret, or single-use hashing source.
    pub source: DerivationHashingSource,
}

/// Success arm flavors returned by [`super::derive_context_material`].
pub enum DeriveContextMaterialSuccessReturn {
    /// Verified public `64`-byte non-scalar digest.
    PublicDigest([u8; BYTES64_DIGEST_BYTE_LENGTH]),
    /// Verified public extendable-output byte stream.
    PublicStream(Vec<u8>),
    /// Verified `MemoryOnly` secret-wrapped digest or extendable-output material.
    ConfidentialMaterial(SecretWrapper),
}

/// Secret-free typed failure reason carried inside [`DeriveContextMaterialError`].
#[derive(Debug, PartialEq, Eq)]
pub enum DeriveContextMaterialFailureReason {
    /// `params.expected_context_form.validate()` failed.
    ContextValidation(DerivationContextError),
    /// `payload.context.form()` disagreed with `params.expected_context_form`.
    ContextFormMismatch {
        /// Expected [`DerivationContextForm`] requested by `params`.
        expected_form: DerivationContextForm,
        /// Actual [`DerivationContextForm`] carried by `payload.context`.
        actual_form: DerivationContextForm,
    },
    /// Secret derivation was requested over [`DerivationHashingSource::TranscriptOnly`].
    PublicTranscriptCannotDeriveSecret,
    /// Public derivation was requested over [`DerivationHashingSource::ConfidentialSeed`] or [`DerivationHashingSource::SingleUseInput`].
    ConfidentialSourceRequiresSecretRequest,
    /// Secret derivation requested a persistent [`boundary_wrappers::secret_wrapper::SecretCustodyClass::CustodyProtected`] output form.
    CustodyProtectedSecretOutputForbidden {
        /// Rejected `CustodyProtected` [`SecretMaterialKind`].
        material_kind: SecretMaterialKind,
    },
    /// [`DerivationTranscriptRequest::SecretDigest64`] declared a byte width other than [`BYTES64_DIGEST_BYTE_LENGTH`].
    SecretDigestWidthMismatch {
        /// Required `64`-byte digest width.
        expected_bytes: usize,
        /// Actual declared byte length on `output_secret_form`.
        actual_bytes: usize,
    },
    /// `PublicXofStream` or `SecretXofMaterial` requested an output byte length outside `[min_bytes, max_bytes]`.
    XofOutputLengthOutOfBounds {
        /// Inclusive minimum admissible output byte length (`1`).
        min_bytes: usize,
        /// Inclusive maximum admissible output byte length.
        max_bytes: usize,
        /// Rejected requested output byte length.
        actual_bytes: usize,
    },
    /// Selected [`HashingIdentifier`] was absent from `deps.hashing.members` or carried a mismatched declaration identifier.
    UnselectedHashingMember {
        /// Unselected [`HashingIdentifier`].
        identifier: HashingIdentifier,
    },
    /// Registered `hashing-port` member declared a security tier below the context form's required Option H1 floor.
    SecurityTierBelowContextRequirement {
        /// Minimum [`HashingSecurityTier`] required by `params.expected_context_form`.
        required_tier: HashingSecurityTier,
        /// Actual [`HashingSecurityTier`] declared by the selected member.
        member_tier: HashingSecurityTier,
    },
    /// Pre-encode [`hashing_port::acceptance::accept_hashing_forms`] refused the composed stage forms.
    HashingAcceptance(HashingCompositionRefusal),
    /// Boundary product encoding or output receipt decoding failed in [`hashing_port::declaration`].
    HashingDeclaration(HashingDeclarationError),
    /// [`hashing_port::call::call_hashing`] returned [`HashingError`].
    HashingCall(HashingError),
}

/// Total constructor parameters moving a [`DeriveContextMaterialFailureReason`] and unconsumed [`SingleUseWrapper`] inputs into [`DeriveContextMaterialError`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DeriveContextMaterialErrorConstructorParams {
    /// Secret-free typed failure reason.
    pub reason: DeriveContextMaterialFailureReason,
    /// Unconsumed move-only single-use wrappers preserved for caller recovery.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Move-only secret-free thread-safe error returned by [`super::derive_context_material`], preserving opaque `hashing-port` member sources and unconsumed [`SingleUseWrapper`] inputs by move.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, FF-04, BRANCH-DERIVE-ERROR-NEW-INSPECTION-AND-RECOVERY
/// // Contract: DeriveContextMaterialError::new preserves unconsumed SingleUseWrapper custody for move recovery without leaking secret bytes in Display or Debug.
/// // Arrange: a 16-byte secret-backed SingleUseWrapper carrying ASCII marker "RAW_SINGLE_KEY!!" and PublicTranscriptCannotDeriveSecret.
/// // Act: construct DeriveContextMaterialError, format Debug and Display, and recover unconsumed inputs via into_unconsumed_single_use_inputs.
/// // Assert: formatted diagnostics omit "RAW_SINGLE_KEY" and one intact SingleUseWrapper is recovered and commits under OutputEmission.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
///     SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use sidecar_stage_port::derivation_context::{
///     DeriveContextMaterialError, DeriveContextMaterialErrorConstructorParams,
///     DeriveContextMaterialFailureReason,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 16,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: b"RAW_SINGLE_KEY!!".to_vec(),
///         },
///     )?),
/// })?;
///
/// // Act
/// let error = DeriveContextMaterialError::new(DeriveContextMaterialErrorConstructorParams {
///     reason: DeriveContextMaterialFailureReason::PublicTranscriptCannotDeriveSecret,
///     unconsumed_single_use_inputs: vec![wrapper],
/// });
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let mut recovered = error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert!(!debug_text.contains("RAW_SINGLE_KEY"));
/// assert!(!display_text.contains("RAW_SINGLE_KEY"));
/// assert_eq!(recovered.len(), 1);
/// if let Some(recovered_wrapper) = recovered.pop() {
///     let receipt = recovered_wrapper
///         .commit(SingleUseCommitParams {
///             mode: SingleUseCommitMode::OutputEmission,
///         })
///         .map_err(|err| err.reason)?;
///     assert_eq!(receipt.form_descriptor, single_use_form);
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct DeriveContextMaterialError {
    pub(super) reason: Box<DeriveContextMaterialFailureReason>,
    pub(super) unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Named error arm alias for [`super::derive_context_material`].
pub type DeriveContextMaterialErrorReturn = DeriveContextMaterialError;

/// Two-arm outcome returned by [`super::derive_context_material`].
pub type DeriveContextMaterialReturn =
    Result<DeriveContextMaterialSuccessReturn, DeriveContextMaterialErrorReturn>;

/// Four-slot standalone function signature for [`super::derive_context_material`].
pub type DeriveContextMaterialFn = fn(
    &DeriveContextMaterialDeps,
    DeriveContextMaterialParams,
    DeriveContextMaterialPayload,
) -> DeriveContextMaterialReturn;

/// Related pair of validated deployment-scoped [`DerivationContext`] instances guaranteed to satisfy [`DerivationContext::verify_nonce_disjointness`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatedDisjointDerivationContextPair {
    /// Left deployment-scoped [`DerivationContext`].
    pub left: DerivationContext,
    /// Right deployment-scoped [`DerivationContext`].
    pub right: DerivationContext,
    /// Expected [`NonceDisjointnessClassification`] reported symmetrically across `(left, right)`.
    pub expected_classification: NonceDisjointnessClassification,
}

/// Named `proptest` strategy alias emitting valid closed [`DerivationContextForm`] descriptors.
#[cfg(any(test, feature = "test-support"))]
pub type DerivationContextFormStrategy = BoxedStrategy<DerivationContextForm>;

/// Named `proptest` strategy alias emitting validated [`DerivationContext`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type DerivationContextStrategy = BoxedStrategy<DerivationContext>;

/// Named `proptest` strategy alias emitting [`RelatedDisjointDerivationContextPair`] samples across all [`NonceDisjointnessClassification`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type RelatedDisjointDerivationContextPairStrategy =
    BoxedStrategy<RelatedDisjointDerivationContextPair>;
