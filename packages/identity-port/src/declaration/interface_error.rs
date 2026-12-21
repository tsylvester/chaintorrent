//! Uniquely owned secret-free thread-safe error surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::compatibility_suite::{
    CompatibilitySuiteError, DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};
use protocol_products::envelope_and_pop_forms::{EnvelopeAlgebraIdentifier, EnvelopeFormsError};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor, KeyCommitmentError,
    SignatureSchemeId,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor,
    IdentityDeclarationDomain, IdentityDeclarationSetKind, IdentityOperationKind,
    PublisherAuthorityBindingFormDescriptor,
};

/// Uniquely owned secret-free thread-safe error returned across [`super`] boundary admissions, product encoders/receipt decoders, keyed digests, and member declarations (`Send + Sync + 'static`, zero `Arc`/`Rc`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// // Contract: IdentityDeclarationError formats secret-free diagnostics and returns Some(source) solely on upstream error wrapper variants.
/// // Arrange: one direct refusal variant (ZeroAssetRoot) and one upstream wrapper variant (SecretWrapper(ZeroDeclaredByteLength)).
/// // Act: format both errors via Display and inspect std::error::Error::source().
/// // Assert: Display messages are non-empty secret-free diagnostics, ZeroAssetRoot has None source, and SecretWrapper delegates Some(source).
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use identity_port::declaration::IdentityDeclarationError;
///
/// // Arrange
/// let direct = IdentityDeclarationError::ZeroAssetRoot;
/// let wrapped = IdentityDeclarationError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength);
///
/// // Act
/// let direct_msg = direct.to_string();
/// let wrapped_msg = wrapped.to_string();
/// let direct_source = direct.source();
/// let wrapped_source = wrapped.source();
///
/// // Assert
/// assert!(!direct_msg.is_empty());
/// assert!(!wrapped_msg.is_empty());
/// assert!(direct_source.is_none());
/// assert!(wrapped_source.is_some());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityDeclarationError {
    /// Upstream [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Upstream [`KeyCommitmentError`] surfaced unchanged.
    KeyCommitment(KeyCommitmentError),
    /// Upstream [`EnvelopeFormsError`] surfaced unchanged.
    EnvelopeForms(EnvelopeFormsError),
    /// Upstream [`CompatibilitySuiteError`] surfaced unchanged.
    CompatibilitySuite(CompatibilitySuiteError),
    /// Product wire encoding buffer was empty.
    EmptyProductEncoding,
    /// Product wire encoding exceeded its declared maximum byte ceiling.
    ProductEncodingExceedsMaximum {
        /// Actual byte length of the rejected encoding.
        actual_bytes: usize,
        /// Declared maximum byte length for this product.
        max_bytes: usize,
    },
    /// Leading encoding-version byte did not match any admitted [`super::IdentityEncodingVersion`].
    UnsupportedEncodingVersion {
        /// Unrecognized leading wire-version byte.
        wire_code: u8,
    },
    /// Product wire frame ended before a required field could be read.
    TruncatedProductEncoding {
        /// Minimum byte offset required to read the next field.
        expected_min_bytes: usize,
        /// Actual total byte length of the frame.
        actual_bytes: usize,
    },
    /// Product wire frame carried unconsumed trailing bytes after the final field.
    TrailingProductEncodingBytes {
        /// Exact expected byte length at end of canonical parse.
        expected_bytes: usize,
        /// Actual total byte length of the frame.
        actual_bytes: usize,
    },
    /// Checked length addition or `u32` narrowing overflowed during framing or decode.
    EncodingLengthOverflow {
        /// Left-hand byte length operand.
        left_bytes: usize,
        /// Right-hand byte length operand.
        right_bytes: usize,
    },
    /// Boundary text admission encountered an unrecognized identifier or descriptor spelling.
    UnknownIdentifierName {
        /// Closed domain whose spelling set rejected the input.
        domain: IdentityDeclarationDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire-code admission encountered an unrecognized nonzero or zero wire code.
    UnknownWireCode {
        /// Closed domain whose wire-code set rejected the input.
        domain: IdentityDeclarationDomain,
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Caller-supplied keyed-digest context exceeded [`super::MAX_IDENTITY_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual caller context byte length.
        actual_bytes: usize,
        /// Maximum admitted context byte length.
        max_bytes: usize,
    },
    /// Checked transcript sizing overflowed during `<Product>::keyed_digest`.
    DigestTranscriptLengthOverflow {
        /// Caller context byte length.
        context_bytes: usize,
        /// Product encoding byte length.
        encoding_bytes: usize,
    },
    /// Presented or encoded [`PublisherAuthorityBindingFormDescriptor`] disagreed with the accepted form.
    PublisherAuthorityBindingFormMismatch {
        /// Expected publisher authority binding form descriptor.
        expected_form: PublisherAuthorityBindingFormDescriptor,
        /// Actual publisher authority binding form descriptor.
        actual_form: PublisherAuthorityBindingFormDescriptor,
    },
    /// Deployment authority posture disagreed with the required posture for the product or operation.
    AuthorityPostureMismatch {
        /// Required deployment authority posture.
        expected_posture: DeploymentAuthorityPosture,
        /// Actual deployment authority posture.
        actual_posture: DeploymentAuthorityPosture,
    },
    /// Chain-forms profile disagreed with the form descriptor's projected chain forms.
    ChainFormsMismatch {
        /// Expected chain-forms profile.
        expected_chain: SuiteChainFormsIdentifier,
        /// Actual chain-forms profile.
        actual_chain: SuiteChainFormsIdentifier,
    },
    /// Principal form descriptor disagreed with the required principal width for the chain forms.
    PrincipalFormMismatch {
        /// Expected principal form descriptor.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual principal form descriptor.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Handshake key-commitment form is disallowed on the selected chain-forms profile.
    DisallowedHandshakeFormForChain {
        /// Target chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed handshake key-commitment form descriptor.
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Envelope or PoP algebra is a `Q17g` pairwise algebra rather than a recipient delivery algebra.
    EnvelopeAlgebraNotRecipientDelivery {
        /// Rejected non-recipient-delivery envelope algebra.
        actual_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Envelope public-key algebra and PoP statement algebra disagreed.
    EnvelopeAndPopAlgebraMismatch {
        /// Envelope public-key algebra.
        envelope_algebra: EnvelopeAlgebraIdentifier,
        /// PoP statement algebra.
        pop_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Recipient envelope public-key digest was all zeros.
    ZeroEnvelopePublicKeyDigest,
    /// `IW-01` capability-layer set was empty.
    EmptyCapabilityLayerSet,
    /// Encoded capability-layer sequence contained duplicate or non-ascending wire codes.
    DuplicateOrUnsortedCapabilityLayers,
    /// Presented or encoded [`DidAnchorRecordFormDescriptor`] disagreed with the accepted form.
    DidAnchorRecordFormMismatch {
        /// Expected DID anchor record form descriptor.
        expected_form: DidAnchorRecordFormDescriptor,
        /// Actual DID anchor record form descriptor.
        actual_form: DidAnchorRecordFormDescriptor,
    },
    /// Embedded `DidDocumentAnchor` form descriptor disagreed with the DID record form's projected DID anchor form.
    DidDocumentAnchorFormMismatch {
        /// Expected DID document anchor form descriptor.
        expected_form: DidDocumentAnchorFormDescriptor,
        /// Actual DID document anchor form descriptor.
        actual_form: DidDocumentAnchorFormDescriptor,
    },
    /// On-chain JCS DID-document anchor digest was all zeros.
    ZeroOnChainJcsDigest,
    /// `on_chain_jcs_digest` disagreed with the `jcs_anchor_digest` decoded from `did_document_anchor`.
    DidAnchorDigestMismatch,
    /// Presented or encoded [`EscrowIdentityCommitmentFormDescriptor`] disagreed with the accepted form.
    EscrowIdentityCommitmentFormMismatch {
        /// Expected escrow identity commitment form descriptor.
        expected_form: EscrowIdentityCommitmentFormDescriptor,
        /// Actual escrow identity commitment form descriptor.
        actual_form: EscrowIdentityCommitmentFormDescriptor,
    },
    /// Escrow `asset_root` was all zeros.
    ZeroAssetRoot,
    /// Escrow `source_provenance` was empty.
    EmptySourceProvenance,
    /// Escrow `source_provenance` exceeded [`super::MAX_SOURCE_PROVENANCE_BYTES`].
    SourceProvenanceExceedsMaximum {
        /// Actual UTF-8 byte length of `source_provenance`.
        actual_bytes: usize,
        /// Maximum permitted byte length.
        max_bytes: usize,
    },
    /// Wire `source_provenance` bytes were not valid UTF-8.
    InvalidSourceProvenanceUtf8,
    /// Escrow `source_provenance` had leading/trailing whitespace or non-printable control characters.
    InvalidSourceProvenanceCharacter,
    /// Signed upstream attestation carried an all-zero `source_key_id`.
    InvalidUpstreamAttestationSourceKeyId,
    /// Signed upstream attestation statement length was outside `1..=MAX_ATTESTED_STATEMENT_BYTES`.
    InvalidUpstreamAttestationStatement {
        /// Actual byte length of the attested statement.
        actual_bytes: usize,
        /// Maximum permitted byte length.
        max_bytes: usize,
    },
    /// Signed upstream attestation signature byte length was invalid for `scheme_id`.
    InvalidUpstreamAttestationSignatureLength {
        /// Signature scheme governing valid signature byte widths.
        scheme_id: SignatureSchemeId,
        /// Actual byte length of the signature.
        actual_bytes: usize,
    },
    /// Signed upstream attestation carried an all-zero signature.
    ZeroUpstreamAttestationSignature,
    /// `AppendOnlyDeadRootReplacement` omitted its required `superseded_dead_root`.
    MissingSupersededDeadRoot,
    /// Non-replacement escrow form supplied a disallowed `superseded_dead_root`.
    UnexpectedSupersededDeadRoot,
    /// Supplied `superseded_dead_root` was all zeros.
    ZeroSupersededDeadRoot,
    /// Supplied `superseded_dead_root` equaled `asset_root`.
    SupersededDeadRootMatchesAssetRoot,
    /// Required declaration set on [`super::IdentityMemberDeclaration`] was empty.
    EmptyDeclarationSet {
        /// Closed identifier of the empty declaration set.
        set_kind: IdentityDeclarationSetKind,
    },
    /// Declared operation is incompatible with the member's `authority_posture`.
    UnsupportedOperationForPosture {
        /// Member's declared authority posture.
        authority_posture: DeploymentAuthorityPosture,
        /// Incompatible operation found in `supported_operations`.
        operation: IdentityOperationKind,
    },
    /// Accepted chain form lacked its required principal form in `accepted_principal_forms`.
    MissingPrincipalFormForChain {
        /// Accepted chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Required principal form missing from `accepted_principal_forms`.
        required_principal_form: PrincipalIdFormDescriptor,
    },
    /// Accepted publisher binding form required a chain-forms profile absent from `accepted_chain_forms`.
    PublisherBindingFormChainNotAccepted {
        /// Publisher authority binding form descriptor.
        binding_form: PublisherAuthorityBindingFormDescriptor,
        /// Missing chain-forms profile projected by `binding_form`.
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// `ExplicitPublisher` declaration carried non-empty escrow-only sets.
    NonEmptyEscrowFieldsOnExplicitPublisherPosture,
    /// `FirstFinderEscrow` declaration carried non-empty publisher-only sets.
    NonEmptyPublisherFieldsOnEscrowPosture,
    /// Member declaration included a disallowed handshake form (`AnySchemeSigner`).
    DisallowedHandshakeFormInDeclaration {
        /// Disallowed handshake key-commitment form descriptor.
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Non-irreversible `identity-port` member declared non-empty `consumed_single_use_forms`.
    SingleUseInputUnsupportedOnNonIrreversibleIdentityMember,
    /// Non-irreversible `identity-port` member declared `refusal_can_follow_own_effect = true`.
    PostEffectRefusalImpossibleOnNonIrreversibleMember,
}
