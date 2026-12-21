//! Unit tests for [`IdentityDeclarationError`] thread safety, `Display` diagnostics, and `std::error::Error::source` delegation across all 52 variants.

use std::error::Error;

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
use super::interface_error::IdentityDeclarationError;

/// Covers: IW-01, IW-03, PC-01, PC-02, S42, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: IdentityDeclarationError is Send + Sync + 'static, renders non-empty secret-free Display text on all 52 variants, and returns Some(source) exclusively on the 5 upstream wrapper variants.
/// Arrange: one sample instance of each of the 52 IdentityDeclarationError variants.
/// Act: assert Send + Sync + 'static, render Display text, and inspect Error::source() on every variant.
/// Assert: all 52 variants format non-empty diagnostics, the 5 upstream wrappers return Some(source), and all 47 direct variants return None.
#[test]
fn identity_declaration_error_display_and_source_cover_all_variants() {
    // Arrange
    fn assert_thread_safe_error<E: Error + Send + Sync + 'static>() {}
    assert_thread_safe_error::<IdentityDeclarationError>();

    let upstream_errors: [IdentityDeclarationError; 5] = [
        IdentityDeclarationError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength),
        IdentityDeclarationError::DeploymentIdentity(DeploymentIdentityError::EmptyProductEncoding),
        IdentityDeclarationError::KeyCommitment(KeyCommitmentError::EmptyProductEncoding),
        IdentityDeclarationError::EnvelopeForms(EnvelopeFormsError::EmptyProductEncoding),
        IdentityDeclarationError::CompatibilitySuite(CompatibilitySuiteError::EmptyProductEncoding),
    ];
    let direct_errors: Vec<IdentityDeclarationError> = vec![
        IdentityDeclarationError::EmptyProductEncoding,
        IdentityDeclarationError::ProductEncodingExceedsMaximum {
            actual_bytes: 99_999,
            max_bytes: 32_294,
        },
        IdentityDeclarationError::UnsupportedEncodingVersion { wire_code: 9 },
        IdentityDeclarationError::TruncatedProductEncoding {
            expected_min_bytes: 10,
            actual_bytes: 3,
        },
        IdentityDeclarationError::TrailingProductEncodingBytes {
            expected_bytes: 10,
            actual_bytes: 12,
        },
        IdentityDeclarationError::EncodingLengthOverflow {
            left_bytes: usize::MAX,
            right_bytes: 1,
        },
        IdentityDeclarationError::UnknownIdentifierName {
            domain: IdentityDeclarationDomain::MemberIdentifier,
            unrecognized_name: "bad".to_owned(),
        },
        IdentityDeclarationError::UnknownWireCode {
            domain: IdentityDeclarationDomain::OperationKind,
            wire_code: 0,
        },
        IdentityDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: 20_000,
            max_bytes: 16_384,
        },
        IdentityDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
            encoding_bytes: 64,
        },
        IdentityDeclarationError::PublisherAuthorityBindingFormMismatch {
            expected_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            actual_form: PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
        },
        IdentityDeclarationError::AuthorityPostureMismatch {
            expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        },
        IdentityDeclarationError::ChainFormsMismatch {
            expected_chain: SuiteChainFormsIdentifier::ChainPq,
            actual_chain: SuiteChainFormsIdentifier::Evm,
        },
        IdentityDeclarationError::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        IdentityDeclarationError::DisallowedHandshakeFormForChain {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            handshake_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        },
        IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
            actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        },
        IdentityDeclarationError::EnvelopeAndPopAlgebraMismatch {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            pop_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
        },
        IdentityDeclarationError::ZeroEnvelopePublicKeyDigest,
        IdentityDeclarationError::EmptyCapabilityLayerSet,
        IdentityDeclarationError::DuplicateOrUnsortedCapabilityLayers,
        IdentityDeclarationError::DidAnchorRecordFormMismatch {
            expected_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            actual_form: DidAnchorRecordFormDescriptor::BaseEvmOnChainDigest,
        },
        IdentityDeclarationError::DidDocumentAnchorFormMismatch {
            expected_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            actual_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        },
        IdentityDeclarationError::ZeroOnChainJcsDigest,
        IdentityDeclarationError::DidAnchorDigestMismatch,
        IdentityDeclarationError::EscrowIdentityCommitmentFormMismatch {
            expected_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            actual_form: EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
        },
        IdentityDeclarationError::ZeroAssetRoot,
        IdentityDeclarationError::EmptySourceProvenance,
        IdentityDeclarationError::SourceProvenanceExceedsMaximum {
            actual_bytes: 5_000,
            max_bytes: 4_096,
        },
        IdentityDeclarationError::InvalidSourceProvenanceUtf8,
        IdentityDeclarationError::InvalidSourceProvenanceCharacter,
        IdentityDeclarationError::InvalidUpstreamAttestationSourceKeyId,
        IdentityDeclarationError::InvalidUpstreamAttestationStatement {
            actual_bytes: 0,
            max_bytes: 4_096,
        },
        IdentityDeclarationError::InvalidUpstreamAttestationSignatureLength {
            scheme_id: SignatureSchemeId::MlDsa87,
            actual_bytes: 16,
        },
        IdentityDeclarationError::ZeroUpstreamAttestationSignature,
        IdentityDeclarationError::MissingSupersededDeadRoot,
        IdentityDeclarationError::UnexpectedSupersededDeadRoot,
        IdentityDeclarationError::ZeroSupersededDeadRoot,
        IdentityDeclarationError::SupersededDeadRootMatchesAssetRoot,
        IdentityDeclarationError::EmptyDeclarationSet {
            set_kind: IdentityDeclarationSetKind::SupportedOperations,
        },
        IdentityDeclarationError::UnsupportedOperationForPosture {
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            operation: IdentityOperationKind::BindPublisherAuthority,
        },
        IdentityDeclarationError::MissingPrincipalFormForChain {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            required_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        IdentityDeclarationError::PublisherBindingFormChainNotAccepted {
            binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
        },
        IdentityDeclarationError::NonEmptyEscrowFieldsOnExplicitPublisherPosture,
        IdentityDeclarationError::NonEmptyPublisherFieldsOnEscrowPosture,
        IdentityDeclarationError::DisallowedHandshakeFormInDeclaration {
            handshake_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        },
        IdentityDeclarationError::SingleUseInputUnsupportedOnNonIrreversibleIdentityMember,
        IdentityDeclarationError::PostEffectRefusalImpossibleOnNonIrreversibleMember,
    ];

    // Act
    let upstream_results: Vec<(String, bool)> = upstream_errors
        .iter()
        .map(|err| (err.to_string(), err.source().is_some()))
        .collect();
    let direct_results: Vec<(String, bool)> = direct_errors
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for (msg, has_source) in &upstream_results {
        assert!(!msg.is_empty());
        assert!(*has_source);
    }
    for (msg, no_source) in &direct_results {
        assert!(!msg.is_empty());
        assert!(*no_source);
    }
    assert_eq!(direct_errors.len(), 47);
} // identity_declaration_error_display_and_source_cover_all_variants
