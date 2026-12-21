//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`IdentityDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::IdentityDeclarationError;

impl Display for IdentityDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity error: {err}"),
            Self::KeyCommitment(err) => write!(f, "key commitment error: {err}"),
            Self::EnvelopeForms(err) => write!(f, "envelope forms error: {err}"),
            Self::CompatibilitySuite(err) => write!(f, "compatibility suite error: {err}"),
            Self::EmptyProductEncoding => f.write_str("identity product encoding is empty"),
            Self::ProductEncodingExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "identity product encoding length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(f, "unsupported identity encoding version wire code {wire_code}")
            }
            Self::TruncatedProductEncoding {
                expected_min_bytes,
                actual_bytes,
            } => write!(
                f,
                "truncated identity product encoding: expected at least {expected_min_bytes} bytes, got {actual_bytes}"
            ),
            Self::TrailingProductEncodingBytes {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "identity product encoding has trailing bytes: expected {expected_bytes} bytes, got {actual_bytes}"
            ),
            Self::EncodingLengthOverflow {
                left_bytes,
                right_bytes,
            } => write!(
                f,
                "identity product encoding length overflow adding {left_bytes} and {right_bytes}"
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code {wire_code}", domain.name())
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "identity keyed-digest context length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "identity keyed-digest transcript length overflow for context {context_bytes} and encoding {encoding_bytes}"
            ),
            Self::PublisherAuthorityBindingFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "publisher authority binding form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AuthorityPostureMismatch {
                expected_posture,
                actual_posture,
            } => write!(
                f,
                "deployment authority posture mismatch: expected {}, got {}",
                expected_posture.name(),
                actual_posture.name()
            ),
            Self::ChainFormsMismatch {
                expected_chain,
                actual_chain,
            } => write!(
                f,
                "chain forms mismatch: expected {}, got {}",
                expected_chain.name(),
                actual_chain.name()
            ),
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::DisallowedHandshakeFormForChain {
                chain_forms,
                handshake_form,
            } => write!(
                f,
                "handshake form {} is disallowed on chain forms {}",
                handshake_form.name(),
                chain_forms.name()
            ),
            Self::EnvelopeAlgebraNotRecipientDelivery { actual_algebra } => write!(
                f,
                "envelope algebra {} is not a recipient delivery algebra",
                actual_algebra.name()
            ),
            Self::EnvelopeAndPopAlgebraMismatch {
                envelope_algebra,
                pop_algebra,
            } => write!(
                f,
                "envelope algebra {} does not match PoP algebra {}",
                envelope_algebra.name(),
                pop_algebra.name()
            ),
            Self::ZeroEnvelopePublicKeyDigest => {
                f.write_str("envelope public-key digest must be non-zero")
            }
            Self::EmptyCapabilityLayerSet => {
                f.write_str("publisher authority binding requires a non-empty capability-layer set")
            }
            Self::DuplicateOrUnsortedCapabilityLayers => {
                f.write_str("encoded capability-layer set contains duplicate or unsorted layers")
            }
            Self::DidAnchorRecordFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "DID anchor record form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::DidDocumentAnchorFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "DID document anchor form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ZeroOnChainJcsDigest => {
                f.write_str("on-chain JCS DID-document anchor digest must be non-zero")
            }
            Self::DidAnchorDigestMismatch => {
                f.write_str("on-chain JCS digest disagrees with embedded DID document anchor")
            }
            Self::EscrowIdentityCommitmentFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "escrow identity commitment form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ZeroAssetRoot => f.write_str("escrow asset root must be non-zero"),
            Self::EmptySourceProvenance => {
                f.write_str("escrow source provenance must be non-empty")
            }
            Self::SourceProvenanceExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "escrow source provenance length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidSourceProvenanceUtf8 => {
                f.write_str("escrow source provenance bytes are not valid UTF-8")
            }
            Self::InvalidSourceProvenanceCharacter => f.write_str(
                "escrow source provenance must be trimmed printable UTF-8 with no control characters",
            ),
            Self::InvalidUpstreamAttestationSourceKeyId => {
                f.write_str("signed upstream attestation source_key_id must be non-zero")
            }
            Self::InvalidUpstreamAttestationStatement {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "signed upstream attestation statement length {actual_bytes} is outside 1..={max_bytes} bytes"
            ),
            Self::InvalidUpstreamAttestationSignatureLength {
                scheme_id,
                actual_bytes,
            } => write!(
                f,
                "signed upstream attestation signature length {actual_bytes} is invalid for scheme {}",
                scheme_id.name()
            ),
            Self::ZeroUpstreamAttestationSignature => {
                f.write_str("signed upstream attestation signature must be non-zero")
            }
            Self::MissingSupersededDeadRoot => {
                f.write_str("append-only dead-root replacement requires a superseded_dead_root")
            }
            Self::UnexpectedSupersededDeadRoot => {
                f.write_str("non-replacement escrow form forbids a superseded_dead_root")
            }
            Self::ZeroSupersededDeadRoot => {
                f.write_str("superseded_dead_root must be non-zero")
            }
            Self::SupersededDeadRootMatchesAssetRoot => {
                f.write_str("superseded_dead_root must differ from asset_root")
            }
            Self::EmptyDeclarationSet { set_kind } => {
                write!(f, "member declaration set {} must be non-empty", set_kind.name())
            }
            Self::UnsupportedOperationForPosture {
                authority_posture,
                operation,
            } => write!(
                f,
                "operation {} is unsupported for authority posture {}",
                operation.name(),
                authority_posture.name()
            ),
            Self::MissingPrincipalFormForChain {
                chain_forms,
                required_principal_form,
            } => write!(
                f,
                "accepted chain forms {} requires principal form {}",
                chain_forms.name(),
                required_principal_form.name()
            ),
            Self::PublisherBindingFormChainNotAccepted {
                binding_form,
                chain_forms,
            } => write!(
                f,
                "publisher binding form {} requires unaccepted chain forms {}",
                binding_form.name(),
                chain_forms.name()
            ),
            Self::NonEmptyEscrowFieldsOnExplicitPublisherPosture => f.write_str(
                "explicit publisher member declaration must keep escrow-only sets empty",
            ),
            Self::NonEmptyPublisherFieldsOnEscrowPosture => {
                f.write_str("first-finder escrow member declaration must keep publisher-only sets empty")
            }
            Self::DisallowedHandshakeFormInDeclaration { handshake_form } => write!(
                f,
                "handshake form {} is disallowed in identity member declarations",
                handshake_form.name()
            ),
            Self::SingleUseInputUnsupportedOnNonIrreversibleIdentityMember => f.write_str(
                "non-irreversible identity member cannot declare consumed single-use forms",
            ),
            Self::PostEffectRefusalImpossibleOnNonIrreversibleMember => f.write_str(
                "non-irreversible identity member cannot declare refusal_can_follow_own_effect",
            ),
        }
    }
}

impl Error for IdentityDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::KeyCommitment(err) => Some(err),
            Self::EnvelopeForms(err) => Some(err),
            Self::CompatibilitySuite(err) => Some(err),
            Self::EmptyProductEncoding
            | Self::ProductEncodingExceedsMaximum { .. }
            | Self::UnsupportedEncodingVersion { .. }
            | Self::TruncatedProductEncoding { .. }
            | Self::TrailingProductEncodingBytes { .. }
            | Self::EncodingLengthOverflow { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::PublisherAuthorityBindingFormMismatch { .. }
            | Self::AuthorityPostureMismatch { .. }
            | Self::ChainFormsMismatch { .. }
            | Self::PrincipalFormMismatch { .. }
            | Self::DisallowedHandshakeFormForChain { .. }
            | Self::EnvelopeAlgebraNotRecipientDelivery { .. }
            | Self::EnvelopeAndPopAlgebraMismatch { .. }
            | Self::ZeroEnvelopePublicKeyDigest
            | Self::EmptyCapabilityLayerSet
            | Self::DuplicateOrUnsortedCapabilityLayers
            | Self::DidAnchorRecordFormMismatch { .. }
            | Self::DidDocumentAnchorFormMismatch { .. }
            | Self::ZeroOnChainJcsDigest
            | Self::DidAnchorDigestMismatch
            | Self::EscrowIdentityCommitmentFormMismatch { .. }
            | Self::ZeroAssetRoot
            | Self::EmptySourceProvenance
            | Self::SourceProvenanceExceedsMaximum { .. }
            | Self::InvalidSourceProvenanceUtf8
            | Self::InvalidSourceProvenanceCharacter
            | Self::InvalidUpstreamAttestationSourceKeyId
            | Self::InvalidUpstreamAttestationStatement { .. }
            | Self::InvalidUpstreamAttestationSignatureLength { .. }
            | Self::ZeroUpstreamAttestationSignature
            | Self::MissingSupersededDeadRoot
            | Self::UnexpectedSupersededDeadRoot
            | Self::ZeroSupersededDeadRoot
            | Self::SupersededDeadRootMatchesAssetRoot
            | Self::EmptyDeclarationSet { .. }
            | Self::UnsupportedOperationForPosture { .. }
            | Self::MissingPrincipalFormForChain { .. }
            | Self::PublisherBindingFormChainNotAccepted { .. }
            | Self::NonEmptyEscrowFieldsOnExplicitPublisherPosture
            | Self::NonEmptyPublisherFieldsOnEscrowPosture
            | Self::DisallowedHandshakeFormInDeclaration { .. }
            | Self::SingleUseInputUnsupportedOnNonIrreversibleIdentityMember
            | Self::PostEffectRefusalImpossibleOnNonIrreversibleMember => None,
        }
    }
}
