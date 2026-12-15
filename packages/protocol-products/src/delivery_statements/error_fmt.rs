//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] (`source`) implementations for [`DeliveryStatementsError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::DeliveryStatementsError;

impl Display for DeliveryStatementsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCodec(inner) => write!(f, "canonical codec error: {inner}"),
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::MerkleCommitment(inner) => write!(f, "merkle commitment error: {inner}"),
            Self::KeyCommitment(inner) => write!(f, "key commitment error: {inner}"),
            Self::CredentialForms(inner) => write!(f, "credential forms error: {inner}"),
            Self::EnvelopeForms(inner) => write!(f, "envelope forms error: {inner}"),
            Self::EmptyProductEncoding => {
                write!(f, "delivery statements product encoding must not be empty")
            }
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported delivery statements encoding version wire code: {wire_code}"
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownU8WireCode { domain, wire_code } => {
                write!(
                    f,
                    "unrecognized {} u8 wire code: {wire_code}",
                    domain.name()
                )
            }
            Self::UnknownU16WireCode { domain, wire_code } => {
                write!(
                    f,
                    "unrecognized {} u16 wire code: {wire_code}",
                    domain.name()
                )
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "delivery statements keyed-digest context length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "delivery statements transcript or versioned encoding length overflow (context {context_bytes}B, encoding {encoding_bytes}B)"
            ),
            Self::IncompatibleCredentialFormForVerifier {
                verifier_form,
                credential_form,
            } => write!(
                f,
                "incompatible credential form {} for verifier form {}",
                credential_form.name(),
                verifier_form.name()
            ),
            Self::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form,
                identity_scope,
            } => write!(
                f,
                "holder-assisted grant refused for credential form {} under {}",
                credential_form.name(),
                identity_scope.name()
            ),
            Self::PurposeDisallowedForForm { purpose } => write!(
                f,
                "delivery purpose {} is disallowed for the selected statement or proof form",
                purpose.name()
            ),
            Self::DeliveryStatementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "delivery statement form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::DeliveryProofFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "delivery proof form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::DeliveryStatementVersionMismatch {
                expected_version,
                actual_version,
            } => write!(
                f,
                "delivery statement version mismatch: expected {}, got {}",
                expected_version.name(),
                actual_version.name()
            ),
            Self::VerifierFormMismatch {
                expected_verifier_form,
                actual_verifier_form,
            } => write!(
                f,
                "verifier form mismatch: expected {}, got {}",
                expected_verifier_form.name(),
                actual_verifier_form.name()
            ),
            Self::CredentialFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "credential form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IdentityScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "identity scope mismatch: expected {}, got {}",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::ZeroChainId => write!(f, "delivery statement chain_id must be non-zero"),
            Self::ZeroSettlementExpiry => {
                write!(f, "delivery statement expiry_unix_seconds must be non-zero")
            }
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "statement principal form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::InvalidPrincipalByteWidth {
                form_descriptor,
                actual_bytes,
            } => write!(
                f,
                "invalid principal byte length {actual_bytes} for form {}",
                form_descriptor.name()
            ),
            Self::EntitlementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "statement entitlement form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IncompatiblePrincipalAndEntitlementWidths {
                principal_form,
                entitlement_form,
            } => write!(
                f,
                "incompatible principal form {} and entitlement form {}",
                principal_form.name(),
                entitlement_form.name()
            ),
            Self::InvalidEntitlementByteWidth {
                form_descriptor,
                actual_bytes,
            } => write!(
                f,
                "invalid entitlement byte length {actual_bytes} for form {}",
                form_descriptor.name()
            ),
            Self::NonInitialPqAnchorForm { actual_form } => write!(
                f,
                "recipient post-quantum anchor must be initial ML-DSA-87 form, got {}",
                actual_form.name()
            ),
            Self::EntitlementRelationViolation { purpose } => write!(
                f,
                "source and target entitlement relation violated for purpose {}",
                purpose.name()
            ),
            Self::IntervalTransitionViolation {
                purpose,
                old_interval,
                new_interval,
            } => write!(
                f,
                "invalid interval transition ({old_interval} -> {new_interval}) for purpose {}",
                purpose.name()
            ),
            Self::SelfTransferPrincipalRefused { purpose } => write!(
                f,
                "self-transfer author and recipient principal equality refused for purpose {}",
                purpose.name()
            ),
            Self::ZeroSharedT3ContextDigest => {
                write!(f, "Alternative D shared T3 context digest must be non-zero")
            }
            Self::ZeroPreviousEnvelopeDigest => {
                write!(
                    f,
                    "chained transfer previous_envelope_digest must be non-zero"
                )
            }
            Self::PublicKeySuiteMismatch => {
                write!(
                    f,
                    "embedded envelope public key suite_id disagrees with statement suite_id"
                )
            }
            Self::EnvelopeParameterSetDigestMismatch => write!(
                f,
                "embedded envelope parameter_set_digest disagrees with statement parameter_set_digest"
            ),
            Self::UnchangedChainedEnvelope => {
                write!(
                    f,
                    "chained transfer previous_envelope and new_envelope must be distinct"
                )
            }
            Self::NonCanonicalEmbeddedSubframe => {
                write!(
                    f,
                    "embedded public-key or envelope sub-frame failed canonical re-encoding"
                )
            }
            Self::ZeroSchnorrScalar => {
                write!(f, "Schnorr challenge or response scalar must be non-zero")
            }
            Self::NonCanonicalSchnorrScalarModulus { verifier_form } => write!(
                f,
                "Schnorr scalar exceeds or equals scalar modulus for verifier {}",
                verifier_form.name()
            ),
            Self::ZeroBn254G2FirstMessage => {
                write!(f, "BN254 EIP-197 G2 first message must be non-zero")
            }
            Self::NonCanonicalBn254G2Coordinate => {
                write!(
                    f,
                    "BN254 EIP-197 G2 coordinate word exceeds or equals base field modulus"
                )
            }
            Self::ZeroLnp22RoundChallengeDigest { round_index } => write!(
                f,
                "LNP22 E84 round challenge digest at round {round_index} must be non-zero"
            ),
            Self::DuplicateLnp22RoundChallengeDigest {
                first_round,
                second_round,
            } => write!(
                f,
                "LNP22 E84 round challenge digests at rounds {first_round} and {second_round} must be distinct"
            ),
            Self::ZeroLnp22CommitmentAndOpeningBytes => {
                write!(
                    f,
                    "LNP22 ABDLOP commitment and opening payload must be non-zero"
                )
            }
            Self::StatementProofRelationMismatch => write!(
                f,
                "delivery statement and proof form, purpose, or shared T3 context digest disagreed"
            ),
        }
    }
}

impl Error for DeliveryStatementsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::EnvelopeForms(inner) => Some(inner),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownU8WireCode { .. }
            | Self::UnknownU16WireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::IncompatibleCredentialFormForVerifier { .. }
            | Self::HolderAssistedGrantRefusedForEntitlementScope { .. }
            | Self::PurposeDisallowedForForm { .. }
            | Self::DeliveryStatementFormMismatch { .. }
            | Self::DeliveryProofFormMismatch { .. }
            | Self::DeliveryStatementVersionMismatch { .. }
            | Self::VerifierFormMismatch { .. }
            | Self::CredentialFormMismatch { .. }
            | Self::IdentityScopeMismatch { .. }
            | Self::ZeroChainId
            | Self::ZeroSettlementExpiry
            | Self::PrincipalFormMismatch { .. }
            | Self::InvalidPrincipalByteWidth { .. }
            | Self::EntitlementFormMismatch { .. }
            | Self::IncompatiblePrincipalAndEntitlementWidths { .. }
            | Self::InvalidEntitlementByteWidth { .. }
            | Self::NonInitialPqAnchorForm { .. }
            | Self::EntitlementRelationViolation { .. }
            | Self::IntervalTransitionViolation { .. }
            | Self::SelfTransferPrincipalRefused { .. }
            | Self::ZeroSharedT3ContextDigest
            | Self::ZeroPreviousEnvelopeDigest
            | Self::PublicKeySuiteMismatch
            | Self::EnvelopeParameterSetDigestMismatch
            | Self::UnchangedChainedEnvelope
            | Self::NonCanonicalEmbeddedSubframe
            | Self::ZeroSchnorrScalar
            | Self::NonCanonicalSchnorrScalarModulus { .. }
            | Self::ZeroBn254G2FirstMessage
            | Self::NonCanonicalBn254G2Coordinate
            | Self::ZeroLnp22RoundChallengeDigest { .. }
            | Self::DuplicateLnp22RoundChallengeDigest { .. }
            | Self::ZeroLnp22CommitmentAndOpeningBytes
            | Self::StatementProofRelationMismatch => None,
        }
    }
}
