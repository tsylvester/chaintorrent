//! Secret-free `Display` and `std::error::Error` implementations for [`ArtifactVerifierDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::ArtifactVerifierDeclarationError;

impl Display for ArtifactVerifierDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper error: {err}"),
            Self::IdempotencyPrimitive(err) => write!(f, "idempotency primitive error: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity error: {err}"),
            Self::KeyCommitment(err) => write!(f, "key commitment error: {err}"),
            Self::EmptyProductEncoding => write!(f, "product canonical encoding must not be empty"),
            Self::ProductEncodingExceedsMaximum {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "product encoding length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::TruncatedEncodingFrame {
                expected_min_bytes,
                actual_bytes,
            } => write!(
                f,
                "truncated product encoding frame: expected at least {expected_min_bytes} bytes, got {actual_bytes}"
            ),
            Self::TrailingEncodingBytes {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "trailing bytes in product encoding frame: expected {expected_bytes} bytes, got {actual_bytes}"
            ),
            Self::EncodingLengthOverflow => {
                write!(
                    f,
                    "checked integer overflow computing canonical encoding frame length"
                )
            }
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported artifact-verifier encoding version wire code {wire_code}"
                )
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code {wire_code}", domain.name())
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "product keyed_digest context length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "checked integer overflow sizing product keyed_digest transcript (context={context_bytes}, encoding={encoding_bytes})"
            ),
            Self::ZeroReleaseVersion => write!(f, "release version 0.0.0+0 is not admitted"),
            Self::ZeroTrustedSignerKeyCommitment => {
                write!(f, "trusted signer key commitment must not be all-zero")
            }
            Self::ZeroKeyValidityTimestamp => {
                write!(
                    f,
                    "signing key lifecycle validity timestamp must be nonzero"
                )
            }
            Self::KeyRetirementPrecedesValidity {
                valid_from_unix_millis,
                retired_at_unix_millis,
            } => write!(
                f,
                "key retirement timestamp {retired_at_unix_millis} precedes validity start {valid_from_unix_millis}"
            ),
            Self::SagaRunScopeKeyRefused => {
                write!(
                    f,
                    "saga_run idempotency key is refused at artifact-verifier stage boundary"
                )
            }
            Self::SignedBundleFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "signed artifact bundle form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ProvenanceFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "artifact provenance form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::VerifiedAttestationFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "verified artifact attestation form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::TargetOsUnsupportedByVerifier {
                verifier,
                target_os,
            } => write!(
                f,
                "verifier {} does not support target OS {}",
                verifier.name(),
                target_os.name()
            ),
            Self::ArtifactRoleDisallowedForAttestationForm {
                form_descriptor,
                artifact_role,
            } => write!(
                f,
                "attestation form {} does not admit artifact role {}",
                form_descriptor.name(),
                artifact_role.name()
            ),
            Self::ArtifactByteLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "artifact byte length {actual_bytes} outside admitted range {min_bytes}..={max_bytes}"
            ),
            Self::SignatureBundleLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "signature bundle length {actual_bytes} outside admitted range {min_bytes}..={max_bytes}"
            ),
            Self::ProvenancePayloadLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "provenance payload length {actual_bytes} outside admitted range {min_bytes}..={max_bytes}"
            ),
            Self::ZeroArtifactDigest => {
                write!(f, "candidate artifact SHA-512 digest must not be all-zero")
            }
            Self::ZeroBundleSignerCommitment => {
                write!(
                    f,
                    "bundle or attestation signer key commitment must not be all-zero"
                )
            }
            Self::ZeroProvenanceBundleDigest => {
                write!(f, "provenance signed-bundle digest must not be all-zero")
            }
            Self::ZeroCompatibilitySuiteDigest => {
                write!(f, "compatibility-suite digest must not be all-zero")
            }
            Self::ZeroSigningTimestamp => write!(f, "provenance signing timestamp must be nonzero"),
            Self::ZeroProvenanceSequence => {
                write!(
                    f,
                    "provenance transparency-log or ticket sequence must be nonzero"
                )
            }
            Self::ZeroVerificationTimestamp => {
                write!(f, "verified attestation timestamp must be nonzero")
            }
            Self::RevokedSignerInVerifiedAttestation => {
                write!(
                    f,
                    "revoked signer key lifecycle state is refused in verified attestation"
                )
            }
            Self::StrictUpgradeRequiresInstalledFloor => {
                write!(
                    f,
                    "require_strict_upgrade policy requires an installed_version_floor"
                )
            }
            Self::EmptyTrustedSignerMap => {
                write!(
                    f,
                    "artifact-verifier plan trusted_signers map must not be empty"
                )
            }
            Self::TrustedSignerCountExceedsMaximum {
                max_keys,
                actual_keys,
            } => write!(
                f,
                "artifact-verifier plan trusted_signers count {actual_keys} exceeds maximum {max_keys}"
            ),
            Self::TrustedSignerMapContainsOnlyRevokedKeys => {
                write!(
                    f,
                    "artifact-verifier plan trusted_signers map contains only revoked keys"
                )
            }
            Self::PlanArtifactCeilingOutOfBounds {
                max_allowed,
                actual_bytes,
            } => write!(
                f,
                "plan max_artifact_bytes {actual_bytes} outside 1..={max_allowed}"
            ),
            Self::PlanSignatureBundleCeilingOutOfBounds {
                max_allowed,
                actual_bytes,
            } => write!(
                f,
                "plan max_signature_bundle_bytes {actual_bytes} outside 1..={max_allowed}"
            ),
            Self::PlanProvenanceCeilingOutOfBounds {
                max_allowed,
                actual_bytes,
            } => write!(
                f,
                "plan max_provenance_payload_bytes {actual_bytes} outside 1..={max_allowed}"
            ),
            Self::EmptyDeclarationSlotSet { required_set } => write!(
                f,
                "member declaration required slot set {} must not be empty",
                required_set.name()
            ),
            Self::BundleFormBelongsToDifferentVerifier {
                declared_verifier,
                bundle_form,
            } => write!(
                f,
                "bundle form {} does not belong to declared verifier {}",
                bundle_form.name(),
                declared_verifier.name()
            ),
            Self::ProvenanceFormLacksAcceptedBundleForm {
                provenance_form,
                required_bundle_form,
            } => write!(
                f,
                "provenance form {} requires accepted bundle form {}",
                provenance_form.name(),
                required_bundle_form.name()
            ),
            Self::NonCanonicalOutputInheritance => {
                write!(
                    f,
                    "member declaration output_inheritance must equal canonical mapping"
                )
            }
        }
    }
}

impl Error for ArtifactVerifierDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::KeyCommitment(err) => Some(err),
            Self::EmptyProductEncoding
            | Self::ProductEncodingExceedsMaximum { .. }
            | Self::TruncatedEncodingFrame { .. }
            | Self::TrailingEncodingBytes { .. }
            | Self::EncodingLengthOverflow
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::ZeroReleaseVersion
            | Self::ZeroTrustedSignerKeyCommitment
            | Self::ZeroKeyValidityTimestamp
            | Self::KeyRetirementPrecedesValidity { .. }
            | Self::SagaRunScopeKeyRefused
            | Self::SignedBundleFormMismatch { .. }
            | Self::ProvenanceFormMismatch { .. }
            | Self::VerifiedAttestationFormMismatch { .. }
            | Self::TargetOsUnsupportedByVerifier { .. }
            | Self::ArtifactRoleDisallowedForAttestationForm { .. }
            | Self::ArtifactByteLengthOutOfBounds { .. }
            | Self::SignatureBundleLengthOutOfBounds { .. }
            | Self::ProvenancePayloadLengthOutOfBounds { .. }
            | Self::ZeroArtifactDigest
            | Self::ZeroBundleSignerCommitment
            | Self::ZeroProvenanceBundleDigest
            | Self::ZeroCompatibilitySuiteDigest
            | Self::ZeroSigningTimestamp
            | Self::ZeroProvenanceSequence
            | Self::ZeroVerificationTimestamp
            | Self::RevokedSignerInVerifiedAttestation
            | Self::StrictUpgradeRequiresInstalledFloor
            | Self::EmptyTrustedSignerMap
            | Self::TrustedSignerCountExceedsMaximum { .. }
            | Self::TrustedSignerMapContainsOnlyRevokedKeys
            | Self::PlanArtifactCeilingOutOfBounds { .. }
            | Self::PlanSignatureBundleCeilingOutOfBounds { .. }
            | Self::PlanProvenanceCeilingOutOfBounds { .. }
            | Self::EmptyDeclarationSlotSet { .. }
            | Self::BundleFormBelongsToDifferentVerifier { .. }
            | Self::ProvenanceFormLacksAcceptedBundleForm { .. }
            | Self::NonCanonicalOutputInheritance => None,
        }
    }
}
