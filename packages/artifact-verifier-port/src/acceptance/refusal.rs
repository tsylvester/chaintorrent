//! Projections (`failed_slot`, `violated_relation`), constructor, accessors, secret-free `Display`, and `std::error::Error` implementations for [`ArtifactVerifierCompositionRefusalReason`] and [`ArtifactVerifierCompositionRefusal`].

use std::error::Error;
use std::fmt;

use crate::declaration::{
    ArtifactVerifierCrossSlotRelation, ArtifactVerifierIdentifier, ArtifactVerifierInputSlot,
};

use super::interface::{
    ArtifactVerifierCompositionRefusal, ArtifactVerifierCompositionRefusalConstructorParams,
    ArtifactVerifierCompositionRefusalReason,
};

impl ArtifactVerifierCompositionRefusalReason {
    /// Projects the exact offending [`ArtifactVerifierInputSlot`] for slot-attributable refusals, or `None` for stage-level refusals.
    #[must_use]
    pub const fn failed_slot(&self) -> Option<ArtifactVerifierInputSlot> {
        match self {
            Self::UnacceptedBundleForm { .. } => Some(ArtifactVerifierInputSlot::SignedBundle),
            Self::UnacceptedOrIncompatibleProvenanceForm { .. } => {
                Some(ArtifactVerifierInputSlot::ProvenanceBundle)
            }
            Self::UnacceptedSignerCommitmentForm { .. }
            | Self::NoAdmittedTrustedSignerForCommitmentForm { .. } => {
                Some(ArtifactVerifierInputSlot::SignerKeyCommitment)
            }
            Self::RotationAnchorPolicyMismatch { .. }
            | Self::UnacceptedRotationAnchorForm { .. } => {
                Some(ArtifactVerifierInputSlot::RotationAnchor)
            }
            Self::SingleUseTicketPolicyMismatch { .. }
            | Self::OutOfBoundsSingleUseTicketForm { .. }
            | Self::UnacceptedSingleUsePayloadKind { .. } => {
                Some(ArtifactVerifierInputSlot::SingleUseTicket)
            }
            Self::ZeroDagProvenanceDigest { relation }
            | Self::DagProvenanceLineageMismatch { relation } => match relation {
                ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor => {
                    Some(ArtifactVerifierInputSlot::SignedBundle)
                }
                ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm => {
                    Some(ArtifactVerifierInputSlot::ProvenanceBundle)
                }
                ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite => {
                    Some(ArtifactVerifierInputSlot::CompatibilitySuite)
                }
                ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment => {
                    Some(ArtifactVerifierInputSlot::SignerKeyCommitment)
                }
            },
            Self::DisallowedExecutionScope { .. }
            | Self::UnsupportedTargetOs { .. }
            | Self::UnsupportedTargetArchitecture { .. }
            | Self::UnsupportedArtifactRole { .. }
            | Self::UnsupportedUpdateChannel { .. }
            | Self::MissingRequiredCrossSlotRelation { .. }
            | Self::UnemittedOutputAttestationForm { .. } => None,
        }
    }

    /// Projects the violated [`ArtifactVerifierCrossSlotRelation`] when a cross-slot coherence relation failed, or `None` for single-slot, scope, and output-emission refusals.
    #[must_use]
    pub const fn violated_relation(&self) -> Option<ArtifactVerifierCrossSlotRelation> {
        match self {
            Self::UnsupportedTargetOs { .. }
            | Self::UnsupportedTargetArchitecture { .. }
            | Self::UnsupportedArtifactRole { .. }
            | Self::UnsupportedUpdateChannel { .. } => {
                Some(ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor)
            }
            Self::MissingRequiredCrossSlotRelation { missing_relation } => Some(*missing_relation),
            Self::UnacceptedOrIncompatibleProvenanceForm { .. } => {
                Some(ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm)
            }
            Self::NoAdmittedTrustedSignerForCommitmentForm { .. } => {
                Some(ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment)
            }
            Self::ZeroDagProvenanceDigest { relation }
            | Self::DagProvenanceLineageMismatch { relation } => Some(*relation),
            Self::DisallowedExecutionScope { .. }
            | Self::UnacceptedBundleForm { .. }
            | Self::UnacceptedSignerCommitmentForm { .. }
            | Self::RotationAnchorPolicyMismatch { .. }
            | Self::UnacceptedRotationAnchorForm { .. }
            | Self::SingleUseTicketPolicyMismatch { .. }
            | Self::OutOfBoundsSingleUseTicketForm { .. }
            | Self::UnacceptedSingleUsePayloadKind { .. }
            | Self::UnemittedOutputAttestationForm { .. } => None,
        }
    }
}

impl ArtifactVerifierCompositionRefusal {
    /// Infallibly constructs an [`ArtifactVerifierCompositionRefusal`] from any coherent `(verifier, reason)` pair.
    #[must_use]
    pub const fn new(params: ArtifactVerifierCompositionRefusalConstructorParams) -> Self {
        Self {
            verifier: params.verifier,
            reason: params.reason,
        }
    }

    /// Returns the verifier member identifier for which composition was refused.
    #[must_use]
    pub const fn verifier(&self) -> ArtifactVerifierIdentifier {
        self.verifier
    }

    /// Borrows the structured secret-free refusal reason.
    #[must_use]
    pub const fn reason(&self) -> &ArtifactVerifierCompositionRefusalReason {
        &self.reason
    }

    /// Delegates slot projection to [`ArtifactVerifierCompositionRefusalReason::failed_slot`].
    #[must_use]
    pub const fn failed_slot(&self) -> Option<ArtifactVerifierInputSlot> {
        self.reason.failed_slot()
    }

    /// Delegates relation projection to [`ArtifactVerifierCompositionRefusalReason::violated_relation`].
    #[must_use]
    pub const fn violated_relation(&self) -> Option<ArtifactVerifierCrossSlotRelation> {
        self.reason.violated_relation()
    }
}

impl fmt::Display for ArtifactVerifierCompositionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let verifier_name = self.verifier.name();
        match self.reason {
            ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                execution_scope,
            } => write!(
                f,
                "artifact verifier {verifier_name} refuses disallowed execution scope {}",
                execution_scope.name()
            ),
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetOs { target_os } => write!(
                f,
                "artifact verifier {verifier_name} refuses unsupported target OS {}",
                target_os.name()
            ),
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetArchitecture {
                target_arch,
            } => write!(
                f,
                "artifact verifier {verifier_name} refuses unsupported target architecture {}",
                target_arch.name()
            ),
            ArtifactVerifierCompositionRefusalReason::UnsupportedArtifactRole { artifact_role } => {
                write!(
                    f,
                    "artifact verifier {verifier_name} refuses unsupported artifact role {}",
                    artifact_role.name()
                )
            }
            ArtifactVerifierCompositionRefusalReason::UnsupportedUpdateChannel {
                update_channel,
            } => write!(
                f,
                "artifact verifier {verifier_name} refuses unsupported update channel {}",
                update_channel.name()
            ),
            ArtifactVerifierCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                missing_relation,
            } => write!(
                f,
                "artifact verifier {verifier_name} declaration omits required cross-slot relation {}",
                missing_relation.name()
            ),
            ArtifactVerifierCompositionRefusalReason::UnacceptedBundleForm {
                bundle_form,
                target_os,
            } => write!(
                f,
                "artifact verifier {verifier_name} refuses bundle form {} for target OS {}",
                bundle_form.name(),
                target_os.name()
            ),
            ArtifactVerifierCompositionRefusalReason::UnacceptedOrIncompatibleProvenanceForm {
                bundle_form,
                provenance_form,
            } => write!(
                f,
                "artifact verifier {verifier_name} refuses provenance form {} for bundle form {}",
                provenance_form.name(),
                bundle_form.name()
            ),
            ArtifactVerifierCompositionRefusalReason::UnacceptedSignerCommitmentForm {
                signer_commitment_form,
            } => write!(
                f,
                "artifact verifier {verifier_name} refuses signer commitment form {}",
                signer_commitment_form.name()
            ),
            ArtifactVerifierCompositionRefusalReason::NoAdmittedTrustedSignerForCommitmentForm {
                signer_commitment_form,
            } => write!(
                f,
                "artifact verifier {verifier_name} has no non-revoked trusted signer matching commitment form {}",
                signer_commitment_form.name()
            ),
            ArtifactVerifierCompositionRefusalReason::RotationAnchorPolicyMismatch {
                policy,
                actual_form,
            } => {
                let actual_name = match actual_form {
                    Some(form) => form.name(),
                    None => "none",
                };
                write!(
                    f,
                    "artifact verifier {verifier_name} rotation anchor violates policy {} with form {actual_name}",
                    policy.name()
                )
            }
            ArtifactVerifierCompositionRefusalReason::UnacceptedRotationAnchorForm {
                anchor_form,
            } => write!(
                f,
                "artifact verifier {verifier_name} refuses rotation anchor form {}",
                anchor_form.name()
            ),
            ArtifactVerifierCompositionRefusalReason::SingleUseTicketPolicyMismatch {
                policy,
                actual_form,
            } => match actual_form {
                Some(form) => write!(
                    f,
                    "artifact verifier {verifier_name} single-use ticket violates policy {} with form {form}",
                    policy.name()
                ),
                None => write!(
                    f,
                    "artifact verifier {verifier_name} single-use ticket violates policy {} with form none",
                    policy.name()
                ),
            },
            ArtifactVerifierCompositionRefusalReason::OutOfBoundsSingleUseTicketForm {
                ticket_form,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "artifact verifier {verifier_name} refuses out-of-bounds single-use ticket form {ticket_form} outside {min_bytes}..={max_bytes} bytes"
            ),
            ArtifactVerifierCompositionRefusalReason::UnacceptedSingleUsePayloadKind {
                payload_kind,
            } => write!(
                f,
                "artifact verifier {verifier_name} refuses single-use payload kind {}",
                payload_kind.name()
            ),
            ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest { relation } => {
                write!(
                    f,
                    "artifact verifier {verifier_name} refuses all-zero DAG provenance digest for relation {}",
                    relation.name()
                )
            }
            ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch { relation } => {
                write!(
                    f,
                    "artifact verifier {verifier_name} refuses mismatched DAG provenance lineage for relation {}",
                    relation.name()
                )
            }
            ArtifactVerifierCompositionRefusalReason::UnemittedOutputAttestationForm {
                expected_attestation_form,
                artifact_role,
            } => write!(
                f,
                "artifact verifier {verifier_name} does not emit attestation form {} for artifact role {}",
                expected_attestation_form.name(),
                artifact_role.name()
            ),
        }
    }
}

impl Error for ArtifactVerifierCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
