//! Classification accessors for [`AppleNotarizationFailureDetail`], infallible constructors, non-consuming inspection, single-use ticket recovery, and total lifting into [`ArtifactVerifierError`] for [`AppleNotarizationVerifierError`].

use std::error::Error;

use artifact_verifier_port::declaration::{ArtifactTargetOs, ArtifactVerifierIdentifier};
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
    PreEffectArtifactVerifierDisposition, PreEffectMemberSourceErrorParams,
    ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::{APPLE_NOTARIZATION_TARGET_OS, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER};

use super::interface::{
    AppleNotarizationFailureCategory, AppleNotarizationFailureDetail,
    AppleNotarizationVerifierError, AppleNotarizationVerifierErrorParams,
    AppleNotarizationVerifierErrorTicketSplit,
};

impl AppleNotarizationFailureDetail {
    /// Owning closed [`AppleNotarizationFailureCategory`] for this failure detail.
    #[must_use]
    pub const fn category(&self) -> AppleNotarizationFailureCategory {
        match self {
            Self::ArtifactSha512DigestMismatch
            | Self::ArtifactByteLengthExceedsCeiling { .. }
            | Self::SignatureBundleExceedsCeiling { .. }
            | Self::NotarizationTicketExceedsCeiling { .. }
            | Self::MalformedAppleNotarizedTicket
            | Self::MalformedStapledNotarizationReceipt
            | Self::ProvenanceBundleDigestMismatch => {
                AppleNotarizationFailureCategory::ArtifactIntegrity
            }
            Self::UnsupportedTargetOs { .. }
            | Self::UnsupportedTargetArchitecture { .. }
            | Self::ArtifactRoleMismatch { .. }
            | Self::UpdateChannelMismatch { .. }
            | Self::ReleaseVersionDowngradeRefused { .. }
            | Self::CompatibilitySuiteDigestMismatch => {
                AppleNotarizationFailureCategory::PlatformCompatibility
            }
            Self::UntrustedSignerKey
            | Self::SignerKeyRevoked
            | Self::SignerTimestampRejected { .. }
            | Self::SignerCommitmentMismatch
            | Self::RotationAnchorPolicyUnsatisfied { .. } => {
                AppleNotarizationFailureCategory::SignerLifecycle
            }
            Self::UnexpectedSignedBundleForm { .. }
            | Self::UnexpectedProvenanceForm { .. }
            | Self::DeveloperIdSignatureInvalid
            | Self::StapledNotarizationTicketInvalid
            | Self::SingleUseTicketPolicyUnsatisfied { .. } => {
                AppleNotarizationFailureCategory::NotarizationTrust
            }
            Self::DeclarationBoundary(_)
            | Self::IdempotencyPrimitive(_)
            | Self::SecretWrapper(_)
            | Self::SingleUseWrapper(_) => AppleNotarizationFailureCategory::BoundaryContract,
            Self::SecurityFrameworkBoundary { .. } => {
                AppleNotarizationFailureCategory::HostSecurityFramework
            }
        }
    }

    /// Pre-effect disposition delegated strictly through [`Self::category`].
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition {
        self.category().pre_effect_disposition()
    }

    /// Widened concrete-independent [`ArtifactVerifierDisposition`] delegated strictly through [`Self::category`].
    #[must_use]
    pub const fn disposition(&self) -> ArtifactVerifierDisposition {
        self.category().disposition()
    }

    /// Fail-closed [`ArtifactVerifierRecoveryAction`] delegated strictly through [`Self::category`].
    #[must_use]
    pub const fn recovery_action(&self) -> ArtifactVerifierRecoveryAction {
        self.category().recovery_action()
    }

    /// Borrowed wrapped boundary-contract error for standard error-chain traversal, or `None` on local failures.
    #[must_use]
    pub fn inner_source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeclarationBoundary(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::ArtifactSha512DigestMismatch
            | Self::ArtifactByteLengthExceedsCeiling { .. }
            | Self::SignatureBundleExceedsCeiling { .. }
            | Self::NotarizationTicketExceedsCeiling { .. }
            | Self::MalformedAppleNotarizedTicket
            | Self::MalformedStapledNotarizationReceipt
            | Self::ProvenanceBundleDigestMismatch
            | Self::UnsupportedTargetOs { .. }
            | Self::UnsupportedTargetArchitecture { .. }
            | Self::ArtifactRoleMismatch { .. }
            | Self::UpdateChannelMismatch { .. }
            | Self::ReleaseVersionDowngradeRefused { .. }
            | Self::CompatibilitySuiteDigestMismatch
            | Self::UntrustedSignerKey
            | Self::SignerKeyRevoked
            | Self::SignerTimestampRejected { .. }
            | Self::SignerCommitmentMismatch
            | Self::RotationAnchorPolicyUnsatisfied { .. }
            | Self::UnexpectedSignedBundleForm { .. }
            | Self::UnexpectedProvenanceForm { .. }
            | Self::DeveloperIdSignatureInvalid
            | Self::StapledNotarizationTicketInvalid
            | Self::SingleUseTicketPolicyUnsatisfied { .. }
            | Self::SecurityFrameworkBoundary { .. } => None,
        }
    }
}

impl AppleNotarizationVerifierError {
    /// Infallibly seals `params.detail` and optional `params.unconsumed_single_use_ticket` into uniquely owned private fields.
    #[must_use]
    pub fn from_detail(params: AppleNotarizationVerifierErrorParams) -> Self {
        Self {
            detail: params.detail,
            unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
        }
    }

    /// Infallibly seals `detail` with `unconsumed_single_use_ticket: None`.
    #[must_use]
    pub fn without_ticket(detail: AppleNotarizationFailureDetail) -> Self {
        Self {
            detail,
            unconsumed_single_use_ticket: None,
        }
    }

    /// Closed verifier member identifier bound to [`APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`].
    #[must_use]
    pub const fn verifier(&self) -> ArtifactVerifierIdentifier {
        APPLE_NOTARIZATION_VERIFIER_IDENTIFIER
    }

    /// MacOS-only target operating system bound to [`APPLE_NOTARIZATION_TARGET_OS`].
    #[must_use]
    pub const fn target_os(&self) -> ArtifactTargetOs {
        APPLE_NOTARIZATION_TARGET_OS
    }

    /// Read-only borrow of the closed [`AppleNotarizationFailureDetail`].
    #[must_use]
    pub const fn detail(&self) -> &AppleNotarizationFailureDetail {
        &self.detail
    }

    /// Owning [`AppleNotarizationFailureCategory`] delegated to [`AppleNotarizationFailureDetail::category`].
    #[must_use]
    pub const fn category(&self) -> AppleNotarizationFailureCategory {
        self.detail.category()
    }

    /// Pre-effect disposition delegated to [`AppleNotarizationFailureDetail::pre_effect_disposition`].
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> PreEffectArtifactVerifierDisposition {
        self.detail.pre_effect_disposition()
    }

    /// Widened concrete-independent [`ArtifactVerifierDisposition`] delegated to [`AppleNotarizationFailureDetail::disposition`].
    #[must_use]
    pub const fn disposition(&self) -> ArtifactVerifierDisposition {
        self.detail.disposition()
    }

    /// Fail-closed [`ArtifactVerifierRecoveryAction`] delegated to [`AppleNotarizationFailureDetail::recovery_action`].
    #[must_use]
    pub const fn recovery_action(&self) -> ArtifactVerifierRecoveryAction {
        self.detail.recovery_action()
    }

    /// Borrows the unconsumed [`SingleUseWrapper`] when attached.
    #[must_use]
    pub fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper> {
        self.unconsumed_single_use_ticket.as_ref()
    }

    /// Projects the closed [`SingleUseFormDescriptor`] of any attached unconsumed ticket without reading raw payload bytes.
    #[must_use]
    pub fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_single_use_ticket
            .as_ref()
            .map(SingleUseWrapper::form_descriptor)
    }

    /// Consumes `self` and moves out any attached unconsumed [`SingleUseWrapper`] by value (`XA-04`).
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        self.unconsumed_single_use_ticket
    }

    /// Consumes `self`, moving out any attached unconsumed [`SingleUseWrapper`] while keeping the ticket-free [`AppleNotarizationVerifierError`] intact (`XA-04`).
    #[must_use]
    pub fn split_unconsumed_single_use_ticket(self) -> AppleNotarizationVerifierErrorTicketSplit {
        AppleNotarizationVerifierErrorTicketSplit {
            error_without_ticket: Self {
                detail: self.detail,
                unconsumed_single_use_ticket: None,
            },
            unconsumed_single_use_ticket: self.unconsumed_single_use_ticket,
        }
    }

    /// Infallibly lifts `self` into [`ArtifactVerifierError`], preserving [`APPLE_NOTARIZATION_VERIFIER_IDENTIFIER`], exact pre-effect disposition, reference downcasting, and by-value [`SingleUseWrapper`] recovery (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).
    #[must_use]
    pub fn into_artifact_verifier_error(self) -> ArtifactVerifierError {
        let AppleNotarizationVerifierErrorTicketSplit {
            error_without_ticket,
            unconsumed_single_use_ticket,
        } = self.split_unconsumed_single_use_ticket();
        let disposition = error_without_ticket.pre_effect_disposition();
        ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
            spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                PreEffectMemberSourceErrorParams {
                    disposition,
                    verifier: APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
                    source: Box::new(error_without_ticket),
                    unconsumed_single_use_ticket,
                },
            ),
        })
    }
}

impl From<AppleNotarizationVerifierError> for ArtifactVerifierError {
    fn from(value: AppleNotarizationVerifierError) -> Self {
        value.into_artifact_verifier_error()
    }
}
