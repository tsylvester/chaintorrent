//! Canonical metadata projections and infallible widening for [`super::RecoverableIngestRefusalDetail`] and [`super::NonRecoverableIngestRefusalDetail`].

use super::interface::{
    IngestDisposition, IngestFailedCapability, IngestRecoveryAction, IngestRefusalDetail,
    NonRecoverableIngestRefusalDetail, PreEffectIngestDisposition, RecoverableIngestRefusalDetail,
};
use super::interface_refusal::RecoverableRefusalClassification;
use super::refusal::{classify_declaration_error, replayed_failure_disposition};

impl RecoverableIngestRefusalDetail {
    /// Projects this recoverable refusal detail onto its canonical [`PreEffectIngestDisposition`].
    #[must_use]
    pub fn canonical_pre_effect_disposition(&self) -> PreEffectIngestDisposition {
        self.classify().disposition
    }

    /// Projects this recoverable refusal detail onto its failed [`IngestFailedCapability`].
    #[must_use]
    pub fn failed_capability(&self) -> IngestFailedCapability {
        self.classify().failed_capability
    }

    /// Projects this recoverable refusal detail onto its fail-closed safe [`IngestRecoveryAction`].
    #[must_use]
    pub fn recovery_action(&self) -> IngestRecoveryAction {
        self.classify().recovery_action
    }

    const fn classify(&self) -> RecoverableRefusalClassification {
        match self {
            Self::ReceiptFormRefusal { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::ReceiptValidation,
                recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
            },
            Self::DeclarationOrProductValidation { error } => {
                let classification = classify_declaration_error(error);
                RecoverableRefusalClassification {
                    disposition: PreEffectIngestDisposition::ValueRefusal,
                    failed_capability: classification.failed_capability,
                    recovery_action: classification.recovery_action,
                }
            }
            Self::UnselectedIdentifier { .. } | Self::DisallowedIdempotencyScope { .. } => {
                RecoverableRefusalClassification {
                    disposition: PreEffectIngestDisposition::PreEffectFailure,
                    failed_capability: IngestFailedCapability::FamilyDispatch,
                    recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
                }
            }
            Self::LiveLeaseConflict { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::PreEffectFailure,
                failed_capability: IngestFailedCapability::FamilyDispatch,
                recovery_action: IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
            },
            Self::KeyPayloadMismatch { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::FamilyDispatch,
                recovery_action: IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
            },
            Self::UpstreamPackageNotFound { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::UpstreamTransport,
                recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            },
            Self::TransientUpstreamExhausted { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::PreEffectFailure,
                failed_capability: IngestFailedCapability::UpstreamTransport,
                recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            },
            Self::DisallowedTlsProfile { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::UpstreamTransport,
                recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
            },
            Self::MutableUpstreamResponse { .. } | Self::TarballByteBoundViolation { .. } => {
                RecoverableRefusalClassification {
                    disposition: PreEffectIngestDisposition::ValueRefusal,
                    failed_capability: IngestFailedCapability::TarballIntegrity,
                    recovery_action: IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
                }
            }
            Self::TarballCommitmentMismatch { expected_root, .. } => {
                RecoverableRefusalClassification {
                    disposition: PreEffectIngestDisposition::ValueRefusal,
                    failed_capability: IngestFailedCapability::TarballIntegrity,
                    recovery_action: if expected_root.is_some() {
                        IngestRecoveryAction::MarkRootDeadAndBootstrapFreshAlias
                    } else {
                        IngestRecoveryAction::InspectPackageSpecifierAndLockfile
                    },
                }
            }
            Self::DisallowedAttestationScheme { .. }
            | Self::InvalidReleaseAttestationSignature { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::AttestationVerification,
                recovery_action: IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
            },
            Self::UntrustedOrInactiveSourceKey { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::AttestationVerification,
                recovery_action: IngestRecoveryAction::RefreshGovernanceSourceKeys,
            },
            Self::EscrowDeadRootConflict { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::EscrowProvenanceBinding,
                recovery_action: IngestRecoveryAction::MarkRootDeadAndBootstrapFreshAlias,
            },
            Self::EscrowIdentityFormMismatch { .. } => RecoverableRefusalClassification {
                disposition: PreEffectIngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::EscrowProvenanceBinding,
                recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
            },
        }
    }

    /// Infallibly widens this recoverable refusal detail into [`IngestRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> IngestRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { slot } => IngestRefusalDetail::ReceiptFormRefusal { slot },
            Self::DeclarationOrProductValidation { error } => {
                IngestRefusalDetail::DeclarationOrProductValidation { error }
            }
            Self::UnselectedIdentifier { identifier } => {
                IngestRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::DisallowedIdempotencyScope { scope_kind } => {
                IngestRefusalDetail::DisallowedIdempotencyScope { scope_kind }
            }
            Self::LiveLeaseConflict {
                active_fencing_token,
            } => IngestRefusalDetail::LiveLeaseConflict {
                active_fencing_token,
            },
            Self::KeyPayloadMismatch {
                expected_fingerprint,
                actual_fingerprint,
            } => IngestRefusalDetail::KeyPayloadMismatch {
                expected_fingerprint,
                actual_fingerprint,
            },
            Self::UpstreamPackageNotFound { source_id } => {
                IngestRefusalDetail::UpstreamPackageNotFound { source_id }
            }
            Self::TransientUpstreamExhausted {
                last_failure,
                attempts_made,
                budget,
            } => IngestRefusalDetail::TransientUpstreamExhausted {
                last_failure,
                attempts_made,
                budget,
            },
            Self::DisallowedTlsProfile { actual_form } => {
                IngestRefusalDetail::DisallowedTlsProfile { actual_form }
            }
            Self::MutableUpstreamResponse { source_id } => {
                IngestRefusalDetail::MutableUpstreamResponse { source_id }
            }
            Self::TarballByteBoundViolation {
                actual_bytes,
                declared_content_length,
                ceiling,
            } => IngestRefusalDetail::TarballByteBoundViolation {
                actual_bytes,
                declared_content_length,
                ceiling,
            },
            Self::TarballCommitmentMismatch {
                expected_root,
                computed_root,
                required_scheme,
            } => IngestRefusalDetail::TarballCommitmentMismatch {
                expected_root,
                computed_root,
                required_scheme,
            },
            Self::DisallowedAttestationScheme { policy, scheme_id } => {
                IngestRefusalDetail::DisallowedAttestationScheme { policy, scheme_id }
            }
            Self::UntrustedOrInactiveSourceKey {
                source_key_id,
                observed_at_unix_millis,
            } => IngestRefusalDetail::UntrustedOrInactiveSourceKey {
                source_key_id,
                observed_at_unix_millis,
            },
            Self::InvalidReleaseAttestationSignature {
                scheme_id,
                source_key_id,
            } => IngestRefusalDetail::InvalidReleaseAttestationSignature {
                scheme_id,
                source_key_id,
            },
            Self::EscrowDeadRootConflict { offending_root } => {
                IngestRefusalDetail::EscrowDeadRootConflict { offending_root }
            }
            Self::EscrowIdentityFormMismatch {
                deployment_id_form,
                parameter_set_form,
            } => IngestRefusalDetail::EscrowIdentityFormMismatch {
                deployment_id_form,
                parameter_set_form,
            },
        }
    }
}

impl NonRecoverableIngestRefusalDetail {
    /// Projects this non-recoverable refusal detail onto its canonical [`IngestDisposition`].
    #[must_use]
    pub fn canonical_disposition(&self) -> IngestDisposition {
        match self {
            Self::ReplayedFailure { outcome } => replayed_failure_disposition(outcome),
            Self::AlreadyClaimedSingleUseOutput => IngestDisposition::SettledPostEffectFailure,
        }
    }

    /// Projects this non-recoverable refusal detail onto [`IngestFailedCapability::FamilyDispatch`].
    #[must_use]
    pub const fn failed_capability(&self) -> IngestFailedCapability {
        match self {
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => {
                IngestFailedCapability::FamilyDispatch
            }
        }
    }

    /// Projects this non-recoverable refusal detail onto [`IngestRecoveryAction::ReconcileOrEscalateInFlightKey`].
    #[must_use]
    pub const fn recovery_action(&self) -> IngestRecoveryAction {
        match self {
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => {
                IngestRecoveryAction::ReconcileOrEscalateInFlightKey
            }
        }
    }

    /// Infallibly widens this non-recoverable refusal detail into [`IngestRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> IngestRefusalDetail {
        match self {
            Self::ReplayedFailure { outcome } => IngestRefusalDetail::ReplayedFailure { outcome },
            Self::AlreadyClaimedSingleUseOutput => {
                IngestRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}
