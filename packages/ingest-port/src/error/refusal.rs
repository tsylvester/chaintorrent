//! Canonical metadata projections and lossless narrowing for [`super::IngestRefusalDetail`].

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, ObservedSettlementOutcome,
};

use crate::declaration::IngestDeclarationError;

use super::interface::{
    IngestDisposition, IngestFailedCapability, IngestRecoveryAction, IngestRefusalDetail,
    IngestRefusalDetailNarrowing, NonRecoverableIngestRefusalDetail,
    RecoverableIngestRefusalDetail,
};
use super::interface_refusal::{DeclarationErrorClassification, IngestRefusalClassification};

pub(super) const fn classify_declaration_error(
    error: &IngestDeclarationError,
) -> DeclarationErrorClassification {
    match error {
        IngestDeclarationError::EmptyTarballPayload
        | IngestDeclarationError::TarballExceedsCeiling { .. }
        | IngestDeclarationError::TarballContentLengthMismatch { .. }
        | IngestDeclarationError::CanonicalTarballUrlDisagreesWithAlias
        | IngestDeclarationError::TarballIntegrityMismatch
        | IngestDeclarationError::MerkleCommitment(_) => DeclarationErrorClassification {
            failed_capability: IngestFailedCapability::TarballIntegrity,
            recovery_action: IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        },
        IngestDeclarationError::TarballCeilingOutOfBounds { .. }
        | IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 { .. } => {
            DeclarationErrorClassification {
                failed_capability: IngestFailedCapability::TarballIntegrity,
                recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
            }
        }
        IngestDeclarationError::AllZeroSourceKeyId
        | IngestDeclarationError::AllZeroSourcePublicKey
        | IngestDeclarationError::ZeroSourceKeyActivationTimestamp
        | IngestDeclarationError::RevocationPrecedesActivation { .. }
        | IngestDeclarationError::TooManyPublishedSourceKeys { .. }
        | IngestDeclarationError::SourceKeyMapIdMismatch
        | IngestDeclarationError::SourceKeySourceMismatch { .. }
        | IngestDeclarationError::UnknownPublishedSourceKey { .. }
        | IngestDeclarationError::SourceKeySchemeMismatch { .. }
        | IngestDeclarationError::InactiveOrRevokedSourceKey { .. } => {
            DeclarationErrorClassification {
                failed_capability: IngestFailedCapability::AttestationVerification,
                recovery_action: IngestRecoveryAction::RefreshGovernanceSourceKeys,
            }
        }
        IngestDeclarationError::DisallowedAttestationScheme { .. }
        | IngestDeclarationError::InvalidAttestationStatementPreimage { .. }
        | IngestDeclarationError::InvalidAttestationSignatureLength { .. }
        | IngestDeclarationError::AttestationAliasMismatch { .. }
        | IngestDeclarationError::AttestationIntegrityMismatch
        | IngestDeclarationError::ZeroObservationTimestamp
        | IngestDeclarationError::ForgedOrInvalidAttestationSignature
        | IngestDeclarationError::RecordedAbsenceCarriesKeyCommitment
        | IngestDeclarationError::VerifiedSignatureMissingKeyCommitment
        | IngestDeclarationError::VerifyingKeyCommitmentMismatch => {
            DeclarationErrorClassification {
                failed_capability: IngestFailedCapability::AttestationVerification,
                recovery_action: IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
            }
        }
        IngestDeclarationError::TooManySupersededDeadRoots { .. }
        | IngestDeclarationError::LiveAssetRootListedAsDead { .. } => {
            DeclarationErrorClassification {
                failed_capability: IngestFailedCapability::EscrowProvenanceBinding,
                recovery_action: IngestRecoveryAction::MarkRootDeadAndBootstrapFreshAlias,
            }
        }
        IngestDeclarationError::DeploymentIdentity(_) => DeclarationErrorClassification {
            failed_capability: IngestFailedCapability::EscrowProvenanceBinding,
            recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
        },
        IngestDeclarationError::PackageHostDeclaration(_) => DeclarationErrorClassification {
            failed_capability: IngestFailedCapability::ReceiptValidation,
            recovery_action: IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        },
        IngestDeclarationError::IdempotencyPrimitive(_) => DeclarationErrorClassification {
            failed_capability: IngestFailedCapability::ReceiptValidation,
            recovery_action: IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
        },
        IngestDeclarationError::SecretWrapper(_)
        | IngestDeclarationError::KeyCommitment(_)
        | IngestDeclarationError::EmptyProductEncoding
        | IngestDeclarationError::UnsupportedEncodingVersion { .. }
        | IngestDeclarationError::ProductEncodingExceedsMaximum { .. }
        | IngestDeclarationError::MalformedCanonicalFrame
        | IngestDeclarationError::NonCanonicalReencoding
        | IngestDeclarationError::UnknownIdentifierName { .. }
        | IngestDeclarationError::UnknownWireCode { .. }
        | IngestDeclarationError::FingerprintContextExceedsMaximum { .. }
        | IngestDeclarationError::FingerprintTranscriptOverflow
        | IngestDeclarationError::DeadlineOutOfBounds { .. }
        | IngestDeclarationError::RetryAttemptsOutOfBounds { .. }
        | IngestDeclarationError::RetryBackoffOutOfBounds { .. }
        | IngestDeclarationError::InvalidUpstreamTlsProfileForm { .. }
        | IngestDeclarationError::FormDescriptorMismatch
        | IngestDeclarationError::ViewDoesNotMatchForm
        | IngestDeclarationError::SourceNamespaceMismatch { .. }
        | IngestDeclarationError::InvertedDeclarationTarballCeilingRange { .. }
        | IngestDeclarationError::InvertedDeclarationDeadlineRange { .. }
        | IngestDeclarationError::LeastAuthorityForbidsSingleUseSlot { .. }
        | IngestDeclarationError::IncompleteMemberDeclaration => DeclarationErrorClassification {
            failed_capability: IngestFailedCapability::ReceiptValidation,
            recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
        },
    }
}

pub(super) const fn replayed_failure_disposition(
    outcome: &ObservedSettlementOutcome,
) -> IngestDisposition {
    match outcome.observation().fact_kind() {
        ObservedSettlementFactKind::NoEffectObserved => IngestDisposition::ValueRefusal,
        ObservedSettlementFactKind::CounterpartyStateOccupied
        | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
        | ObservedSettlementFactKind::RevertedOnServiceState => {
            IngestDisposition::SettledPostEffectFailure
        }
    }
}

impl IngestRefusalDetail {
    /// Projects this closed family-level refusal detail onto its canonical [`IngestDisposition`].
    #[must_use]
    pub fn canonical_disposition(&self) -> IngestDisposition {
        self.classify().disposition
    }

    /// Projects this closed family-level refusal detail onto its failed [`IngestFailedCapability`].
    #[must_use]
    pub fn failed_capability(&self) -> IngestFailedCapability {
        self.classify().failed_capability
    }

    /// Projects this closed family-level refusal detail onto its fail-closed safe [`IngestRecoveryAction`].
    #[must_use]
    pub fn recovery_action(&self) -> IngestRecoveryAction {
        self.classify().recovery_action
    }

    const fn classify(&self) -> IngestRefusalClassification {
        match self {
            Self::ReceiptFormRefusal { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::ReceiptValidation,
                recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
            },
            Self::DeclarationOrProductValidation { error } => {
                let classification = classify_declaration_error(error);
                IngestRefusalClassification {
                    disposition: IngestDisposition::ValueRefusal,
                    failed_capability: classification.failed_capability,
                    recovery_action: classification.recovery_action,
                }
            }
            Self::UnselectedIdentifier { .. } | Self::DisallowedIdempotencyScope { .. } => {
                IngestRefusalClassification {
                    disposition: IngestDisposition::PreEffectFailure,
                    failed_capability: IngestFailedCapability::FamilyDispatch,
                    recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
                }
            }
            Self::ReplayedFailure { outcome } => IngestRefusalClassification {
                disposition: replayed_failure_disposition(outcome),
                failed_capability: IngestFailedCapability::FamilyDispatch,
                recovery_action: IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
            },
            Self::LiveLeaseConflict { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::PreEffectFailure,
                failed_capability: IngestFailedCapability::FamilyDispatch,
                recovery_action: IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
            },
            Self::KeyPayloadMismatch { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::FamilyDispatch,
                recovery_action: IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
            },
            Self::AlreadyClaimedSingleUseOutput => IngestRefusalClassification {
                disposition: IngestDisposition::SettledPostEffectFailure,
                failed_capability: IngestFailedCapability::FamilyDispatch,
                recovery_action: IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
            },
            Self::UpstreamPackageNotFound { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::UpstreamTransport,
                recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            },
            Self::TransientUpstreamExhausted { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::PreEffectFailure,
                failed_capability: IngestFailedCapability::UpstreamTransport,
                recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            },
            Self::DisallowedTlsProfile { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::UpstreamTransport,
                recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
            },
            Self::MutableUpstreamResponse { .. } | Self::TarballByteBoundViolation { .. } => {
                IngestRefusalClassification {
                    disposition: IngestDisposition::ValueRefusal,
                    failed_capability: IngestFailedCapability::TarballIntegrity,
                    recovery_action: IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
                }
            }
            Self::TarballCommitmentMismatch { expected_root, .. } => IngestRefusalClassification {
                disposition: IngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::TarballIntegrity,
                recovery_action: if expected_root.is_some() {
                    IngestRecoveryAction::MarkRootDeadAndBootstrapFreshAlias
                } else {
                    IngestRecoveryAction::InspectPackageSpecifierAndLockfile
                },
            },
            Self::DisallowedAttestationScheme { .. }
            | Self::InvalidReleaseAttestationSignature { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::AttestationVerification,
                recovery_action: IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
            },
            Self::UntrustedOrInactiveSourceKey { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::AttestationVerification,
                recovery_action: IngestRecoveryAction::RefreshGovernanceSourceKeys,
            },
            Self::EscrowDeadRootConflict { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::EscrowProvenanceBinding,
                recovery_action: IngestRecoveryAction::MarkRootDeadAndBootstrapFreshAlias,
            },
            Self::EscrowIdentityFormMismatch { .. } => IngestRefusalClassification {
                disposition: IngestDisposition::ValueRefusal,
                failed_capability: IngestFailedCapability::EscrowProvenanceBinding,
                recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
            },
        }
    }

    /// Returns `false` for `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` and `true` for all pre-effect refusal details.
    #[must_use]
    pub fn admits_single_use_recovery(&self) -> bool {
        match self {
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => false,
            Self::ReceiptFormRefusal { .. }
            | Self::DeclarationOrProductValidation { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::DisallowedIdempotencyScope { .. }
            | Self::LiveLeaseConflict { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::UpstreamPackageNotFound { .. }
            | Self::TransientUpstreamExhausted { .. }
            | Self::DisallowedTlsProfile { .. }
            | Self::MutableUpstreamResponse { .. }
            | Self::TarballByteBoundViolation { .. }
            | Self::TarballCommitmentMismatch { .. }
            | Self::DisallowedAttestationScheme { .. }
            | Self::UntrustedOrInactiveSourceKey { .. }
            | Self::InvalidReleaseAttestationSignature { .. }
            | Self::EscrowDeadRootConflict { .. }
            | Self::EscrowIdentityFormMismatch { .. } => true,
        }
    }

    /// Losslessly partitions this refusal detail into recoverable versus non-recoverable subsets via one exhaustive `match`.
    #[must_use]
    pub fn into_narrowing(self) -> IngestRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal { slot } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::ReceiptFormRefusal { slot },
            ),
            Self::DeclarationOrProductValidation { error } => {
                IngestRefusalDetailNarrowing::Recoverable(
                    RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error },
                )
            }
            Self::UnselectedIdentifier { identifier } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::UnselectedIdentifier { identifier },
            ),
            Self::DisallowedIdempotencyScope { scope_kind } => {
                IngestRefusalDetailNarrowing::Recoverable(
                    RecoverableIngestRefusalDetail::DisallowedIdempotencyScope { scope_kind },
                )
            }
            Self::ReplayedFailure { outcome } => IngestRefusalDetailNarrowing::NonRecoverable(
                NonRecoverableIngestRefusalDetail::ReplayedFailure { outcome },
            ),
            Self::LiveLeaseConflict {
                active_fencing_token,
            } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::LiveLeaseConflict {
                    active_fencing_token,
                },
            ),
            Self::KeyPayloadMismatch {
                expected_fingerprint,
                actual_fingerprint,
            } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::KeyPayloadMismatch {
                    expected_fingerprint,
                    actual_fingerprint,
                },
            ),
            Self::AlreadyClaimedSingleUseOutput => IngestRefusalDetailNarrowing::NonRecoverable(
                NonRecoverableIngestRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
            Self::UpstreamPackageNotFound { source_id } => {
                IngestRefusalDetailNarrowing::Recoverable(
                    RecoverableIngestRefusalDetail::UpstreamPackageNotFound { source_id },
                )
            }
            Self::TransientUpstreamExhausted {
                last_failure,
                attempts_made,
                budget,
            } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::TransientUpstreamExhausted {
                    last_failure,
                    attempts_made,
                    budget,
                },
            ),
            Self::DisallowedTlsProfile { actual_form } => {
                IngestRefusalDetailNarrowing::Recoverable(
                    RecoverableIngestRefusalDetail::DisallowedTlsProfile { actual_form },
                )
            }
            Self::MutableUpstreamResponse { source_id } => {
                IngestRefusalDetailNarrowing::Recoverable(
                    RecoverableIngestRefusalDetail::MutableUpstreamResponse { source_id },
                )
            }
            Self::TarballByteBoundViolation {
                actual_bytes,
                declared_content_length,
                ceiling,
            } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                    actual_bytes,
                    declared_content_length,
                    ceiling,
                },
            ),
            Self::TarballCommitmentMismatch {
                expected_root,
                computed_root,
                required_scheme,
            } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::TarballCommitmentMismatch {
                    expected_root,
                    computed_root,
                    required_scheme,
                },
            ),
            Self::DisallowedAttestationScheme { policy, scheme_id } => {
                IngestRefusalDetailNarrowing::Recoverable(
                    RecoverableIngestRefusalDetail::DisallowedAttestationScheme {
                        policy,
                        scheme_id,
                    },
                )
            }
            Self::UntrustedOrInactiveSourceKey {
                source_key_id,
                observed_at_unix_millis,
            } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::UntrustedOrInactiveSourceKey {
                    source_key_id,
                    observed_at_unix_millis,
                },
            ),
            Self::InvalidReleaseAttestationSignature {
                scheme_id,
                source_key_id,
            } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::InvalidReleaseAttestationSignature {
                    scheme_id,
                    source_key_id,
                },
            ),
            Self::EscrowDeadRootConflict { offending_root } => {
                IngestRefusalDetailNarrowing::Recoverable(
                    RecoverableIngestRefusalDetail::EscrowDeadRootConflict { offending_root },
                )
            }
            Self::EscrowIdentityFormMismatch {
                deployment_id_form,
                parameter_set_form,
            } => IngestRefusalDetailNarrowing::Recoverable(
                RecoverableIngestRefusalDetail::EscrowIdentityFormMismatch {
                    deployment_id_form,
                    parameter_set_form,
                },
            ),
        }
    }
}
