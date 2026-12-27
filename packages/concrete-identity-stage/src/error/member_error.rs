//! Classification (`kind`, `disposition`, `failed_capability`), `Display`, and `std::error::Error` implementations for [`super::IdentityLifecycleError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use chain_port::quorum_view::QuorumViewError;
use identity_stage_port::declaration::IdentityStageOperationKind;
use identity_stage_port::error::{IdentityStageDisposition, IdentityStageFailedCapability};

use super::interface::{
    IdentityLifecycleError, IdentityLifecycleErrorKind, LifecycleStageRefusal, OfflineKitRefusal,
    RecoveryBundleRefusal, RestoreFsmRefusal,
};
use super::member_error_conversions::{
    map_at_rest_cipher_disposition, map_chain_disposition, map_chain_forms_disposition,
    map_clock_disposition, map_custody_disposition, map_entropy_disposition,
    map_envelope_disposition, map_hashing_disposition, map_idempotency_store_disposition,
    map_identity_disposition, map_kdf_disposition, map_pairing_stage_disposition,
    map_signature_disposition, map_submission_disposition, map_wallet_disposition,
};

impl IdentityLifecycleError {
    /// Classifies this error 1-to-1 into its closed [`IdentityLifecycleErrorKind`] discriminant without inspecting payload fields.
    #[must_use]
    pub const fn kind(&self) -> IdentityLifecycleErrorKind {
        match self {
            Self::Entropy(_) => IdentityLifecycleErrorKind::Entropy,
            Self::Clock(_) => IdentityLifecycleErrorKind::Clock,
            Self::IdempotencyStore(_) => IdentityLifecycleErrorKind::IdempotencyStore,
            Self::AtRestCipher(_) => IdentityLifecycleErrorKind::AtRestCipher,
            Self::Hashing(_) => IdentityLifecycleErrorKind::Hashing,
            Self::Kdf(_) => IdentityLifecycleErrorKind::Kdf,
            Self::Signature(_) => IdentityLifecycleErrorKind::Signature,
            Self::ChainForms(_) => IdentityLifecycleErrorKind::ChainForms,
            Self::Envelope(_) => IdentityLifecycleErrorKind::Envelope,
            Self::Chain(_) => IdentityLifecycleErrorKind::Chain,
            Self::QuorumView(_) => IdentityLifecycleErrorKind::QuorumView,
            Self::Custody(_) => IdentityLifecycleErrorKind::Custody,
            Self::PairingStage(_) => IdentityLifecycleErrorKind::PairingStage,
            Self::Wallet(_) => IdentityLifecycleErrorKind::Wallet,
            Self::Identity(_) => IdentityLifecycleErrorKind::Identity,
            Self::Submission(_) => IdentityLifecycleErrorKind::Submission,
            Self::DeclarationPolicy(_) => IdentityLifecycleErrorKind::DeclarationPolicy,
            Self::StageDeclaration(_) => IdentityLifecycleErrorKind::StageDeclaration,
            Self::CompositionRefusal(_) => IdentityLifecycleErrorKind::CompositionRefusal,
            Self::RecoveryBundle(_) => IdentityLifecycleErrorKind::RecoveryBundle,
            Self::OfflineKit(_) => IdentityLifecycleErrorKind::OfflineKit,
            Self::BackupPolicy(_) => IdentityLifecycleErrorKind::BackupPolicy,
            Self::RestoreFsm(_) => IdentityLifecycleErrorKind::RestoreFsm,
            Self::LifecycleStage(_) => IdentityLifecycleErrorKind::LifecycleStage,
        }
    }

    /// Projects this error onto its concrete-independent [`IdentityStageDisposition`].
    #[must_use]
    pub fn disposition(&self) -> IdentityStageDisposition {
        match self {
            Self::Entropy(err) => map_entropy_disposition(err.disposition()),
            Self::Clock(err) => map_clock_disposition(err.disposition()),
            Self::IdempotencyStore(err) => map_idempotency_store_disposition(err.disposition()),
            Self::AtRestCipher(err) => map_at_rest_cipher_disposition(err.disposition()),
            Self::Hashing(err) => map_hashing_disposition(err.disposition()),
            Self::Kdf(err) => map_kdf_disposition(err.disposition()),
            Self::Signature(err) => map_signature_disposition(err.disposition()),
            Self::ChainForms(err) => map_chain_forms_disposition(err.disposition()),
            Self::Envelope(err) => map_envelope_disposition(err.disposition()),
            Self::Chain(err) => map_chain_disposition(err.disposition()),
            Self::QuorumView(err) => match err.as_ref() {
                QuorumViewError::Chain(chain_err) => map_chain_disposition(chain_err.disposition()),
                QuorumViewError::Clock(clock_err) => map_clock_disposition(clock_err.disposition()),
                QuorumViewError::BackwardClockRegression(_) => {
                    IdentityStageDisposition::PreEffectFailure
                }
                QuorumViewError::Validation(_)
                | QuorumViewError::LedgerViews(_)
                | QuorumViewError::ChainInvariant(_)
                | QuorumViewError::ClockDeclaration(_)
                | QuorumViewError::IdempotencyPrimitives(_)
                | QuorumViewError::LicenseWindowClampedExpired(_) => {
                    IdentityStageDisposition::ValueRefusal
                }
            },
            Self::Custody(err) => map_custody_disposition(err.disposition()),
            Self::PairingStage(err) => map_pairing_stage_disposition(err.disposition()),
            Self::Wallet(err) => map_wallet_disposition(err.disposition()),
            Self::Identity(err) => map_identity_disposition(err.disposition()),
            Self::Submission(err) => map_submission_disposition(err.disposition()),
            Self::DeclarationPolicy(_)
            | Self::StageDeclaration(_)
            | Self::CompositionRefusal(_)
            | Self::BackupPolicy(_) => IdentityStageDisposition::ValueRefusal,
            Self::RecoveryBundle(refusal) => match refusal {
                RecoveryBundleRefusal::Argon2idDerivationFailed => {
                    IdentityStageDisposition::PreEffectFailure
                }
                RecoveryBundleRefusal::BytesExceedMaximum { .. }
                | RecoveryBundleRefusal::InvalidUtf8
                | RecoveryBundleRefusal::JsonDepthExceedsMaximum { .. }
                | RecoveryBundleRefusal::DuplicateJsonKey { .. }
                | RecoveryBundleRefusal::UnknownJsonField { .. }
                | RecoveryBundleRefusal::MalformedSyntax
                | RecoveryBundleRefusal::UnsupportedBundleVersion { .. }
                | RecoveryBundleRefusal::UnsupportedKdfProfile { .. }
                | RecoveryBundleRefusal::Argon2idBoundsRefused
                | RecoveryBundleRefusal::PassphrasePolicyRefused
                | RecoveryBundleRefusal::InvalidAadOrCiphertextFraming
                | RecoveryBundleRefusal::KeyCommitmentMismatch
                | RecoveryBundleRefusal::AeadAuthenticationFailed
                | RecoveryBundleRefusal::ProvenanceSignatureInvalid => {
                    IdentityStageDisposition::ValueRefusal
                }
            },
            Self::OfflineKit(refusal) => match refusal {
                OfflineKitRefusal::CompanionSheetRenderFailed => {
                    IdentityStageDisposition::PreEffectFailure
                }
                OfflineKitRefusal::PlaintextHolderSeedForbidden
                | OfflineKitRefusal::QrCapacityExceeded { .. }
                | OfflineKitRefusal::InvalidBech32mEncoding
                | OfflineKitRefusal::Bech32mLineLengthExceeded { .. }
                | OfflineKitRefusal::IncompleteBech32mSequence { .. } => {
                    IdentityStageDisposition::ValueRefusal
                }
            },
            Self::RestoreFsm(refusal) => match refusal {
                RestoreFsmRefusal::QuorumPreflightHalted => {
                    IdentityStageDisposition::PreEffectFailure
                }
                RestoreFsmRefusal::OverflowBackfillInterrupted { .. } => {
                    IdentityStageDisposition::AmbiguousInFlightFailure
                }
                RestoreFsmRefusal::CacheOnlyModeForbidden
                | RestoreFsmRefusal::HealthyProfilePreserved
                | RestoreFsmRefusal::ReaderRoleForbidden
                | RestoreFsmRefusal::FreshProfileBranchUnselected
                | RestoreFsmRefusal::LocalContinuityFailed
                | RestoreFsmRefusal::PreBindingGateRefused { .. }
                | RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst
                | RestoreFsmRefusal::LastControlBranchProtected
                | RestoreFsmRefusal::InvalidStateTransition { .. } => {
                    IdentityStageDisposition::ValueRefusal
                }
            },
            Self::LifecycleStage(refusal) => match refusal {
                LifecycleStageRefusal::CustodyUpgradeVerificationFailed { .. } => {
                    IdentityStageDisposition::SettledPostEffectFailure
                }
                LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey
                | LifecycleStageRefusal::PqRotationRequiresExistingAnchor
                | LifecycleStageRefusal::RevocationViewStale { .. }
                | LifecycleStageRefusal::AuthorityRotationBindingDrift
                | LifecycleStageRefusal::MissingInFlightCheckpoint => {
                    IdentityStageDisposition::ValueRefusal
                }
            },
        }
    }

    /// Attributes the concrete-independent [`IdentityStageFailedCapability`] for this error under `operation`.
    #[must_use]
    pub fn failed_capability(
        &self,
        operation: IdentityStageOperationKind,
    ) -> IdentityStageFailedCapability {
        match self {
            Self::IdempotencyStore(_)
            | Self::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint) => {
                IdentityStageFailedCapability::IdempotencyCustody
            }
            Self::Wallet(_) => IdentityStageFailedCapability::ExternalWalletSigning,
            Self::PairingStage(_) => IdentityStageFailedCapability::Q17gReaderPairing,
            Self::RecoveryBundle(_)
            | Self::OfflineKit(_)
            | Self::BackupPolicy(_)
            | Self::RestoreFsm(_) => IdentityStageFailedCapability::IdentityRecovery,
            Self::LifecycleStage(LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
                ..
            }) => IdentityStageFailedCapability::CustodyInPlaceUpgrade,
            Self::LifecycleStage(LifecycleStageRefusal::RevocationViewStale { .. }) => {
                IdentityStageFailedCapability::RevokedDeviceLocalPurge
            }
            Self::LifecycleStage(LifecycleStageRefusal::AuthorityRotationBindingDrift) => {
                IdentityStageFailedCapability::AuthorityRotation
            }
            Self::LifecycleStage(LifecycleStageRefusal::PqRotationRequiresExistingAnchor) => {
                IdentityStageFailedCapability::PqKeyCommitmentRotation
            }
            Self::LifecycleStage(LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey) => {
                IdentityStageFailedCapability::EnvelopeKeyRegistration
            }
            Self::Entropy(_)
            | Self::Clock(_)
            | Self::AtRestCipher(_)
            | Self::Hashing(_)
            | Self::Kdf(_)
            | Self::Signature(_)
            | Self::ChainForms(_)
            | Self::Envelope(_)
            | Self::Chain(_)
            | Self::QuorumView(_)
            | Self::Custody(_)
            | Self::Identity(_)
            | Self::Submission(_)
            | Self::DeclarationPolicy(_)
            | Self::StageDeclaration(_)
            | Self::CompositionRefusal(_) => {
                IdentityStageFailedCapability::from_operation_kind(operation)
            }
        }
    }
}

impl Display for IdentityLifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::Entropy(err) => write!(f, "{kind_name}: {err}"),
            Self::Clock(err) => write!(f, "{kind_name}: {err}"),
            Self::IdempotencyStore(err) => write!(f, "{kind_name}: {err}"),
            Self::AtRestCipher(err) => write!(f, "{kind_name}: {err}"),
            Self::Hashing(err) => write!(f, "{kind_name}: {err}"),
            Self::Kdf(err) => write!(f, "{kind_name}: {err}"),
            Self::Signature(err) => write!(f, "{kind_name}: {err}"),
            Self::ChainForms(err) => write!(f, "{kind_name}: {err}"),
            Self::Envelope(err) => write!(f, "{kind_name}: {err}"),
            Self::Chain(err) => write!(f, "{kind_name}: {err}"),
            Self::QuorumView(err) => write!(f, "{kind_name}: {err}"),
            Self::Custody(err) => write!(f, "{kind_name}: {err}"),
            Self::PairingStage(err) => write!(f, "{kind_name}: {err}"),
            Self::Wallet(err) => write!(f, "{kind_name}: {err}"),
            Self::Identity(err) => write!(f, "{kind_name}: {err}"),
            Self::Submission(err) => write!(f, "{kind_name}: {err}"),
            Self::DeclarationPolicy(err) => write!(f, "{kind_name}: {err}"),
            Self::StageDeclaration(err) => write!(f, "{kind_name}: {err}"),
            Self::CompositionRefusal(err) => write!(f, "{kind_name}: {err}"),
            Self::RecoveryBundle(err) => write!(f, "{kind_name}: {err}"),
            Self::OfflineKit(err) => write!(f, "{kind_name}: {err}"),
            Self::BackupPolicy(err) => write!(f, "{kind_name}: {err}"),
            Self::RestoreFsm(err) => write!(f, "{kind_name}: {err}"),
            Self::LifecycleStage(err) => write!(f, "{kind_name}: {err}"),
        }
    }
}

impl Error for IdentityLifecycleError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Entropy(err) => Some(err.as_ref()),
            Self::Clock(err) => Some(err.as_ref()),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::AtRestCipher(err) => Some(err.as_ref()),
            Self::Hashing(err) => Some(err.as_ref()),
            Self::Kdf(err) => Some(err.as_ref()),
            Self::Signature(err) => Some(err.as_ref()),
            Self::ChainForms(err) => Some(err.as_ref()),
            Self::Envelope(err) => Some(err.as_ref()),
            Self::Chain(err) => Some(err.as_ref()),
            Self::QuorumView(err) => Some(err.as_ref()),
            Self::Custody(err) => Some(err.as_ref()),
            Self::PairingStage(err) => Some(err.as_ref()),
            Self::Wallet(err) => Some(err.as_ref()),
            Self::Identity(err) => Some(err.as_ref()),
            Self::Submission(err) => Some(err.as_ref()),
            Self::DeclarationPolicy(err) => Some(err),
            Self::StageDeclaration(err) => Some(err),
            Self::CompositionRefusal(err) => Some(err.as_ref()),
            Self::RecoveryBundle(_)
            | Self::OfflineKit(_)
            | Self::BackupPolicy(_)
            | Self::RestoreFsm(_)
            | Self::LifecycleStage(_) => None,
        }
    }
}
