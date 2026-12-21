//! `ALL`, canonical spellings, boundary admission, [`PairingOutputKind`] projections, and secret-free [`PairingPortValidationError`] `Display` and `Error::source` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use crate::declaration::{PairingOutputSlot, PairingSessionFormDescriptor};

use super::interface::{
    PairingOutputKind, PairingOutputKindAdmissionReturn, PairingPortDomain,
    PairingPortDomainAdmissionReturn, PairingPortValidationError,
};

fn admit_closed_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PairingPortDomain,
    name: &str,
) -> Result<T, PairingPortValidationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(PairingPortValidationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

impl PairingPortDomain {
    /// All closed [`PairingPortDomain`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::Domain, Self::OutputKind];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::OutputKind => "output_kind",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingPortDomain::Domain`].
    pub fn try_from_name(name: &str) -> PairingPortDomainAdmissionReturn {
        admit_closed_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl TryFrom<&str> for PairingPortDomain {
    type Error = PairingPortValidationError;

    fn try_from(value: &str) -> PairingPortDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingOutputKind {
    /// All closed [`PairingOutputKind`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::PreparedBootstrap,
        Self::IssuedChallenge,
        Self::WrappedSecrets,
        Self::SyncedSecrets,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreparedBootstrap => "prepared_bootstrap",
            Self::IssuedChallenge => "issued_challenge",
            Self::WrappedSecrets => "wrapped_secrets",
            Self::SyncedSecrets => "synced_secrets",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingPortDomain::OutputKind`].
    pub fn try_from_name(name: &str) -> PairingOutputKindAdmissionReturn {
        admit_closed_name(&Self::ALL, Self::name, PairingPortDomain::OutputKind, name)
    }

    /// Projects the matching [`PairingSessionFormDescriptor`] for `self`.
    #[must_use]
    pub const fn session_form(self) -> PairingSessionFormDescriptor {
        match self {
            Self::PreparedBootstrap => PairingSessionFormDescriptor::ReaderBootstrapPrepare,
            Self::IssuedChallenge => PairingSessionFormDescriptor::RootChallengeEncapsulate,
            Self::WrappedSecrets => PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            Self::SyncedSecrets => PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
        }
    }

    /// Projects the matching [`PairingOutputSlot`] for `self`.
    #[must_use]
    pub const fn output_slot(self) -> PairingOutputSlot {
        match self {
            Self::PreparedBootstrap => PairingOutputSlot::PreparedReaderBootstrap,
            Self::IssuedChallenge => PairingOutputSlot::IssuedRootChallenge,
            Self::WrappedSecrets => PairingOutputSlot::WrappedSecretSyncEnvelope,
            Self::SyncedSecrets => PairingOutputSlot::SyncedReaderSecrets,
        }
    }
}

impl TryFrom<&str> for PairingOutputKind {
    type Error = PairingPortValidationError;

    fn try_from(value: &str) -> PairingOutputKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for PairingPortValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(inner) => write!(f, "pairing declaration validation failed: {inner}"),
            Self::DeploymentIdentity(inner) => {
                write!(f, "deployment identity validation failed: {inner}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown pairing port identifier in domain {}: {unrecognized_name}",
                domain.name()
            ),
            Self::ZeroMlKemChallengeCiphertext => {
                f.write_str("all-zero ML-KEM-1024 pairwise challenge ciphertext refused")
            }
            Self::InvalidHybridP384EphemeralPointTag { actual_tag } => write!(
                f,
                "invalid hybrid P-384 ephemeral SEC1 point tag 0x{actual_tag:02x} (expected uncompressed 0x04)"
            ),
            Self::ZeroHybridP384EphemeralCoordinate => {
                f.write_str("degenerate all-zero hybrid P-384 ephemeral X or Y coordinate refused")
            }
            Self::ZeroBootstrapCommitmentBytes => {
                f.write_str("all-zero Q17g bootstrap commitment bytes refused")
            }
            Self::InvalidCommitRevealTokenForm {
                expected_form,
                actual_form,
            } => write!(
                f,
                "commit-reveal r_R token form mismatch: expected {expected_form}, got {actual_form}"
            ),
            Self::EphemeralPublicKeySuiteMismatch {
                kem_suite,
                expected_form,
                actual_form,
            } => write!(
                f,
                "ephemeral public key form mismatch for suite {}: expected {}, got {}",
                kem_suite.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::NonPqOrHybridRootDeviceCommitment { actual_form } => write!(
                f,
                "root device commitment must be post_quantum_or_hybrid_handshake, got {}",
                actual_form.name()
            ),
            Self::ChallengeCiphertextSuiteMismatch {
                expected_suite,
                actual_suite,
            } => write!(
                f,
                "challenge ciphertext suite mismatch: expected {}, got {}",
                expected_suite.name(),
                actual_suite.name()
            ),
            Self::ZeroRootChallengeRandomness => {
                f.write_str("all-zero root challenge randomness r_I refused")
            }
            Self::InvalidPreEstablishedSessionKeyForm { actual_form } => write!(
                f,
                "invalid pre-established session key form descriptor: {actual_form}"
            ),
            Self::IncompatibleOutputSasAndCommitRevealForms {
                sas_confirmation_form,
                commit_reveal_form,
            } => write!(
                f,
                "SAS confirmation form {} does not admit commit-reveal form {}",
                sas_confirmation_form.name(),
                commit_reveal_form.name()
            ),
            Self::ZeroSasTranscriptDigest => f.write_str("all-zero SAS transcript digest refused"),
            Self::PairwiseSyncEnvelopeSuiteMismatch {
                kem_suite,
                expected_form,
                actual_form,
            } => write!(
                f,
                "pairwise sync envelope form mismatch for suite {}: expected {}, got {}",
                kem_suite.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::EmptySyncedSecretSlots => {
                f.write_str("synced recipient secret slots must be non-empty")
            }
            Self::SyncedSecretSlotCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "synced recipient secret slot count {actual_count} exceeds maximum {max_count}"
            ),
            Self::PrincipalChainFormMismatch {
                chain_forms,
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal form mismatch on chain {}: expected {}, got {}",
                chain_forms.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::IncompatibleSyncedSecretCredentialForm {
                secret_form,
                credential_form,
            } => write!(
                f,
                "synced recipient secret form {} does not admit credential form {}",
                secret_form.name(),
                credential_form.name()
            ),
            Self::SyncedSecretDisallowedOnChain {
                chain_forms,
                secret_form,
                capability_choice,
            } => write!(
                f,
                "synced recipient secret form {} (capability {}) is disallowed on chain {}",
                secret_form.name(),
                capability_choice.name(),
                chain_forms.name()
            ),
            Self::SyncedSecretSlotKeyMismatch { map_key, entry_key } => write!(
                f,
                "synced recipient secret slot key mismatch: map key {} differs from reconstructed entry key {}",
                map_key.secret_form().name(),
                entry_key.secret_form().name()
            ),
        }
    }
}

impl Error for PairingPortValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::ZeroMlKemChallengeCiphertext
            | Self::InvalidHybridP384EphemeralPointTag { .. }
            | Self::ZeroHybridP384EphemeralCoordinate
            | Self::ZeroBootstrapCommitmentBytes
            | Self::InvalidCommitRevealTokenForm { .. }
            | Self::EphemeralPublicKeySuiteMismatch { .. }
            | Self::NonPqOrHybridRootDeviceCommitment { .. }
            | Self::ChallengeCiphertextSuiteMismatch { .. }
            | Self::ZeroRootChallengeRandomness
            | Self::InvalidPreEstablishedSessionKeyForm { .. }
            | Self::IncompatibleOutputSasAndCommitRevealForms { .. }
            | Self::ZeroSasTranscriptDigest
            | Self::PairwiseSyncEnvelopeSuiteMismatch { .. }
            | Self::EmptySyncedSecretSlots
            | Self::SyncedSecretSlotCountExceedsMaximum { .. }
            | Self::PrincipalChainFormMismatch { .. }
            | Self::IncompatibleSyncedSecretCredentialForm { .. }
            | Self::SyncedSecretDisallowedOnChain { .. }
            | Self::SyncedSecretSlotKeyMismatch { .. } => None,
        }
    }
}
