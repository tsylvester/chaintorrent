//! Narrowed closed-set state, shape, and disposition projections for [`super`].

use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCustodyChallengeForm};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorScope};

use crate::declaration::{SeedHostCustodyState, SeedHostHoldingKind};

use super::interface::{
    SeedHostChallengePacketShape, SeedHostCustodyChallengeFailureKind,
    SeedHostCustodyChallengeFailureState, SeedHostDisposition, SeedHostExpectedLocatorShape,
    SeedHostHoldingConflictKind, SeedHostHoldingConflictState, SeedHostPostOrInFlightDisposition,
    SeedHostPreEffectDisposition, SeedHostReplayDisposition, SeedHostUnverifiedCustodyState,
};

impl SeedHostUnverifiedCustodyState {
    /// Complete ordered array of all two closed [`SeedHostUnverifiedCustodyState`] variants.
    pub const ALL: [Self; 2] = [Self::Provisional, Self::ResumingTransfer];

    /// Projects `self` onto its non-archive-visible [`SeedHostCustodyState`] variant.
    #[must_use]
    pub const fn into_custody_state(self) -> SeedHostCustodyState {
        match self {
            Self::Provisional => SeedHostCustodyState::Provisional,
            Self::ResumingTransfer => SeedHostCustodyState::ResumingTransfer,
        }
    }
}

impl SeedHostChallengePacketShape {
    /// Combines `self` with `scheme_id` to produce a scheme-aligned [`MerkleCustodyChallengeForm`].
    #[must_use]
    pub const fn into_challenge_form(
        self,
        scheme_id: CommitmentSchemeId,
    ) -> MerkleCustodyChallengeForm {
        match self {
            Self::Request { codec_kind } => MerkleCustodyChallengeForm::Request {
                scheme_id,
                codec_kind,
            },
            Self::AuditPacket { codec_kind } => MerkleCustodyChallengeForm::AuditPacket {
                scheme_id,
                codec_kind,
            },
        }
    }
}

impl SeedHostCustodyChallengeFailureState {
    /// Projects the closed [`SeedHostCustodyChallengeFailureKind`] discriminant.
    #[must_use]
    pub const fn failure_kind(self) -> SeedHostCustodyChallengeFailureKind {
        match self {
            Self::FalsePossessionMissingObject { .. } => {
                SeedHostCustodyChallengeFailureKind::FalsePossessionMissingObject
            }
            Self::ExternalLocatorUnmapped { .. } => {
                SeedHostCustodyChallengeFailureKind::ExternalLocatorUnmapped
            }
            Self::ChallengeResponseRelationMismatch { .. } => {
                SeedHostCustodyChallengeFailureKind::ChallengeResponseRelationMismatch
            }
            Self::MerkleAuthenticationInvalid { .. } => {
                SeedHostCustodyChallengeFailureKind::MerkleAuthenticationInvalid
            }
            Self::UnverifiedCustodyState { .. } => {
                SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState
            }
        }
    }

    /// Projects the valid optional [`SeedHostCustodyState`] carried by `self`.
    #[must_use]
    pub const fn observed_custody_state(self) -> Option<SeedHostCustodyState> {
        match self {
            Self::FalsePossessionMissingObject {
                observed_custody_state,
            }
            | Self::ExternalLocatorUnmapped {
                observed_custody_state,
            }
            | Self::ChallengeResponseRelationMismatch {
                observed_custody_state,
            }
            | Self::MerkleAuthenticationInvalid {
                observed_custody_state,
            } => observed_custody_state,
            Self::UnverifiedCustodyState {
                observed_custody_state,
            } => match observed_custody_state {
                Some(unverified) => Some(unverified.into_custody_state()),
                None => None,
            },
        }
    }
}

impl SeedHostExpectedLocatorShape {
    /// Combines `self` with `scheme_id` to produce a scheme-aligned [`SwarmLocatorForm`].
    #[must_use]
    pub const fn into_locator_form(self, scheme_id: CommitmentSchemeId) -> SwarmLocatorForm {
        match (self.locator_kind, self.scope) {
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::RootOnly) => {
                SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id,
                    codec_kind: self.codec_kind,
                }
            }
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentCiphertext) => {
                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id,
                    codec_kind: self.codec_kind,
                }
            }
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentSidecar) => {
                SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id,
                    codec_kind: self.codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::RootOnly) => {
                SwarmLocatorForm::MerkleStreamRootOnly {
                    scheme_id,
                    codec_kind: self.codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentCiphertext) => {
                SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id,
                    codec_kind: self.codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentSidecar) => {
                SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id,
                    codec_kind: self.codec_kind,
                }
            }
        }
    }
}

impl SeedHostHoldingConflictState {
    /// Projects the closed [`SeedHostHoldingConflictKind`] discriminant.
    #[must_use]
    pub const fn conflict_kind(self) -> SeedHostHoldingConflictKind {
        match self {
            Self::HoldingNotFound => SeedHostHoldingConflictKind::HoldingNotFound,
            Self::ObligatedHoldingNonEvictable { .. } => {
                SeedHostHoldingConflictKind::ObligatedHoldingNonEvictable
            }
            Self::ObligatedHoldingDowngradeForbidden { .. } => {
                SeedHostHoldingConflictKind::ObligatedHoldingDowngradeForbidden
            }
            Self::InvalidCustodyStateTransition { .. } => {
                SeedHostHoldingConflictKind::InvalidCustodyStateTransition
            }
            Self::ImmutableMetadataMismatch { .. } => {
                SeedHostHoldingConflictKind::ImmutableMetadataMismatch
            }
        }
    }

    /// Projects the invariant-satisfying optional [`SeedHostHoldingKind`] for `self`.
    #[must_use]
    pub const fn current_holding_kind(self) -> Option<SeedHostHoldingKind> {
        match self {
            Self::HoldingNotFound => None,
            Self::ObligatedHoldingNonEvictable { .. }
            | Self::ObligatedHoldingDowngradeForbidden { .. } => {
                Some(SeedHostHoldingKind::Obligated)
            }
            Self::InvalidCustodyStateTransition {
                current_holding_kind,
                ..
            }
            | Self::ImmutableMetadataMismatch {
                current_holding_kind,
                ..
            } => current_holding_kind,
        }
    }

    /// Projects the invariant-satisfying optional [`SeedHostCustodyState`] for `self`.
    #[must_use]
    pub const fn current_custody_state(self) -> Option<SeedHostCustodyState> {
        match self {
            Self::HoldingNotFound => None,
            Self::ObligatedHoldingNonEvictable {
                current_custody_state,
            }
            | Self::ObligatedHoldingDowngradeForbidden {
                current_custody_state,
            }
            | Self::InvalidCustodyStateTransition {
                current_custody_state,
                ..
            }
            | Self::ImmutableMetadataMismatch {
                current_custody_state,
                ..
            } => current_custody_state,
        }
    }
}

impl SeedHostPreEffectDisposition {
    /// Complete ordered array of all two closed [`SeedHostPreEffectDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Projects `self` onto its wider [`SeedHostDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> SeedHostDisposition {
        match self {
            Self::ValueRefusal => SeedHostDisposition::ValueRefusal,
            Self::PreEffectFailure => SeedHostDisposition::PreEffectFailure,
        }
    }
}

impl SeedHostPostOrInFlightDisposition {
    /// Complete ordered array of all two closed [`SeedHostPostOrInFlightDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Projects `self` onto its wider [`SeedHostDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> SeedHostDisposition {
        match self {
            Self::SettledPostEffect => SeedHostDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => SeedHostDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl SeedHostReplayDisposition {
    /// Complete ordered array of all two closed [`SeedHostReplayDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffect];

    /// Projects `self` onto its wider [`SeedHostDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> SeedHostDisposition {
        match self {
            Self::ValueRefusal => SeedHostDisposition::ValueRefusal,
            Self::SettledPostEffect => SeedHostDisposition::SettledPostEffectFailure,
        }
    }
}
