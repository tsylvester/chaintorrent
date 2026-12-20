//! Pre-decapsulation phase projections, callee-source projections, and narrowing/widening transitions for [`SidecarStageRefusalDetail`], [`PreEffectSidecarRefusalDetail`], and [`NonRecoverableSidecarRefusalDetail`].

use std::error::Error;

use crate::declaration::{SidecarStageDeclarationError, SidecarValidationPhase};

use super::interface::{
    NonRecoverableSidecarRefusalDetail, NonRecoverableSidecarRefusalKind,
    PreEffectSidecarRefusalDetail, SidecarStageRefusalDetail, SidecarStageRefusalDetailNarrowing,
};

const fn declaration_validation_phase(
    err: &SidecarStageDeclarationError,
) -> Option<SidecarValidationPhase> {
    match err {
        SidecarStageDeclarationError::ValidationPhaseInvariantFailed { phase } => Some(*phase),
        SidecarStageDeclarationError::DerivationContext(_)
        | SidecarStageDeclarationError::SecretWrapper(_)
        | SidecarStageDeclarationError::SingleUseWrapper(_)
        | SidecarStageDeclarationError::DeploymentIdentity(_)
        | SidecarStageDeclarationError::PieceGeometry(_)
        | SidecarStageDeclarationError::MerkleCommitment(_)
        | SidecarStageDeclarationError::SwarmLocators(_)
        | SidecarStageDeclarationError::CredentialForms(_)
        | SidecarStageDeclarationError::CapsuleAndKeyForms(_)
        | SidecarStageDeclarationError::CompatibilitySuite(_)
        | SidecarStageDeclarationError::UnknownMemberIdentifierName { .. }
        | SidecarStageDeclarationError::UnknownMemberIdentifierWireCode { .. }
        | SidecarStageDeclarationError::UnknownEncodingVersionName { .. }
        | SidecarStageDeclarationError::EmptyCanonicalEncoding
        | SidecarStageDeclarationError::UnsupportedEncodingVersion { .. }
        | SidecarStageDeclarationError::MalformedCanonicalFrame
        | SidecarStageDeclarationError::NonCanonicalReencoding
        | SidecarStageDeclarationError::EmptyAcceptedDeclarationSet { .. }
        | SidecarStageDeclarationError::MaxGroupsPerBuildOutOfBounds { .. }
        | SidecarStageDeclarationError::DeclarationAdmitsDisallowedOptionH1Combination { .. }
        | SidecarStageDeclarationError::InvalidWrapContextRole { .. }
        | SidecarStageDeclarationError::PublisherCapsuleDerivationForbiddenUnderEscrow
        | SidecarStageDeclarationError::FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure {
            ..
        }
        | SidecarStageDeclarationError::ConfidentialDisclosureRequiresLatticeCapability {
            ..
        }
        | SidecarStageDeclarationError::DisallowedOptionH1WrapSuite { .. }
        | SidecarStageDeclarationError::DisallowedCommitmentSchemeForCapability { .. }
        | SidecarStageDeclarationError::OperationKindMismatch { .. }
        | SidecarStageDeclarationError::InputSlotDescriptorDisagreement { .. }
        | SidecarStageDeclarationError::KeyedVerificationReceiptFormDisagreement { .. }
        | SidecarStageDeclarationError::ZeroKeyedVerificationWrappedMask
        | SidecarStageDeclarationError::KeyedVerificationParameterSetDisagreement
        | SidecarStageDeclarationError::KeyedVerificationPresenceDisagreement { .. }
        | SidecarStageDeclarationError::GroupEntryCountExceedsBuildCeiling { .. }
        | SidecarStageDeclarationError::GroupEntryCountDisagreesWithGeometry { .. }
        | SidecarStageDeclarationError::NonContiguousOrMismatchedGroupEntry { .. }
        | SidecarStageDeclarationError::EntryBindingDisagreesWithSidecarHeader { .. }
        | SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow
        | SidecarStageDeclarationError::SidecarCanonicalBytesExceedCeiling { .. }
        | SidecarStageDeclarationError::OutboardRootOrLengthDisagreement { .. }
        | SidecarStageDeclarationError::BundleReceiptFormDisagreement { .. }
        | SidecarStageDeclarationError::GateReceiptFormDisagreement { .. } => None,
    }
}

impl SidecarStageRefusalDetail {
    /// Projects the governing pre-decapsulation [`SidecarValidationPhase`] for content-validation refusals, or `None` for dispatch, idempotency, and non-phase declaration refusals.
    #[must_use]
    pub const fn validation_phase(&self) -> Option<SidecarValidationPhase> {
        match self {
            Self::PreDecapsulationHashCardRefusal { .. } | Self::CompatibilitySuite(_) => {
                Some(SidecarValidationPhase::ReleaseAndHashCardAdmission)
            }
            Self::ManifestBoundsRefusal { .. } | Self::PieceGeometry(_) => {
                Some(SidecarValidationPhase::ManifestGeometryAndExtentBounds)
            }
            Self::ParameterSetNotLive { .. }
            | Self::SidecarRootMismatch { .. }
            | Self::SidecarLocatorBindingMismatch { .. }
            | Self::DeploymentIdentity(_)
            | Self::MerkleCommitment(_)
            | Self::SwarmLocators(_)
            | Self::CredentialForms(_) => {
                Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot)
            }
            Self::PreDecapsulationEntryOrCapsuleRefusal { .. }
            | Self::CapsuleAndKeyForms(_)
            | Self::SecretWrapper(_)
            | Self::SingleUseWrapper(_) => {
                Some(SidecarValidationPhase::EntryAndCapsuleWellFormedness)
            }
            Self::Declaration(err) => declaration_validation_phase(err),
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => None,
        }
    }

    /// Returns `true` on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`, which forbid carrying unconsumed single-use wrappers even under pre-effect dispositions.
    #[must_use]
    pub const fn forbids_unconsumed_single_use_recovery(&self) -> bool {
        match self {
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput => true,
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::PreDecapsulationHashCardRefusal { .. }
            | Self::ManifestBoundsRefusal { .. }
            | Self::ParameterSetNotLive { .. }
            | Self::SidecarRootMismatch { .. }
            | Self::SidecarLocatorBindingMismatch { .. }
            | Self::PreDecapsulationEntryOrCapsuleRefusal { .. }
            | Self::Declaration(_)
            | Self::SecretWrapper(_)
            | Self::SingleUseWrapper(_)
            | Self::DeploymentIdentity(_)
            | Self::PieceGeometry(_)
            | Self::MerkleCommitment(_)
            | Self::SwarmLocators(_)
            | Self::CredentialForms(_)
            | Self::CapsuleAndKeyForms(_)
            | Self::CompatibilitySuite(_) => false,
        }
    }

    /// Borrows the intact upstream typed error on the ten callee-error variants, or `None` on family-originated refusal variants.
    #[must_use]
    pub fn callee_source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::PieceGeometry(err) => Some(err),
            Self::MerkleCommitment(err) => Some(err),
            Self::SwarmLocators(err) => Some(err),
            Self::CredentialForms(err) => Some(err),
            Self::CapsuleAndKeyForms(err) => Some(err),
            Self::CompatibilitySuite(err) => Some(err),
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput
            | Self::PreDecapsulationHashCardRefusal { .. }
            | Self::ManifestBoundsRefusal { .. }
            | Self::ParameterSetNotLive { .. }
            | Self::SidecarRootMismatch { .. }
            | Self::SidecarLocatorBindingMismatch { .. }
            | Self::PreDecapsulationEntryOrCapsuleRefusal { .. } => None,
        }
    }

    /// Consumes and narrows this refusal detail into [`SidecarStageRefusalDetailNarrowing`] via one exhaustive `match`.
    #[must_use]
    pub fn into_narrowing(self) -> SidecarStageRefusalDetailNarrowing {
        match self {
            Self::ReplayedFailure { outcome } => {
                SidecarStageRefusalDetailNarrowing::NonRecoverable(
                    NonRecoverableSidecarRefusalDetail::ReplayedFailure { outcome },
                )
            }
            Self::AlreadyClaimedSingleUseOutput => {
                SidecarStageRefusalDetailNarrowing::NonRecoverable(
                    NonRecoverableSidecarRefusalDetail::AlreadyClaimedSingleUseOutput,
                )
            }
            Self::ReceiptFormRefusal { expected_slot } => {
                SidecarStageRefusalDetailNarrowing::PreEffect(
                    PreEffectSidecarRefusalDetail::ReceiptFormRefusal { expected_slot },
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                SidecarStageRefusalDetailNarrowing::PreEffect(
                    PreEffectSidecarRefusalDetail::UnselectedIdentifier { identifier },
                )
            }
            Self::LiveLeaseConflict => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::LiveLeaseConflict,
            ),
            Self::KeyPayloadMismatch => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::KeyPayloadMismatch,
            ),
            Self::PreDecapsulationHashCardRefusal {
                deployment_id,
                suite_id,
                authority_posture,
                disclosure_mode,
            } => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::PreDecapsulationHashCardRefusal {
                    deployment_id,
                    suite_id,
                    authority_posture,
                    disclosure_mode,
                },
            ),
            Self::ManifestBoundsRefusal {
                counter_layout,
                group_count,
                max_admitted_groups,
                offending_group_index,
            } => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::ManifestBoundsRefusal {
                    counter_layout,
                    group_count,
                    max_admitted_groups,
                    offending_group_index,
                },
            ),
            Self::ParameterSetNotLive {
                deployment_id,
                parameter_set_digest,
                credential_form,
                identity_scope,
            } => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::ParameterSetNotLive {
                    deployment_id,
                    parameter_set_digest,
                    credential_form,
                    identity_scope,
                },
            ),
            Self::SidecarRootMismatch {
                deployment_id,
                parameter_set_digest,
                commitment_scheme,
                expected_sidecar_root,
                actual_sidecar_root,
            } => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::SidecarRootMismatch {
                    deployment_id,
                    parameter_set_digest,
                    commitment_scheme,
                    expected_sidecar_root,
                    actual_sidecar_root,
                },
            ),
            Self::SidecarLocatorBindingMismatch {
                deployment_id,
                parameter_set_digest,
                locator_kind,
                locator_scope,
            } => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::SidecarLocatorBindingMismatch {
                    deployment_id,
                    parameter_set_digest,
                    locator_kind,
                    locator_scope,
                },
            ),
            Self::PreDecapsulationEntryOrCapsuleRefusal {
                deployment_id,
                parameter_set_digest,
                group_index,
                entry_form,
                wrap_suite,
                capability_choice,
            } => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::PreDecapsulationEntryOrCapsuleRefusal {
                    deployment_id,
                    parameter_set_digest,
                    group_index,
                    entry_form,
                    wrap_suite,
                    capability_choice,
                },
            ),
            Self::Declaration(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::Declaration(err),
            ),
            Self::SecretWrapper(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::SecretWrapper(err),
            ),
            Self::SingleUseWrapper(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::SingleUseWrapper(err),
            ),
            Self::DeploymentIdentity(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::DeploymentIdentity(err),
            ),
            Self::PieceGeometry(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::PieceGeometry(err),
            ),
            Self::MerkleCommitment(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::MerkleCommitment(err),
            ),
            Self::SwarmLocators(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::SwarmLocators(err),
            ),
            Self::CredentialForms(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::CredentialForms(err),
            ),
            Self::CapsuleAndKeyForms(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::CapsuleAndKeyForms(err),
            ),
            Self::CompatibilitySuite(err) => SidecarStageRefusalDetailNarrowing::PreEffect(
                PreEffectSidecarRefusalDetail::CompatibilitySuite(err),
            ),
        }
    }
}

impl PreEffectSidecarRefusalDetail {
    /// Projects the governing pre-decapsulation [`SidecarValidationPhase`] for content-validation refusals, or `None` for dispatch, idempotency, and non-phase declaration refusals.
    #[must_use]
    pub const fn validation_phase(&self) -> Option<SidecarValidationPhase> {
        match self {
            Self::PreDecapsulationHashCardRefusal { .. } | Self::CompatibilitySuite(_) => {
                Some(SidecarValidationPhase::ReleaseAndHashCardAdmission)
            }
            Self::ManifestBoundsRefusal { .. } | Self::PieceGeometry(_) => {
                Some(SidecarValidationPhase::ManifestGeometryAndExtentBounds)
            }
            Self::ParameterSetNotLive { .. }
            | Self::SidecarRootMismatch { .. }
            | Self::SidecarLocatorBindingMismatch { .. }
            | Self::DeploymentIdentity(_)
            | Self::MerkleCommitment(_)
            | Self::SwarmLocators(_)
            | Self::CredentialForms(_) => {
                Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot)
            }
            Self::PreDecapsulationEntryOrCapsuleRefusal { .. }
            | Self::CapsuleAndKeyForms(_)
            | Self::SecretWrapper(_)
            | Self::SingleUseWrapper(_) => {
                Some(SidecarValidationPhase::EntryAndCapsuleWellFormedness)
            }
            Self::Declaration(err) => declaration_validation_phase(err),
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch => None,
        }
    }

    /// Borrows the intact upstream typed error on the ten callee-error variants, or `None` on family-originated refusal variants.
    #[must_use]
    pub fn callee_source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::PieceGeometry(err) => Some(err),
            Self::MerkleCommitment(err) => Some(err),
            Self::SwarmLocators(err) => Some(err),
            Self::CredentialForms(err) => Some(err),
            Self::CapsuleAndKeyForms(err) => Some(err),
            Self::CompatibilitySuite(err) => Some(err),
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::PreDecapsulationHashCardRefusal { .. }
            | Self::ManifestBoundsRefusal { .. }
            | Self::ParameterSetNotLive { .. }
            | Self::SidecarRootMismatch { .. }
            | Self::SidecarLocatorBindingMismatch { .. }
            | Self::PreDecapsulationEntryOrCapsuleRefusal { .. } => None,
        }
    }

    /// Widens this pre-effect refusal detail losslessly into [`SidecarStageRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> SidecarStageRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                SidecarStageRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                SidecarStageRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => SidecarStageRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => SidecarStageRefusalDetail::KeyPayloadMismatch,
            Self::PreDecapsulationHashCardRefusal {
                deployment_id,
                suite_id,
                authority_posture,
                disclosure_mode,
            } => SidecarStageRefusalDetail::PreDecapsulationHashCardRefusal {
                deployment_id,
                suite_id,
                authority_posture,
                disclosure_mode,
            },
            Self::ManifestBoundsRefusal {
                counter_layout,
                group_count,
                max_admitted_groups,
                offending_group_index,
            } => SidecarStageRefusalDetail::ManifestBoundsRefusal {
                counter_layout,
                group_count,
                max_admitted_groups,
                offending_group_index,
            },
            Self::ParameterSetNotLive {
                deployment_id,
                parameter_set_digest,
                credential_form,
                identity_scope,
            } => SidecarStageRefusalDetail::ParameterSetNotLive {
                deployment_id,
                parameter_set_digest,
                credential_form,
                identity_scope,
            },
            Self::SidecarRootMismatch {
                deployment_id,
                parameter_set_digest,
                commitment_scheme,
                expected_sidecar_root,
                actual_sidecar_root,
            } => SidecarStageRefusalDetail::SidecarRootMismatch {
                deployment_id,
                parameter_set_digest,
                commitment_scheme,
                expected_sidecar_root,
                actual_sidecar_root,
            },
            Self::SidecarLocatorBindingMismatch {
                deployment_id,
                parameter_set_digest,
                locator_kind,
                locator_scope,
            } => SidecarStageRefusalDetail::SidecarLocatorBindingMismatch {
                deployment_id,
                parameter_set_digest,
                locator_kind,
                locator_scope,
            },
            Self::PreDecapsulationEntryOrCapsuleRefusal {
                deployment_id,
                parameter_set_digest,
                group_index,
                entry_form,
                wrap_suite,
                capability_choice,
            } => SidecarStageRefusalDetail::PreDecapsulationEntryOrCapsuleRefusal {
                deployment_id,
                parameter_set_digest,
                group_index,
                entry_form,
                wrap_suite,
                capability_choice,
            },
            Self::Declaration(err) => SidecarStageRefusalDetail::Declaration(err),
            Self::SecretWrapper(err) => SidecarStageRefusalDetail::SecretWrapper(err),
            Self::SingleUseWrapper(err) => SidecarStageRefusalDetail::SingleUseWrapper(err),
            Self::DeploymentIdentity(err) => SidecarStageRefusalDetail::DeploymentIdentity(err),
            Self::PieceGeometry(err) => SidecarStageRefusalDetail::PieceGeometry(err),
            Self::MerkleCommitment(err) => SidecarStageRefusalDetail::MerkleCommitment(err),
            Self::SwarmLocators(err) => SidecarStageRefusalDetail::SwarmLocators(err),
            Self::CredentialForms(err) => SidecarStageRefusalDetail::CredentialForms(err),
            Self::CapsuleAndKeyForms(err) => SidecarStageRefusalDetail::CapsuleAndKeyForms(err),
            Self::CompatibilitySuite(err) => SidecarStageRefusalDetail::CompatibilitySuite(err),
        }
    }
}

impl NonRecoverableSidecarRefusalDetail {
    /// Returns the closed [`NonRecoverableSidecarRefusalKind`] classifying this non-recoverable refusal detail.
    #[must_use]
    pub const fn kind(&self) -> NonRecoverableSidecarRefusalKind {
        match self {
            Self::ReplayedFailure { .. } => NonRecoverableSidecarRefusalKind::ReplayedFailure,
            Self::AlreadyClaimedSingleUseOutput => {
                NonRecoverableSidecarRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Widens this non-recoverable refusal detail losslessly into [`SidecarStageRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> SidecarStageRefusalDetail {
        match self {
            Self::ReplayedFailure { outcome } => {
                SidecarStageRefusalDetail::ReplayedFailure { outcome }
            }
            Self::AlreadyClaimedSingleUseOutput => {
                SidecarStageRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}
