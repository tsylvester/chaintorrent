//! Reusable `test-support` sample opaque member error and owned-object `*Overrides` and `build_*` builders for [`super`].
#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleRoot,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorScope,
};

use crate::declaration::{
    SeedHostCustodyState, SeedHostHoldingKind, SeedHostIdentifier, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostSingleUseTicket,
};

pub use super::mock_errors::{
    SeedHostErrorConstructionErrorOverrides, SeedHostErrorConstructionErrorPartsOverrides,
    SeedHostErrorConstructorParamsOverrides, SeedHostErrorParamsOverrides,
    SeedHostErrorPartsOverrides, SeedHostKeyPayloadMismatchOverrides,
    SeedHostMoveRecoveryParamsOverrides, build_seed_host_error_construction_error,
    build_seed_host_error_construction_error_parts, build_seed_host_error_constructor_params,
    build_seed_host_error_params, build_seed_host_error_parts,
    build_seed_host_key_payload_mismatch, build_seed_host_move_recovery_params,
};

use super::interface::{
    SeedHostChallengePacketShape, SeedHostCustodyChallengeFailureDetail,
    SeedHostCustodyChallengeFailureDetailConstructorParams,
    SeedHostCustodyChallengeFailureDetailParams, SeedHostCustodyChallengeFailureKind,
    SeedHostCustodyChallengeFailureState, SeedHostDisposition, SeedHostError, SeedHostErrorCause,
    SeedHostExpectedLocatorShape, SeedHostHoldingConflictDetail,
    SeedHostHoldingConflictDetailConstructorParams, SeedHostHoldingConflictDetailParams,
    SeedHostHoldingConflictKind, SeedHostHoldingConflictState, SeedHostHoldingRoleMetadata,
};

const DEFAULT_SAMPLE_MEMBER_ERROR_DETAIL: &str = "sample seed-host adapter failure";

const DEFAULT_PIECE_GEOMETRY_FORM: PieceGeometryForm = PieceGeometryForm::FieldFrame {
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    extent_width: ExtentWireWidth::SixtyFour,
};

const fn default_locator_form_for_role(
    role: SeedHostObjectRole,
    scheme_id: CommitmentSchemeId,
) -> SwarmLocatorForm {
    match role {
        SeedHostObjectRole::Ciphertext => SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        SeedHostObjectRole::Sidecar => SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    }
}

/// Deterministic `test-support` member error for verifying opaque `Box<dyn Error + Send + Sync + 'static>` downcasting without adding a `Mock` variant to [`SeedHostIdentifier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleSeedHostMemberError {
    /// Selected production member identifier (`Owned` or `Rqbit`).
    pub member_id: SeedHostIdentifier,
    /// Stage operation during which the sample member failure occurred.
    pub operation: SeedHostOperationKind,
    /// Deterministic diagnostic detail string.
    pub detail: String,
}

impl Display for SampleSeedHostMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}: {}",
            self.member_id.name(),
            self.operation.name(),
            self.detail
        )
    }
}

impl Error for SampleSeedHostMemberError {}

/// Optional field overrides for [`build_sample_seed_host_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleSeedHostMemberErrorOverrides {
    /// Optional replacement [`SeedHostIdentifier`].
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional replacement [`SeedHostOperationKind`].
    pub operation: Option<SeedHostOperationKind>,
    /// Optional replacement diagnostic detail string.
    pub detail: Option<String>,
}

/// Builds a deterministic [`SampleSeedHostMemberError`] (`Owned`, `PinCustody` by default).
#[must_use]
pub fn build_sample_seed_host_member_error(
    overrides: SampleSeedHostMemberErrorOverrides,
) -> SampleSeedHostMemberError {
    SampleSeedHostMemberError {
        member_id: overrides.member_id.unwrap_or(SeedHostIdentifier::Owned),
        operation: overrides
            .operation
            .unwrap_or(SeedHostOperationKind::PinCustody),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from(DEFAULT_SAMPLE_MEMBER_ERROR_DETAIL)),
    }
}

/// Optional field overrides for [`build_seed_host_custody_challenge_failure_detail_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostCustodyChallengeFailureDetailConstructorParamsOverrides {
    /// Optional replacement [`SeedHostObjectRole`].
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement target [`MerkleRoot`].
    pub target_root: Option<MerkleRoot>,
    /// Optional replacement `Option<MerkleCustodyChallengeForm>`.
    pub challenge_form: Option<Option<MerkleCustodyChallengeForm>>,
    /// Optional replacement `Option<u64>` challenged leaf index.
    pub challenged_leaf_index: Option<Option<u64>>,
    /// Optional replacement `Option<SeedHostCustodyState>`.
    pub observed_custody_state: Option<Option<SeedHostCustodyState>>,
    /// Optional replacement [`SeedHostCustodyChallengeFailureKind`].
    pub failure_kind: Option<SeedHostCustodyChallengeFailureKind>,
}

/// Builds valid [`SeedHostCustodyChallengeFailureDetailConstructorParams`] keeping `target_root`, `challenge_form`, and `observed_custody_state` aligned by default.
#[must_use]
pub fn build_seed_host_custody_challenge_failure_detail_constructor_params(
    overrides: SeedHostCustodyChallengeFailureDetailConstructorParamsOverrides,
) -> SeedHostCustodyChallengeFailureDetailConstructorParams {
    let scheme_id = match (
        overrides.target_root.as_ref(),
        overrides.challenge_form.as_ref(),
    ) {
        (Some(root), _) => root.scheme_id(),
        (None, Some(Some(form))) => form.scheme_id(),
        (None, Some(None) | None) => CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let target_root = overrides.target_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(scheme_id),
            bytes: None,
        })
    });
    let challenge_form =
        overrides
            .challenge_form
            .unwrap_or(Some(MerkleCustodyChallengeForm::Request {
                scheme_id: target_root.scheme_id(),
                codec_kind: MerkleCodecKind::FieldFrame,
            }));
    let failure_kind = overrides
        .failure_kind
        .unwrap_or(SeedHostCustodyChallengeFailureKind::MerkleAuthenticationInvalid);
    let default_custody_state = match failure_kind {
        SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState => {
            Some(SeedHostCustodyState::Provisional)
        }
        SeedHostCustodyChallengeFailureKind::FalsePossessionMissingObject
        | SeedHostCustodyChallengeFailureKind::ExternalLocatorUnmapped
        | SeedHostCustodyChallengeFailureKind::ChallengeResponseRelationMismatch
        | SeedHostCustodyChallengeFailureKind::MerkleAuthenticationInvalid => {
            Some(SeedHostCustodyState::VerifiedSeeding)
        }
    };
    SeedHostCustodyChallengeFailureDetailConstructorParams {
        object_role: overrides
            .object_role
            .unwrap_or(SeedHostObjectRole::Ciphertext),
        target_root,
        challenge_form,
        challenged_leaf_index: overrides.challenged_leaf_index.unwrap_or(Some(0_u64)),
        observed_custody_state: overrides
            .observed_custody_state
            .unwrap_or(default_custody_state),
        failure_kind,
    }
}

/// Optional field overrides for [`build_seed_host_custody_challenge_failure_detail`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostCustodyChallengeFailureDetailOverrides {
    /// Optional replacement [`SeedHostObjectRole`].
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement target [`MerkleRoot`].
    pub target_root: Option<MerkleRoot>,
    /// Optional replacement `Option<MerkleCustodyChallengeForm>`.
    pub challenge_form: Option<Option<MerkleCustodyChallengeForm>>,
    /// Optional replacement `Option<u64>` challenged leaf index.
    pub challenged_leaf_index: Option<Option<u64>>,
    /// Optional replacement `Option<SeedHostCustodyState>`.
    pub observed_custody_state: Option<Option<SeedHostCustodyState>>,
    /// Optional replacement [`SeedHostCustodyChallengeFailureKind`].
    pub failure_kind: Option<SeedHostCustodyChallengeFailureKind>,
}

/// Builds a valid [`SeedHostCustodyChallengeFailureDetail`] via [`SeedHostCustodyChallengeFailureDetail::try_new`].
#[must_use]
pub fn build_seed_host_custody_challenge_failure_detail(
    overrides: SeedHostCustodyChallengeFailureDetailOverrides,
) -> SeedHostCustodyChallengeFailureDetail {
    let params = build_seed_host_custody_challenge_failure_detail_constructor_params(
        SeedHostCustodyChallengeFailureDetailConstructorParamsOverrides {
            object_role: overrides.object_role,
            target_root: overrides.target_root,
            challenge_form: overrides.challenge_form,
            challenged_leaf_index: overrides.challenged_leaf_index,
            observed_custody_state: overrides.observed_custody_state,
            failure_kind: overrides.failure_kind,
        },
    );
    SeedHostCustodyChallengeFailureDetail::try_new(params).expect(
        "built SeedHostCustodyChallengeFailureDetailConstructorParams satisfy SeedHostCustodyChallengeFailureDetail::try_new invariants",
    )
}

/// Optional field overrides for [`build_seed_host_holding_conflict_detail_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostHoldingConflictDetailConstructorParamsOverrides {
    /// Optional replacement [`SeedHostObjectRole`].
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement target [`MerkleRoot`].
    pub target_root: Option<MerkleRoot>,
    /// Optional replacement `Option<DeploymentId>`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `Option<ParameterSetDigest>`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `Option<PieceGeometryForm>`.
    pub expected_geometry_form: Option<Option<PieceGeometryForm>>,
    /// Optional replacement `Option<SwarmLocatorForm>`.
    pub expected_locator_form: Option<Option<SwarmLocatorForm>>,
    /// Optional replacement `Option<SeedHostHoldingKind>`.
    pub current_holding_kind: Option<Option<SeedHostHoldingKind>>,
    /// Optional replacement `Option<SeedHostCustodyState>`.
    pub current_custody_state: Option<Option<SeedHostCustodyState>>,
    /// Optional replacement [`SeedHostHoldingConflictKind`].
    pub conflict_kind: Option<SeedHostHoldingConflictKind>,
}

/// Builds valid [`SeedHostHoldingConflictDetailConstructorParams`] keeping role metadata, scheme parity, and holding presence aligned by default.
#[must_use]
pub fn build_seed_host_holding_conflict_detail_constructor_params(
    overrides: SeedHostHoldingConflictDetailConstructorParamsOverrides,
) -> SeedHostHoldingConflictDetailConstructorParams {
    let conflict_kind = overrides
        .conflict_kind
        .unwrap_or(match overrides.current_holding_kind {
            Some(None) => SeedHostHoldingConflictKind::HoldingNotFound,
            Some(Some(SeedHostHoldingKind::Voluntary)) => {
                SeedHostHoldingConflictKind::InvalidCustodyStateTransition
            }
            None | Some(Some(SeedHostHoldingKind::Obligated)) => {
                SeedHostHoldingConflictKind::ObligatedHoldingNonEvictable
            }
        });
    let object_role = match (
        overrides.object_role,
        overrides.parameter_set_digest.as_ref(),
    ) {
        (Some(role), _) => role,
        (None, Some(Some(_))) => SeedHostObjectRole::Sidecar,
        (None, Some(None) | None) => SeedHostObjectRole::Ciphertext,
    };
    let scheme_id = match (
        overrides.target_root.as_ref(),
        overrides.expected_locator_form.as_ref(),
    ) {
        (Some(root), _) => root.scheme_id(),
        (None, Some(Some(loc_form))) => loc_form.scheme_id(),
        (None, Some(None) | None) => CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let target_root = overrides.target_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(scheme_id),
            bytes: None,
        })
    });
    let deployment_id = overrides.deployment_id.unwrap_or_else(|| {
        Some(build_deployment_id(
            DeploymentIdConstructorParamsOverrides::default(),
        ))
    });
    let parameter_set_digest =
        overrides
            .parameter_set_digest
            .unwrap_or_else(|| match object_role {
                SeedHostObjectRole::Ciphertext => None,
                SeedHostObjectRole::Sidecar => Some(build_parameter_set_digest(
                    ParameterSetDigestConstructorParamsOverrides::default(),
                )),
            });
    let expected_geometry_form = overrides
        .expected_geometry_form
        .unwrap_or(match object_role {
            SeedHostObjectRole::Ciphertext => Some(DEFAULT_PIECE_GEOMETRY_FORM),
            SeedHostObjectRole::Sidecar => None,
        });
    let expected_locator_form =
        overrides
            .expected_locator_form
            .unwrap_or(Some(default_locator_form_for_role(
                object_role,
                target_root.scheme_id(),
            )));
    let current_holding_kind = overrides
        .current_holding_kind
        .unwrap_or(match conflict_kind {
            SeedHostHoldingConflictKind::HoldingNotFound => None,
            SeedHostHoldingConflictKind::ObligatedHoldingNonEvictable
            | SeedHostHoldingConflictKind::ObligatedHoldingDowngradeForbidden => {
                Some(SeedHostHoldingKind::Obligated)
            }
            SeedHostHoldingConflictKind::InvalidCustodyStateTransition
            | SeedHostHoldingConflictKind::ImmutableMetadataMismatch => {
                Some(SeedHostHoldingKind::Voluntary)
            }
        });
    let current_custody_state = overrides
        .current_custody_state
        .unwrap_or(match conflict_kind {
            SeedHostHoldingConflictKind::HoldingNotFound => None,
            SeedHostHoldingConflictKind::ObligatedHoldingNonEvictable
            | SeedHostHoldingConflictKind::ObligatedHoldingDowngradeForbidden
            | SeedHostHoldingConflictKind::InvalidCustodyStateTransition
            | SeedHostHoldingConflictKind::ImmutableMetadataMismatch => {
                Some(SeedHostCustodyState::VerifiedSeeding)
            }
        });
    SeedHostHoldingConflictDetailConstructorParams {
        object_role,
        target_root,
        deployment_id,
        parameter_set_digest,
        expected_geometry_form,
        expected_locator_form,
        current_holding_kind,
        current_custody_state,
        conflict_kind,
    }
}

/// Optional field overrides for [`build_seed_host_holding_conflict_detail`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostHoldingConflictDetailOverrides {
    /// Optional replacement [`SeedHostObjectRole`].
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement target [`MerkleRoot`].
    pub target_root: Option<MerkleRoot>,
    /// Optional replacement `Option<DeploymentId>`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `Option<ParameterSetDigest>`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `Option<PieceGeometryForm>`.
    pub expected_geometry_form: Option<Option<PieceGeometryForm>>,
    /// Optional replacement `Option<SwarmLocatorForm>`.
    pub expected_locator_form: Option<Option<SwarmLocatorForm>>,
    /// Optional replacement `Option<SeedHostHoldingKind>`.
    pub current_holding_kind: Option<Option<SeedHostHoldingKind>>,
    /// Optional replacement `Option<SeedHostCustodyState>`.
    pub current_custody_state: Option<Option<SeedHostCustodyState>>,
    /// Optional replacement [`SeedHostHoldingConflictKind`].
    pub conflict_kind: Option<SeedHostHoldingConflictKind>,
}

/// Builds a valid [`SeedHostHoldingConflictDetail`] via [`SeedHostHoldingConflictDetail::try_new`].
#[must_use]
pub fn build_seed_host_holding_conflict_detail(
    overrides: SeedHostHoldingConflictDetailOverrides,
) -> SeedHostHoldingConflictDetail {
    let params = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            object_role: overrides.object_role,
            target_root: overrides.target_root,
            deployment_id: overrides.deployment_id,
            parameter_set_digest: overrides.parameter_set_digest,
            expected_geometry_form: overrides.expected_geometry_form,
            expected_locator_form: overrides.expected_locator_form,
            current_holding_kind: overrides.current_holding_kind,
            current_custody_state: overrides.current_custody_state,
            conflict_kind: overrides.conflict_kind,
        },
    );
    SeedHostHoldingConflictDetail::try_new(params).expect(
        "built SeedHostHoldingConflictDetailConstructorParams satisfy SeedHostHoldingConflictDetail::try_new invariants",
    )
}

/// Optional field overrides for [`build_seed_host_error`].
#[derive(Debug, Default)]
pub struct SeedHostErrorOverrides {
    /// Optional replacement [`SeedHostDisposition`].
    pub disposition: Option<SeedHostDisposition>,
    /// Optional replacement `Option<SeedHostIdentifier>`.
    pub member_id: Option<Option<SeedHostIdentifier>>,
    /// Optional replacement `Option<SeedHostOperationKind>`.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`SeedHostErrorCause`].
    pub cause: Option<SeedHostErrorCause>,
    /// Optional replacement `Option<SeedHostSingleUseTicket>`.
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds a valid move-only [`SeedHostError`] via [`SeedHostError::try_new`].
#[must_use]
pub fn build_seed_host_error(overrides: SeedHostErrorOverrides) -> SeedHostError {
    let params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: overrides.disposition,
            member_id: overrides.member_id,
            operation: overrides.operation,
            cause: overrides.cause,
            unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket,
        });
    SeedHostError::try_new(params)
        .expect("built SeedHostErrorConstructorParams satisfy SeedHostError::try_new invariants")
}

/// Optional field overrides for [`build_seed_host_custody_challenge_failure_detail_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostCustodyChallengeFailureDetailParamsOverrides {
    /// Optional replacement [`SeedHostObjectRole`].
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement target [`MerkleRoot`].
    pub target_root: Option<MerkleRoot>,
    /// Optional replacement `Option<SeedHostChallengePacketShape>`.
    pub challenge_shape: Option<Option<SeedHostChallengePacketShape>>,
    /// Optional replacement `Option<u64>` challenged leaf index.
    pub challenged_leaf_index: Option<Option<u64>>,
    /// Optional replacement [`SeedHostCustodyChallengeFailureState`].
    pub failure_state: Option<SeedHostCustodyChallengeFailureState>,
}

/// Builds valid [`SeedHostCustodyChallengeFailureDetailParams`] for [`SeedHostCustodyChallengeFailureDetail::new`].
#[must_use]
pub fn build_seed_host_custody_challenge_failure_detail_params(
    overrides: SeedHostCustodyChallengeFailureDetailParamsOverrides,
) -> SeedHostCustodyChallengeFailureDetailParams {
    SeedHostCustodyChallengeFailureDetailParams {
        object_role: overrides
            .object_role
            .unwrap_or(SeedHostObjectRole::Ciphertext),
        target_root: overrides
            .target_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        challenge_shape: overrides.challenge_shape.unwrap_or(Some(
            SeedHostChallengePacketShape::Request {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        )),
        challenged_leaf_index: overrides.challenged_leaf_index.unwrap_or(Some(0_u64)),
        failure_state: overrides.failure_state.unwrap_or(
            SeedHostCustodyChallengeFailureState::MerkleAuthenticationInvalid {
                observed_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
            },
        ),
    }
}

/// Optional field overrides for [`build_seed_host_expected_locator_shape`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedHostExpectedLocatorShapeOverrides {
    /// Optional replacement [`SwarmLocatorKind`].
    pub locator_kind: Option<SwarmLocatorKind>,
    /// Optional replacement [`SwarmLocatorScope`].
    pub scope: Option<SwarmLocatorScope>,
    /// Optional replacement [`SwarmCodecKind`].
    pub codec_kind: Option<SwarmCodecKind>,
}

/// Builds a valid [`SeedHostExpectedLocatorShape`].
#[must_use]
pub fn build_seed_host_expected_locator_shape(
    overrides: SeedHostExpectedLocatorShapeOverrides,
) -> SeedHostExpectedLocatorShape {
    SeedHostExpectedLocatorShape {
        locator_kind: overrides
            .locator_kind
            .unwrap_or(SwarmLocatorKind::BitTorrentV1),
        scope: overrides
            .scope
            .unwrap_or(SwarmLocatorScope::DeploymentCiphertext),
        codec_kind: overrides.codec_kind.unwrap_or(SwarmCodecKind::FieldFrame),
    }
}

/// Optional field overrides for [`build_seed_host_holding_conflict_detail_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostHoldingConflictDetailParamsOverrides {
    /// Optional replacement [`SeedHostHoldingRoleMetadata`].
    pub role_metadata: Option<SeedHostHoldingRoleMetadata>,
    /// Optional replacement target [`MerkleRoot`].
    pub target_root: Option<MerkleRoot>,
    /// Optional replacement `Option<DeploymentId>`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `Option<SeedHostExpectedLocatorShape>`.
    pub expected_locator_shape: Option<Option<SeedHostExpectedLocatorShape>>,
    /// Optional replacement [`SeedHostHoldingConflictState`].
    pub conflict_state: Option<SeedHostHoldingConflictState>,
}

/// Builds valid [`SeedHostHoldingConflictDetailParams`] for [`SeedHostHoldingConflictDetail::new`].
#[must_use]
pub fn build_seed_host_holding_conflict_detail_params(
    overrides: SeedHostHoldingConflictDetailParamsOverrides,
) -> SeedHostHoldingConflictDetailParams {
    let role_metadata =
        overrides
            .role_metadata
            .unwrap_or(SeedHostHoldingRoleMetadata::Ciphertext {
                expected_geometry_form: Some(DEFAULT_PIECE_GEOMETRY_FORM),
            });
    let default_scope = match &role_metadata {
        SeedHostHoldingRoleMetadata::Ciphertext { .. } => SwarmLocatorScope::DeploymentCiphertext,
        SeedHostHoldingRoleMetadata::Sidecar { .. } => SwarmLocatorScope::DeploymentSidecar,
    };
    SeedHostHoldingConflictDetailParams {
        role_metadata,
        target_root: overrides
            .target_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
        expected_locator_shape: overrides.expected_locator_shape.unwrap_or_else(|| {
            Some(build_seed_host_expected_locator_shape(
                SeedHostExpectedLocatorShapeOverrides {
                    scope: Some(default_scope),
                    ..Default::default()
                },
            ))
        }),
        conflict_state: overrides.conflict_state.unwrap_or(
            SeedHostHoldingConflictState::ObligatedHoldingNonEvictable {
                current_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
            },
        ),
    }
}
