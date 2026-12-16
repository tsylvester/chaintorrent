//! Reusable `test-support` builders for [`super::SeedHostChallengeCustodyRequest`], [`super::SeedHostInspectArchiveRequest`], [`super::SeedHostInput`], [`super::SeedHostInvocationEnvelope`], fingerprinting/deduplication parameters, and [`super::SeedHostOutput`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParamsOverrides, MerkleRootProduct,
    build_merkle_custody_challenge_product,
};
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::{
    SeedHostCapacitySnapshot, SeedHostChallengeCustodyRequest,
    SeedHostChallengeCustodyRequestConstructorParams, SeedHostDeduplicationParams,
    SeedHostFingerprintParams, SeedHostHoldingKind, SeedHostInput, SeedHostInputConstructorParams,
    SeedHostInspectArchiveRequest, SeedHostInspectArchiveRequestConstructorParams,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationPayload, SeedHostOutput,
    SeedHostOutputConstructorParams, SeedHostOutputPayload,
};
use super::mock::{
    SeedHostPinCustodyRequestOverrides, build_seed_host_pin_custody_request,
    default_locator_for_role_and_binding, default_root_for_role,
};
use super::mock_records::{
    SeedHostCapacitySnapshotOverrides, SeedHostHoldingRecordOverrides,
    build_seed_host_capacity_snapshot, build_seed_host_holding_record,
};

const DEFAULT_FINGERPRINT_DIGEST_KEY: &[u8] = b"chaintorrent-seed-host-fp-key-01";

/// Optional field overrides for [`build_seed_host_challenge_custody_request_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostChallengeCustodyRequestConstructorParamsOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement `challenge_request`.
    pub challenge_request: Option<MerkleCustodyChallengeProduct>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds valid [`SeedHostChallengeCustodyRequestConstructorParams`].
#[must_use]
pub fn build_seed_host_challenge_custody_request_constructor_params(
    overrides: SeedHostChallengeCustodyRequestConstructorParamsOverrides,
) -> SeedHostChallengeCustodyRequestConstructorParams {
    let object_role = overrides
        .object_role
        .unwrap_or(SeedHostObjectRole::Ciphertext);
    let target_root = overrides.target_root.unwrap_or_else(|| {
        default_root_for_role(
            object_role,
            CommitmentSchemeId::CtMerkle512_4kV1,
            MerkleCodecKind::FieldFrame,
        )
    });
    let scheme_id = target_root
        .form()
        .scheme_id()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let challenge_request = overrides.challenge_request.unwrap_or_else(|| {
        build_merkle_custody_challenge_product(
            MerkleCustodyChallengeProductConstructorParamsOverrides {
                form: Some(MerkleCustodyChallengeForm::Request {
                    scheme_id,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            },
        )
    });
    SeedHostChallengeCustodyRequestConstructorParams {
        object_role,
        target_root,
        challenge_request,
        locators: overrides.locators.unwrap_or_else(|| {
            vec![default_locator_for_role_and_binding(
                object_role,
                scheme_id,
                false,
            )]
        }),
    }
}

/// Optional field overrides for [`build_seed_host_challenge_custody_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostChallengeCustodyRequestOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement `challenge_request`.
    pub challenge_request: Option<MerkleCustodyChallengeProduct>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds a valid [`SeedHostChallengeCustodyRequest`] via [`SeedHostChallengeCustodyRequest::try_new`].
#[must_use]
pub fn build_seed_host_challenge_custody_request(
    overrides: SeedHostChallengeCustodyRequestOverrides,
) -> SeedHostChallengeCustodyRequest {
    SeedHostChallengeCustodyRequest::try_new(
        build_seed_host_challenge_custody_request_constructor_params(
            SeedHostChallengeCustodyRequestConstructorParamsOverrides {
                object_role: overrides.object_role,
                target_root: overrides.target_root,
                challenge_request: overrides.challenge_request,
                locators: overrides.locators,
            },
        ),
    )
    .expect("built SeedHostChallengeCustodyRequestConstructorParams satisfy challenge invariants")
}

/// Optional field overrides for [`build_seed_host_inspect_archive_request_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostInspectArchiveRequestConstructorParamsOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<Option<SeedHostObjectRole>>,
    /// Optional replacement `target_root`.
    pub target_root: Option<Option<MerkleRootProduct>>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<Option<SeedHostHoldingKind>>,
}

/// Builds valid [`SeedHostInspectArchiveRequestConstructorParams`].
#[must_use]
pub fn build_seed_host_inspect_archive_request_constructor_params(
    overrides: SeedHostInspectArchiveRequestConstructorParamsOverrides,
) -> SeedHostInspectArchiveRequestConstructorParams {
    SeedHostInspectArchiveRequestConstructorParams {
        object_role: overrides.object_role.unwrap_or(None),
        target_root: overrides.target_root.unwrap_or(None),
        deployment_id: overrides.deployment_id.unwrap_or(None),
        holding_kind: overrides.holding_kind.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_seed_host_inspect_archive_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostInspectArchiveRequestOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<Option<SeedHostObjectRole>>,
    /// Optional replacement `target_root`.
    pub target_root: Option<Option<MerkleRootProduct>>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<Option<SeedHostHoldingKind>>,
}

/// Builds a valid [`SeedHostInspectArchiveRequest`] via [`SeedHostInspectArchiveRequest::try_new`].
#[must_use]
pub fn build_seed_host_inspect_archive_request(
    overrides: SeedHostInspectArchiveRequestOverrides,
) -> SeedHostInspectArchiveRequest {
    SeedHostInspectArchiveRequest::try_new(
        build_seed_host_inspect_archive_request_constructor_params(
            SeedHostInspectArchiveRequestConstructorParamsOverrides {
                object_role: overrides.object_role,
                target_root: overrides.target_root,
                deployment_id: overrides.deployment_id,
                holding_kind: overrides.holding_kind,
            },
        ),
    )
    .expect("built SeedHostInspectArchiveRequestConstructorParams satisfy archive-query invariants")
}

/// Optional field overrides for [`build_seed_host_input_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostInputConstructorParamsOverrides {
    /// Optional replacement `payload`.
    pub payload: Option<SeedHostOperationPayload>,
}

/// Builds valid [`SeedHostInputConstructorParams`] (`PinCustody` by default).
#[must_use]
pub fn build_seed_host_input_constructor_params(
    overrides: SeedHostInputConstructorParamsOverrides,
) -> SeedHostInputConstructorParams {
    SeedHostInputConstructorParams {
        payload: overrides.payload.unwrap_or_else(|| {
            SeedHostOperationPayload::PinCustody(build_seed_host_pin_custody_request(
                SeedHostPinCustodyRequestOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_seed_host_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostInputOverrides {
    /// Optional replacement `payload`.
    pub payload: Option<SeedHostOperationPayload>,
}

/// Builds a valid move-only [`SeedHostInput`] via [`SeedHostInput::try_new`].
#[must_use]
pub fn build_seed_host_input(overrides: SeedHostInputOverrides) -> SeedHostInput {
    SeedHostInput::try_new(build_seed_host_input_constructor_params(
        SeedHostInputConstructorParamsOverrides {
            payload: overrides.payload,
        },
    ))
    .expect("built SeedHostInputConstructorParams satisfy SeedHostInput invariants")
}

/// Optional field overrides for [`build_seed_host_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostFingerprintParamsOverrides<'a> {
    /// Optional replacement `digest_key`.
    pub digest_key: Option<&'a [u8]>,
}

/// Builds valid [`SeedHostFingerprintParams`] taking handed `&'a StageIdempotencyKey` and `&'a SecretWrapper` ahead of `overrides`.
#[must_use]
pub fn build_seed_host_fingerprint_params<'a>(
    stage_key: &'a StageIdempotencyKey,
    secret: &'a SecretWrapper,
    overrides: SeedHostFingerprintParamsOverrides<'a>,
) -> SeedHostFingerprintParams<'a> {
    SeedHostFingerprintParams {
        stage_key,
        secret,
        digest_key: overrides
            .digest_key
            .unwrap_or(DEFAULT_FINGERPRINT_DIGEST_KEY),
    }
}

/// Unit overrides struct for [`build_seed_host_deduplication_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostDeduplicationParamsOverrides;

/// Builds valid [`SeedHostDeduplicationParams`] taking handed `&'a StageIdempotencyKey` ahead of `overrides`.
#[must_use]
pub fn build_seed_host_deduplication_params<'a>(
    stage_key: &'a StageIdempotencyKey,
    _overrides: SeedHostDeduplicationParamsOverrides,
) -> SeedHostDeduplicationParams<'a> {
    SeedHostDeduplicationParams { stage_key }
}

/// Optional field overrides for [`build_seed_host_invocation_envelope`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostInvocationEnvelopeOverrides {
    /// Optional replacement [`SeedHostInvocationEnvelope`].
    pub envelope: Option<SeedHostInvocationEnvelope>,
}

/// Builds a valid move-only [`SeedHostInvocationEnvelope`] (`Fresh` by default).
#[must_use]
pub fn build_seed_host_invocation_envelope(
    overrides: SeedHostInvocationEnvelopeOverrides,
) -> SeedHostInvocationEnvelope {
    overrides.envelope.unwrap_or_else(|| {
        SeedHostInvocationEnvelope::Fresh(build_seed_host_input(SeedHostInputOverrides::default()))
    })
}

/// Optional field overrides for [`build_seed_host_output_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostOutputConstructorParamsOverrides {
    /// Optional replacement `payload`.
    pub payload: Option<SeedHostOutputPayload>,
    /// Optional replacement `capacity_snapshot`.
    pub capacity_snapshot: Option<SeedHostCapacitySnapshot>,
}

/// Builds valid [`SeedHostOutputConstructorParams`] (`CustodyPinned` by default).
#[must_use]
pub fn build_seed_host_output_constructor_params(
    overrides: SeedHostOutputConstructorParamsOverrides,
) -> SeedHostOutputConstructorParams {
    SeedHostOutputConstructorParams {
        payload: overrides
            .payload
            .unwrap_or_else(|| SeedHostOutputPayload::CustodyPinned {
                holding: build_seed_host_holding_record(SeedHostHoldingRecordOverrides::default()),
                commit_receipt: None,
            }),
        capacity_snapshot: overrides.capacity_snapshot.unwrap_or_else(|| {
            build_seed_host_capacity_snapshot(SeedHostCapacitySnapshotOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_seed_host_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostOutputOverrides {
    /// Optional replacement `payload`.
    pub payload: Option<SeedHostOutputPayload>,
    /// Optional replacement `capacity_snapshot`.
    pub capacity_snapshot: Option<SeedHostCapacitySnapshot>,
}

/// Builds a valid [`SeedHostOutput`] via [`SeedHostOutput::try_new`].
#[must_use]
pub fn build_seed_host_output(overrides: SeedHostOutputOverrides) -> SeedHostOutput {
    SeedHostOutput::try_new(build_seed_host_output_constructor_params(
        SeedHostOutputConstructorParamsOverrides {
            payload: overrides.payload,
            capacity_snapshot: overrides.capacity_snapshot,
        },
    ))
    .expect("built SeedHostOutputConstructorParams satisfy SeedHostOutput invariants")
}
