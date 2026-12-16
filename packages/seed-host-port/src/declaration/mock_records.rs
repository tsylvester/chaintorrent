//! Reusable `test-support` builders for [`super::SeedHostHoldingRecord`], [`super::SeedHostCapacitySnapshot`], and [`super::SeedHostDeduplicationIdentity`].

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout,
    PieceGeometryConstructorParamsOverrides, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryProductOverrides, PieceGeometryView, build_addressable_extent,
    build_piece_geometry, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use super::interface::{
    ObjectSeedingDirective, SEED_HOST_DEDUPLICATION_ID_BYTES, SeedHostCapacityQuota,
    SeedHostCapacitySnapshot, SeedHostCapacitySnapshotConstructorParams,
    SeedHostCustodyAuditStatus, SeedHostCustodyState, SeedHostDeduplicationIdentity,
    SeedHostDeduplicationIdentityConstructorParams, SeedHostEvictionPolicy, SeedHostHoldingKind,
    SeedHostHoldingRecord, SeedHostHoldingRecordConstructorParams, SeedHostObjectRole,
    VoluntaryHoldingPolicy,
};
use super::mock_forms::{
    DEFAULT_CIPHERTEXT_ROOT_FORM, DEFAULT_PIECE_GEOMETRY_FORM, DEFAULT_ROOT_ONLY_LOCATOR_FORM,
    SeedHostCapacityQuotaOverrides, build_seed_host_capacity_quota,
};

pub(super) const DEFAULT_HOLDING_TOTAL_BYTES: u64 = 131_072;
const DEFAULT_DEDUP_FILL_BYTE: u8 = 0xD1;

fn build_geometry_product_with_extent(
    form: PieceGeometryForm,
    total_bytes: u64,
) -> PieceGeometryProduct {
    let extent = build_addressable_extent(AddressableExtentConstructorParamsOverrides {
        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        total_bytes: Some(u128::from(total_bytes)),
    });
    let geometry = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        addressable_extent: Some(extent),
        ..PieceGeometryConstructorParamsOverrides::default()
    });
    build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(form),
        view: Some(PieceGeometryView { geometry }),
    })
}

/// Optional field overrides for [`build_seed_host_holding_record_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostHoldingRecordConstructorParamsOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `object_root`.
    pub object_root: Option<MerkleRootProduct>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `piece_geometry`.
    pub piece_geometry: Option<Option<PieceGeometryProduct>>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Optional replacement `seeding_directive`.
    pub seeding_directive: Option<ObjectSeedingDirective>,
    /// Optional replacement `custody_state`.
    pub custody_state: Option<SeedHostCustodyState>,
    /// Optional replacement `audit_status`.
    pub audit_status: Option<Option<SeedHostCustodyAuditStatus>>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds valid [`SeedHostHoldingRecordConstructorParams`] aligned across role, geometry extent, custody state, and audit status.
#[must_use]
pub fn build_seed_host_holding_record_constructor_params(
    overrides: SeedHostHoldingRecordConstructorParamsOverrides,
) -> SeedHostHoldingRecordConstructorParams {
    let object_role = overrides
        .object_role
        .unwrap_or(SeedHostObjectRole::Ciphertext);
    let total_byte_length = overrides
        .total_byte_length
        .unwrap_or(DEFAULT_HOLDING_TOTAL_BYTES);
    let object_root = overrides.object_root.unwrap_or_else(|| {
        let form = match object_role {
            SeedHostObjectRole::Ciphertext => DEFAULT_CIPHERTEXT_ROOT_FORM,
            SeedHostObjectRole::Sidecar => MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        };
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(form),
            view: None,
        })
    });
    let scheme_id = object_root
        .form()
        .scheme_id()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let deployment_id = overrides.deployment_id.unwrap_or(None);
    let parameter_set_digest = overrides.parameter_set_digest.unwrap_or(None);
    let piece_geometry = overrides
        .piece_geometry
        .unwrap_or_else(|| match object_role {
            SeedHostObjectRole::Ciphertext => Some(build_geometry_product_with_extent(
                DEFAULT_PIECE_GEOMETRY_FORM,
                total_byte_length,
            )),
            SeedHostObjectRole::Sidecar => None,
        });
    let custody_state = overrides
        .custody_state
        .unwrap_or(SeedHostCustodyState::VerifiedSeeding);
    let default_audit = if custody_state.is_visible_in_archive() {
        Some(SeedHostCustodyAuditStatus::LocalOutboard)
    } else {
        None
    };
    let locators = overrides.locators.unwrap_or_else(|| {
        let loc_form = match (
            object_role,
            deployment_id.is_some(),
            parameter_set_digest.is_some(),
        ) {
            (SeedHostObjectRole::Ciphertext, true, _) => {
                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id,
                    codec_kind: SwarmCodecKind::FieldFrame,
                }
            }
            (SeedHostObjectRole::Sidecar, true, true) => {
                SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id,
                    codec_kind: SwarmCodecKind::FieldFrame,
                }
            }
            (SeedHostObjectRole::Ciphertext, false, _)
            | (SeedHostObjectRole::Sidecar, false, _)
            | (SeedHostObjectRole::Sidecar, true, false) => {
                SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id,
                    codec_kind: SwarmCodecKind::FieldFrame,
                }
            }
        };
        if loc_form == DEFAULT_ROOT_ONLY_LOCATOR_FORM {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides::default(),
            )]
        } else {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(loc_form),
                    view: None,
                },
            )]
        }
    });
    SeedHostHoldingRecordConstructorParams {
        object_role,
        object_root,
        deployment_id,
        parameter_set_digest,
        piece_geometry,
        total_byte_length,
        holding_kind: overrides
            .holding_kind
            .unwrap_or(SeedHostHoldingKind::Obligated),
        seeding_directive: overrides
            .seeding_directive
            .unwrap_or(ObjectSeedingDirective::Seed),
        custody_state,
        audit_status: overrides.audit_status.unwrap_or(default_audit),
        locators,
    }
}

/// Optional field overrides for [`build_seed_host_holding_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostHoldingRecordOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `object_root`.
    pub object_root: Option<MerkleRootProduct>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional replacement `piece_geometry`.
    pub piece_geometry: Option<Option<PieceGeometryProduct>>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Optional replacement `seeding_directive`.
    pub seeding_directive: Option<ObjectSeedingDirective>,
    /// Optional replacement `custody_state`.
    pub custody_state: Option<SeedHostCustodyState>,
    /// Optional replacement `audit_status`.
    pub audit_status: Option<Option<SeedHostCustodyAuditStatus>>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds a valid [`SeedHostHoldingRecord`] via [`SeedHostHoldingRecord::try_new`].
#[must_use]
pub fn build_seed_host_holding_record(
    overrides: SeedHostHoldingRecordOverrides,
) -> SeedHostHoldingRecord {
    SeedHostHoldingRecord::try_new(build_seed_host_holding_record_constructor_params(
        SeedHostHoldingRecordConstructorParamsOverrides {
            object_role: overrides.object_role,
            object_root: overrides.object_root,
            deployment_id: overrides.deployment_id,
            parameter_set_digest: overrides.parameter_set_digest,
            piece_geometry: overrides.piece_geometry,
            total_byte_length: overrides.total_byte_length,
            holding_kind: overrides.holding_kind,
            seeding_directive: overrides.seeding_directive,
            custody_state: overrides.custody_state,
            audit_status: overrides.audit_status,
            locators: overrides.locators,
        },
    ))
    .expect("built SeedHostHoldingRecordConstructorParams satisfy holding-record invariants")
}

/// Optional field overrides for [`build_seed_host_capacity_snapshot_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostCapacitySnapshotConstructorParamsOverrides {
    /// Optional replacement `capacity_quota`.
    pub capacity_quota: Option<SeedHostCapacityQuota>,
    /// Optional replacement `eviction_policy`.
    pub eviction_policy: Option<SeedHostEvictionPolicy>,
    /// Optional replacement `voluntary_policy`.
    pub voluntary_policy: Option<VoluntaryHoldingPolicy>,
    /// Optional replacement `obligated_bytes`.
    pub obligated_bytes: Option<u64>,
    /// Optional replacement `voluntary_bytes`.
    pub voluntary_bytes: Option<u64>,
    /// Optional replacement `total_held_bytes`.
    pub total_held_bytes: Option<u64>,
    /// Optional replacement `obligated_object_count`.
    pub obligated_object_count: Option<u64>,
    /// Optional replacement `voluntary_object_count`.
    pub voluntary_object_count: Option<u64>,
}

/// Builds valid [`SeedHostCapacitySnapshotConstructorParams`] with exact `obligated_bytes + voluntary_bytes == total_held_bytes`.
#[must_use]
pub fn build_seed_host_capacity_snapshot_constructor_params(
    overrides: SeedHostCapacitySnapshotConstructorParamsOverrides,
) -> SeedHostCapacitySnapshotConstructorParams {
    let obligated_bytes = overrides
        .obligated_bytes
        .unwrap_or(DEFAULT_HOLDING_TOTAL_BYTES);
    let voluntary_bytes = overrides.voluntary_bytes.unwrap_or(65_536);
    let total_held_bytes = overrides
        .total_held_bytes
        .unwrap_or_else(|| obligated_bytes.saturating_add(voluntary_bytes));
    SeedHostCapacitySnapshotConstructorParams {
        capacity_quota: overrides.capacity_quota.unwrap_or_else(|| {
            build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides::default())
        }),
        eviction_policy: overrides
            .eviction_policy
            .unwrap_or(SeedHostEvictionPolicy::EvictVoluntaryLru),
        voluntary_policy: overrides
            .voluntary_policy
            .unwrap_or(VoluntaryHoldingPolicy::OwnClosure),
        obligated_bytes,
        voluntary_bytes,
        total_held_bytes,
        obligated_object_count: overrides.obligated_object_count.unwrap_or(1),
        voluntary_object_count: overrides.voluntary_object_count.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_seed_host_capacity_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostCapacitySnapshotOverrides {
    /// Optional replacement `capacity_quota`.
    pub capacity_quota: Option<SeedHostCapacityQuota>,
    /// Optional replacement `eviction_policy`.
    pub eviction_policy: Option<SeedHostEvictionPolicy>,
    /// Optional replacement `voluntary_policy`.
    pub voluntary_policy: Option<VoluntaryHoldingPolicy>,
    /// Optional replacement `obligated_bytes`.
    pub obligated_bytes: Option<u64>,
    /// Optional replacement `voluntary_bytes`.
    pub voluntary_bytes: Option<u64>,
    /// Optional replacement `total_held_bytes`.
    pub total_held_bytes: Option<u64>,
    /// Optional replacement `obligated_object_count`.
    pub obligated_object_count: Option<u64>,
    /// Optional replacement `voluntary_object_count`.
    pub voluntary_object_count: Option<u64>,
}

/// Builds a valid [`SeedHostCapacitySnapshot`] via [`SeedHostCapacitySnapshot::try_new`].
#[must_use]
pub fn build_seed_host_capacity_snapshot(
    overrides: SeedHostCapacitySnapshotOverrides,
) -> SeedHostCapacitySnapshot {
    SeedHostCapacitySnapshot::try_new(build_seed_host_capacity_snapshot_constructor_params(
        SeedHostCapacitySnapshotConstructorParamsOverrides {
            capacity_quota: overrides.capacity_quota,
            eviction_policy: overrides.eviction_policy,
            voluntary_policy: overrides.voluntary_policy,
            obligated_bytes: overrides.obligated_bytes,
            voluntary_bytes: overrides.voluntary_bytes,
            total_held_bytes: overrides.total_held_bytes,
            obligated_object_count: overrides.obligated_object_count,
            voluntary_object_count: overrides.voluntary_object_count,
        },
    ))
    .expect("built SeedHostCapacitySnapshotConstructorParams satisfy capacity-snapshot invariants")
}

/// Optional field overrides for [`build_seed_host_deduplication_identity_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostDeduplicationIdentityConstructorParamsOverrides {
    /// Optional replacement `64`-byte deduplication digest array.
    pub bytes: Option<[u8; SEED_HOST_DEDUPLICATION_ID_BYTES]>,
}

/// Builds valid [`SeedHostDeduplicationIdentityConstructorParams`].
#[must_use]
pub fn build_seed_host_deduplication_identity_constructor_params(
    overrides: SeedHostDeduplicationIdentityConstructorParamsOverrides,
) -> SeedHostDeduplicationIdentityConstructorParams {
    SeedHostDeduplicationIdentityConstructorParams {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_DEDUP_FILL_BYTE; SEED_HOST_DEDUPLICATION_ID_BYTES]),
    }
}

/// Optional field overrides for [`build_seed_host_deduplication_identity`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostDeduplicationIdentityOverrides {
    /// Optional replacement `64`-byte deduplication digest array.
    pub bytes: Option<[u8; SEED_HOST_DEDUPLICATION_ID_BYTES]>,
}

/// Builds a valid [`SeedHostDeduplicationIdentity`] via [`SeedHostDeduplicationIdentity::try_new`].
#[must_use]
pub fn build_seed_host_deduplication_identity(
    overrides: SeedHostDeduplicationIdentityOverrides,
) -> SeedHostDeduplicationIdentity {
    SeedHostDeduplicationIdentity::try_new(
        build_seed_host_deduplication_identity_constructor_params(
            SeedHostDeduplicationIdentityConstructorParamsOverrides {
                bytes: overrides.bytes,
            },
        ),
    )
    .expect("built SeedHostDeduplicationIdentityConstructorParams carry non-zero 64-byte digest")
}
