//! Reusable `test-support` builders for [`super`] declaration slots, inner-family selections, and output bundles.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use filesystem_port::declaration::{
    ContentShardingLayout, FilesystemHolderScope, FilesystemIdentifier,
};
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::declaration::{IdempotencyRecordTableKind, IdempotencyStoreIdentifier};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use seed_host_port::declaration::{SeedHostCustodyAuditStatus, SeedHostDeclaration};
use storage_port::declaration::{
    StorageBudgetDomain, StorageIdentifier, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableId,
};
use transport_port::declaration::{
    TransportIdentifier, TransportObjectKind, TransportOperationKind,
    TransportPieceVerificationAuthority,
};

use crate::settings::{
    OwnedSeedHostSettings, OwnedSeedHostSettingsOverrides, build_owned_seed_host_settings,
};

use super::declare_owned_seed_host;
use super::interface::{
    DeclareOwnedSeedHostDeps, DeclareOwnedSeedHostParams, DeclareOwnedSeedHostPayload,
    OWNED_SEED_HOST_IDEMPOTENCY_SCOPES, OwnedSeedHostDeclarationBundle,
    OwnedSeedHostInnerSelections,
};

/// Optional field overrides for [`build_declare_owned_seed_host_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareOwnedSeedHostDepsOverrides {}

/// Builds valid [`DeclareOwnedSeedHostDeps`].
#[must_use]
pub const fn build_declare_owned_seed_host_deps(
    _overrides: DeclareOwnedSeedHostDepsOverrides,
) -> DeclareOwnedSeedHostDeps {
    DeclareOwnedSeedHostDeps {}
}

/// Optional field overrides for [`build_declare_owned_seed_host_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareOwnedSeedHostParamsOverrides {}

/// Builds valid [`DeclareOwnedSeedHostParams`].
#[must_use]
pub const fn build_declare_owned_seed_host_params(
    _overrides: DeclareOwnedSeedHostParamsOverrides,
) -> DeclareOwnedSeedHostParams {
    DeclareOwnedSeedHostParams {}
}

/// Optional field overrides for [`build_declare_owned_seed_host_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareOwnedSeedHostPayloadOverrides {
    /// Optional replacement validated [`OwnedSeedHostSettings`].
    pub settings: Option<OwnedSeedHostSettings>,
}

/// Builds a valid [`DeclareOwnedSeedHostPayload`] backed by [`build_owned_seed_host_settings`].
#[must_use]
pub fn build_declare_owned_seed_host_payload(
    overrides: DeclareOwnedSeedHostPayloadOverrides,
) -> DeclareOwnedSeedHostPayload {
    DeclareOwnedSeedHostPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_owned_seed_host_inner_selections`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnedSeedHostInnerSelectionsOverrides {
    /// Optional replacement `filesystem_member`.
    pub filesystem_member: Option<FilesystemIdentifier>,
    /// Optional replacement `filesystem_holder_scope`.
    pub filesystem_holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement `filesystem_sharding_layout`.
    pub filesystem_sharding_layout: Option<ContentShardingLayout>,
    /// Optional replacement `storage_member`.
    pub storage_member: Option<StorageIdentifier>,
    /// Optional replacement `storage_root`.
    pub storage_root: Option<StorageRootIdentifier>,
    /// Optional replacement `storage_budget_domain`.
    pub storage_budget_domain: Option<StorageBudgetDomain>,
    /// Optional replacement `storage_table`.
    pub storage_table: Option<StorageTableId>,
    /// Optional replacement `storage_schema_version`.
    pub storage_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement `transport_member`.
    pub transport_member: Option<TransportIdentifier>,
    /// Optional replacement `transport_object_kinds`.
    pub transport_object_kinds: Option<BTreeSet<TransportObjectKind>>,
    /// Optional replacement `transport_operations`.
    pub transport_operations: Option<BTreeSet<TransportOperationKind>>,
    /// Optional replacement `transport_verification_authority`.
    pub transport_verification_authority: Option<TransportPieceVerificationAuthority>,
    /// Optional replacement `hashing_scheme_bindings`.
    pub hashing_scheme_bindings: Option<BTreeMap<CommitmentSchemeId, HashingIdentifier>>,
    /// Optional replacement `idempotency_store_member`.
    pub idempotency_store_member: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement `idempotency_record_table`.
    pub idempotency_record_table: Option<IdempotencyRecordTableKind>,
    /// Optional replacement `idempotency_stage_scopes`.
    pub idempotency_stage_scopes: Option<BTreeSet<IdempotencyScopeKind>>,
    /// Optional replacement `settlement_outcome_record_version`.
    pub settlement_outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Builds a valid [`OwnedSeedHostInnerSelections`] matching the static owned-adapter inner family selections.
#[must_use]
pub fn build_owned_seed_host_inner_selections(
    overrides: OwnedSeedHostInnerSelectionsOverrides,
) -> OwnedSeedHostInnerSelections {
    OwnedSeedHostInnerSelections {
        filesystem_member: overrides
            .filesystem_member
            .unwrap_or(FilesystemIdentifier::Os),
        filesystem_holder_scope: overrides
            .filesystem_holder_scope
            .unwrap_or(FilesystemHolderScope::CiphertextStore),
        filesystem_sharding_layout: overrides
            .filesystem_sharding_layout
            .unwrap_or(ContentShardingLayout::SinglePrefixTier),
        storage_member: overrides.storage_member.unwrap_or(StorageIdentifier::Redb),
        storage_root: overrides
            .storage_root
            .unwrap_or(StorageRootIdentifier::OwnedCiphertext),
        storage_budget_domain: overrides
            .storage_budget_domain
            .unwrap_or(StorageBudgetDomain::CiphertextStore),
        storage_table: overrides
            .storage_table
            .unwrap_or(StorageTableId::CiphertextIndex),
        storage_schema_version: overrides
            .storage_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
        transport_member: overrides
            .transport_member
            .unwrap_or(TransportIdentifier::Rqbit),
        transport_object_kinds: overrides
            .transport_object_kinds
            .unwrap_or_else(|| TransportObjectKind::ALL.into_iter().collect()),
        transport_operations: overrides
            .transport_operations
            .unwrap_or_else(|| TransportOperationKind::ALL.into_iter().collect()),
        transport_verification_authority: overrides
            .transport_verification_authority
            .unwrap_or(TransportPieceVerificationAuthority::StreamingMerkleRootOnly),
        hashing_scheme_bindings: overrides.hashing_scheme_bindings.unwrap_or_else(|| {
            BTreeMap::from([
                (
                    CommitmentSchemeId::CtMerkle512_4kV1,
                    HashingIdentifier::CtMerkle,
                ),
                (
                    CommitmentSchemeId::Blake3Bao1k,
                    HashingIdentifier::Blake3Bao,
                ),
            ])
        }),
        idempotency_store_member: overrides
            .idempotency_store_member
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        idempotency_record_table: overrides
            .idempotency_record_table
            .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        idempotency_stage_scopes: overrides
            .idempotency_stage_scopes
            .unwrap_or_else(|| OWNED_SEED_HOST_IDEMPOTENCY_SCOPES.into_iter().collect()),
        settlement_outcome_record_version: overrides
            .settlement_outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
    }
}

/// Optional field overrides for [`build_owned_seed_host_declaration_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnedSeedHostDeclarationBundleOverrides {
    /// Optional replacement validated [`SeedHostDeclaration`].
    pub declaration: Option<SeedHostDeclaration>,
    /// Optional replacement [`OwnedSeedHostInnerSelections`].
    pub inner_selections: Option<OwnedSeedHostInnerSelections>,
    /// Optional replacement `local_audit_status`.
    pub local_audit_status: Option<SeedHostCustodyAuditStatus>,
    /// Optional replacement `archive_visibility_supported`.
    pub archive_visibility_supported: Option<bool>,
    /// Optional replacement `obligated_holdings_non_evictable`.
    pub obligated_holdings_non_evictable: Option<bool>,
}

/// Builds a valid [`OwnedSeedHostDeclarationBundle`] via [`declare_owned_seed_host`] and applies any supplied overrides.
#[must_use]
pub fn build_owned_seed_host_declaration_bundle(
    overrides: OwnedSeedHostDeclarationBundleOverrides,
) -> OwnedSeedHostDeclarationBundle {
    let base = declare_owned_seed_host(
        &build_declare_owned_seed_host_deps(DeclareOwnedSeedHostDepsOverrides::default()),
        build_declare_owned_seed_host_params(DeclareOwnedSeedHostParamsOverrides::default()),
        build_declare_owned_seed_host_payload(DeclareOwnedSeedHostPayloadOverrides::default()),
    )
    .expect("built DeclareOwnedSeedHostPayload satisfies owned seed-host declaration invariants");

    OwnedSeedHostDeclarationBundle {
        declaration: overrides.declaration.unwrap_or(base.declaration),
        inner_selections: overrides.inner_selections.unwrap_or(base.inner_selections),
        local_audit_status: overrides
            .local_audit_status
            .unwrap_or(base.local_audit_status),
        archive_visibility_supported: overrides
            .archive_visibility_supported
            .unwrap_or(base.archive_visibility_supported),
        obligated_holdings_non_evictable: overrides
            .obligated_holdings_non_evictable
            .unwrap_or(base.obligated_holdings_non_evictable),
    }
}
