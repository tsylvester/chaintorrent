//! Public static declaration constants, typed inner-family selection bundle, four-slot declaration entrypoint types, and secret-free error surface for [`super`].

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
use seed_host_port::declaration::{
    SeedHostCustodyAuditStatus, SeedHostDeclaration, SeedHostDeclarationError,
    SeedHostFinalityMode, SeedHostInnerFamilyKind,
};
use storage_port::declaration::{
    STORAGE_PRESENCE_NONCE_BYTES, StorageBudgetDomain, StorageIdentifier, StorageRootIdentifier,
    StorageSchemaVersion, StorageTableId,
};
use transport_port::declaration::{
    TransportIdentifier, TransportObjectKind, TransportOperationKind,
    TransportPieceVerificationAuthority,
};

use crate::settings::OwnedSeedHostSettings;

/// Canonical `256`-bit (`32`-byte) interactive presence-confirmation nonce width admitted in [`SeedHostDeclaration::admitted_single_use_ticket_forms`].
pub const OWNED_SEED_HOST_PRESENCE_NONCE_BYTES: usize = STORAGE_PRESENCE_NONCE_BYTES;

/// Closed inner family roles declared by the owned local seed-host adapter in strictly ascending `Ord` and `wire_code` order (excluding `Entropy`).
pub const OWNED_SEED_HOST_DECLARED_INNER_FAMILIES: [SeedHostInnerFamilyKind; 5] = [
    SeedHostInnerFamilyKind::Filesystem,
    SeedHostInnerFamilyKind::Storage,
    SeedHostInnerFamilyKind::Transport,
    SeedHostInnerFamilyKind::Hashing,
    SeedHostInnerFamilyKind::IdempotencyStore,
];

/// Closed custody finality modes admitted by the owned local seed-host adapter in strictly ascending `Ord` and `wire_code` order.
pub const OWNED_SEED_HOST_ADMITTED_FINALITY_MODES: [SeedHostFinalityMode; 2] = [
    SeedHostFinalityMode::Compensable,
    SeedHostFinalityMode::Resumable,
];

/// Closed stage-level idempotency scopes admitted on `StageLeasesAndOutcomes` in strictly ascending `Ord` order (excluding `SagaRun`).
pub const OWNED_SEED_HOST_IDEMPOTENCY_SCOPES: [IdempotencyScopeKind; 4] = [
    IdempotencyScopeKind::StageExecution,
    IdempotencyScopeKind::InnerFamilyCall,
    IdempotencyScopeKind::SagaCompensation,
    IdempotencyScopeKind::SagaFinalizer,
];

/// Typed inner family-port selections pinning ciphertext-store isolation, sharding, storage, transport, hashing, and idempotency bindings for `SeedHostIdentifier::Owned`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnedSeedHostInnerSelections {
    pub(super) filesystem_member: FilesystemIdentifier,
    pub(super) filesystem_holder_scope: FilesystemHolderScope,
    pub(super) filesystem_sharding_layout: ContentShardingLayout,
    pub(super) storage_member: StorageIdentifier,
    pub(super) storage_root: StorageRootIdentifier,
    pub(super) storage_budget_domain: StorageBudgetDomain,
    pub(super) storage_table: StorageTableId,
    pub(super) storage_schema_version: StorageSchemaVersion,
    pub(super) transport_member: TransportIdentifier,
    pub(super) transport_object_kinds: BTreeSet<TransportObjectKind>,
    pub(super) transport_operations: BTreeSet<TransportOperationKind>,
    pub(super) transport_verification_authority: TransportPieceVerificationAuthority,
    pub(super) hashing_scheme_bindings: BTreeMap<CommitmentSchemeId, HashingIdentifier>,
    pub(super) idempotency_store_member: IdempotencyStoreIdentifier,
    pub(super) idempotency_record_table: IdempotencyRecordTableKind,
    pub(super) idempotency_stage_scopes: BTreeSet<IdempotencyScopeKind>,
    pub(super) settlement_outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Static pre-fold declaration output bundle pairing the validated [`SeedHostDeclaration`] with [`OwnedSeedHostInnerSelections`] and local custody metadata.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnedSeedHostDeclarationBundle {
    pub(super) declaration: SeedHostDeclaration,
    pub(super) inner_selections: OwnedSeedHostInnerSelections,
    pub(super) local_audit_status: SeedHostCustodyAuditStatus,
    pub(super) archive_visibility_supported: bool,
    pub(super) obligated_holdings_non_evictable: bool,
}

/// Fieldless dependencies slot for [`super::declare_owned_seed_host`]; pure pre-fold static declaration calls zero external ports or OS state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareOwnedSeedHostDeps {}

/// Fieldless parameters slot for [`super::declare_owned_seed_host`]; holder-scoped bounds arrive inside [`DeclareOwnedSeedHostPayload::settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareOwnedSeedHostParams {}

/// Payload slot carrying validated [`OwnedSeedHostSettings`] into [`super::declare_owned_seed_host`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareOwnedSeedHostPayload {
    /// Validated pre-fold operational settings produced by [`crate::settings`].
    pub settings: OwnedSeedHostSettings,
}

/// Secret-free, uniquely owned, thread-safe error surface for [`super::declare_owned_seed_host`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnedSeedHostDeclarationError {
    /// Upstream `seed-host-port` finality or member declaration refusal surfaced unchanged via [`std::error::Error::source`].
    SeedHostDeclaration(SeedHostDeclarationError),
}

/// Two-arm return alias for [`super::declare_owned_seed_host`].
pub type DeclareOwnedSeedHostReturn =
    Result<OwnedSeedHostDeclarationBundle, OwnedSeedHostDeclarationError>;

/// Standalone four-slot function-pointer signature for [`super::declare_owned_seed_host`].
pub type DeclareOwnedSeedHostFn = fn(
    &DeclareOwnedSeedHostDeps,
    DeclareOwnedSeedHostParams,
    DeclareOwnedSeedHostPayload,
) -> DeclareOwnedSeedHostReturn;
