//! Static member declaration and typed inner-family selections for the owned local ciphertext and sidecar seed-host adapter (`SeedHostIdentifier::Owned`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`filesystem_port::declaration`], [`idempotency_store_port::declaration`], [`hashing_port::declaration`], [`storage_port::declaration`], [`transport_port::declaration`], and [`seed_host_port::declaration`].
//!
//! Cross-references:
//! - [`crate::settings`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::piece_geometry`]
//! - [`protocol_products::merkle_commitment`]
//! - [`protocol_products::swarm_locators`]
//! - [`filesystem_port::declaration`]
//! - [`idempotency_store_port::declaration`]
//! - [`hashing_port::declaration`]
//! - [`storage_port::declaration`]
//! - [`transport_port::declaration`]
//! - [`seed_host_port::declaration`]
//!
//! This pre-fold adapter folder constructs the static `SeedHostDeclaration` and typed inner-family selection bundle for `SeedHostIdentifier::Owned` from a validated `OwnedSeedHostSettings` value produced by [`crate::settings`].
//! It declares session-independent local ciphertext and per-live-parameter-set header-sidecar custody (`SW-03@v2`), `bytes64`-root-keyed storage shared across transport locator kinds and budgeted separately from plaintext CAS with non-evictable `Obligated` holdings (`SW-05@v2`, `PR-05`), local outboard custody verification (`SeedHostCustodyAuditStatus::LocalOutboard`) and verified archive visibility (`SW-07`), `Compensable` and `Resumable` finality with `DeduplicatedByIdentity` crash repetition, and the five inner family-port selections (`filesystem-port`, `storage-port`, `transport-port`, `hashing-port`, and `idempotency-store-port`) with zero concrete or sibling-adapter imports, zero secret material, and zero production `Default` derives.
//!
//! Requirements:
//! - `SW-03@v2`
//! - `SW-05@v2`
//! - `SW-07`
//! - `PR-05`
//!
//! Architectural surface and owned types:
//! - Static declaration constants:
//!   - `OWNED_SEED_HOST_PRESENCE_NONCE_BYTES` (`usize`, equal to `STORAGE_PRESENCE_NONCE_BYTES` (`32`) from [`storage_port::declaration`], fixing the `256`-bit interactive presence-confirmation nonce width admitted in `SeedHostDeclaration::admitted_single_use_ticket_forms` without duplicating raw width literals).
//!   - `OWNED_SEED_HOST_DECLARED_INNER_FAMILIES` (`[SeedHostInnerFamilyKind; 5]` in strictly ascending `Ord` and `wire_code` order: `[Filesystem, Storage, Transport, Hashing, IdempotencyStore]`, excluding `Entropy` because local owned custody verifies holdings via `LocalOutboard` rather than random delegated remote leaf challenges).
//!   - `OWNED_SEED_HOST_ADMITTED_FINALITY_MODES` (`[SeedHostFinalityMode; 2]` in strictly ascending `Ord` and `wire_code` order: `[Compensable, Resumable]`, supporting provisional saga custody mutations alongside idempotent saga settlement and crash-resumed sessions).
//!   - `OWNED_SEED_HOST_IDEMPOTENCY_SCOPES` (`[IdempotencyScopeKind; 4]` in strictly ascending `Ord` order: `[StageExecution, InnerFamilyCall, SagaCompensation, SagaFinalizer]`, excluding `SagaRun` because `StageLeasesAndOutcomes` admits stage-level scopes while `SagaRun` belongs exclusively to `SagaRuns` in [`idempotency_store_port::declaration`]).
//! - Pure total commitment-scheme to hashing-member mapping:
//!   - `pub const fn hashing_identifier_for_commitment_scheme(scheme_id: CommitmentSchemeId) -> HashingIdentifier` mapping `CommitmentSchemeId::CtMerkle512_4kV1` (`3.125%` outboard, `4 KiB` leaves) to `HashingIdentifier::CtMerkle` and `CommitmentSchemeId::Blake3Bao1k` (`6.25%` outboard, `1 KiB` leaves) to `HashingIdentifier::Blake3Bao` from [`hashing_port::declaration`] via an exhaustive `match` with zero wildcard arms.
//! - Typed inner-family selection record `OwnedSeedHostInnerSelections` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default` derive; private fields constructible exclusively by `declare_owned_seed_host` with borrow/copy accessors):
//!   - `filesystem_member: FilesystemIdentifier` (`FilesystemIdentifier::Os` from [`filesystem_port::declaration`]), `filesystem_holder_scope: FilesystemHolderScope` (`FilesystemHolderScope::CiphertextStore`, isolating owned ciphertext storage from `PlaintextCasStore` per `SW-05@v2` and `PR-05`), and `filesystem_sharding_layout: ContentShardingLayout` (`ContentShardingLayout::SinglePrefixTier`, matching `{swarm_root}/{root_hex[0..2]}/{root_hex}/` required on `CiphertextStore`).
//!   - `storage_member: StorageIdentifier` (`StorageIdentifier::Redb` from [`storage_port::declaration`]), `storage_root: StorageRootIdentifier` (`StorageRootIdentifier::OwnedCiphertext`), `storage_budget_domain: StorageBudgetDomain` (`StorageBudgetDomain::CiphertextStore`), `storage_table: StorageTableId` (`StorageTableId::CiphertextIndex`), and `storage_schema_version: StorageSchemaVersion` (`StorageSchemaVersion::V1`), enforcing separate ciphertext-store budgeting and non-evictable `Obligated` retention independent of `PlaintextCas` (`SW-05@v2`, `PR-05`).
//!   - `transport_member: TransportIdentifier` (`TransportIdentifier::Rqbit` from [`transport_port::declaration`]), `transport_object_kinds: BTreeSet<TransportObjectKind>` (`TransportObjectKind::ALL` = `{DeploymentCiphertext, HeaderSidecar, RootScopedCiphertext}`), `transport_operations: BTreeSet<TransportOperationKind>` (`TransportOperationKind::ALL` = `{TranslateRootToLocator, AcquireVerifiedPieces, StageVerifiedObjectForSeeding}`), and `transport_verification_authority: TransportPieceVerificationAuthority` (`TransportPieceVerificationAuthority::StreamingMerkleRootOnly`).
//!   - `hashing_scheme_bindings: BTreeMap<CommitmentSchemeId, HashingIdentifier>` derived strictly from `settings.authority_scope().admitted_commitment_schemes()` through `hashing_identifier_for_commitment_scheme` so the declaration graph walks only the hashing members admitted by the holder's least-authority scope.
//!   - `idempotency_store_member: IdempotencyStoreIdentifier` (`IdempotencyStoreIdentifier::Redb` from [`idempotency_store_port::declaration`]), `idempotency_record_table: IdempotencyRecordTableKind` (`IdempotencyRecordTableKind::StageLeasesAndOutcomes`), `idempotency_stage_scopes: BTreeSet<IdempotencyScopeKind>` (`OWNED_SEED_HOST_IDEMPOTENCY_SCOPES`), and `settlement_outcome_record_version: SettlementOutcomeRecordVersion` (`SettlementOutcomeRecordVersion::V1` from [`boundary_wrappers::idempotency_primitives`]).
//! - Static declaration output bundle `OwnedSeedHostDeclarationBundle` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default` derive; private fields constructible exclusively by `declare_owned_seed_host` with borrow/copy accessors):
//!   - `declaration: SeedHostDeclaration` from [`seed_host_port::declaration`] binding:
//!     - `member_id`: `SeedHostIdentifier::Owned` (`"owned"`, wire code `1_u8`, `is_delegated() == false`);
//!     - `authority_scope`: `payload.settings.authority_scope().clone()` (preserving the holder-scoped least-authority ceiling narrowed by [`crate::settings`]);
//!     - `accepted_merkle_codecs`: `MerkleCodecKind::ALL` (`{FieldFrame, EvmAbi}` from [`protocol_products::merkle_commitment`]);
//!     - `accepted_swarm_codecs`: `SwarmCodecKind::ALL` (`{FieldFrame, EvmAbi}` from [`protocol_products::swarm_locators`]);
//!     - `accepted_locator_kinds`: `SwarmLocatorKind::ALL` (`{BitTorrentV1, MerkleStreamNative}` from [`protocol_products::swarm_locators`]; rationale: owned ciphertext storage keys objects by `bytes64` `MerkleRoot` rather than transport infohashes so one stored copy shares across compatible transport locators under `SW-05@v2`);
//!     - `accepted_piece_geometry_forms`: `PieceGeometryForm::ALL` (all `8` closed combinations from [`protocol_products::piece_geometry`], satisfying `Ciphertext` `PinCustody` whenever admitted by `authority_scope`);
//!     - `admitted_single_use_ticket_forms`: `{ DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor(), SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length: OWNED_SEED_HOST_PRESENCE_NONCE_BYTES } }` (public-only descriptors over [`protocol_products::deployment_identity`] and [`boundary_wrappers::single_use_wrapper`], carrying zero secret material from [`boundary_wrappers::secret_wrapper`]);
//!     - `requires_delegated_custody_challenge`: `false`;
//!     - `declared_inner_families`: `OWNED_SEED_HOST_DECLARED_INNER_FAMILIES` (`{Filesystem, Storage, Transport, Hashing, IdempotencyStore}`);
//!     - `finality`: `SeedHostFinalityDeclaration` with `admitted_custody_finality_modes: {Compensable, Resumable}`, `crash_repetition: SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity`, `can_refuse_after_admission: true`, and `can_refuse_after_own_effect: false`.
//!   - `inner_selections: OwnedSeedHostInnerSelections`.
//!   - `local_audit_status: SeedHostCustodyAuditStatus` (`SeedHostCustodyAuditStatus::LocalOutboard`).
//!   - `archive_visibility_supported: bool` (`payload.settings.authority_scope().admitted_operations().contains(&SeedHostOperationKind::InspectArchive)`).
//!   - `obligated_holdings_non_evictable: bool` (`true`, invariant matching `SeedHostHoldingKind::Obligated.admits_eviction() == false`).
//!   - Lookup helper `hashing_member_for_scheme(&self, scheme_id: CommitmentSchemeId) -> Option<HashingIdentifier>` querying `self.inner_selections.hashing_scheme_bindings`.
//! - Standalone four-slot declaration entrypoint and slots (zero production `Default` derives):
//!   - `DeclareOwnedSeedHostDeps {}` (fieldless; pure pre-fold static declaration calls zero external ports or OS state).
//!   - `DeclareOwnedSeedHostParams {}` (fieldless; holder-scoped bounds arrive inside the validated `OwnedSeedHostSettings` payload).
//!   - `DeclareOwnedSeedHostPayload { pub settings: OwnedSeedHostSettings }` (trusted validated settings value from [`crate::settings`]).
//!   - `pub type DeclareOwnedSeedHostReturn = Result<OwnedSeedHostDeclarationBundle, OwnedSeedHostDeclarationError>;`
//!   - `pub type DeclareOwnedSeedHostFn = fn(&DeclareOwnedSeedHostDeps, DeclareOwnedSeedHostParams, DeclareOwnedSeedHostPayload) -> DeclareOwnedSeedHostReturn;`
//!   - `pub fn declare_owned_seed_host(deps: &DeclareOwnedSeedHostDeps, params: DeclareOwnedSeedHostParams, payload: DeclareOwnedSeedHostPayload) -> DeclareOwnedSeedHostReturn`.
//! - Secret-free uniquely owned thread-safe error `OwnedSeedHostDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero production `Default` derive):
//!   - `SeedHostDeclaration(SeedHostDeclarationError)` (surfaced unchanged via `std::error::Error::source` whenever `SeedHostFinalityDeclaration::try_new` or `SeedHostDeclaration::try_new` refuses, with zero `unwrap`/`expect`/`panic!` in production paths).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `DeclareOwnedSeedHostDeps`, `DeclareOwnedSeedHostParams`, `DeclareOwnedSeedHostPayload`, `OwnedSeedHostInnerSelections`, and `OwnedSeedHostDeclarationBundle`.
//!
//! Branches (`hashing_identifier_for_commitment_scheme`):
//! - `BRANCH-HASHING-SCHEME-CT-MERKLE`: Condition: `scheme_id == CommitmentSchemeId::CtMerkle512_4kV1`.
//!   Decision: exhaustive `match` maps `CtMerkle512_4kV1` (`4 KiB` leaves, `3.125%` outboard) to `HashingIdentifier::CtMerkle`.
//!   Dependency: none.
//!   Outcome: returns `HashingIdentifier::CtMerkle`.
//! - `BRANCH-HASHING-SCHEME-BLAKE3-BAO`: Condition: `scheme_id == CommitmentSchemeId::Blake3Bao1k`.
//!   Decision: exhaustive `match` maps `Blake3Bao1k` (`1 KiB` leaves, `6.25%` outboard) to `HashingIdentifier::Blake3Bao`.
//!   Dependency: none.
//!   Outcome: returns `HashingIdentifier::Blake3Bao`.
//!
//! Branches (`declare_owned_seed_host`):
//! - `BRANCH-DECLARE-OWNED-SEED-HOST-SUCCESS`: Condition: `payload.settings` is a validated `OwnedSeedHostSettings` from [`crate::settings`], and both `SeedHostFinalityDeclaration::try_new` and `SeedHostDeclaration::try_new` admit the static owned-adapter declaration parameters.
//!   Decision: constructs `SeedHostFinalityDeclaration` (`{Compensable, Resumable}`, `DeduplicatedByIdentity`, `can_refuse_after_admission: true` and `can_refuse_after_own_effect: false`), constructs `SeedHostDeclaration` (`SeedHostIdentifier::Owned`, `payload.settings.authority_scope()`, `MerkleCodecKind::ALL`, `SwarmCodecKind::ALL`, `SwarmLocatorKind::ALL`, `PieceGeometryForm::ALL`, public `DeploymentId` + `PresenceConfirmationNonce` single-use ticket forms, `requires_delegated_custody_challenge: false`, `OWNED_SEED_HOST_DECLARED_INNER_FAMILIES`), derives `OwnedSeedHostInnerSelections` (mapping every `CommitmentSchemeId` in `authority_scope.admitted_commitment_schemes()` through `hashing_identifier_for_commitment_scheme` and pinning `CiphertextStore` / `OwnedCiphertext` / `CiphertextIndex` isolation), and sets `archive_visibility_supported` from `InspectArchive` admission.
//!   Dependency: `SeedHostFinalityDeclaration::try_new` and `SeedHostDeclaration::try_new` from [`seed_host_port::declaration`], `DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`], `hashing_identifier_for_commitment_scheme`.
//!   Outcome: returns `Ok(OwnedSeedHostDeclarationBundle)`.
//! - `BRANCH-DECLARE-OWNED-SEED-HOST-REFUSED`: Condition: `SeedHostFinalityDeclaration::try_new` or `SeedHostDeclaration::try_new` returns `Err(err)`.
//!   Decision: propagates the upstream `SeedHostDeclarationError` unchanged without panicking or fabricating a fallback declaration.
//!   Dependency: `SeedHostFinalityDeclaration::try_new` and `SeedHostDeclaration::try_new` from [`seed_host_port::declaration`].
//!   Outcome: returns `Err(OwnedSeedHostDeclarationError::SeedHostDeclaration(err))`.
//!
//! Branches (`OwnedSeedHostDeclarationBundle::hashing_member_for_scheme` and accessors):
//! - `BRANCH-BUNDLE-HASHING-MEMBER-ADMITTED`: Condition: `scheme_id` is present in `self.inner_selections.hashing_scheme_bindings` (admitted by `self.declaration.authority_scope().admitted_commitment_schemes()`).
//!   Decision: performs ordered `BTreeMap::get` lookup on `hashing_scheme_bindings` and returns the bound `HashingIdentifier`.
//!   Dependency: none.
//!   Outcome: returns `Some(HashingIdentifier)`.
//! - `BRANCH-BUNDLE-HASHING-MEMBER-UNADMITTED`: Condition: `scheme_id` is absent from `self.inner_selections.hashing_scheme_bindings`.
//!   Decision: ordered `BTreeMap::get` lookup finds no binding outside the holder's admitted commitment schemes.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`OwnedSeedHostDeclarationError` `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE`: Condition: `OwnedSeedHostDeclarationError::SeedHostDeclaration(inner)` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic prefix delegating to `inner`'s `Display` implementation and returns `Some(inner)` from `Error::source`.
//!   Dependency: `SeedHostDeclarationError` `Display` and `std::error::Error` from [`seed_host_port::declaration`].
//!   Outcome: returns `std::fmt::Result` from `Display::fmt` or `Some(inner)` from `Error::source`.
//!
//! Branches (canonical ordering across `OWNED_SEED_HOST_DECLARED_INNER_FAMILIES`, `OWNED_SEED_HOST_ADMITTED_FINALITY_MODES`, `OWNED_SEED_HOST_IDEMPOTENCY_SCOPES`, `OwnedSeedHostInnerSelections`, and `OwnedSeedHostDeclarationBundle`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: static closed-set slices are inspected across adjacent pairs and `OwnedSeedHostInnerSelections` / `OwnedSeedHostDeclarationBundle` values are compared via `PartialOrd` / `Ord` or stored in `BTreeSet`.
//!   Decision: every static slice is ordered strictly ascending under derived `Ord` and `wire_code` (`tag` on `IdempotencyScopeKind`), and derived `Ord` on `OwnedSeedHostInnerSelections` and `OwnedSeedHostDeclarationBundle` orders deterministically by declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with strictly ascending static slices.

mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

pub use interface::{
    DeclareOwnedSeedHostDeps, DeclareOwnedSeedHostFn, DeclareOwnedSeedHostParams,
    DeclareOwnedSeedHostPayload, DeclareOwnedSeedHostReturn,
    OWNED_SEED_HOST_ADMITTED_FINALITY_MODES, OWNED_SEED_HOST_DECLARED_INNER_FAMILIES,
    OWNED_SEED_HOST_IDEMPOTENCY_SCOPES, OWNED_SEED_HOST_PRESENCE_NONCE_BYTES,
    OwnedSeedHostDeclarationBundle, OwnedSeedHostDeclarationError, OwnedSeedHostInnerSelections,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    DeclareOwnedSeedHostDepsOverrides, DeclareOwnedSeedHostParamsOverrides,
    DeclareOwnedSeedHostPayloadOverrides, OwnedSeedHostDeclarationBundleOverrides,
    OwnedSeedHostInnerSelectionsOverrides, build_declare_owned_seed_host_deps,
    build_declare_owned_seed_host_params, build_declare_owned_seed_host_payload,
    build_owned_seed_host_declaration_bundle, build_owned_seed_host_inner_selections,
};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use filesystem_port::declaration::{
    ContentShardingLayout, FilesystemHolderScope, FilesystemIdentifier,
};
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::declaration::{IdempotencyRecordTableKind, IdempotencyStoreIdentifier};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
use seed_host_port::declaration::{
    SeedHostCrashRepetitionBehavior, SeedHostCustodyAuditStatus, SeedHostDeclaration,
    SeedHostDeclarationConstructorParams, SeedHostFinalityDeclaration,
    SeedHostFinalityDeclarationConstructorParams, SeedHostHoldingKind, SeedHostIdentifier,
    SeedHostOperationKind,
};
use storage_port::declaration::{
    StorageBudgetDomain, StorageIdentifier, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableId,
};
use transport_port::declaration::{
    TransportIdentifier, TransportObjectKind, TransportOperationKind,
    TransportPieceVerificationAuthority,
};

/// Maps a closed [`CommitmentSchemeId`] to the owning `hashing-port` [`HashingIdentifier`] via an exhaustive match.
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2, BRANCH-HASHING-SCHEME-CT-MERKLE, BRANCH-HASHING-SCHEME-BLAKE3-BAO
/// // Contract: hashing_identifier_for_commitment_scheme maps CtMerkle512_4kV1 to CtMerkle and Blake3Bao1k to Blake3Bao.
/// // Arrange: both closed CommitmentSchemeId variants.
/// // Act: map each variant via hashing_identifier_for_commitment_scheme.
/// // Assert: CtMerkle512_4kV1 yields CtMerkle and Blake3Bao1k yields Blake3Bao.
/// use adapter_seed_host_owned::declaration::hashing_identifier_for_commitment_scheme;
/// use hashing_port::declaration::HashingIdentifier;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let ct_scheme = CommitmentSchemeId::CtMerkle512_4kV1;
/// let bao_scheme = CommitmentSchemeId::Blake3Bao1k;
///
/// // Act
/// let ct_member = hashing_identifier_for_commitment_scheme(ct_scheme);
/// let bao_member = hashing_identifier_for_commitment_scheme(bao_scheme);
///
/// // Assert
/// assert_eq!(ct_member, HashingIdentifier::CtMerkle);
/// assert_eq!(bao_member, HashingIdentifier::Blake3Bao);
/// ```
#[must_use]
pub const fn hashing_identifier_for_commitment_scheme(
    scheme_id: CommitmentSchemeId,
) -> HashingIdentifier {
    match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => HashingIdentifier::CtMerkle,
        CommitmentSchemeId::Blake3Bao1k => HashingIdentifier::Blake3Bao,
    }
}

impl OwnedSeedHostInnerSelections {
    /// Returns the selected `filesystem-port` member identifier (`Os`).
    #[must_use]
    pub const fn filesystem_member(&self) -> FilesystemIdentifier {
        self.filesystem_member
    }

    /// Returns the isolated `filesystem-port` holder scope (`CiphertextStore`).
    #[must_use]
    pub const fn filesystem_holder_scope(&self) -> FilesystemHolderScope {
        self.filesystem_holder_scope
    }

    /// Returns the content-addressed directory sharding layout (`SinglePrefixTier`).
    #[must_use]
    pub const fn filesystem_sharding_layout(&self) -> ContentShardingLayout {
        self.filesystem_sharding_layout
    }

    /// Returns the selected `storage-port` member identifier (`Redb`).
    #[must_use]
    pub const fn storage_member(&self) -> StorageIdentifier {
        self.storage_member
    }

    /// Returns the selected `storage-port` root identifier (`OwnedCiphertext`).
    #[must_use]
    pub const fn storage_root(&self) -> StorageRootIdentifier {
        self.storage_root
    }

    /// Returns the isolated `storage-port` capacity budget domain (`CiphertextStore`).
    #[must_use]
    pub const fn storage_budget_domain(&self) -> StorageBudgetDomain {
        self.storage_budget_domain
    }

    /// Returns the selected `storage-port` table identifier (`CiphertextIndex`).
    #[must_use]
    pub const fn storage_table(&self) -> StorageTableId {
        self.storage_table
    }

    /// Returns the additive persisted `storage-port` schema version (`V1`).
    #[must_use]
    pub const fn storage_schema_version(&self) -> StorageSchemaVersion {
        self.storage_schema_version
    }

    /// Returns the selected `transport-port` member identifier (`Rqbit`).
    #[must_use]
    pub const fn transport_member(&self) -> TransportIdentifier {
        self.transport_member
    }

    /// Borrows the admitted `transport-port` swarm object kinds.
    #[must_use]
    pub const fn transport_object_kinds(&self) -> &BTreeSet<TransportObjectKind> {
        &self.transport_object_kinds
    }

    /// Borrows the admitted `transport-port` operations.
    #[must_use]
    pub const fn transport_operations(&self) -> &BTreeSet<TransportOperationKind> {
        &self.transport_operations
    }

    /// Returns the `transport-port` piece verification authority (`StreamingMerkleRootOnly`).
    #[must_use]
    pub const fn transport_verification_authority(&self) -> TransportPieceVerificationAuthority {
        self.transport_verification_authority
    }

    /// Borrows the ordered mapping from admitted [`CommitmentSchemeId`] to [`HashingIdentifier`].
    #[must_use]
    pub const fn hashing_scheme_bindings(
        &self,
    ) -> &BTreeMap<CommitmentSchemeId, HashingIdentifier> {
        &self.hashing_scheme_bindings
    }

    /// Returns the selected `idempotency-store-port` member identifier (`Redb`).
    #[must_use]
    pub const fn idempotency_store_member(&self) -> IdempotencyStoreIdentifier {
        self.idempotency_store_member
    }

    /// Returns the selected `idempotency-store-port` record table (`StageLeasesAndOutcomes`).
    #[must_use]
    pub const fn idempotency_record_table(&self) -> IdempotencyRecordTableKind {
        self.idempotency_record_table
    }

    /// Borrows the admitted stage-level [`IdempotencyScopeKind`] set on `StageLeasesAndOutcomes`.
    #[must_use]
    pub const fn idempotency_stage_scopes(&self) -> &BTreeSet<IdempotencyScopeKind> {
        &self.idempotency_stage_scopes
    }

    /// Returns the additive settlement outcome record version (`V1`).
    #[must_use]
    pub const fn settlement_outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.settlement_outcome_record_version
    }
}

impl OwnedSeedHostDeclarationBundle {
    /// Borrows the validated `seed-host-port` [`SeedHostDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &SeedHostDeclaration {
        &self.declaration
    }

    /// Borrows the typed inner family-port selections bundle.
    #[must_use]
    pub const fn inner_selections(&self) -> &OwnedSeedHostInnerSelections {
        &self.inner_selections
    }

    /// Returns the local custody verification audit provenance (`LocalOutboard`).
    #[must_use]
    pub const fn local_audit_status(&self) -> SeedHostCustodyAuditStatus {
        self.local_audit_status
    }

    /// Returns whether verified archive inspection (`InspectArchive`) is admitted by `authority_scope`.
    #[must_use]
    pub const fn archive_visibility_supported(&self) -> bool {
        self.archive_visibility_supported
    }

    /// Returns the non-evictable `Obligated` holding invariant (`true`).
    #[must_use]
    pub const fn obligated_holdings_non_evictable(&self) -> bool {
        self.obligated_holdings_non_evictable
    }

    /// Looks up the bound [`HashingIdentifier`] for `scheme_id` if admitted by the holder's authority scope.
    #[must_use]
    pub fn hashing_member_for_scheme(
        &self,
        scheme_id: CommitmentSchemeId,
    ) -> Option<HashingIdentifier> {
        self.inner_selections
            .hashing_scheme_bindings
            .get(&scheme_id)
            .copied()
    }
}

impl fmt::Display for OwnedSeedHostDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SeedHostDeclaration(inner) => {
                write!(f, "owned seed-host declaration refused: {inner}")
            }
        }
    }
}

impl std::error::Error for OwnedSeedHostDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SeedHostDeclaration(inner) => Some(inner),
        }
    }
}

fn assemble_owned_seed_host_declaration(
    finality_params: SeedHostFinalityDeclarationConstructorParams,
    build_declaration_params: impl FnOnce(
        SeedHostFinalityDeclaration,
    ) -> SeedHostDeclarationConstructorParams,
) -> DeclareOwnedSeedHostReturn {
    let finality = SeedHostFinalityDeclaration::try_new(finality_params)
        .map_err(OwnedSeedHostDeclarationError::SeedHostDeclaration)?;
    let declaration = SeedHostDeclaration::try_new(build_declaration_params(finality))
        .map_err(OwnedSeedHostDeclarationError::SeedHostDeclaration)?;

    let hashing_scheme_bindings = declaration
        .authority_scope()
        .admitted_commitment_schemes()
        .iter()
        .copied()
        .map(|scheme_id| {
            (
                scheme_id,
                hashing_identifier_for_commitment_scheme(scheme_id),
            )
        })
        .collect::<BTreeMap<_, _>>();

    let inner_selections = OwnedSeedHostInnerSelections {
        filesystem_member: FilesystemIdentifier::Os,
        filesystem_holder_scope: FilesystemHolderScope::CiphertextStore,
        filesystem_sharding_layout: ContentShardingLayout::SinglePrefixTier,
        storage_member: StorageIdentifier::Redb,
        storage_root: StorageRootIdentifier::OwnedCiphertext,
        storage_budget_domain: StorageBudgetDomain::CiphertextStore,
        storage_table: StorageTableId::CiphertextIndex,
        storage_schema_version: StorageSchemaVersion::V1,
        transport_member: TransportIdentifier::Rqbit,
        transport_object_kinds: TransportObjectKind::ALL.into_iter().collect(),
        transport_operations: TransportOperationKind::ALL.into_iter().collect(),
        transport_verification_authority:
            TransportPieceVerificationAuthority::StreamingMerkleRootOnly,
        hashing_scheme_bindings,
        idempotency_store_member: IdempotencyStoreIdentifier::Redb,
        idempotency_record_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        idempotency_stage_scopes: OWNED_SEED_HOST_IDEMPOTENCY_SCOPES.into_iter().collect(),
        settlement_outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };

    let archive_visibility_supported = declaration
        .authority_scope()
        .admitted_operations()
        .contains(&SeedHostOperationKind::InspectArchive);

    Ok(OwnedSeedHostDeclarationBundle {
        declaration,
        inner_selections,
        local_audit_status: SeedHostCustodyAuditStatus::LocalOutboard,
        archive_visibility_supported,
        obligated_holdings_non_evictable: !SeedHostHoldingKind::Obligated.admits_eviction(),
    })
}

/// Constructs the static [`SeedHostDeclaration`] and typed [`OwnedSeedHostInnerSelections`] bundle for `SeedHostIdentifier::Owned` from validated [`crate::settings::OwnedSeedHostSettings`].
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2, SW-05@v2, SW-07, PR-05, BRANCH-DECLARE-OWNED-SEED-HOST-SUCCESS, BRANCH-BUNDLE-HASHING-MEMBER-ADMITTED
/// // Contract: declare_owned_seed_host builds the Owned SeedHostDeclaration and isolated ciphertext-store inner selections from admitted OwnedSeedHostSettings.
/// // Arrange: validated OwnedSeedHostSettings admitted with all operations/roles/holding kinds, unbounded quota, and CtMerkle512_4kV1.
/// // Act: invoke declare_owned_seed_host and query hashing_member_for_scheme(CtMerkle512_4kV1).
/// // Assert: declaration member_id is Owned, local_audit_status is LocalOutboard, archive_visibility_supported is true, obligated_holdings_non_evictable is true, and CtMerkle512_4kV1 maps to Some(CtMerkle).
/// use std::collections::BTreeSet;
///
/// use adapter_seed_host_owned::declaration::{
///     DeclareOwnedSeedHostDeps, DeclareOwnedSeedHostParams, DeclareOwnedSeedHostPayload,
///     declare_owned_seed_host,
/// };
/// use adapter_seed_host_owned::settings::{
///     AdmitOwnedSeedHostSettingsDeps, AdmitOwnedSeedHostSettingsParams,
///     admit_owned_seed_host_settings,
/// };
/// use hashing_port::declaration::HashingIdentifier;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use seed_host_port::declaration::{
///     SeedHostAuthorityScope, SeedHostAuthorityScopeConstructorParams, SeedHostCapacityQuota,
///     SeedHostCapacityQuotaConstructorParams, SeedHostCustodyAuditStatus, SeedHostHoldingKind,
///     SeedHostIdentifier, SeedHostObjectRole, SeedHostOperationKind, SeedHostQuotaMode,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let holder_authority_scope = SeedHostAuthorityScope::try_new(
///     SeedHostAuthorityScopeConstructorParams {
///         admitted_operations: SeedHostOperationKind::ALL.into_iter().collect(),
///         admitted_object_roles: SeedHostObjectRole::ALL.into_iter().collect(),
///         admitted_holding_kinds: SeedHostHoldingKind::ALL.into_iter().collect(),
///         admitted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
///         max_capacity_quota: SeedHostCapacityQuota::try_new(
///             SeedHostCapacityQuotaConstructorParams {
///                 mode: SeedHostQuotaMode::Unbounded,
///                 max_bytes: None,
///             },
///         )?,
///     },
/// )?;
/// let settings = admit_owned_seed_host_settings(
///     &AdmitOwnedSeedHostSettingsDeps {},
///     AdmitOwnedSeedHostSettingsParams {
///         holder_authority_scope,
///     },
///     json!({
///         "schema_version": "v1",
///         "ciphertext_store_root": "/var/lib/chaintorrent/owned/ciphertext"
///     }),
/// )?;
///
/// // Act
/// let bundle = declare_owned_seed_host(
///     &DeclareOwnedSeedHostDeps {},
///     DeclareOwnedSeedHostParams {},
///     DeclareOwnedSeedHostPayload { settings },
/// )?;
/// let ct_member = bundle.hashing_member_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1);
///
/// // Assert
/// assert_eq!(bundle.declaration().member_id(), SeedHostIdentifier::Owned);
/// assert_eq!(
///     bundle.local_audit_status(),
///     SeedHostCustodyAuditStatus::LocalOutboard
/// );
/// assert!(bundle.archive_visibility_supported());
/// assert!(bundle.obligated_holdings_non_evictable());
/// assert_eq!(ct_member, Some(HashingIdentifier::CtMerkle));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn declare_owned_seed_host(
    _deps: &DeclareOwnedSeedHostDeps,
    _params: DeclareOwnedSeedHostParams,
    payload: DeclareOwnedSeedHostPayload,
) -> DeclareOwnedSeedHostReturn {
    let authority_scope = payload.settings.authority_scope().clone();
    let finality_params = SeedHostFinalityDeclarationConstructorParams {
        admitted_custody_finality_modes: OWNED_SEED_HOST_ADMITTED_FINALITY_MODES
            .into_iter()
            .collect(),
        crash_repetition: SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity,
        can_refuse_after_admission: true,
        can_refuse_after_own_effect: false,
    };
    let admitted_single_use_ticket_forms = BTreeSet::from([
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: OWNED_SEED_HOST_PRESENCE_NONCE_BYTES,
        },
    ]);

    assemble_owned_seed_host_declaration(finality_params, |finality| {
        SeedHostDeclarationConstructorParams {
            member_id: SeedHostIdentifier::Owned,
            authority_scope,
            accepted_merkle_codecs: MerkleCodecKind::ALL.into_iter().collect(),
            accepted_swarm_codecs: SwarmCodecKind::ALL.into_iter().collect(),
            accepted_locator_kinds: SwarmLocatorKind::ALL.into_iter().collect(),
            accepted_piece_geometry_forms: PieceGeometryForm::ALL.into_iter().collect(),
            admitted_single_use_ticket_forms,
            requires_delegated_custody_challenge: false,
            declared_inner_families: OWNED_SEED_HOST_DECLARED_INNER_FAMILIES
                .into_iter()
                .collect(),
            finality,
        }
    })
}
