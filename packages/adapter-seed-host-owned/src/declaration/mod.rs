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
//!     - `finality`: `SeedHostFinalityDeclaration` with `admitted_custody_finality_modes: {Compensable, Resumable}`, `crash_repetition: SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity`, `can_refuse_after_admission: true`, and `can_refuse_after_own_effect: true`.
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
//!   Decision: constructs `SeedHostFinalityDeclaration` (`{Compensable, Resumable}`, `DeduplicatedByIdentity`, post-admission and post-effect refusal flags `true`), constructs `SeedHostDeclaration` (`SeedHostIdentifier::Owned`, `payload.settings.authority_scope()`, `MerkleCodecKind::ALL`, `SwarmCodecKind::ALL`, `SwarmLocatorKind::ALL`, `PieceGeometryForm::ALL`, public `DeploymentId` + `PresenceConfirmationNonce` single-use ticket forms, `requires_delegated_custody_challenge: false`, `OWNED_SEED_HOST_DECLARED_INNER_FAMILIES`), derives `OwnedSeedHostInnerSelections` (mapping every `CommitmentSchemeId` in `authority_scope.admitted_commitment_schemes()` through `hashing_identifier_for_commitment_scheme` and pinning `CiphertextStore` / `OwnedCiphertext` / `CiphertextIndex` isolation), and sets `archive_visibility_supported` from `InspectArchive` admission.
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
