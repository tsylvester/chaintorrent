//! Static `FilesystemDeclaration` (`FilesystemIdentifier::Os`) across ten holder scopes, five path forms, and `compensable`/`resumable` finality modes with zero `idempotency-store-port` inner selection over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`filesystem_port::declaration`].
//!
//! This folder of `adapter-filesystem-os` binds admitted `OsFilesystemSettings` from [`crate::settings`] to a static, vendor-free `FilesystemDeclaration` (`FilesystemIdentifier::Os`) from [`filesystem_port::declaration`] for one least-authority `FilesystemHolderScope` (`SI-05`). It performs zero OS I/O, exposes zero operating-system path buffers, POSIX mode bits, or Windows ACL types inside `FilesystemDeclaration`, and declares zero inner family selections (`0` `idempotency-store-port` inner selection, keeping the declaration graph strictly acyclic because `adapter-idempotency-store-redb` selects `filesystem-port`).
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::merkle_commitment`]
//! - [`filesystem_port::declaration`]
//!
//! Requirements:
//! - `SI-05`
//! - `PR-04`
//!
//! Architectural surface and owned types:
//! - Static member identity, inner-selection, path-depth, and custody-envelope width constants:
//!   - `OS_FILESYSTEM_MEMBER_IDENTIFIER` (`FilesystemIdentifier::Os` from [`filesystem_port::declaration`]): fixed family member identifier owned by `adapter-filesystem-os`.
//!   - `OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT` (`0_usize`): explicitly binds zero inner family selections (`0` `idempotency-store-port` inner selection, keeping the declaration graph strictly acyclic because `adapter-idempotency-store-redb` selects `filesystem-port`).
//!   - `OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH` (`MAX_RELATIVE_PATH_DEPTH` = `16_u8` from [`filesystem_port::declaration`]): upper relative directory depth declared on `NamedRelativeEntry` and `IdentityPartitioned` path descriptors so one bounded descriptor covers all legal relative depths `MIN_RELATIVE_PATH_DEPTH..=MAX_RELATIVE_PATH_DEPTH` within `MAX_DECLARED_FILESYSTEM_PATH_FORMS` (`32`).
//!   - `OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH` (`32_usize`): `256`-bit key and seed width within `MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`] declared for custody-protected `WrappingKey`, `HolderSeed`, and `PublisherDerivationSeed` descriptors.
//!   - `OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH` (`BYTES64_IDENTIFIER_BYTES` = `64_usize` from [`protocol_products::deployment_identity`]): `512`-bit custody-protected secret width within `MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH` declared for `IdentitySigningKey`, `PostQuantumAnchorKey`, `RecipientEnvelopeSecret`, and `IssuanceSecret` descriptors.
//! - Trusted four-slot standalone function signature (propagating `FilesystemDeclarationError` from [`filesystem_port::declaration`] unchanged without minting a redundant adapter error wrapper):
//!   - `DeclareOsFilesystemDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless struct holding zero external port handles because static declaration construction performs zero OS I/O and declares zero inner family selections).
//!   - `DeclareOsFilesystemParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless struct because every operational holder scope, call-deadline ceiling, and max-I/O ceiling arrives in the admitted `OsFilesystemSettings` payload).
//!   - `DeclareOsFilesystemPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; holding `pub settings: OsFilesystemSettings` from [`crate::settings`], already narrowed and validated at configuration intake).
//!   - `pub type DeclareOsFilesystemReturn = FilesystemDeclarationReturn;` (`Result<FilesystemDeclaration, FilesystemDeclarationError>` from [`filesystem_port::declaration`]).
//!   - `pub type DeclareOsFilesystemFn = fn(&DeclareOsFilesystemDeps, DeclareOsFilesystemParams, DeclareOsFilesystemPayload) -> DeclareOsFilesystemReturn;`
//!   - `pub fn declare_os_filesystem(deps: &DeclareOsFilesystemDeps, params: DeclareOsFilesystemParams, payload: DeclareOsFilesystemPayload) -> DeclareOsFilesystemReturn`
//! - Scope-invariant declaration sets applied across all ten `FilesystemHolderScope` variants (`FilesystemDeclaration::try_new`):
//!   - `identifier`: `OS_FILESYSTEM_MEMBER_IDENTIFIER` (`FilesystemIdentifier::Os`), `holder_scope`: `payload.settings.holder_scope()`, `max_supported_io_bytes`: `payload.settings.max_io_bytes()`, and `max_supported_deadline_millis`: `payload.settings.call_deadline_millis()` (keeping OS `root_directory` and `staging_temp_directory` path buffers confined to `OsFilesystemSettings`).
//!   - `admitted_operations`: all six variants of `FilesystemOperationKind::ALL` (`EnsureScopedDirectory`, `ReadCommittedEntry`, `AtomicTempThenRenameWrite`, `FinalizeProvisionalWrite`, `CompensateProvisionalWrite`, `RemoveScopedEntry`).
//!   - Base `admitted_path_forms` (`7` entries per scope, extended per scope within `MAX_DECLARED_FILESYSTEM_PATH_FORMS = 32`): `RootDirectory { holder_scope, includes_same_volume_staging_dir: false }`, `RootDirectory { holder_scope, includes_same_volume_staging_dir: true }`, `NamedRelativeEntry { holder_scope, max_relative_depth: OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH }`, and `SameVolumeStagingTemp { holder_scope, scope_kind }` across all four `ExecutionIdempotencyScopeKind::ALL` variants widened via `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`] (`StageExecution`, `InnerFamilyCall`, `SagaCompensation`, `SagaFinalizer`; never `SagaRun`).
//!   - `admitted_permission_forms`: every variant in `PrincipalPermissionFormDescriptor::ALL` satisfying `is_admitted_for_holder_scope(holder_scope)` (`DirectoryExclusive`, `FileReadWrite`, and `ImmutableReadOnlyFile` on the nine strict `SI-05` scopes; plus `ProjectConfigReadWrite` exclusively on `PackageManagerConfigScope`).
//!   - `admitted_finality_declarations` (`6` entries within `MAX_DECLARED_FINALITY_MODES = 8`, every entry carrying `outcome_record_version: SettlementOutcomeRecordVersion::V1` and `can_refuse_after_admission: true` because OS process-boundary syscalls can always raise a runtime refusal after plan admission):
//!     - Four `FilesystemFinalityMode::Compensable` declarations carrying `Some(CompensableWiringDescriptor)` (`(IdempotencyScopeKind::SagaFinalizer, CompensableActionKind::RetireProvisionalBackup)` paired with `(IdempotencyScopeKind::SagaCompensation, CompensableActionKind::RestoreSnapshotOrRemoveTarget)`) across `{DeduplicatedByStagingKey, IdempotentTargetConvergence} × {refusal_can_follow_effect: false, refusal_can_follow_effect: true}`;
//!     - Two `FilesystemFinalityMode::Resumable` declarations carrying `compensable_wiring: None` and `refusal_can_follow_effect: false` across `{DeduplicatedByStagingKey, IdempotentTargetConvergence}`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`, re-exported from `mod.rs`):
//!   - Builders for every owned struct in this folder: `DeclareOsFilesystemDepsOverrides` + `build_declare_os_filesystem_deps`, `DeclareOsFilesystemParamsOverrides` + `build_declare_os_filesystem_params`, and `DeclareOsFilesystemPayloadOverrides` + `build_declare_os_filesystem_payload` (defaulting `settings` through `build_os_filesystem_settings` from [`crate::settings`]).
//!   - Function mock: `mock_declare_os_filesystem` (implementing `DeclareOsFilesystemFn` and returning built defaults via `declare_os_filesystem` on `build_declare_os_filesystem_deps`, `build_declare_os_filesystem_params`, and `build_declare_os_filesystem_payload`).
//!
//! Branches (`declare_os_filesystem`):
//! - `BRANCH-DECLARE-PLAINTEXT-CAS-SCOPE`: Condition: `payload.settings.holder_scope()` equals `FilesystemHolderScope::PlaintextCasStore` with any admitted `max_io_bytes` (`1..=268_435_456`) and `call_deadline_millis` (`1..=300_000`).
//!   Decision: exhaustive `match` over `FilesystemHolderScope` adds the single `PR-04` `ContentAddressedMerkle { holder_scope: PlaintextCasStore, object_role: MerkleObjectRole::Plaintext, commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1, sharding_layout: ContentShardingLayout::TwoPrefixLevels }` path form (`8` path forms total) and confines permissions to the `3` strict owner-only forms.
//!   Builds all `16` `PublicOrAtRestCiphertext` `AtomicWriteFormDescriptor` entries across `{FileReadWrite, ImmutableReadOnlyFile} × {CreateOrIdempotentMatch, ProvisionalBackupSwap} × {MerkleRootForm::PlaintextPublic { FieldFrame | EvmAbi }, MerkleRootForm::PlaintextKeyed { CtMerkle512_4kV1, FieldFrame | EvmAbi }}` (`OutputSlotCustodyMode::PublicMultiUse`, `optional_single_use_input: None`, `max_payload_bytes: settings.max_io_bytes()`), sets `admitted_single_use_forms` empty, attaches the `6` `Compensable`/`Resumable` finality declarations, and validates through `FilesystemDeclaration::try_new` with zero inner family selections.
//!   Dependency: `OsFilesystemSettings::{holder_scope, max_io_bytes, call_deadline_millis}` from [`crate::settings`], `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `MerkleRootForm` from [`protocol_products::merkle_commitment`], and `AtomicWriteFormDescriptor::try_new`, `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemDeclaration::try_new` from [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(FilesystemDeclaration)` bound to `FilesystemIdentifier::Os` and `PlaintextCasStore` (or propagates `Err(FilesystemDeclarationError)` unchanged).
//! - `BRANCH-DECLARE-CIPHERTEXT-STORE-SCOPE`: Condition: `payload.settings.holder_scope()` equals `FilesystemHolderScope::CiphertextStore`.
//!   Decision: exhaustive `match` adds all `4` `ContentAddressedMerkle { holder_scope: CiphertextStore, object_role, commitment_scheme, sharding_layout: ContentShardingLayout::SinglePrefixTier }` path forms across `{MerkleObjectRole::Ciphertext, MerkleObjectRole::Sidecar} × {CommitmentSchemeId::CtMerkle512_4kV1, CommitmentSchemeId::Blake3Bao1k}` (`11` path forms total) and confines permissions to the `3` strict owner-only forms.
//!   Builds all `32` `PublicOrAtRestCiphertext` `AtomicWriteFormDescriptor` entries across `{FileReadWrite, ImmutableReadOnlyFile} × {CreateOrIdempotentMatch, ProvisionalBackupSwap} × {MerkleRootForm::Ciphertext { CtMerkle512_4kV1 | Blake3Bao1k, FieldFrame | EvmAbi }, MerkleRootForm::Sidecar { CtMerkle512_4kV1 | Blake3Bao1k, FieldFrame | EvmAbi }}` (`PublicMultiUse`, `optional_single_use_input: None`, `max_payload_bytes: settings.max_io_bytes()`), sets `admitted_single_use_forms` empty, attaches the `6` finality declarations, and validates through `FilesystemDeclaration::try_new`.
//!   Dependency: `OsFilesystemSettings::{holder_scope, max_io_bytes, call_deadline_millis}` from [`crate::settings`], `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `MerkleRootForm` from [`protocol_products::merkle_commitment`], and `AtomicWriteFormDescriptor::try_new`, `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemDeclaration::try_new` from [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(FilesystemDeclaration)` bound to `FilesystemIdentifier::Os` and `CiphertextStore` (or propagates `Err(FilesystemDeclarationError)` unchanged).
//! - `BRANCH-DECLARE-CONFIGURATION-STORE-SCOPE`: Condition: `payload.settings.holder_scope()` equals `FilesystemHolderScope::ConfigurationStore`.
//!   Decision: exhaustive `match` adds all `4` `IdentityPartitioned { holder_scope: ConfigurationStore, principal_form, optional_deployment_form, max_relative_depth: OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH }` path forms across `{PrincipalIdFormDescriptor::EvmBytes20, PrincipalIdFormDescriptor::ProtocolBytes64} × {None, Some(DeploymentIdFormDescriptor::CanonicalBytes64)}` (`11` path forms total), confines permissions to the `3` strict owner-only forms (`SI-05`), builds the `4` `PublicOrAtRestCiphertext` `AtomicWriteFormDescriptor` entries across `{FileReadWrite, ImmutableReadOnlyFile} × {CreateOrIdempotentMatch, ProvisionalBackupSwap}` (`required_merkle_root_form: None`, `optional_single_use_input: None`, `PublicMultiUse`, `max_payload_bytes: settings.max_io_bytes()`), sets `admitted_single_use_forms` empty, attaches the `6` finality declarations, and validates through `FilesystemDeclaration::try_new`.
//!   Dependency: `OsFilesystemSettings::{holder_scope, max_io_bytes, call_deadline_millis}` from [`crate::settings`], `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `PrincipalIdFormDescriptor` and `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`], and `AtomicWriteFormDescriptor::try_new`, `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemDeclaration::try_new` from [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(FilesystemDeclaration)` bound to `FilesystemIdentifier::Os` and `ConfigurationStore` (or propagates `Err(FilesystemDeclarationError)` unchanged).
//! - `BRANCH-DECLARE-CUSTODY-KEYRING-SCOPE-FULL-CEILING`: Condition: `payload.settings.holder_scope()` equals `FilesystemHolderScope::CustodyKeyringStore` and `payload.settings.max_io_bytes() >= OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH` (`64` bytes).
//!   Decision: exhaustive `match` adds all `4` `IdentityPartitioned` path forms (`11` path forms total), confines permissions to the `3` strict owner-only forms (`SI-05`), and builds the `4` `PublicOrAtRestCiphertext` multi-use write forms across `{FileReadWrite, ImmutableReadOnlyFile} × {CreateOrIdempotentMatch, ProvisionalBackupSwap}` (`required_merkle_root_form: None`, `optional_single_use_input: None`, `PublicMultiUse`, `max_payload_bytes: settings.max_io_bytes()`).
//!   Adds `14` `CustodyProtectedSecret` multi-use write forms (`FileReadWrite × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`, `required_merkle_root_form: None`, `optional_single_use_input: None`, `EncryptedMultiUse`, `max_payload_bytes: settings.max_io_bytes()`) spanning all seven `SecretCustodyClass::CustodyProtected` `SecretFormDescriptor` kinds (`32`-byte `WrappingKey`, `HolderSeed`, `PublisherDerivationSeed`; `64`-byte `IdentitySigningKey`, `PostQuantumAnchorKey`, `RecipientEnvelopeSecret`, `IssuanceSecret`; zero `MemoryOnly` kinds).
//!   Adds `6` `CustodyProtectedSecret` secret-backed single-use write forms (`FileReadWrite × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`, matching `CustodyProtectedSecret { secret_form }`, `required_merkle_root_form: None`, `EncryptedSingleUseClaimOnce`, `max_payload_bytes: settings.max_io_bytes()`, `24` write forms total) and `3` `admitted_single_use_forms` (`Unscoped { WrappingKey { 32 } }`, `AssetScoped { IssuanceSecret { 64 } }`, `EntitlementScoped { IssuanceSecret { 64 } }`), attaches the `6` finality declarations, and validates through `FilesystemDeclaration::try_new`.
//!   Dependency: `OsFilesystemSettings::{holder_scope, max_io_bytes, call_deadline_millis}` from [`crate::settings`], `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], `ExecutionIdempotencyScopeKind::into_scope_kind` and `OutputSlotCustodyMode` from [`boundary_wrappers::idempotency_primitives`], `PrincipalIdFormDescriptor` and `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`], and `AtomicWriteFormDescriptor::try_new`, `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemDeclaration::try_new` from [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(FilesystemDeclaration)` bound to `FilesystemIdentifier::Os` and `CustodyKeyringStore` with `24` atomic-write forms and `3` custody-protected single-use forms (or propagates `Err(FilesystemDeclarationError)` unchanged).
//! - `BRANCH-DECLARE-CUSTODY-KEYRING-SCOPE-LOW-CEILING`: Condition: `payload.settings.holder_scope()` equals `FilesystemHolderScope::CustodyKeyringStore` and `payload.settings.max_io_bytes() < OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH` (`1..=63` bytes).
//!   Decision: adds the `4` `IdentityPartitioned` path forms (`11` total), `3` strict owner-only permissions, and the `4` `PublicOrAtRestCiphertext` multi-use write forms (`{FileReadWrite, ImmutableReadOnlyFile} × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`, `required_merkle_root_form: None`, `optional_single_use_input: None`, `PublicMultiUse`, `max_payload_bytes: settings.max_io_bytes()`).
//!   Gates each `CustodyProtectedSecret` multi-use and secret-backed single-use write form (`FileReadWrite × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`, `required_merkle_root_form: None`, `max_payload_bytes: settings.max_io_bytes()`) and `admitted_single_use_forms` entry by `u64::try_from(declared_byte_length).is_ok_and(|len| len <= settings.max_io_bytes())` (so low `max_io_bytes` settings remain statically valid without violating `SingleUseByteLengthExceedsMaxPayload`), yielding `4` write forms and `0` single-use forms for `1..=31` bytes or `12` write forms and `1` single-use form (`Unscoped { WrappingKey { 32 } }`) for `32..=63` bytes, alongside the `6` finality declarations.
//!   Dependency: `OsFilesystemSettings::{holder_scope, max_io_bytes, call_deadline_millis}` from [`crate::settings`], `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], `ExecutionIdempotencyScopeKind::into_scope_kind` and `OutputSlotCustodyMode` from [`boundary_wrappers::idempotency_primitives`], `PrincipalIdFormDescriptor` and `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`], `u64::try_from`, and `AtomicWriteFormDescriptor::try_new`, `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemDeclaration::try_new` from [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(FilesystemDeclaration)` bound to `FilesystemIdentifier::Os` and `CustodyKeyringStore` narrowed to forms fitting within `settings.max_io_bytes()` (or propagates `Err(FilesystemDeclarationError)` unchanged).
//! - `BRANCH-DECLARE-JOB-AND-IDEMPOTENCY-SCOPE-FULL-CEILING`: Condition: `payload.settings.holder_scope()` equals `FilesystemHolderScope::JobAndIdempotencyStore` and `payload.settings.max_io_bytes() >= VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` (`65` bytes).
//!   Decision: exhaustive `match` adds all `4` `IdentityPartitioned` path forms (`11` total), confines permissions to the `3` strict owner-only forms (`SI-05`), and builds `20` atomic-write forms (`required_merkle_root_form: None`, `max_payload_bytes: settings.max_io_bytes()`): `4` `PublicOrAtRestCiphertext`/`PublicMultiUse` forms (`{FileReadWrite, ImmutableReadOnlyFile} × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`, `optional_single_use_input: None`) plus `2` `PublicOrAtRestCiphertext`/`PublicSingleUseClaimOnce` forms (`FileReadWrite × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`) over `DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor()`.
//!   Adds `8` `CustodyProtectedSecret`/`EncryptedMultiUse` forms (`FileReadWrite × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`, `optional_single_use_input: None`) over `WrappingKey { 32 }`, `HolderSeed { 32 }`, `IdentitySigningKey { 64 }`, and `IssuanceSecret { 64 }`, plus `6` `CustodyProtectedSecret`/`EncryptedSingleUseClaimOnce` forms (`FileReadWrite × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`, matching `CustodyProtectedSecret { secret_form }`) over `Unscoped { WrappingKey { 32 } }`, `AssetScoped { IssuanceSecret { 64 } }`, and `EntitlementScoped { IssuanceSecret { 64 } }` (zero `MemoryOnly` kinds), populates all `4` `admitted_single_use_forms`, attaches the `6` finality declarations with zero `idempotency-store-port` inner selection, and validates through `FilesystemDeclaration::try_new`.
//!   Dependency: `OsFilesystemSettings::{holder_scope, max_io_bytes, call_deadline_millis}` from [`crate::settings`], `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], `ExecutionIdempotencyScopeKind::into_scope_kind` and `OutputSlotCustodyMode` from [`boundary_wrappers::idempotency_primitives`], `PrincipalIdFormDescriptor`, `DeploymentIdFormDescriptor::{CanonicalBytes64, single_use_form_descriptor}`, and `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` from [`protocol_products::deployment_identity`], and `AtomicWriteFormDescriptor::try_new`, `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemDeclaration::try_new` from [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(FilesystemDeclaration)` bound to `FilesystemIdentifier::Os` and `JobAndIdempotencyStore` with `20` atomic-write forms, `4` single-use forms, and zero inner family selections (or propagates `Err(FilesystemDeclarationError)` unchanged).
//! - `BRANCH-DECLARE-JOB-AND-IDEMPOTENCY-SCOPE-LOW-CEILING`: Condition: `payload.settings.holder_scope()` equals `FilesystemHolderScope::JobAndIdempotencyStore` and `payload.settings.max_io_bytes() < VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` (`1..=64` bytes).
//!   Decision: adds the `4` `IdentityPartitioned` path forms (`11` total), `3` strict owner-only permissions, and the `4` `PublicOrAtRestCiphertext`/`PublicMultiUse` write forms (`{FileReadWrite, ImmutableReadOnlyFile} × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`, `required_merkle_root_form: None`, `optional_single_use_input: None`, `max_payload_bytes: settings.max_io_bytes()`).
//!   Gates every `CustodyProtectedSecret` multi-use, secret-backed single-use, and `DeploymentId` public single-use write form (`FileReadWrite × {CreateOrIdempotentMatch, ProvisionalBackupSwap}`, `required_merkle_root_form: None`, `max_payload_bytes: settings.max_io_bytes()`) and `admitted_single_use_forms` entry by `u64::try_from(declared_byte_length).is_ok_and(|len| len <= settings.max_io_bytes())`, yielding `4` write forms / `0` single-use forms for `1..=31` bytes, `10` write forms / `1` single-use form for `32..=63` bytes, or `18` write forms / `3` secret-backed single-use forms at `64` bytes, alongside the `6` finality declarations and zero `idempotency-store-port` inner selection.
//!   Dependency: `OsFilesystemSettings::{holder_scope, max_io_bytes, call_deadline_millis}` from [`crate::settings`], `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], `ExecutionIdempotencyScopeKind::into_scope_kind` and `OutputSlotCustodyMode` from [`boundary_wrappers::idempotency_primitives`], `PrincipalIdFormDescriptor`, `DeploymentIdFormDescriptor::single_use_form_descriptor`, and `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` from [`protocol_products::deployment_identity`], `u64::try_from`, and `AtomicWriteFormDescriptor::try_new`, `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemDeclaration::try_new` from [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(FilesystemDeclaration)` bound to `FilesystemIdentifier::Os` and `JobAndIdempotencyStore` narrowed to forms fitting within `settings.max_io_bytes()` (or propagates `Err(FilesystemDeclarationError)` unchanged).
//! - `BRANCH-DECLARE-PACKAGE-MANAGER-CONFIG-SCOPE`: Condition: `payload.settings.holder_scope()` equals `FilesystemHolderScope::PackageManagerConfigScope`.
//!   Decision: exhaustive `match` uses the `7` base path forms, admits all `4` `PrincipalPermissionFormDescriptor::ALL` postures (including `ProjectConfigReadWrite`), builds the `6` `PublicOrAtRestCiphertext` `AtomicWriteFormDescriptor` entries across `{FileReadWrite, ImmutableReadOnlyFile, ProjectConfigReadWrite} × {CreateOrIdempotentMatch, ProvisionalBackupSwap}` (`required_merkle_root_form: None`, `optional_single_use_input: None`, `PublicMultiUse`, `max_payload_bytes: settings.max_io_bytes()`), sets `admitted_single_use_forms` empty, attaches the `6` finality declarations, and validates through `FilesystemDeclaration::try_new`.
//!   Dependency: `OsFilesystemSettings::{holder_scope, max_io_bytes, call_deadline_millis}` from [`crate::settings`], `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`], and `AtomicWriteFormDescriptor::try_new`, `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemDeclaration::try_new` from [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(FilesystemDeclaration)` bound to `FilesystemIdentifier::Os` and `PackageManagerConfigScope` (or propagates `Err(FilesystemDeclarationError)` unchanged).
//! - `BRANCH-DECLARE-STRICT-AUXILIARY-STORE-SCOPES`: Condition: `payload.settings.holder_scope()` is `FilesystemHolderScope::IpcEndpointDirectory`, `FilesystemHolderScope::LogsAndMetricsStore`, `FilesystemHolderScope::TemporaryDirectory`, or `FilesystemHolderScope::ServiceLifecycleStore`.
//!   Decision: exhaustive `match` uses the `7` base path forms, confines permissions to the `3` strict owner-only forms (`SI-05`, refusing `ProjectConfigReadWrite`), builds the `4` `PublicOrAtRestCiphertext` `AtomicWriteFormDescriptor` entries across `{FileReadWrite, ImmutableReadOnlyFile} × {CreateOrIdempotentMatch, ProvisionalBackupSwap}` (`required_merkle_root_form: None`, `optional_single_use_input: None`, `PublicMultiUse`, `max_payload_bytes: settings.max_io_bytes()`), sets `admitted_single_use_forms` empty, attaches the `6` finality declarations, and validates through `FilesystemDeclaration::try_new`.
//!   Dependency: `OsFilesystemSettings::{holder_scope, max_io_bytes, call_deadline_millis}` from [`crate::settings`], `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`], and `AtomicWriteFormDescriptor::try_new`, `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemDeclaration::try_new` from [`filesystem_port::declaration`].
//!   Outcome: returns `Ok(FilesystemDeclaration)` bound to `FilesystemIdentifier::Os` and the selected strict auxiliary scope (or propagates `Err(FilesystemDeclarationError)` unchanged).
//!
//! Branches (canonical ordering across `DeclareOsFilesystemParams` and `DeclareOsFilesystemPayload`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `DeclareOsFilesystemParams` or `DeclareOsFilesystemPayload` values are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) orders `DeclareOsFilesystemParams` deterministically as a unit value and orders `DeclareOsFilesystemPayload` by `settings` matching `OsFilesystemSettings`'s derived `Ord` from [`crate::settings`].
//!   Dependency: `Ord::cmp` and `OsFilesystemSettings` from [`crate::settings`].
//!   Outcome: returns deterministic `std::cmp::Ordering`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` builders and function mock):
//! - `BRANCH-TEST-SUPPORT-BUILDERS-AND-MOCK`: Condition: unit tests or downstream `test-support` consumers invoke `build_declare_os_filesystem_deps`, `build_declare_os_filesystem_params`, `build_declare_os_filesystem_payload`, or `mock_declare_os_filesystem`.
//!   Decision: constructs valid owned `DeclareOsFilesystemDeps`, `DeclareOsFilesystemParams`, and `DeclareOsFilesystemPayload` values (defaulting `settings` through `build_os_filesystem_settings` from [`crate::settings`]) and returns built defaults from `mock_declare_os_filesystem` by calling `declare_os_filesystem` over built defaults.
//!   Dependency: `build_os_filesystem_settings` from [`crate::settings`] and `declare_os_filesystem`.
//!   Outcome: returns valid owned instances or `DeclareOsFilesystemReturn` carrying the default `FilesystemDeclaration` for `FilesystemIdentifier::Os`.

mod forms;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_config_and_auxiliary;
#[cfg(test)]
mod test_custody_and_idempotency;

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    ContentShardingLayout, FilesystemDeclaration, FilesystemDeclarationParams,
    FilesystemHolderScope, FilesystemOperationKind, FilesystemPathFormDescriptor,
    PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use forms::{
    ALL_CUSTODY_PROTECTED_SECRET_FORMS, JOB_STORE_CUSTODY_SECRET_FORMS,
    PACKAGE_CONFIG_FILE_PERMISSIONS, STRICT_FILE_PERMISSIONS, build_admitted_finality_declarations,
    build_admitted_permission_forms, build_base_path_forms, fits_within_max_io,
    insert_custody_secret_multi_use_writes, insert_custody_secret_single_use_writes,
    insert_identity_partitioned_path_forms, insert_public_multi_use_writes,
};

pub use interface::{
    DeclareOsFilesystemDeps, DeclareOsFilesystemFn, DeclareOsFilesystemParams,
    DeclareOsFilesystemPayload, DeclareOsFilesystemReturn,
    OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH,
    OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH, OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT,
    OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH, OS_FILESYSTEM_MEMBER_IDENTIFIER,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    DeclareOsFilesystemDepsOverrides, DeclareOsFilesystemParamsOverrides,
    DeclareOsFilesystemPayloadOverrides, build_declare_os_filesystem_deps,
    build_declare_os_filesystem_params, build_declare_os_filesystem_payload,
    mock_declare_os_filesystem,
};

/// Constructs the static, vendor-free [`FilesystemDeclaration`] (`FilesystemIdentifier::Os`) for one admitted holder scope (`SI-05`, `PR-04`) with zero OS I/O and zero inner family selections.
///
/// # Examples
///
/// ```
/// // Covers: SI-05, PR-04, BRANCH-DECLARE-PLAINTEXT-CAS-SCOPE, BRANCH-DECLARE-PACKAGE-MANAGER-CONFIG-SCOPE, BRANCH-CLOSED-SET-ORDER
/// // Contract: declare_os_filesystem binds admitted OsFilesystemSettings to a static FilesystemIdentifier::Os declaration for PlaintextCasStore (8 paths, 3 strict permissions, 16 writes) and PackageManagerConfigScope (7 paths, 4 permissions, 6 writes) while Params and Payload derive deterministic Ord.
/// // Arrange: admit PlaintextCasStore and PackageManagerConfigScope OsFilesystemSettings through admit_os_filesystem_settings.
/// // Act: call declare_os_filesystem for both scopes and compare DeclareOsFilesystemParams and DeclareOsFilesystemPayload via Ord.
/// // Assert: OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT is 0; PlaintextCasStore yields identifier Os, holder_scope PlaintextCasStore, 8 paths, 3 permissions, 16 writes, and 6 finality declarations; PackageManagerConfigScope yields 7 paths, 4 permissions including ProjectConfigReadWrite, and 6 writes; Params compare Equal and cas_payload orders Less than pkg_payload.
/// use std::cmp::Ordering;
/// use adapter_filesystem_os::declaration::{
///     DeclareOsFilesystemDeps, DeclareOsFilesystemParams, DeclareOsFilesystemPayload,
///     OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT, declare_os_filesystem,
/// };
/// use adapter_filesystem_os::settings::{
///     AdmitOsFilesystemSettingsDeps, AdmitOsFilesystemSettingsParams, admit_os_filesystem_settings,
/// };
/// use filesystem_port::declaration::{
///     FilesystemHolderScope, FilesystemIdentifier, PrincipalPermissionFormDescriptor,
/// };
///
/// // Arrange
/// let root_dir = if cfg!(windows) {
///     r"C:\chaintorrent-doc\store"
/// } else {
///     "/var/lib/chaintorrent-doc/store"
/// };
/// let cas_settings = admit_os_filesystem_settings(
///     &AdmitOsFilesystemSettingsDeps {},
///     AdmitOsFilesystemSettingsParams {},
///     serde_json::json!({
///         "schema_version": 1,
///         "holder_scope": "plaintext_cas_store",
///         "root_directory": root_dir,
///     }),
/// )?;
/// let pkg_settings = admit_os_filesystem_settings(
///     &AdmitOsFilesystemSettingsDeps {},
///     AdmitOsFilesystemSettingsParams {},
///     serde_json::json!({
///         "schema_version": 1,
///         "holder_scope": "package_manager_config_scope",
///         "root_directory": root_dir,
///     }),
/// )?;
/// let cas_payload = DeclareOsFilesystemPayload {
///     settings: cas_settings,
/// };
/// let pkg_payload = DeclareOsFilesystemPayload {
///     settings: pkg_settings,
/// };
///
/// // Act
/// let cas_decl = declare_os_filesystem(
///     &DeclareOsFilesystemDeps {},
///     DeclareOsFilesystemParams {},
///     cas_payload.clone(),
/// )?;
/// let pkg_decl = declare_os_filesystem(
///     &DeclareOsFilesystemDeps {},
///     DeclareOsFilesystemParams {},
///     pkg_payload.clone(),
/// )?;
///
/// // Assert
/// assert_eq!(OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT, 0);
/// assert_eq!(cas_decl.identifier(), FilesystemIdentifier::Os);
/// assert_eq!(cas_decl.holder_scope(), FilesystemHolderScope::PlaintextCasStore);
/// assert_eq!(cas_decl.admitted_path_forms().len(), 8);
/// assert_eq!(cas_decl.admitted_permission_forms().len(), 3);
/// assert_eq!(cas_decl.admitted_atomic_write_forms().len(), 16);
/// assert_eq!(cas_decl.admitted_finality_declarations().len(), 6);
/// assert_eq!(pkg_decl.admitted_path_forms().len(), 7);
/// assert_eq!(pkg_decl.admitted_permission_forms().len(), 4);
/// assert!(
///     pkg_decl
///         .admitted_permission_forms()
///         .contains(&PrincipalPermissionFormDescriptor::ProjectConfigReadWrite)
/// );
/// assert_eq!(pkg_decl.admitted_atomic_write_forms().len(), 6);
/// assert_eq!(
///     DeclareOsFilesystemParams {}.cmp(&DeclareOsFilesystemParams {}),
///     Ordering::Equal
/// );
/// assert_eq!(cas_payload.cmp(&pkg_payload), Ordering::Less);
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: SI-05, PR-04, BRANCH-DECLARE-CUSTODY-KEYRING-SCOPE-FULL-CEILING, BRANCH-DECLARE-JOB-AND-IDEMPOTENCY-SCOPE-FULL-CEILING
/// // Contract: declare_os_filesystem admits custody-protected multi-use and single-use forms on CustodyKeyringStore (24 writes, 3 single-use) and JobAndIdempotencyStore (20 writes, 4 single-use) when max_io_bytes meets their width ceilings.
/// // Arrange: admit CustodyKeyringStore (max_io_bytes 64) and JobAndIdempotencyStore (max_io_bytes 65) settings.
/// // Act: call declare_os_filesystem for both scopes.
/// // Assert: CustodyKeyringStore yields 24 atomic writes and 3 single-use forms; JobAndIdempotencyStore yields 20 atomic writes and 4 single-use forms.
/// use adapter_filesystem_os::declaration::{
///     DeclareOsFilesystemDeps, DeclareOsFilesystemParams, DeclareOsFilesystemPayload,
///     declare_os_filesystem,
/// };
/// use adapter_filesystem_os::settings::{
///     AdmitOsFilesystemSettingsDeps, AdmitOsFilesystemSettingsParams, admit_os_filesystem_settings,
/// };
///
/// // Arrange
/// let root_dir = if cfg!(windows) {
///     r"C:\chaintorrent-doc\custody"
/// } else {
///     "/var/lib/chaintorrent-doc/custody"
/// };
/// let custody_settings = admit_os_filesystem_settings(
///     &AdmitOsFilesystemSettingsDeps {},
///     AdmitOsFilesystemSettingsParams {},
///     serde_json::json!({
///         "schema_version": 1,
///         "holder_scope": "custody_keyring_store",
///         "root_directory": root_dir,
///         "max_io_bytes": 64,
///     }),
/// )?;
/// let job_settings = admit_os_filesystem_settings(
///     &AdmitOsFilesystemSettingsDeps {},
///     AdmitOsFilesystemSettingsParams {},
///     serde_json::json!({
///         "schema_version": 1,
///         "holder_scope": "job_and_idempotency_store",
///         "root_directory": root_dir,
///         "max_io_bytes": 65,
///     }),
/// )?;
///
/// // Act
/// let custody_decl = declare_os_filesystem(
///     &DeclareOsFilesystemDeps {},
///     DeclareOsFilesystemParams {},
///     DeclareOsFilesystemPayload {
///         settings: custody_settings,
///     },
/// )?;
/// let job_decl = declare_os_filesystem(
///     &DeclareOsFilesystemDeps {},
///     DeclareOsFilesystemParams {},
///     DeclareOsFilesystemPayload {
///         settings: job_settings,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(custody_decl.admitted_atomic_write_forms().len(), 24);
/// assert_eq!(custody_decl.admitted_single_use_forms().len(), 3);
/// assert_eq!(job_decl.admitted_atomic_write_forms().len(), 20);
/// assert_eq!(job_decl.admitted_single_use_forms().len(), 4);
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn declare_os_filesystem(
    deps: &DeclareOsFilesystemDeps,
    params: DeclareOsFilesystemParams,
    payload: DeclareOsFilesystemPayload,
) -> DeclareOsFilesystemReturn {
    let &DeclareOsFilesystemDeps {} = deps;
    let DeclareOsFilesystemParams {} = params;

    let holder_scope = payload.settings.holder_scope();
    let max_io_bytes = payload.settings.max_io_bytes();
    let call_deadline_millis = payload.settings.call_deadline_millis();

    let span = tracing::info_span!(
        "declare_os_filesystem",
        member = OS_FILESYSTEM_MEMBER_IDENTIFIER.name(),
        holder_scope = holder_scope.name(),
    );
    let _entered = span.enter();

    let result = declare_os_filesystem_inner(holder_scope, max_io_bytes, call_deadline_millis);
    match &result {
        Ok(declaration) => {
            tracing::debug!(
                member = OS_FILESYSTEM_MEMBER_IDENTIFIER.name(),
                holder_scope = declaration.holder_scope().name(),
                inner_family_selection_count = OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT,
                path_form_count = declaration.admitted_path_forms().len(),
                permission_form_count = declaration.admitted_permission_forms().len(),
                atomic_write_form_count = declaration.admitted_atomic_write_forms().len(),
                single_use_form_count = declaration.admitted_single_use_forms().len(),
                finality_declaration_count = declaration.admitted_finality_declarations().len(),
                max_supported_io_bytes = declaration.max_supported_io_bytes(),
                max_supported_deadline_millis = declaration.max_supported_deadline_millis(),
                "constructed static OS filesystem member declaration"
            );
        }
        Err(refusal) => {
            tracing::warn!(
                member = OS_FILESYSTEM_MEMBER_IDENTIFIER.name(),
                holder_scope = holder_scope.name(),
                refusal = %refusal,
                "failed to construct static OS filesystem member declaration"
            );
        }
    }
    result
}

fn declare_os_filesystem_inner(
    holder_scope: FilesystemHolderScope,
    max_io_bytes: u64,
    call_deadline_millis: u64,
) -> DeclareOsFilesystemReturn {
    let mut admitted_path_forms = build_base_path_forms(holder_scope);
    let admitted_permission_forms = build_admitted_permission_forms(holder_scope);
    let mut admitted_atomic_write_forms = BTreeSet::new();
    let mut admitted_single_use_forms = BTreeSet::new();

    match holder_scope {
        FilesystemHolderScope::PlaintextCasStore => {
            admitted_path_forms.insert(FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            });
            for root_form in [
                MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                MerkleRootForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                MerkleRootForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            ] {
                insert_public_multi_use_writes(
                    &mut admitted_atomic_write_forms,
                    holder_scope,
                    &STRICT_FILE_PERMISSIONS,
                    Some(root_form),
                    max_io_bytes,
                )?;
            }
        }
        FilesystemHolderScope::CiphertextStore => {
            for object_role in [MerkleObjectRole::Ciphertext, MerkleObjectRole::Sidecar] {
                for commitment_scheme in CommitmentSchemeId::ALL {
                    admitted_path_forms.insert(
                        FilesystemPathFormDescriptor::ContentAddressedMerkle {
                            holder_scope,
                            object_role,
                            commitment_scheme,
                            sharding_layout: ContentShardingLayout::SinglePrefixTier,
                        },
                    );
                }
            }
            for scheme_id in CommitmentSchemeId::ALL {
                for codec_kind in MerkleCodecKind::ALL {
                    for root_form in [
                        MerkleRootForm::Ciphertext {
                            scheme_id,
                            codec_kind,
                        },
                        MerkleRootForm::Sidecar {
                            scheme_id,
                            codec_kind,
                        },
                    ] {
                        insert_public_multi_use_writes(
                            &mut admitted_atomic_write_forms,
                            holder_scope,
                            &STRICT_FILE_PERMISSIONS,
                            Some(root_form),
                            max_io_bytes,
                        )?;
                    }
                }
            }
        }
        FilesystemHolderScope::ConfigurationStore => {
            insert_identity_partitioned_path_forms(&mut admitted_path_forms, holder_scope);
            insert_public_multi_use_writes(
                &mut admitted_atomic_write_forms,
                holder_scope,
                &STRICT_FILE_PERMISSIONS,
                None,
                max_io_bytes,
            )?;
        }
        FilesystemHolderScope::CustodyKeyringStore => {
            insert_identity_partitioned_path_forms(&mut admitted_path_forms, holder_scope);
            insert_public_multi_use_writes(
                &mut admitted_atomic_write_forms,
                holder_scope,
                &STRICT_FILE_PERMISSIONS,
                None,
                max_io_bytes,
            )?;
            insert_custody_secret_multi_use_writes(
                &mut admitted_atomic_write_forms,
                holder_scope,
                &ALL_CUSTODY_PROTECTED_SECRET_FORMS,
                max_io_bytes,
            )?;
            insert_custody_secret_single_use_writes(
                &mut admitted_atomic_write_forms,
                &mut admitted_single_use_forms,
                holder_scope,
                max_io_bytes,
            )?;
        }
        FilesystemHolderScope::JobAndIdempotencyStore => {
            insert_identity_partitioned_path_forms(&mut admitted_path_forms, holder_scope);
            insert_public_multi_use_writes(
                &mut admitted_atomic_write_forms,
                holder_scope,
                &STRICT_FILE_PERMISSIONS,
                None,
                max_io_bytes,
            )?;
            let deployment_single_use =
                DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
            if fits_within_max_io(deployment_single_use.declared_byte_length(), max_io_bytes) {
                admitted_single_use_forms.insert(deployment_single_use);
                for replacement_policy in AtomicTargetReplacementPolicy::ALL {
                    admitted_atomic_write_forms.insert(AtomicWriteFormDescriptor::try_new(
                        AtomicWriteFormDescriptorParams {
                            holder_scope,
                            target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            replacement_policy,
                            payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
                            optional_single_use_input: Some(deployment_single_use),
                            required_merkle_root_form: None,
                            settled_output_custody: OutputSlotCustodyMode::PublicSingleUseClaimOnce,
                            max_payload_bytes: max_io_bytes,
                        },
                    )?);
                }
            }
            insert_custody_secret_multi_use_writes(
                &mut admitted_atomic_write_forms,
                holder_scope,
                &JOB_STORE_CUSTODY_SECRET_FORMS,
                max_io_bytes,
            )?;
            insert_custody_secret_single_use_writes(
                &mut admitted_atomic_write_forms,
                &mut admitted_single_use_forms,
                holder_scope,
                max_io_bytes,
            )?;
        }
        FilesystemHolderScope::PackageManagerConfigScope => {
            insert_public_multi_use_writes(
                &mut admitted_atomic_write_forms,
                holder_scope,
                &PACKAGE_CONFIG_FILE_PERMISSIONS,
                None,
                max_io_bytes,
            )?;
        }
        FilesystemHolderScope::IpcEndpointDirectory
        | FilesystemHolderScope::LogsAndMetricsStore
        | FilesystemHolderScope::TemporaryDirectory
        | FilesystemHolderScope::ServiceLifecycleStore => {
            insert_public_multi_use_writes(
                &mut admitted_atomic_write_forms,
                holder_scope,
                &STRICT_FILE_PERMISSIONS,
                None,
                max_io_bytes,
            )?;
        }
    }

    let admitted_finality_declarations = build_admitted_finality_declarations()?;

    FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: OS_FILESYSTEM_MEMBER_IDENTIFIER,
        holder_scope,
        admitted_operations: BTreeSet::from(FilesystemOperationKind::ALL),
        admitted_path_forms,
        admitted_permission_forms,
        admitted_atomic_write_forms,
        admitted_single_use_forms,
        admitted_finality_declarations,
        max_supported_io_bytes: max_io_bytes,
        max_supported_deadline_millis: call_deadline_millis,
    })
}
