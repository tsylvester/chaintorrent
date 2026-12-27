//! Static `CasMemberDeclaration` for `CasIdentifier::Filesystem` (`ZeroSymlinks`, `IndependentFromSeedHostObligations`, `LocalRetainedZeroRemoteZeroAuth`, `Compensable` and `Resumable` finality modes) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`cas_port::declaration`].
//!
//! This pre-fold adapter-declaration folder depends strictly inward on [`crate::settings`], shared-product boundary wrappers, protocol product descriptors, and [`cas_port::declaration`] with zero process-boundary dependencies.
//! It publishes the static and settings-bound `CasMemberDeclaration` for `CasIdentifier::Filesystem` ahead of the DAG fold, committing universal Option C1 `64`-byte (`512`-bit) `CT-MERKLE-512-4K-V1` `PlaintextPublic` roots across both canonical codecs (`PR-04`, `PR-06`), enforcing zero-symlink plaintext storage and zero secret ingress (`PR-04`), isolating plaintext quota and unpinned eviction from `seed-host-port` ciphertext obligations while tracking live-project pins and non-re-authorizable eviction warnings (`PR-05`), and serving retained local CAS hits with zero swarm access, zero chain access, zero entitlement acquisition, and zero decryption authorization (`PR-06`).
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::merkle_commitment`]
//! - [`cas_port::declaration`]
//!
//! Requirements:
//! - `PR-04`
//! - `PR-05`
//! - `PR-06`
//!
//! Architectural surface and owned types:
//! - Static member-identity, policy, and custody constants:
//!   - `FILESYSTEM_CAS_IDENTIFIER` (`CasIdentifier::Filesystem` from [`cas_port::declaration`]): fixed family member identifier for the local atomic temp-then-rename filesystem CAS adapter.
//!   - `FILESYSTEM_CAS_OUTCOME_RECORD_VERSION` (`SettlementOutcomeRecordVersion::V1` from [`boundary_wrappers::idempotency_primitives`]): additive settlement outcome-record envelope version emitted for durable saga custody.
//!   - `FILESYSTEM_CAS_INNER_SELECTION_POLICY` (`CasInnerSelectionPolicy::ProcessBoundaryLeafAdapter` from [`cas_port::declaration`]): declares that this adapter is a process-boundary leaf member over injected OS/storage/hashing ports rather than selecting nested `cas-port` members.
//!   - `FILESYSTEM_CAS_ADMITS_PUBLIC_SINGLE_USE_INPUT` (`true`): declares admission of bounded non-secret `SingleUseFormDescriptor::PublicUnscoped` CAS tickets from [`boundary_wrappers::single_use_wrapper`] while refusing all `SingleUsePayloadKind::Secret` forms (`PR-04`).
//! - Owned parameter structs (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`):
//!   - `FilesystemCasDeclarationForSettingsParams<'a> { pub settings: &'a FilesystemCasSettings }` borrowing validated holder-scoped settings from [`crate::settings`] to derive a settings-bound `CasMemberDeclaration` for the DAG fold.
//!   - `FilesystemCasSingleUseTicketCheckParams { pub ticket_form: SingleUseFormDescriptor }` carrying a candidate `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`] for pre-admission secret-exclusion and byte-bound validation (`PR-04`).
//! - Cohesive declaration constructors and single-use ticket admission helper:
//!   - `filesystem_cas_operation_table() -> CasCohesiveOperationTable`: infallibly builds the cohesive eight-operation `CasCohesiveOperationTable` from [`cas_port::declaration`]:
//!     - `commit_artifact`, `pin_project`, and `unpin_project`: `CasValidPrimaryIrreversibleParams` with `execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall`, `crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey`, and `finality_profile: CasPrimaryFinalityProfile::CompensableAndResumable { refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly }` (atomic temp-then-rename commits and live-project pin updates validate roots, zero-symlink rules, and quota ceilings prior to durable rename, keeping post-admission refusals pre-effect while supporting both `Compensable` and `Resumable` finality across `StageExecution` and `InnerFamilyCall` scopes; `PR-04`, `PR-05`).
//!     - `finalize_commit`: `CasValidFinalizerOperationParams { crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey, can_raise_post_admission_refusal: true }` (`Resumable` finality in `{ExecutionIdempotencyScopeKind::SagaFinalizer}`; `PR-04`).
//!     - `compensate_commit`: `CasValidCompensationOperationParams { crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey, can_raise_post_admission_refusal: true }` (`Resumable` finality in `{ExecutionIdempotencyScopeKind::SagaCompensation}`; `PR-04`).
//!     - `serve_hit`: `CasValidReadOnlyOperationParams { can_raise_post_admission_refusal: true }` (side-effect-free local hit serving with zero remote, chain, or authorization calls; `PR-06`).
//!     - `enforce_quota_eviction`: `CasValidEvictionOperationParams { execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall, crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey, can_raise_post_admission_refusal: true }` (`Resumable` unpinned eviction preserving obligated ciphertext and flagging non-re-authorizable plaintext evictions; `PR-05`).
//!     - `inspect_cache_policy`: `CasValidReadOnlyOperationParams { can_raise_post_admission_refusal: true }` (side-effect-free policy status inspection; `PR-05`).
//!   - `filesystem_cas_member_declaration() -> CasMemberDeclaration`: infallibly constructs the static default `CasMemberDeclaration` via `CasMemberDeclaration::from_cohesive`:
//!     - `accepted_root_forms`: `CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind: MerkleCodecKind::FieldFrame }` and `CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind: MerkleCodecKind::EvmAbi }` over [`protocol_products::merkle_commitment`] (`PR-04`, `PR-06`).
//!     - `accepted_pin_forms`: all three `CasPinFormDescriptor::ALL` variants (`Unpinned`, `LiveProjectPinned`, `LiveProjectUnpin`; `PR-05`).
//!     - `accepted_quota_modes`: both `CasQuotaMode::ALL` variants (`UnboundedRetention`, `BoundedBytes`; `PR-05`).
//!     - `accepted_eviction_forms`: all three `CasEvictionFormDescriptor::ALL` variants (`RefuseOnQuotaExceeded`, `EvictUnpinnedLeastRecentlyUsedWithWarning`, `EvictReauthorizableUnpinnedOnly`; `PR-05`).
//!     - `provenance_profile`: `CasProvenanceAcceptanceProfile::UpstreamAndAuthorizedDecryption` with primary `DeploymentIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`] and empty additional deployment-id forms (`PR-04`, `PR-05`, `PR-06`).
//!     - Policy and custody guarantees: `CasZeroSymlinkGuarantee::ZeroSymlinks` (`PR-04`), `CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations` (`PR-05`), `CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth` (`PR-06`), and `CasPublicOutputCustodyGuarantee::PublicMultiUse` (matching `OutputSlotCustodyMode::PublicMultiUse` from [`boundary_wrappers::idempotency_primitives`]).
//!     - `max_tarball_byte_length`: `CasTarballByteLimit::from_preset(CasTarballLimitPresetParams { preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET })` from [`crate::settings`] and [`cas_port::declaration`] (`PR-04`).
//!     - `required_slot_relations`: all five `CasCrossSlotRelation::ALL` relations (`RootOutboardAndSliceShareCtMerkle512PublicCodec`, `AuthorizedDecryptionCarriesAcceptedDeploymentIdForm`, `LiveProjectPinCarriesNonZeroProjectId`, `BoundedQuotaAdmitsDeclaredTarballCeiling`, `SingleUseSlotRestrictsToPublicUnscoped`).
//!   - `filesystem_cas_member_declaration_for_settings(params: FilesystemCasDeclarationForSettingsParams<'_>) -> CasMemberDeclaration`: infallibly constructs the settings-bound `CasMemberDeclaration` via `CasMemberDeclaration::from_cohesive`, narrowing `accepted_quota_modes` strictly to `{params.settings.quota_form().mode()}` and `accepted_eviction_forms` strictly to `{params.settings.eviction_form()}` while binding `max_tarball_byte_length` to `params.settings.max_tarball_byte_limit()` so the DAG fold rejects any stage plan whose requested quota mode, eviction policy, or tarball ceiling conflicts with the admitted `FilesystemCasSettings` (`PR-04`, `PR-05`, `PR-06`).
//!   - `filesystem_cas_admits_single_use_ticket_form(params: FilesystemCasSingleUseTicketCheckParams) -> CasSingleUseSlotCheckReturn`: delegates to `CasInputSlotForms::validate_single_use_slot` from [`cas_port::declaration`] to refuse any `SingleUsePayloadKind::Secret` descriptor carrying a `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] or any out-of-bounds `PublicUnscoped` descriptor before plaintext CAS execution (`PR-04`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `<Type>Overrides` and `build_<type>` builders for every owned parameter struct (`FilesystemCasDeclarationForSettingsParamsOverrides` and `build_filesystem_cas_declaration_for_settings_params` taking handed `&'a FilesystemCasSettings` ahead of overrides; `FilesystemCasSingleUseTicketCheckParamsOverrides` and `build_filesystem_cas_single_use_ticket_check_params`).
//!
//! Branches (`filesystem_cas_operation_table`):
//! - `BRANCH-OPERATION-TABLE-COHESIVE`: Condition: invoked to construct the `CasIdentifier::Filesystem` cohesive operation table.
//!   Decision: builds all eight `CasOperationKind` entries with `CompensableAndResumable { refusal_profile: PreEffectRefusalOnly }` and `StageAndInnerFamilyCall` on `commit_artifact`, `pin_project`, and `unpin_project`, `Resumable` saga-scoped entries on `finalize_commit`, `compensate_commit`, and `enforce_quota_eviction`, `DeduplicatedByContentRootAndKey` across every irreversible operation, and read-only entries on `serve_hit` and `inspect_cache_policy` (`PR-04`, `PR-05`, `PR-06`).
//!   Dependency: none.
//!   Outcome: returns `CasCohesiveOperationTable` covering all eight CAS operations.
//!
//! Branches (`filesystem_cas_member_declaration`):
//! - `BRANCH-STATIC-MEMBER-DECLARATION`: Condition: invoked for static pre-fold declaration inspection of `CasIdentifier::Filesystem`.
//!   Decision: populates `CasCohesiveMemberDeclarationParams` with `FILESYSTEM_CAS_IDENTIFIER`, both `CasRootFormDescriptor::ALL` `CtMerkle512PlaintextPublic` codecs (`FieldFrame` and `EvmAbi` from [`protocol_products::merkle_commitment`]), all `CasPinFormDescriptor::ALL`, `CasQuotaMode::ALL`, and `CasEvictionFormDescriptor::ALL` variants, `UpstreamAndAuthorizedDecryption` over `DeploymentIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`], `ZeroSymlinks`, `IndependentFromSeedHostObligations`, `LocalRetainedZeroRemoteZeroAuth`, `PublicMultiUse`, `FILESYSTEM_CAS_ADMITS_PUBLIC_SINGLE_USE_INPUT`, `DEFAULT_CAS_TARBALL_LIMIT_PRESET` from [`crate::settings`], all five `CasCrossSlotRelation::ALL` relations, `FILESYSTEM_CAS_INNER_SELECTION_POLICY`, `FILESYSTEM_CAS_OUTCOME_RECORD_VERSION` from [`boundary_wrappers::idempotency_primitives`], and `filesystem_cas_operation_table()`, delegating to `CasMemberDeclaration::from_cohesive`.
//!   Dependency: `CasTarballByteLimit::from_preset` and `CasMemberDeclaration::from_cohesive` from [`cas_port::declaration`], and `filesystem_cas_operation_table`.
//!   Outcome: returns the static `CasMemberDeclaration` for `CasIdentifier::Filesystem`.
//!
//! Branches (`filesystem_cas_member_declaration_for_settings`):
//! - `BRANCH-SETTINGS-DECLARATION-UNBOUNDED-QUOTA`: Condition: `params.settings.quota_form()` is `CasQuotaFormDescriptor::UnboundedRetention`.
//!   Decision: reads `member_identifier`, `quota_form().mode()` (`CasQuotaMode::UnboundedRetention`), `eviction_form`, and `max_tarball_byte_limit` from `params.settings`, narrows `accepted_quota_modes` to `{CasQuotaMode::UnboundedRetention}` and `accepted_eviction_forms` to `{params.settings.eviction_form()}`, preserves all root, pin, provenance, policy-guarantee (`PR-04`, `PR-05`, `PR-06`), single-use, slot-relation, inner-selection, outcome-version, and cohesive operation settings, and delegates to `CasMemberDeclaration::from_cohesive`.
//!   Dependency: `FilesystemCasSettings::{member_identifier, quota_form, eviction_form, max_tarball_byte_limit}` from [`crate::settings`], `CasQuotaFormDescriptor::mode` and `CasMemberDeclaration::from_cohesive` from [`cas_port::declaration`], and `filesystem_cas_operation_table`.
//!   Outcome: returns `CasMemberDeclaration` bound to unbounded retention, the configured eviction policy, and the configured tarball ceiling.
//! - `BRANCH-SETTINGS-DECLARATION-BOUNDED-QUOTA`: Condition: `params.settings.quota_form()` is `CasQuotaFormDescriptor::BoundedBytes { .. }`.
//!   Decision: reads `member_identifier`, `quota_form().mode()` (`CasQuotaMode::BoundedBytes`), `eviction_form`, and `max_tarball_byte_limit` from `params.settings`, narrows `accepted_quota_modes` to `{CasQuotaMode::BoundedBytes}` and `accepted_eviction_forms` to `{params.settings.eviction_form()}`, preserves all root, pin, provenance, policy-guarantee (`PR-04`, `PR-05`, `PR-06`), single-use, slot-relation, inner-selection, outcome-version, and cohesive operation settings, and delegates to `CasMemberDeclaration::from_cohesive`.
//!   Dependency: `FilesystemCasSettings::{member_identifier, quota_form, eviction_form, max_tarball_byte_limit}` from [`crate::settings`], `CasQuotaFormDescriptor::mode` and `CasMemberDeclaration::from_cohesive` from [`cas_port::declaration`], and `filesystem_cas_operation_table`.
//!   Outcome: returns `CasMemberDeclaration` bound to bounded-byte retention, the configured eviction policy, and the configured tarball ceiling.
//!
//! Branches (`filesystem_cas_admits_single_use_ticket_form`):
//! - `BRANCH-TICKET-FORM-REFUSE-SECRET`: Condition: `params.ticket_form` is `SingleUseFormDescriptor::Unscoped { .. }`, `AssetScoped { .. }`, or `EntitlementScoped { .. }` (`SingleUsePayloadKind::Secret`, carrying a `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]).
//!   Decision: populates `CasInputSlotForms` with `single_use_ticket_form: Some(params.ticket_form)` and delegates to `CasInputSlotForms::validate_single_use_slot`, refusing secret-backed single-use forms so secret material never enters plaintext CAS (`PR-04`).
//!   Dependency: `CasInputSlotForms::validate_single_use_slot` from [`cas_port::declaration`].
//!   Outcome: returns `Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas { actual_form: params.ticket_form })`.
//! - `BRANCH-TICKET-FORM-REFUSE-OUT-OF-BOUNDS`: Condition: `params.ticket_form` is `SingleUseFormDescriptor::PublicUnscoped { declared_byte_length, .. }` with `declared_byte_length < MIN_SINGLE_USE_BYTE_LENGTH` or `declared_byte_length > MAX_SINGLE_USE_BYTE_LENGTH`.
//!   Decision: populates `CasInputSlotForms` with `single_use_ticket_form: Some(params.ticket_form)` and delegates to `CasInputSlotForms::validate_single_use_slot`, refusing out-of-bounds public single-use ticket descriptors.
//!   Dependency: `CasInputSlotForms::validate_single_use_slot` from [`cas_port::declaration`].
//!   Outcome: returns `Err(CasDeclarationError::SingleUseByteLengthOutOfBounds { declared_byte_length, min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH, max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH })`.
//! - `BRANCH-TICKET-FORM-ADMIT-PUBLIC`: Condition: `params.ticket_form` is `SingleUseFormDescriptor::PublicUnscoped { declared_byte_length, .. }` with `declared_byte_length` within `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
//!   Decision: populates `CasInputSlotForms` with `single_use_ticket_form: Some(params.ticket_form)` and delegates to `CasInputSlotForms::validate_single_use_slot`, admitting bounded non-secret single-use ticket form (`PR-04`).
//!   Dependency: `CasInputSlotForms::validate_single_use_slot` from [`cas_port::declaration`].
//!   Outcome: returns `Ok(Some(params.ticket_form))`.
