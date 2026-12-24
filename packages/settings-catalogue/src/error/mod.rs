//! Uniquely owned, secret-free `SettingsCatalogueError`, closed `XA-04` capability and non-bypass recovery-action classifications, validated coinciding `ST-02` store-root pairs, optional transactional failure context, pre-effect single-use recovery, and preserved inner `StorageError` chains over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`storage_port::declaration`], and [`storage_port::error`].
//!
//! This shared-intake error folder sits immediately above [`crate::declaration`] inside `settings-catalogue` with zero sibling-folder dependencies beyond [`crate::declaration`] and zero process-boundary, `canonical-codec`, algebraic-capability, concrete, or adapter dependencies.
//! It owns the typed failure surface consumed by sibling `settings-catalogue` folders (`admission`, `document_codec`, `catalogue`) and downstream callers (`apps/installer`, `apps/daemon`, `apps/cli`, `apps/desktop`, `shells/vscode-extension`) so every invalid setting, protocol-fixed override, coinciding `ST-02` store root, specification-forbidden setting, `XA-02` control-principal or local-presence refusal, `PCN-CACHE-ONLY-MODE` conflict, reserved unavailable `account-link` edit attempt, secret-bearing or over-ceiling document intake failure, backup/migration refusal, or underlying `storage-port` refusal surfaces intact as a uniquely owned, pointer-sized (`std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes), `!Clone`, `!Copy`, `Send + Sync + 'static` value (zero `Arc` or `Rc`).
//! Every surfaced error identifies the failed capability and a safe non-bypass recovery action without exposing secret bytes or suggesting insecure bypasses.
//!
//! Requirements:
//! - `ST-03`
//! - `ST-08`
//! - `XA-04@v2`
//!
//! Architectural surface and owned types (zero production `Default` implementations; zero raw secret, key, seed, or credential bytes; zero error codes; zero wildcard match arms over closed sets):
//! - Named signature borrow and return aliases (`interface.rs`, keeping composed generics and trait objects out of function signatures):
//!   - `OptionalStdErrorSource<'a>` (`Option<&'a (dyn std::error::Error + 'static)>`).
//!   - `CoincidingStoreRootsPairTryNewReturn` (`Result<CoincidingStoreRootsPair, SettingsErrorConstructionReason>`).
//!   - `SettingsCatalogueFailureContextTryNewReturn` (`Result<SettingsCatalogueFailureContext, SettingsErrorConstructionReason>`).
//!   - `SettingsCatalogueErrorTryNewReturn` (`Result<SettingsCatalogueError, SettingsErrorConstructionError>`).
//! - Closed diagnostic and `XA-04` classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each declaring `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` (declaring zero wire codes and zero byte or text decoders because errors are strictly in-memory diagnostic and control-plane values rendered at UI and direct-instrumentation boundaries, never persisted or reconstructed from outcome records):
//!   - `SettingsCapabilityKind` (`ALL: [Self; 6]`) identifying the failed capability for `XA-04`:
//!     `CatalogueDeclaration` (`"catalogue_declaration"`), `SettingsAdmission` (`"settings_admission"`), `AuthorizationAndPresence` (`"authorization_and_presence"`), `DocumentCodec` (`"document_codec"`), `StoreRootMigration` (`"store_root_migration"`), and `CatalogueStorage` (`"catalogue_storage"`).
//!   - `SettingsRecoveryAction` (`ALL: [Self; 12]`) identifying the safe non-bypass recovery action for `XA-04` without suggesting insecure bypasses:
//!     `UseDeclaredSettingValue` (`"use_declared_setting_value"`), `KeepProtocolFixedValue` (`"keep_protocol_fixed_value"`), `ChooseDistinctStoreRootPaths` (`"choose_distinct_store_root_paths"`), `RemoveForbiddenSetting` (`"remove_forbidden_setting"`), `AuthenticateAsControlPrincipal` (`"authenticate_as_control_principal"`), `ConfirmLocalPresence` (`"confirm_local_presence"`), `DisableCacheOnlyModeFirst` (`"disable_cache_only_mode_first"`), `AcknowledgeReservedUnavailableItem` (`"acknowledge_reserved_unavailable_item"`), `ProvideValidVersionedDocument` (`"provide_valid_versioned_document"`), `CreateOrSelectValidBackup` (`"create_or_select_valid_backup"`), `ProvideValidMigrationPlan` (`"provide_valid_migration_plan"`), and `InspectStorageAndRetry` (`"inspect_storage_and_retry"`).
//!   - `SettingsCatalogueRefusalKind` (`ALL: [Self; 16]`) classifying every top-level refusal cause:
//!     `ProtocolFixedOverride` (`"protocol_fixed_override"`), `DeclarationValidation` (`"declaration_validation"`), `ConstraintViolation` (`"constraint_violation"`), `CoincidingStoreRoots` (`"coinciding_store_roots"`), `ForbiddenSetting` (`"forbidden_setting"`), `ControlPrincipalRequired` (`"control_principal_required"`), `LocalPresenceRequired` (`"local_presence_required"`), `CacheOnlyModeConflict` (`"cache_only_mode_conflict"`), `ReservedUnavailableConsentItem` (`"reserved_unavailable_consent_item"`), `SecretMaterialRefused` (`"secret_material_refused"`), `DocumentCeilingExceeded` (`"document_ceiling_exceeded"`), `UnsupportedDocumentVersion` (`"unsupported_document_version"`), `DocumentParseFailure` (`"document_parse_failure"`), `BackupRestoreRefused` (`"backup_restore_refused"`), `MigrationPlanRefused` (`"migration_plan_refused"`), and `StorageFailure` (`"storage_failure"`).
//!     Exposes `const fn capability(self) -> SettingsCapabilityKind`, `const fn recovery_action(self) -> SettingsRecoveryAction`, and `const fn preserves_no_side_effect_guarantee(self) -> bool` (`true` on all fifteen pre-effect refusal kinds; `false` on `StorageFailure`, where side-effect status is determined by the preserved `StorageError::disposition()`):
//!     - `ProtocolFixedOverride` -> `(CatalogueDeclaration, KeepProtocolFixedValue)`; `DeclarationValidation` -> `(CatalogueDeclaration, UseDeclaredSettingValue)`; `ConstraintViolation` -> `(SettingsAdmission, UseDeclaredSettingValue)`; `CoincidingStoreRoots` -> `(SettingsAdmission, ChooseDistinctStoreRootPaths)`; `ForbiddenSetting` -> `(SettingsAdmission, RemoveForbiddenSetting)`; `ControlPrincipalRequired` -> `(AuthorizationAndPresence, AuthenticateAsControlPrincipal)`; `LocalPresenceRequired` -> `(AuthorizationAndPresence, ConfirmLocalPresence)`; `CacheOnlyModeConflict` -> `(SettingsAdmission, DisableCacheOnlyModeFirst)`.
//!     - `ReservedUnavailableConsentItem` -> `(SettingsAdmission, AcknowledgeReservedUnavailableItem)`; `SecretMaterialRefused` -> `(SettingsAdmission, RemoveForbiddenSetting)`; `DocumentCeilingExceeded`, `UnsupportedDocumentVersion`, and `DocumentParseFailure` -> `(DocumentCodec, ProvideValidVersionedDocument)`; `BackupRestoreRefused` -> `(CatalogueStorage, CreateOrSelectValidBackup)`; `MigrationPlanRefused` -> `(StoreRootMigration, ProvideValidMigrationPlan)`; `StorageFailure` -> `(CatalogueStorage, InspectStorageAndRetry)`.
//!   - `SettingsConstraintViolationKind` (`ALL: [Self; 12]`) classifying catalogue constraint refusals (`ST-03`):
//!     `ValueDomainMismatch` (`"value_domain_mismatch"`), `OutOfBounds` (`"out_of_bounds"`), `LooserLocalSettlementTier` (`"looser_local_settlement_tier"`), `EmptyRequiredMemberSet` (`"empty_required_member_set"`), `QuorumEndpointListInvalid` (`"quorum_endpoint_list_invalid"`), `InvalidStoreRootPath` (`"invalid_store_root_path"`), `InvalidEndpointOrRegistryUrl` (`"invalid_endpoint_or_registry_url"`), `ScheduleWindowCollectionInvalid` (`"schedule_window_collection_invalid"`), `ImmutableInformationalSetting` (`"immutable_informational_setting"`), `ObligatedHoldingProtectionViolation` (`"obligated_holding_protection_violation"`), `RootDeviceOnlySetting` (`"root_device_only_setting"`), and `IncompatibleCompositionPolicy` (`"incompatible_composition_policy"`).
//!   - `CacheOnlyConflictKind` (`ALL: [Self; 4]`) classifying `PCN-CACHE-ONLY-MODE` invariant conflicts:
//!     `AutomaticGrantRequestsEnabled` (`"automatic_grant_requests_enabled"`), `CiphertextPrefetchEnabled` (`"ciphertext_prefetch_enabled"`), `NetworkOrChainActivityEnabled` (`"network_or_chain_activity_enabled"`), and `IdentityOperationDisallowed` (`"identity_operation_disallowed"`).
//!   - `SettingsDocumentParseFailureKind` (`ALL: [Self; 9]`) classifying secret-free JSON settings document intake and export failures (`ST-03`):
//!     `EmptyDocument` (`"empty_document"`), `MalformedJsonSyntax` (`"malformed_json_syntax"`), `NonObjectRoot` (`"non_object_root"`), `MissingRequiredField` (`"missing_required_field"`), `UnexpectedFieldType` (`"unexpected_field_type"`), `UnknownSettingKey` (`"unknown_setting_key"`), `DuplicateSettingKey` (`"duplicate_setting_key"`), `InvalidIdentifierSpelling` (`"invalid_identifier_spelling"`), and `SerializationFailed` (`"serialization_failed"`).
//!   - `SettingsBackupRefusalKind` (`ALL: [Self; 3]`) classifying exact backup-restore refusals:
//!     `BackupNotFound` (`"backup_not_found"`), `BackupRecordMalformed` (`"backup_record_malformed"`), and `UnsupportedBackupSchemaVersion` (`"unsupported_backup_schema_version"`).
//!   - `SettingsMigrationRefusalKind` (`ALL: [Self; 4]`) classifying repointable store-root migration plan refusals:
//!     `SettingNotStoreRoot` (`"setting_not_store_root"`), `TargetMatchesCurrentPath` (`"target_matches_current_path"`), `MissingMigrationTicket` (`"missing_migration_ticket"`), and `MigrationTicketFormMismatch` (`"migration_ticket_form_mismatch"`).
//!   - `SettingsSingleUseInputKind` (`ALL: [Self; 2]`) classifying move-only single-use inputs recovered on pre-effect settings or migration refusal:
//!     `PresenceConfirmationNonce` (`"presence_confirmation_nonce"`) and `StoreRootMigrationTicket` (`"store_root_migration_ticket"`).
//!   - `DistinctStoreRootPair` (`ALL: [Self; 15]`) enumerating every unordered distinct pair of `ST-02` `StorageRootIdentifier` values in strictly ascending derived `Ord` order so production store-root collision checks construct `CoincidingStoreRootsPair` infallibly without `try_new`:
//!     `ConfigurationAndPlaintextCas` (`"configuration_and_plaintext_cas"`), `ConfigurationAndOwnedCiphertext` (`"configuration_and_owned_ciphertext"`), `ConfigurationAndJobStore` (`"configuration_and_job_store"`), `ConfigurationAndLogsAndMetrics` (`"configuration_and_logs_and_metrics"`), `ConfigurationAndTemporary` (`"configuration_and_temporary"`), `PlaintextCasAndOwnedCiphertext` (`"plaintext_cas_and_owned_ciphertext"`), `PlaintextCasAndJobStore` (`"plaintext_cas_and_job_store"`), and `PlaintextCasAndLogsAndMetrics` (`"plaintext_cas_and_logs_and_metrics"`).
//!     `PlaintextCasAndTemporary` (`"plaintext_cas_and_temporary"`), `OwnedCiphertextAndJobStore` (`"owned_ciphertext_and_job_store"`), `OwnedCiphertextAndLogsAndMetrics` (`"owned_ciphertext_and_logs_and_metrics"`), `OwnedCiphertextAndTemporary` (`"owned_ciphertext_and_temporary"`), `JobStoreAndLogsAndMetrics` (`"job_store_and_logs_and_metrics"`), `JobStoreAndTemporary` (`"job_store_and_temporary"`), and `LogsAndMetricsAndTemporary` (`"logs_and_metrics_and_temporary"`).
//! - Validated coinciding `ST-02` store-root collision pair `CoincidingStoreRootsPair` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`):
//!   - Holds private validated `distinct_pair: DistinctStoreRootPair`, `lower_root: StorageRootIdentifier`, `higher_root: StorageRootIdentifier` (from [`storage_port::declaration`]), `lower_setting: SettingIdentifier`, and `higher_setting: SettingIdentifier` (from [`crate::declaration`]), keeping `distinct_pair` total with zero unreachable panics or fallback arms.
//!   - Pairs boundary validation `CoincidingStoreRootsPair::try_new(params: CoincidingStoreRootsPairConstructorParams) -> CoincidingStoreRootsPairTryNewReturn` (`CoincidingStoreRootsPairConstructorParams { pub first_root: StorageRootIdentifier, pub second_root: StorageRootIdentifier }`, refusing `first_root == second_root` and canonicalizing `(lower_root, higher_root)` in strictly ascending `StorageRootIdentifier` `Ord` order so symmetric collision reports compare and render deterministically regardless of inspection order) with infallible `CoincidingStoreRootsPair::from_distinct_pair(params: DistinctStoreRootPairParams) -> CoincidingStoreRootsPair` (`DistinctStoreRootPairParams { pub pair: DistinctStoreRootPair }`, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) so downstream `admission` constructs collision pairs directly over `DistinctStoreRootPair::ALL` with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   - Exposes total bijective `const fn setting_for_storage_root(root: StorageRootIdentifier) -> SettingIdentifier` (`Configuration` -> `ConfigDirectoryRoot`, `PlaintextCas` -> `PlaintextCasRoot`, `OwnedCiphertext` -> `CiphertextStoreRoot`, `JobStore` -> `JobStoreRoot`, `LogsAndMetrics` -> `LogsAndMetricsRoot`, `Temporary` -> `TemporaryRoot`) and `const fn storage_root_for_setting(setting: SettingIdentifier) -> Option<StorageRootIdentifier>` (avoiding any `platform-paths-port` dependency in this error folder), plus `const fn` getters (`lower_root`, `higher_root`, `lower_setting`, `higher_setting`, `distinct_pair`).
//! - Move-only single-use pre-effect recovery union `SettingsSingleUseRecoveryInput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) and closed secret-free descriptor `SettingsSingleUseRecoveryDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `SettingsSingleUseRecoveryInput` enumerates `PresenceConfirmationNonce(SingleUseWrapper)` (from [`boundary_wrappers::single_use_wrapper`]) and `StoreRootMigrationTicket(SingleUseStorageCheckpointTicket)` (from [`storage_port::declaration`]), paired with `SettingsSingleUseRecoveryDescriptor` (`PresenceConfirmationNonce { single_use_form: SingleUseFormDescriptor }`, `StoreRootMigrationTicket { checkpoint_form: StorageCheckpointForm, single_use_form: SingleUseFormDescriptor }`).
//!   - Exposes `const fn kind(&self) -> SettingsSingleUseInputKind`, `descriptor(&self) -> SettingsSingleUseRecoveryDescriptor`, `single_use_form_descriptor(&self) -> SingleUseFormDescriptor`, `secret_form(&self) -> Option<SecretFormDescriptor>`, and `custody_class(&self) -> Option<SecretCustodyClass>` (over [`boundary_wrappers::secret_wrapper`]), form-descriptor-only `Debug` and `Display` (never reading or emitting wrapped payload bytes), and `PartialEq` plus `Eq` across all build configurations (comparing closed `SettingsSingleUseRecoveryDescriptor` outside `test`/`test-support` so production error equality never reads secret or nonce payloads, and delegating to constant-time `SingleUseWrapper::eq` and `SingleUseStorageCheckpointTicket::eq` under `#[cfg(any(test, feature = "test-support"))]`).
//! - Closed coherent scope sum `SettingsCatalogueFailureScope` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and validated secret-free optional failure context `SettingsCatalogueFailureContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`):
//!   - `SettingsCatalogueFailureScope` enumerates `Unscoped { scope: Option<SettingScopeIdentifier>, consent_item: Option<ConsentItemIdentifier>, store_root: Option<StorageRootIdentifier> }` and `Setting(SettingIdentifier)` so every coherent `(setting, scope, consent_item, store_root)` combination holds by construction.
//!   - `SettingsCatalogueFailureContext` keeps private `setting: Option<SettingIdentifier>`, `scope: Option<SettingScopeIdentifier>`, `surface: Option<SettingsSurfaceIdentifier>`, `consent_item: Option<ConsentItemIdentifier>`, `consent_operation: Option<ConsentTraceOperationKind>` (from [`crate::declaration`]), `store_root: Option<StorageRootIdentifier>`, `table_id: Option<StorageTableId>` (from [`storage_port::declaration`]), `stage_idempotency_key: Option<StageIdempotencyKey>`, and `fencing_token: Option<FencingToken>` (from [`boundary_wrappers::idempotency_primitives`]).
//!   - Pairs boundary validation `SettingsCatalogueFailureContext::try_new(params: SettingsCatalogueFailureContextConstructorParams) -> SettingsCatalogueFailureContextTryNewReturn` (enforcing coherence of `setting` against `scope`, `consent_item`, and `store_root` via `SettingIdentifier::catalogue_entry` and `CoincidingStoreRootsPair::storage_root_for_setting`, while leaving `table_id` independent of `store_root` because a `StorageTableId::Settings` or `StorageTableId::ConsentTrace` row mutation legitimately targets any of the six repointable `StorageRootIdentifier` roots) with infallible `SettingsCatalogueFailureContext::from_scope(params: ScopedSettingsCatalogueFailureContextParams) -> SettingsCatalogueFailureContext`.
//!   - `ScopedSettingsCatalogueFailureContextParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `{ pub scope: SettingsCatalogueFailureScope, pub surface: Option<SettingsSurfaceIdentifier>, pub consent_operation: Option<ConsentTraceOperationKind>, pub table_id: Option<StorageTableId>, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub fencing_token: Option<FencingToken> }`) derives `(setting, scope, consent_item, store_root)` directly from `params.scope` with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulting or backfilling.
//!   - Exposes `const fn` read-only accessors for every field and secret-free `Display` rendering only canonical identifier `.name()` spellings and `FencingToken::fmt`.
//! - Closed sixteen-arm refusal cause `SettingsCatalogueErrorCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, `Debug`, `Display`, `PartialEq`, `Eq`):
//!   - `ProtocolFixedOverride { field: ProtocolFixedFieldKind }` (attempt to declare or override a hash-card or protocol-fixed value, `ST-03`).
//!   - `DeclarationValidation { source: SettingsDeclarationError }` (preserved leaf identifier, wire-code, or operational-bound refusal from [`crate::declaration`], `ST-03`).
//!   - `ConstraintViolation { setting: SettingIdentifier, violation: SettingsConstraintViolationKind, expected_domain: Option<SettingValueDomainKind>, bound_field: Option<SettingsBoundFieldKind> }` (catalogue constraint, stricter-only local settlement tier, immutability, obligated-holding protection, root-device exposure, or composition-policy refusal, `ST-03`).
//!   - `CoincidingStoreRoots { pair: CoincidingStoreRootsPair }` (two distinct `ST-02` store roots pointing at one location, `ST-03`).
//!   - `ForbiddenSetting { kind: ForbiddenSettingKind }` (unconditional refusal of every specification-forbidden setting without echoing untrusted payload bytes, `ST-08`).
//!   - `ControlPrincipalRequired { surface: SettingsSurfaceIdentifier, setting: Option<SettingIdentifier> }` (mutation rejected for non-control-principal caller, `ST-03`, `XA-04`).
//!   - `LocalPresenceRequired { surface: SettingsSurfaceIdentifier, setting: Option<SettingIdentifier>, scope: Option<SettingScopeIdentifier>, required_material: PublicSingleUseMaterialKind }` (missing or unconfirmed `XA-02` interactive local presence referencing `PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`], `ST-03`, `XA-04`).
//!   - `CacheOnlyModeConflict { conflicting_setting: SettingIdentifier, conflict: CacheOnlyConflictKind }` (`PCN-CACHE-ONLY-MODE` zero-identity/zero-network invariant conflict, `ST-03`).
//!   - `ReservedUnavailableConsentItem { setting: SettingIdentifier, consent_item: ConsentItemIdentifier }` (edit attempt against reserved unavailable `account-link` consent item, `ST-03`, `XA-04`).
//!   - `SecretMaterialRefused { material_kind: Option<SecretMaterialKind>, custody_class: Option<SecretCustodyClass> }` (attempt to persist, export, or import secret, key, seed, or decrypt-capable credential material in settings or JSON documents, referencing [`boundary_wrappers::secret_wrapper`], `ST-03`, `ST-08`, `XA-04`).
//!   - `DocumentCeilingExceeded { actual_bytes: usize, max_bytes: u32 }` (untrusted JSON document exceeds pre-parse byte ceiling before `serde_json` invocation, `ST-03`, `XA-04`).
//!   - `UnsupportedDocumentVersion { highest_supported: SettingsDocumentVersion }` (unrecognized additive JSON settings document schema version without echoing raw untrusted version text, `ST-03`, `XA-04`).
//!   - `DocumentParseFailure { kind: SettingsDocumentParseFailureKind, setting: Option<SettingIdentifier> }` (malformed JSON syntax, structural violation, unknown/duplicate key, invalid identifier spelling, or export serialization failure, `ST-03`, `XA-04`).
//!   - `BackupRestoreRefused { kind: SettingsBackupRefusalKind, schema_version: Option<StorageSchemaVersion> }` (missing, malformed, or unsupported-version backup on exact restore, `ST-03`, `XA-04`).
//!   - `MigrationPlanRefused { kind: SettingsMigrationRefusalKind, setting: Option<SettingIdentifier>, store_root: Option<StorageRootIdentifier> }` (invalid store-root migration plan input or missing/mismatched single-use migration ticket, `ST-03`, `XA-04`).
//!   - `Storage { table_id: Option<StorageTableId>, source: Box<StorageError> }` (uniquely owned boxed `StorageError` from [`storage_port::error`], boxing `StorageError` to keep `Result<_, SettingsCatalogueError>` stack frames compact while preserving `StorageError`, opaque adapter member sources, and `StorageUnconsumedInputs` unchanged without `Arc` or `Rc`, `XA-04`).
//!   - Exposes `const fn kind(&self) -> SettingsCatalogueRefusalKind`, `const fn capability(&self) -> SettingsCapabilityKind`, `const fn recovery_action(&self) -> SettingsRecoveryAction`, `declaration_error(&self) -> Option<&SettingsDeclarationError>`, `storage_error(&self) -> Option<&StorageError>`, and consuming narrowing `classify_cause(self) -> SettingsClassifiedErrorCause`.
//!   - Narrowed pre-effect local refusal cause `SettingsLocalRefusalCause` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, enumerating the fifteen non-`Storage` variants of `SettingsCatalogueErrorCause`, exposing `const fn kind(&self) -> SettingsCatalogueRefusalKind`, `const fn capability(&self) -> SettingsCapabilityKind`, `const fn recovery_action(&self) -> SettingsRecoveryAction`, and total widening `into_cause(self) -> SettingsCatalogueErrorCause`), paired inside `SettingsClassifiedErrorCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`; `Local(SettingsLocalRefusalCause)` and `Storage { table_id: Option<StorageTableId>, source: Box<StorageError> }`).
//!   - Narrowed pre-custody recoverable storage input `PreCustodyRecoverableStorageSource` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`; `Member(PreCustodyMemberStorageErrorParams)` and `Refusal(PreCustodyRefusalStorageErrorParams)` over [`storage_port::error`]), guaranteeing pre-custody single-use recovery admission by construction via `StorageError::from_pre_custody_member` and `StorageError::from_pre_custody_refusal`.
//! - Construction validation error `SettingsErrorConstructionReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) and move-only recovery wrapper `SettingsErrorConstructionError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `Display`, `std::error::Error`, `PartialEq`, `Eq`):
//!   - `SettingsErrorConstructionReason` enumerates `IdenticalStoreRootsInCollisionPair { root: StorageRootIdentifier }`, `SettingScopeMismatch { setting: SettingIdentifier, expected_scope: SettingScopeIdentifier, provided_scope: SettingScopeIdentifier }`, `SettingConsentItemMismatch { setting: SettingIdentifier, expected_consent_item: Option<ConsentItemIdentifier>, provided_consent_item: ConsentItemIdentifier }`, `SettingStoreRootMismatch { setting: SettingIdentifier, expected_store_root: Option<StorageRootIdentifier>, provided_store_root: StorageRootIdentifier }`, `StorageTableIdMismatch { cause_table_id: StorageTableId, context_table_id: StorageTableId }`, `UnconsumedInputDisallowedForStorageDisposition { disposition: StorageDisposition }`, and `UnconsumedInputDisallowedForStorageRefusalKind { refusal_kind: StorageRefusalKind }`.
//!   - `SettingsErrorConstructionError` holds private `reason: SettingsErrorConstructionReason` and `unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput>`, preserving any handed single-use input intact by move when `SettingsCatalogueError::try_new` rejects an inconsistent parameter bundle, exposing `reason(&self) -> &SettingsErrorConstructionReason`, `unconsumed_single_use_input(&self) -> Option<&SettingsSingleUseRecoveryInput>`, consuming `into_unconsumed_single_use_input(self) -> Option<SettingsSingleUseRecoveryInput>`, descriptor-only `Debug`/`Display`, and `Error::source` returning `Some(&self.reason)`.
//! - Uniquely owned, pointer-sized, secret-free primary error `SettingsCatalogueError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, zero `Arc` or `Rc`, `Debug`, `Display`, `std::error::Error`, `PartialEq`, `Eq`):
//!   - Keeps private `state: Box<SettingsCatalogueErrorState>` sealing private `SettingsCatalogueErrorState { cause: SettingsCatalogueErrorCause, context: Option<SettingsCatalogueFailureContext>, unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput> }` behind a uniquely owned `Box`.
//!     Heap-allocating `SettingsCatalogueErrorState` inside uniquely owned `Box<SettingsCatalogueErrorState>` keeps `SettingsCatalogueError` pointer-sized (`< 128` bytes) so every direct two-arm `Result<_, SettingsCatalogueError>` return across sibling `settings-catalogue` folders (`admission`, `document_codec`, `catalogue`) and downstream callers satisfies `clippy::result_large_err` without per-function return wrappers, outer `Box<SettingsCatalogueError>` wrapping, source-level lint suppressions, or `Arc`/`Rc` reference sharing (`XA-04@v2`).
//!     Built-in `Box` place dereferencing (`&*self.state` on shared borrows and `*self.state` on consuming moves) preserves every public type, constructor, `const fn` inspection signature, by-value single-use move recovery, and drop-time `SingleUseWrapper`/`SingleUseStorageCheckpointTicket` zeroization unchanged.
//!   - Pairs boundary validation `SettingsCatalogueError::try_new(params: SettingsCatalogueErrorConstructorParams) -> SettingsCatalogueErrorTryNewReturn` with infallible typed-params constructors making every valid production error state reachable without `try_new`, `unwrap`, `expect`, `panic!`, or field backfilling:
//!     - `SettingsCatalogueError::from_local_refusal(params: LocalRefusalSettingsErrorParams) -> SettingsCatalogueError` (`LocalRefusalSettingsErrorParams { pub cause: SettingsLocalRefusalCause, pub context: Option<SettingsCatalogueFailureContext>, pub unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput> }`), widening `params.cause` via `SettingsLocalRefusalCause::into_cause` and carrying any validated context and pre-effect single-use recovery input across all fifteen local refusal causes (including `DeclarationValidation`).
//!     - `SettingsCatalogueError::from_storage(params: StorageSettingsErrorParams) -> SettingsCatalogueError` (`StorageSettingsErrorParams { pub source: StorageError, pub context: Option<SettingsCatalogueFailureContext> }`), deriving `table_id: params.context.as_ref().and_then(SettingsCatalogueFailureContext::table_id)` directly from `context` so table attribution agrees by construction, boxing `params.source` unchanged, and binding `unconsumed_single_use_input: None` as required by the zero-recovery storage invariant.
//!     - `SettingsCatalogueError::from_pre_custody_storage(params: PreCustodyStorageSettingsErrorParams) -> SettingsCatalogueError` (`PreCustodyStorageSettingsErrorParams { pub pre_custody_storage: PreCustodyRecoverableStorageSource, pub context: Option<SettingsCatalogueFailureContext>, pub unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput> }`), building a guaranteed pre-custody recoverable `StorageError` via `StorageError::from_pre_custody_member` or `StorageError::from_pre_custody_refusal`, deriving `table_id` from `context`, and preserving `params.unconsumed_single_use_input`.
//!   - Non-consuming inspection and downcasting: `kind`, `capability`, `recovery_action`, `preserves_no_side_effect_guarantee`, `cause`, `context`, `declaration_error`, `storage_error`, `storage_disposition`, `downcast_storage_member_source<M: std::error::Error + 'static>(&self) -> Option<&M>` (delegating directly to `StorageError::downcast_member_source::<M>()`), `unconsumed_single_use_input`, and `has_unconsumed_single_use_inputs` (checking both direct `unconsumed_single_use_input` and `StorageError::has_unconsumed_single_use_inputs`).
//!   - Consuming by-value recovery and decomposition: `into_unconsumed_single_use_input(self) -> Option<SettingsSingleUseRecoveryInput>`, `into_storage_error(self) -> Option<StorageError>`, and `into_parts(self) -> SettingsCatalogueErrorParts` (`SettingsCatalogueErrorParts { pub cause: SettingsCatalogueErrorCause, pub context: Option<SettingsCatalogueFailureContext>, pub unconsumed_single_use_input: Option<SettingsSingleUseRecoveryInput> }`).
//!   - Source chain and diagnostics: `std::error::Error::source` returns `Some(source.as_ref())` on `Storage`, `Some(source)` on `DeclarationValidation`, and `None` on all other local causes; `Debug` and `Display` render `kind`, `capability`, `recovery_action`, canonical cause details, optional context, and descriptor-only single-use summaries with zero secret bytes and zero insecure bypass text (`XA-04`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `#[derive(Default)]` `<Type>Overrides` structs and `build_<type>` builders for every owned struct and parameter struct (zero enum builders on closed-set identifiers or causes), composing upstream builders from [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::single_use_wrapper`], [`storage_port::declaration`], and [`storage_port::error`]:
//!   - `CoincidingStoreRootsPairConstructorParamsOverrides`, `build_coinciding_store_roots_pair_constructor_params`, `DistinctStoreRootPairParamsOverrides`, `build_distinct_store_root_pair_params`, `build_coinciding_store_roots_pair`, `SettingsCatalogueFailureContextConstructorParamsOverrides`, `build_settings_catalogue_failure_context_constructor_params`, `ScopedSettingsCatalogueFailureContextParamsOverrides`, `build_scoped_settings_catalogue_failure_context_params`, `build_settings_catalogue_failure_context`.
//!   - `SettingsCatalogueErrorConstructorParamsOverrides`, `build_settings_catalogue_error_constructor_params`, `build_settings_catalogue_error`, `LocalRefusalSettingsErrorParamsOverrides`, `build_local_refusal_settings_error_params`, `StorageSettingsErrorParamsOverrides`, `build_storage_settings_error_params`, `build_storage_settings_catalogue_error`, `PreCustodyStorageSettingsErrorParamsOverrides`, `build_pre_custody_storage_settings_error_params`, `SettingsCatalogueErrorPartsOverrides`, `build_settings_catalogue_error_parts`, `SettingsErrorConstructionErrorOverrides`, and `build_settings_error_construction_error`.
//!   - Single-use recovery input helpers: `build_presence_nonce_recovery_input` (composing `build_public_single_use_wrapper` from [`boundary_wrappers::single_use_wrapper`] with `PublicSingleUseMaterialKind::PresenceConfirmationNonce`) and `build_migration_ticket_recovery_input` (composing `build_single_use_storage_checkpoint_ticket` from [`storage_port::declaration`]).
//!
//! Branches (closed diagnostic identifiers `SettingsCapabilityKind`, `SettingsRecoveryAction`, `SettingsCatalogueRefusalKind`, `SettingsConstraintViolationKind`, `CacheOnlyConflictKind`, `SettingsDocumentParseFailureKind`, `SettingsBackupRefusalKind`, `SettingsMigrationRefusalKind`, `SettingsSingleUseInputKind`, and `DistinctStoreRootPair`, plus `SettingsSingleUseRecoveryDescriptor`, `SettingsCatalogueFailureScope`, and `CoincidingStoreRootsPair` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across every unit closed diagnostic identifier (including `DistinctStoreRootPair`) is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized closed types (`SettingsSingleUseRecoveryDescriptor`, `SettingsCatalogueFailureScope`, `CoincidingStoreRootsPair`) are compared across variants and fields.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` order and orders parameterized descriptors deterministically by variant then fields.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order with deterministic parameterized ordering.
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY`: Condition: any closed variant of `SettingsCapabilityKind`, `SettingsRecoveryAction`, `SettingsCatalogueRefusalKind`, `SettingsConstraintViolationKind`, `CacheOnlyConflictKind`, `SettingsDocumentParseFailureKind`, `SettingsBackupRefusalKind`, `SettingsMigrationRefusalKind`, `SettingsSingleUseInputKind`, or `DistinctStoreRootPair` is queried via `name(self)` or formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling and writes that spelling directly in `Display::fmt`.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the variant's distinct `&'static str` spelling or `Ok(())` from `std::fmt::Result`.
//! - `BRANCH-REFUSAL-KIND-CAPABILITY-AND-RECOVERY`: Condition: any `SettingsCatalogueRefusalKind` variant is queried via `capability(self)` or `recovery_action(self)`.
//!   Decision: exhaustive `match` maps each of the sixteen refusal kinds to its declared `SettingsCapabilityKind` and safe non-bypass `SettingsRecoveryAction` (`XA-04`):
//!   `ProtocolFixedOverride` -> `(CatalogueDeclaration, KeepProtocolFixedValue)`, `DeclarationValidation` -> `(CatalogueDeclaration, UseDeclaredSettingValue)`, `ConstraintViolation` -> `(SettingsAdmission, UseDeclaredSettingValue)`, `CoincidingStoreRoots` -> `(SettingsAdmission, ChooseDistinctStoreRootPaths)`, `ForbiddenSetting` -> `(SettingsAdmission, RemoveForbiddenSetting)`, `ControlPrincipalRequired` -> `(AuthorizationAndPresence, AuthenticateAsControlPrincipal)`, `LocalPresenceRequired` -> `(AuthorizationAndPresence, ConfirmLocalPresence)`, `CacheOnlyModeConflict` -> `(SettingsAdmission, DisableCacheOnlyModeFirst)`.
//!   `ReservedUnavailableConsentItem` -> `(SettingsAdmission, AcknowledgeReservedUnavailableItem)`, `SecretMaterialRefused` -> `(SettingsAdmission, RemoveForbiddenSetting)`, `DocumentCeilingExceeded`/`UnsupportedDocumentVersion`/`DocumentParseFailure` -> `(DocumentCodec, ProvideValidVersionedDocument)`, `BackupRestoreRefused` -> `(CatalogueStorage, CreateOrSelectValidBackup)`, `MigrationPlanRefused` -> `(StoreRootMigration, ProvideValidMigrationPlan)`, and `StorageFailure` -> `(CatalogueStorage, InspectStorageAndRetry)`.
//!   Dependency: none.
//!   Outcome: returns the exact matching `SettingsCapabilityKind` or `SettingsRecoveryAction`.
//! - `BRANCH-REFUSAL-KIND-NO-SIDE-EFFECT-GUARANTEE`: Condition: `SettingsCatalogueRefusalKind::preserves_no_side_effect_guarantee(self)` is called on any of the sixteen variants.
//!   Decision: exhaustive `match` returns `true` for all fifteen pre-effect refusal kinds (`ProtocolFixedOverride` through `MigrationPlanRefused`, `ST-03`, `ST-08`) and `false` for `StorageFailure` so callers consult `StorageError::disposition()`.
//!   Dependency: none.
//!   Outcome: returns `bool`.
//!
//! Branches (`CoincidingStoreRootsPair`):
//! - `BRANCH-STORE-ROOT-SETTING-BIJECTION`: Condition: `CoincidingStoreRootsPair::setting_for_storage_root(root)` is called for any `StorageRootIdentifier` from [`storage_port::declaration`], or `CoincidingStoreRootsPair::storage_root_for_setting(setting)` is called for any `SettingIdentifier` from [`crate::declaration`].
//!   Decision: exhaustive `match` maps all six `StorageRootIdentifier` variants bijectively onto the six `ST-02` path `SettingIdentifier` variants (`ConfigDirectoryRoot`, `PlaintextCasRoot`, `CiphertextStoreRoot`, `JobStoreRoot`, `LogsAndMetricsRoot`, `TemporaryRoot`) and maps every non-store-root `SettingIdentifier` to `None`.
//!   Dependency: none.
//!   Outcome: returns the matching `SettingIdentifier` or `Option<StorageRootIdentifier>` satisfying `storage_root_for_setting(setting_for_storage_root(root)) == Some(root)`.
//! - `BRANCH-COINCIDING-ROOTS-IDENTICAL-REFUSED`: Condition: `CoincidingStoreRootsPair::try_new(params)` receives `params.first_root == params.second_root`.
//!   Decision: rejects degenerate self-collision pair fail-closed so `CoincidingStoreRootsPair` always represents two distinct `ST-02` store roots (`ST-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(SettingsErrorConstructionReason::IdenticalStoreRootsInCollisionPair { root: params.first_root })`.
//! - `BRANCH-COINCIDING-ROOTS-VALID-CANONICALIZED`: Condition: `CoincidingStoreRootsPair::try_new(params)` receives `params.first_root != params.second_root`, or infallible `CoincidingStoreRootsPair::from_distinct_pair(params: DistinctStoreRootPairParams)` is called for any `DistinctStoreRootPair` variant.
//!   Decision: maps any distinct pair into `distinct_pair: DistinctStoreRootPair` and strictly ascending `(lower_root, higher_root)` in `StorageRootIdentifier` `Ord` order (directly by exhaustive `match` on `params.pair` with zero runtime checks on `from_distinct_pair`), resolves `(lower_setting, higher_setting)` via `setting_for_storage_root`, exposes total `const fn` field accessors (`distinct_pair`, `lower_root`, `higher_root`, `lower_setting`, `higher_setting`), and formats canonical `.name()` spellings in `Display`.
//!   Dependency: `CoincidingStoreRootsPair::setting_for_storage_root`, `StorageRootIdentifier::name`, and `SettingIdentifier::name`.
//!   Outcome: returns `Ok(CoincidingStoreRootsPair)` or `CoincidingStoreRootsPair` with canonicalized roots, settings, `DistinctStoreRootPair` round-trip, and secret-free `Display`.
//!
//! Branches (`SettingsSingleUseRecoveryInput`):
//! - `BRANCH-SINGLE-USE-RECOVERY-DESCRIPTOR-PROJECTIONS`: Condition: `self` is `SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(wrapper)` or `StoreRootMigrationTicket(ticket)` queried via `kind`, `descriptor`, `single_use_form_descriptor`, `secret_form`, or `custody_class`.
//!   Decision: exhaustive `match` projects closed `SettingsSingleUseInputKind`, `SettingsSingleUseRecoveryDescriptor`, and `SingleUseFormDescriptor` without consuming `self` or reading raw bytes, delegating `secret_form` and `custody_class` to `SingleUseFormDescriptor::secret_form` and `SingleUseFormDescriptor::custody_class` over [`boundary_wrappers::secret_wrapper`].
//!   Dependency: `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::secret_form`, and `SingleUseFormDescriptor::custody_class` from [`boundary_wrappers::single_use_wrapper`]; `SingleUseStorageCheckpointTicket::checkpoint_form` and `SingleUseStorageCheckpointTicket::single_use_form_descriptor` from [`storage_port::declaration`].
//!   Outcome: returns the matching closed identifier, `SettingsSingleUseRecoveryDescriptor`, `SingleUseFormDescriptor`, `Option<SecretFormDescriptor>`, or `Option<SecretCustodyClass>`.
//! - `BRANCH-SINGLE-USE-RECOVERY-DESCRIPTOR-ONLY-DEBUG-AND-DISPLAY`: Condition: any `SettingsSingleUseRecoveryInput` variant is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates strictly to `SingleUseWrapper::fmt` or `SingleUseStorageCheckpointTicket::fmt` without reading or emitting wrapped payload bytes (`XA-04`).
//!   Dependency: `SingleUseWrapper::fmt` and `SingleUseStorageCheckpointTicket::fmt`.
//!   Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-SINGLE-USE-RECOVERY-EQUALITY`: Condition: two `SettingsSingleUseRecoveryInput` values are compared via `PartialEq::eq`.
//!   Decision: outside `test`/`test-support`, compares `self.descriptor() == other.descriptor()`; under `#[cfg(any(test, feature = "test-support"))]`, exhaustive `match` over `(self, other)` delegates matching variants to constant-time `SingleUseWrapper::eq` or `SingleUseStorageCheckpointTicket::eq` and returns `false` across distinct variants.
//!   Dependency: `SettingsSingleUseRecoveryInput::descriptor`, `SingleUseWrapper::eq`, and `SingleUseStorageCheckpointTicket::eq`.
//!   Outcome: returns `bool`.
//!
//! Branches (`SettingsCatalogueFailureContext`):
//! - `BRANCH-FAILURE-CONTEXT-SETTING-SCOPE-MISMATCH`: Condition: `params.setting` is `Some(setting)` and `params.scope` is `Some(provided_scope)` where `setting.catalogue_entry().scope != provided_scope`.
//!   Decision: refuses contradictory setting and scope attribution at context construction (`ST-03`).
//!   Dependency: `SettingIdentifier::catalogue_entry` from [`crate::declaration`].
//!   Outcome: returns `Err(SettingsErrorConstructionReason::SettingScopeMismatch { setting, expected_scope: setting.catalogue_entry().scope, provided_scope })`.
//! - `BRANCH-FAILURE-CONTEXT-SETTING-CONSENT-ITEM-MISMATCH`: Condition: `params.setting` is `Some(setting)`, scope is coherent, and `params.consent_item` is `Some(provided_consent_item)` where `setting.catalogue_entry().linked_consent_item != Some(provided_consent_item)`.
//!   Decision: refuses contradictory setting and consent-item attribution at context construction (`ST-03`).
//!   Dependency: `SettingIdentifier::catalogue_entry` from [`crate::declaration`].
//!   Outcome: returns `Err(SettingsErrorConstructionReason::SettingConsentItemMismatch { setting, expected_consent_item: setting.catalogue_entry().linked_consent_item, provided_consent_item })`.
//! - `BRANCH-FAILURE-CONTEXT-SETTING-STORE-ROOT-MISMATCH`: Condition: `params.setting` is `Some(setting)`, scope and consent item are coherent, and `params.store_root` is `Some(provided_store_root)` where `CoincidingStoreRootsPair::storage_root_for_setting(setting) != Some(provided_store_root)`.
//!   Decision: refuses contradictory setting and store-root attribution at context construction (`ST-03`).
//!   Dependency: `CoincidingStoreRootsPair::storage_root_for_setting`.
//!   Outcome: returns `Err(SettingsErrorConstructionReason::SettingStoreRootMismatch { setting, expected_store_root, provided_store_root })`.
//! - `BRANCH-FAILURE-CONTEXT-INFALLIBLE-FROM-SCOPE`: Condition: `SettingsCatalogueFailureContext::from_scope(params: ScopedSettingsCatalogueFailureContextParams)` is invoked with `SettingsCatalogueFailureScope::Unscoped { scope, consent_item, store_root }` or `SettingsCatalogueFailureScope::Setting(setting)`.
//!   Decision: exhaustive `match` over `params.scope` binds `(setting: None, scope, consent_item, store_root)` on `Unscoped` and derives `(setting: Some(setting), scope: Some(entry.scope), consent_item: entry.linked_consent_item, store_root: CoincidingStoreRootsPair::storage_root_for_setting(setting))` on `Setting(setting)` alongside `params.{surface, consent_operation, table_id, stage_idempotency_key, fencing_token}` with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulting or backfilling.
//!   Dependency: `SettingIdentifier::catalogue_entry` from [`crate::declaration`] and `CoincidingStoreRootsPair::storage_root_for_setting`.
//!   Outcome: returns coherent `SettingsCatalogueFailureContext` directly.
//! - `BRANCH-FAILURE-CONTEXT-VALID`: Condition: `SettingsCatalogueFailureContext::try_new(params)` receives mutually coherent optional fields (including all `None`, or `table_id` independent of `store_root`), or a constructed `SettingsCatalogueFailureContext` is inspected or formatted.
//!   Decision: admits validated optional metadata into `SettingsCatalogueFailureContext`, exposes `const fn` accessors, and formats canonical `.name()` spellings and `FencingToken::fmt` in `Display` without raw secrets (`XA-04`).
//!   Dependency: `SettingIdentifier::name`, `SettingScopeIdentifier::name`, `SettingsSurfaceIdentifier::name`, `ConsentItemIdentifier::name`, `ConsentTraceOperationKind::name` from [`crate::declaration`]; `StorageRootIdentifier::name` and `StorageTableId::name` from [`storage_port::declaration`]; and `FencingToken::fmt` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(SettingsCatalogueFailureContext)` and secret-free `Display` output.
//!
//! Branches (`SettingsCatalogueErrorCause` and `SettingsLocalRefusalCause`):
//! - `BRANCH-CAUSE-PROJECTIONS-CLASSIFY-AND-SECRET-FREE-DISPLAY`: Condition: any of the sixteen closed `SettingsCatalogueErrorCause` variants or fifteen closed `SettingsLocalRefusalCause` variants is queried via `kind`, `capability`, `recovery_action`, `declaration_error`, or `storage_error`, narrowed via `SettingsCatalogueErrorCause::classify_cause(self)` or widened via `SettingsLocalRefusalCause::into_cause(self)`, formatted via `std::fmt::Display`, or compared via `PartialEq::eq`.
//!   Decision: exhaustive `match` projects the variant's `SettingsCatalogueRefusalKind`, `SettingsCapabilityKind`, and safe non-bypass `SettingsRecoveryAction` (`XA-04`), partitions `SettingsCatalogueErrorCause` into `SettingsClassifiedErrorCause::Local(SettingsLocalRefusalCause)` vs `SettingsClassifiedErrorCause::Storage { table_id, source }` and widens `SettingsLocalRefusalCause` back into `SettingsCatalogueErrorCause` with zero runtime checks, returns `Some(source)` on `DeclarationValidation` or `Some(source.as_ref())` on `Storage` (`None` otherwise), formats only canonical identifier `.name()` spellings, bounded counts, and inner error `Display` with zero raw secrets or insecure bypass text (`ST-03`, `ST-08`, `XA-04`), and compares exact fields (delegating to `StorageError::eq` on `Storage`).
//!   Dependency: `SettingsCatalogueRefusalKind::{capability, recovery_action}`, identifier `.name()` methods from [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`storage_port::declaration`], `SettingsDeclarationError::fmt`, and `StorageError::{fmt, eq}` from [`storage_port::error`].
//!   Outcome: returns the matching classification, narrowed or widened cause, optional inner reference, `bool`, or secret-free `std::fmt::Result`.
//!
//! Branches (`SettingsCatalogueError`, `SettingsErrorConstructionReason`, and `SettingsErrorConstructionError`):
//! - `BRANCH-ERROR-TRY-NEW-STORAGE-TABLE-MISMATCH`: Condition: `SettingsCatalogueError::try_new(params)` receives `params.cause = SettingsCatalogueErrorCause::Storage { table_id: Some(cause_table_id), .. }` and `params.context` has `table_id() == Some(context_table_id)` with `cause_table_id != context_table_id`.
//!   Decision: rejects contradictory storage table attribution while preserving any `params.unconsumed_single_use_input` intact by move inside `SettingsErrorConstructionError`.
//!   Dependency: `SettingsCatalogueFailureContext::table_id`.
//!   Outcome: returns `Err(SettingsErrorConstructionError)` with `SettingsErrorConstructionReason::StorageTableIdMismatch { cause_table_id, context_table_id }`.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-STORAGE-RECOVERY-FORBIDDEN`: Condition: `SettingsCatalogueError::try_new(params)` receives coherent table IDs, `params.unconsumed_single_use_input.is_some()`, and `params.cause = SettingsCatalogueErrorCause::Storage { source, .. }` where `source.disposition().admits_unconsumed_single_use_recovery()` is `false` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: rejects attaching an unconsumed single-use input to a post-custody storage failure while preserving `params.unconsumed_single_use_input` intact by move inside `SettingsErrorConstructionError`.
//!   Dependency: `StorageError::disposition` and `StorageDisposition::admits_unconsumed_single_use_recovery` from [`storage_port::error`].
//!   Outcome: returns `Err(SettingsErrorConstructionError)` with `SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageDisposition { disposition: source.disposition() }`.
//! - `BRANCH-ERROR-TRY-NEW-ZERO-RECOVERY-STORAGE-REFUSAL-FORBIDDEN`: Condition: `SettingsCatalogueError::try_new(params)` receives coherent table IDs, `params.unconsumed_single_use_input.is_some()`, and `params.cause = SettingsCatalogueErrorCause::Storage { source, .. }` whose disposition admits recovery while `source.refusal_kind()` is `Some(refusal_kind)` with `refusal_kind.forbids_unconsumed_single_use_recovery() == true` (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
//!   Decision: rejects attaching an unconsumed single-use input to a zero-recovery storage refusal while preserving `params.unconsumed_single_use_input` intact by move inside `SettingsErrorConstructionError`.
//!   Dependency: `StorageError::refusal_kind` and `StorageRefusalKind::forbids_unconsumed_single_use_recovery` from [`storage_port::error`].
//!   Outcome: returns `Err(SettingsErrorConstructionError)` with `SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageRefusalKind { refusal_kind }`.
//! - `BRANCH-ERROR-TRY-NEW-VALID-AND-INFALLIBLE-CONSTRUCTORS@v2`: Condition: `SettingsCatalogueError::try_new(params)` receives coherent `(cause, context, unconsumed_single_use_input)`, or infallible `from_local_refusal(params: LocalRefusalSettingsErrorParams)`, `from_storage(params: StorageSettingsErrorParams)`, or `from_pre_custody_storage(params: PreCustodyStorageSettingsErrorParams)` is called.
//!   Decision: `try_new`, `from_local_refusal`, `from_storage`, and `from_pre_custody_storage` box `(cause, context, unconsumed_single_use_input)` inside uniquely owned `Box<SettingsCatalogueErrorState>` (zero `Arc` or `Rc`) so `std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()` (`< 128` bytes, satisfying `clippy::result_large_err` on direct `Result<_, SettingsCatalogueError>` returns) with zero runtime panics and zero field backfilling.
//!   Widens `SettingsLocalRefusalCause::into_cause` on `from_local_refusal`, derives `table_id` from `params.context.as_ref().and_then(SettingsCatalogueFailureContext::table_id)` while boxing `StorageError` unchanged and binding `unconsumed_single_use_input: None` on `from_storage`, and builds a guaranteed pre-custody recoverable `StorageError` via `StorageError::from_pre_custody_member` or `StorageError::from_pre_custody_refusal` on `from_pre_custody_storage`.
//!   Dependency: `SettingsLocalRefusalCause::into_cause`, `SettingsCatalogueFailureContext::table_id`, and `StorageError::{from_pre_custody_member, from_pre_custody_refusal}` from [`storage_port::error`].
//!   Outcome: returns pointer-sized `Ok(SettingsCatalogueError)` or `SettingsCatalogueError` (`std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()`).
//! - `BRANCH-ERROR-INSPECTION-NO-SIDE-EFFECT-AND-STORAGE-DOWNCAST@v2`: Condition: `std::mem::size_of::<SettingsCatalogueError>()` is measured, or `SettingsCatalogueError` is inspected via `kind`, `capability`, `recovery_action`, `preserves_no_side_effect_guarantee`, `cause`, `context`, `declaration_error`, `storage_error`, `storage_disposition`, `downcast_storage_member_source::<M>()`, `unconsumed_single_use_input`, or `has_unconsumed_single_use_inputs`.
//!   Decision: non-consuming inspectors borrow `&*self.state` through `Box<SettingsCatalogueErrorState>` preserving every `const fn` signature unchanged while delegating classification and inner references to `SettingsCatalogueErrorCause`, returning `true` for pre-effect refusal kinds and `!source.disposition().effect_may_have_occurred()` for `Storage`, delegating opaque member downcasting to `StorageError::downcast_member_source::<M>()`, and checking single-use recovery presence across both direct `unconsumed_single_use_input` and `StorageError::has_unconsumed_single_use_inputs`.
//!   Dependency: `SettingsCatalogueErrorCause::{kind, capability, recovery_action, declaration_error, storage_error}`, `StorageError::{disposition, downcast_member_source, has_unconsumed_single_use_inputs}`, and `StorageDisposition::effect_may_have_occurred` from [`storage_port::error`].
//!   Outcome: confirms pointer-sized `SettingsCatalogueError` footprint (`std::mem::size_of::<SettingsCatalogueError>() == std::mem::size_of::<usize>()`) and returns the requested typed classification, borrowed reference, downcast `Option<&M>`, or `bool`.
//! - `BRANCH-ERROR-SOURCE-CHAIN-AND-SECRET-FREE-DIAGNOSTICS`: Condition: `SettingsCatalogueError` is inspected via `std::error::Error::source` or formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: `Error::source` returns `Some(source.as_ref())` on `Storage` (preserving `StorageError` unchanged), `Some(source)` on `DeclarationValidation`, and `None` on all other local refusal causes; `Debug` and `Display` format `kind`, `capability`, `recovery_action`, cause details, optional context, and descriptor-only single-use summary without reading raw secrets or suggesting insecure bypasses (`ST-03`, `ST-08`, `XA-04`).
//!   Dependency: `SettingsCatalogueErrorCause::{kind, capability, recovery_action, fmt}`, `SettingsCatalogueFailureContext::fmt`, and `SettingsSingleUseRecoveryInput::fmt`.
//!   Outcome: returns `OptionalStdErrorSource<'_>` or writes secret-free `XA-04` diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-CONSUMING-RECOVERY-AND-PARTS@v2`: Condition: `SettingsCatalogueError` is consumed via `into_unconsumed_single_use_input(self)`, `into_storage_error(self)`, or `into_parts(self)`, or dropped unrecovered.
//!   Decision: consuming `self` by value unboxes `*self.state` from `Box<SettingsCatalogueErrorState>` to move out `unconsumed_single_use_input`, unboxed owned `StorageError` (`Some(*source)` on `Storage` and `None` on all other causes), or all three fields into `SettingsCatalogueErrorParts` without cloning or losing single-use custody, and dropping an unrecovered `SettingsCatalogueError` drops `Box<SettingsCatalogueErrorState>` so carried `SingleUseWrapper` and `SingleUseStorageCheckpointTicket` buffers zeroize in place.
//!   Dependency: none.
//!   Outcome: returns `Option<SettingsSingleUseRecoveryInput>`, `Option<StorageError>`, or `SettingsCatalogueErrorParts`, or drops `Box<SettingsCatalogueErrorState>` zeroizing carried single-use buffers in place.
//! - `BRANCH-CONSTRUCTION-ERROR-DIAGNOSTICS-SOURCE-AND-RECOVERY`: Condition: `SettingsErrorConstructionReason` or `SettingsErrorConstructionError` is inspected via `reason`, `unconsumed_single_use_input`, `std::error::Error::source`, `Debug`, `Display`, or `PartialEq`, or consumed via `into_unconsumed_single_use_input`.
//!   Decision: formats secret-free diagnostics from canonical identifier `.name()` spellings alone, returns `Some(&self.reason)` from `SettingsErrorConstructionError::source` and `None` from `SettingsErrorConstructionReason::source`, compares `reason` and single-use input via `SettingsSingleUseRecoveryInput::eq`, and moves out any rejected `SettingsSingleUseRecoveryInput` intact.
//!   Dependency: `SettingsSingleUseRecoveryInput::{fmt, eq}` and identifier `.name()` methods from [`crate::declaration`], [`storage_port::declaration`], and [`storage_port::error`].
//!   Outcome: returns the borrowed reference, `OptionalStdErrorSource<'_>`, `bool`, `Option<SettingsSingleUseRecoveryInput>`, or `std::fmt::Result`.

mod coinciding_and_context;
mod error_cause;
mod error_fmt;
mod identifiers;
mod interface;
mod interface_error;
mod interface_identifiers;
mod interface_types;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_error;
mod single_use_and_causes;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_coinciding_and_context;
#[cfg(test)]
mod test_settings_error;
#[cfg(test)]
mod test_settings_error_diagnostics;
#[cfg(test)]
mod test_single_use_and_causes;

use std::error::Error;

use storage_port::error::{StorageDisposition, StorageError};

use crate::declaration::SettingsDeclarationError;

use self::interface_error::SettingsCatalogueErrorState;

pub use self::interface::{
    CacheOnlyConflictKind, CoincidingStoreRootsPair, CoincidingStoreRootsPairConstructorParams,
    CoincidingStoreRootsPairTryNewReturn, DistinctStoreRootPair, DistinctStoreRootPairParams,
    LocalRefusalSettingsErrorParams, OptionalStdErrorSource, PreCustodyRecoverableStorageSource,
    PreCustodyStorageSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsBackupRefusalKind, SettingsCapabilityKind, SettingsCatalogueError,
    SettingsCatalogueErrorCause, SettingsCatalogueErrorConstructorParams,
    SettingsCatalogueErrorParts, SettingsCatalogueErrorTryNewReturn,
    SettingsCatalogueFailureContext, SettingsCatalogueFailureContextConstructorParams,
    SettingsCatalogueFailureContextTryNewReturn, SettingsCatalogueFailureScope,
    SettingsCatalogueRefusalKind, SettingsClassifiedErrorCause, SettingsConstraintViolationKind,
    SettingsDocumentParseFailureKind, SettingsErrorConstructionError,
    SettingsErrorConstructionReason, SettingsLocalRefusalCause, SettingsMigrationRefusalKind,
    SettingsRecoveryAction, SettingsSingleUseInputKind, SettingsSingleUseRecoveryDescriptor,
    SettingsSingleUseRecoveryInput, StorageSettingsErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CoincidingStoreRootsPairConstructorParamsOverrides, DistinctStoreRootPairParamsOverrides,
    LocalRefusalSettingsErrorParamsOverrides, PreCustodyStorageSettingsErrorParamsOverrides,
    ScopedSettingsCatalogueFailureContextParamsOverrides,
    SettingsCatalogueErrorConstructorParamsOverrides, SettingsCatalogueErrorPartsOverrides,
    SettingsCatalogueFailureContextConstructorParamsOverrides,
    SettingsErrorConstructionErrorOverrides, StorageSettingsErrorParamsOverrides,
    build_coinciding_store_roots_pair, build_coinciding_store_roots_pair_constructor_params,
    build_distinct_store_root_pair_params, build_local_refusal_settings_error_params,
    build_migration_ticket_recovery_input, build_pre_custody_storage_settings_error_params,
    build_presence_nonce_recovery_input, build_scoped_settings_catalogue_failure_context_params,
    build_settings_catalogue_error, build_settings_catalogue_error_constructor_params,
    build_settings_catalogue_error_parts, build_settings_catalogue_failure_context,
    build_settings_catalogue_failure_context_constructor_params,
    build_settings_error_construction_error, build_storage_settings_catalogue_error,
    build_storage_settings_error_params,
};

impl SettingsCatalogueError {
    /// Validates table attribution and pre-custody single-use recovery invariants, preserving any rejected
    /// single-use input intact by move inside [`SettingsErrorConstructionError`].
    pub fn try_new(
        params: SettingsCatalogueErrorConstructorParams,
    ) -> SettingsCatalogueErrorTryNewReturn {
        if let SettingsCatalogueErrorCause::Storage { table_id, source } = &params.cause {
            if let (Some(cause_table_id), Some(context_table_id)) = (
                *table_id,
                params
                    .context
                    .as_ref()
                    .and_then(SettingsCatalogueFailureContext::table_id),
            ) && cause_table_id != context_table_id
            {
                return Err(SettingsErrorConstructionError {
                    reason: SettingsErrorConstructionReason::StorageTableIdMismatch {
                        cause_table_id,
                        context_table_id,
                    },
                    unconsumed_single_use_input: params.unconsumed_single_use_input,
                });
            }

            if params.unconsumed_single_use_input.is_some() {
                let disposition = source.disposition();
                if !disposition.admits_unconsumed_single_use_recovery() {
                    return Err(SettingsErrorConstructionError {
                        reason: SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageDisposition {
                            disposition,
                        },
                        unconsumed_single_use_input: params.unconsumed_single_use_input,
                    });
                }

                if let Some(refusal_kind) = source.refusal_kind()
                    && refusal_kind.forbids_unconsumed_single_use_recovery()
                {
                    return Err(SettingsErrorConstructionError {
                        reason: SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageRefusalKind {
                            refusal_kind,
                        },
                        unconsumed_single_use_input: params.unconsumed_single_use_input,
                    });
                }
            }
        }

        Ok(Self {
            state: Box::new(SettingsCatalogueErrorState {
                cause: params.cause,
                context: params.context,
                unconsumed_single_use_input: params.unconsumed_single_use_input,
            }),
        })
    }

    /// Infallibly constructs a pre-effect local refusal [`SettingsCatalogueError`] widening [`SettingsLocalRefusalCause`].
    #[must_use]
    pub fn from_local_refusal(params: LocalRefusalSettingsErrorParams) -> Self {
        Self {
            state: Box::new(SettingsCatalogueErrorState {
                cause: params.cause.into_cause(),
                context: params.context,
                unconsumed_single_use_input: params.unconsumed_single_use_input,
            }),
        }
    }

    /// Infallibly constructs a storage-backed [`SettingsCatalogueError`], deriving `table_id` directly from `context`
    /// and binding `unconsumed_single_use_input` to `None`.
    #[must_use]
    pub fn from_storage(params: StorageSettingsErrorParams) -> Self {
        let table_id = params
            .context
            .as_ref()
            .and_then(SettingsCatalogueFailureContext::table_id);
        Self {
            state: Box::new(SettingsCatalogueErrorState {
                cause: SettingsCatalogueErrorCause::Storage {
                    table_id,
                    source: Box::new(params.source),
                },
                context: params.context,
                unconsumed_single_use_input: None,
            }),
        }
    }

    /// Infallibly constructs a pre-custody recoverable storage-backed [`SettingsCatalogueError`], deriving `table_id`
    /// directly from `context` and preserving `params.unconsumed_single_use_input`.
    #[must_use]
    pub fn from_pre_custody_storage(params: PreCustodyStorageSettingsErrorParams) -> Self {
        let table_id = params
            .context
            .as_ref()
            .and_then(SettingsCatalogueFailureContext::table_id);
        let source = match params.pre_custody_storage {
            PreCustodyRecoverableStorageSource::Member(member_params) => {
                StorageError::from_pre_custody_member(member_params)
            }
            PreCustodyRecoverableStorageSource::Refusal(refusal_params) => {
                StorageError::from_pre_custody_refusal(refusal_params)
            }
        };
        Self {
            state: Box::new(SettingsCatalogueErrorState {
                cause: SettingsCatalogueErrorCause::Storage {
                    table_id,
                    source: Box::new(source),
                },
                context: params.context,
                unconsumed_single_use_input: params.unconsumed_single_use_input,
            }),
        }
    }

    /// Projects the closed top-level [`SettingsCatalogueRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> SettingsCatalogueRefusalKind {
        let state = &*self.state;
        state.cause.kind()
    }

    /// Projects the failed `XA-04` [`SettingsCapabilityKind`].
    #[must_use]
    pub const fn capability(&self) -> SettingsCapabilityKind {
        let state = &*self.state;
        state.cause.capability()
    }

    /// Projects the safe non-bypass `XA-04` [`SettingsRecoveryAction`].
    #[must_use]
    pub const fn recovery_action(&self) -> SettingsRecoveryAction {
        let state = &*self.state;
        state.cause.recovery_action()
    }

    /// Returns `true` for all fifteen pre-effect refusal kinds and `!source.disposition().effect_may_have_occurred()` on `Storage`.
    #[must_use]
    pub fn preserves_no_side_effect_guarantee(&self) -> bool {
        match &self.state.cause {
            SettingsCatalogueErrorCause::Storage { source, .. } => {
                !source.disposition().effect_may_have_occurred()
            }
            SettingsCatalogueErrorCause::ProtocolFixedOverride { .. }
            | SettingsCatalogueErrorCause::DeclarationValidation { .. }
            | SettingsCatalogueErrorCause::ConstraintViolation { .. }
            | SettingsCatalogueErrorCause::CoincidingStoreRoots { .. }
            | SettingsCatalogueErrorCause::ForbiddenSetting { .. }
            | SettingsCatalogueErrorCause::ControlPrincipalRequired { .. }
            | SettingsCatalogueErrorCause::LocalPresenceRequired { .. }
            | SettingsCatalogueErrorCause::CacheOnlyModeConflict { .. }
            | SettingsCatalogueErrorCause::ReservedUnavailableConsentItem { .. }
            | SettingsCatalogueErrorCause::SecretMaterialRefused { .. }
            | SettingsCatalogueErrorCause::DocumentCeilingExceeded { .. }
            | SettingsCatalogueErrorCause::UnsupportedDocumentVersion { .. }
            | SettingsCatalogueErrorCause::DocumentParseFailure { .. }
            | SettingsCatalogueErrorCause::BackupRestoreRefused { .. }
            | SettingsCatalogueErrorCause::MigrationPlanRefused { .. } => true,
        }
    }

    /// Borrows the closed sixteen-arm [`SettingsCatalogueErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &SettingsCatalogueErrorCause {
        let state = &*self.state;
        &state.cause
    }

    /// Borrows the optional validated [`SettingsCatalogueFailureContext`].
    #[must_use]
    pub const fn context(&self) -> Option<&SettingsCatalogueFailureContext> {
        let state = &*self.state;
        state.context.as_ref()
    }

    /// Borrows the leaf [`SettingsDeclarationError`] on `DeclarationValidation`, or `None` otherwise.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&SettingsDeclarationError> {
        let state = &*self.state;
        state.cause.declaration_error()
    }

    /// Borrows the preserved [`StorageError`] on `Storage`, or `None` on all local causes.
    #[must_use]
    pub fn storage_error(&self) -> Option<&StorageError> {
        let state = &*self.state;
        state.cause.storage_error()
    }

    /// Reads the preserved [`StorageDisposition`] on `Storage`, or `None` on all local causes.
    #[must_use]
    pub fn storage_disposition(&self) -> Option<StorageDisposition> {
        let state = &*self.state;
        state.cause.storage_error().map(StorageError::disposition)
    }

    /// Downcasts the opaque adapter member error inside `Storage` by reference via [`StorageError::downcast_member_source`].
    #[must_use]
    pub fn downcast_storage_member_source<M: Error + 'static>(&self) -> Option<&M> {
        let state = &*self.state;
        state
            .cause
            .storage_error()
            .and_then(StorageError::downcast_member_source::<M>)
    }

    /// Borrows any direct unconsumed [`SettingsSingleUseRecoveryInput`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_single_use_input(&self) -> Option<&SettingsSingleUseRecoveryInput> {
        let state = &*self.state;
        state.unconsumed_single_use_input.as_ref()
    }

    /// Returns `true` when either this error directly holds a [`SettingsSingleUseRecoveryInput`] or its preserved
    /// [`StorageError`] carries unconsumed single-use inputs.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        let state = &*self.state;
        state.unconsumed_single_use_input.is_some()
            || state
                .cause
                .storage_error()
                .is_some_and(StorageError::has_unconsumed_single_use_inputs)
    }

    /// Consumes this error and extracts its direct [`SettingsSingleUseRecoveryInput`] by move.
    #[must_use]
    pub fn into_unconsumed_single_use_input(self) -> Option<SettingsSingleUseRecoveryInput> {
        let state = *self.state;
        state.unconsumed_single_use_input
    }

    /// Consumes this error and unboxes its owned [`StorageError`] on `Storage`, returning `None` on local causes.
    #[must_use]
    pub fn into_storage_error(self) -> Option<StorageError> {
        let state = *self.state;
        match state.cause {
            SettingsCatalogueErrorCause::Storage { source, .. } => Some(*source),
            SettingsCatalogueErrorCause::ProtocolFixedOverride { .. }
            | SettingsCatalogueErrorCause::DeclarationValidation { .. }
            | SettingsCatalogueErrorCause::ConstraintViolation { .. }
            | SettingsCatalogueErrorCause::CoincidingStoreRoots { .. }
            | SettingsCatalogueErrorCause::ForbiddenSetting { .. }
            | SettingsCatalogueErrorCause::ControlPrincipalRequired { .. }
            | SettingsCatalogueErrorCause::LocalPresenceRequired { .. }
            | SettingsCatalogueErrorCause::CacheOnlyModeConflict { .. }
            | SettingsCatalogueErrorCause::ReservedUnavailableConsentItem { .. }
            | SettingsCatalogueErrorCause::SecretMaterialRefused { .. }
            | SettingsCatalogueErrorCause::DocumentCeilingExceeded { .. }
            | SettingsCatalogueErrorCause::UnsupportedDocumentVersion { .. }
            | SettingsCatalogueErrorCause::DocumentParseFailure { .. }
            | SettingsCatalogueErrorCause::BackupRestoreRefused { .. }
            | SettingsCatalogueErrorCause::MigrationPlanRefused { .. } => None,
        }
    }

    /// Consumes this error and moves all three fields into [`SettingsCatalogueErrorParts`] with zero cloning.
    #[must_use]
    pub fn into_parts(self) -> SettingsCatalogueErrorParts {
        let SettingsCatalogueErrorState {
            cause,
            context,
            unconsumed_single_use_input,
        } = *self.state;
        SettingsCatalogueErrorParts {
            cause,
            context,
            unconsumed_single_use_input,
        }
    }
}
