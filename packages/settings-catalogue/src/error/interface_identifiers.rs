//! Closed diagnostic, `XA-04` capability and non-bypass recovery-action, refusal, constraint, document-parse,
//! backup, migration, single-use input, and distinct `ST-02` store-root pair identifiers in [`super`].

/// Closed capability identifier naming the failed `settings-catalogue` capability for `XA-04`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsCapabilityKind {
    /// Unified settings catalogue declaration and protocol-fixed guards (`"catalogue_declaration"`).
    CatalogueDeclaration,
    /// Fail-closed setting admission and invariant enforcement (`"settings_admission"`).
    SettingsAdmission,
    /// `XA-02` control-principal authorization and interactive local presence (`"authorization_and_presence"`).
    AuthorizationAndPresence,
    /// Secret-free additive-versioned JSON settings backup/export/import codec (`"document_codec"`).
    DocumentCodec,
    /// Reversible `ST-02` six-store-root repointing migration planning (`"store_root_migration"`).
    StoreRootMigration,
    /// Transactional `Settings` and `ConsentTrace` storage operations (`"catalogue_storage"`).
    CatalogueStorage,
}

/// Closed non-bypass recovery action paired with every `settings-catalogue` refusal for `XA-04`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsRecoveryAction {
    /// Supply a value within the declared catalogue domain and bounds (`"use_declared_setting_value"`).
    UseDeclaredSettingValue,
    /// Preserve the protocol-fixed deployment or hash-card value (`"keep_protocol_fixed_value"`).
    KeepProtocolFixedValue,
    /// Assign distinct directory paths to each of the six `ST-02` store roots (`"choose_distinct_store_root_paths"`).
    ChooseDistinctStoreRootPaths,
    /// Remove the specification-forbidden setting or secret material from input (`"remove_forbidden_setting"`).
    RemoveForbiddenSetting,
    /// Re-submit the mutation authenticated as the local control principal (`"authenticate_as_control_principal"`).
    AuthenticateAsControlPrincipal,
    /// Confirm interactive `XA-02` local user presence and retry (`"confirm_local_presence"`).
    ConfirmLocalPresence,
    /// Disable `PCN-CACHE-ONLY-MODE` before enabling network or identity activity (`"disable_cache_only_mode_first"`).
    DisableCacheOnlyModeFirst,
    /// Acknowledge that the reserved `account-link` consent item is unavailable in MVP (`"acknowledge_reserved_unavailable_item"`).
    AcknowledgeReservedUnavailableItem,
    /// Provide a valid secret-free versioned JSON settings document within byte ceilings (`"provide_valid_versioned_document"`).
    ProvideValidVersionedDocument,
    /// Create or select a valid supported-version backup record before restoring (`"create_or_select_valid_backup"`).
    CreateOrSelectValidBackup,
    /// Provide a valid `ST-02` store-root migration plan and matching single-use migration ticket (`"provide_valid_migration_plan"`).
    ProvideValidMigrationPlan,
    /// Inspect the underlying storage disposition and retry safely when pre-effect (`"inspect_storage_and_retry"`).
    InspectStorageAndRetry,
}

/// Closed top-level refusal classification covering all sixteen `settings-catalogue` error causes (`ST-03`, `ST-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03, ST-08, XA-04@v2, BRANCH-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-REFUSAL-KIND-CAPABILITY-AND-RECOVERY, BRANCH-REFUSAL-KIND-NO-SIDE-EFFECT-GUARANTEE
/// // Contract: SettingsCatalogueRefusalKind renders canonical snake-case spellings, maps every variant to its XA-04 capability and non-bypass recovery action, and guarantees zero side effects on all pre-effect refusal kinds while deferring StorageFailure to StorageError::disposition.
/// // Arrange: ProtocolFixedOverride, ForbiddenSetting, and StorageFailure.
/// // Act: inspect name(), Display, capability(), recovery_action(), and preserves_no_side_effect_guarantee().
/// // Assert: spellings, capabilities, non-bypass recovery actions, and no-side-effect flags match the branch contract.
/// use settings_catalogue::error::{
///     SettingsCapabilityKind, SettingsCatalogueRefusalKind, SettingsRecoveryAction,
/// };
///
/// // Arrange
/// let fixed = SettingsCatalogueRefusalKind::ProtocolFixedOverride;
/// let forbidden = SettingsCatalogueRefusalKind::ForbiddenSetting;
/// let storage = SettingsCatalogueRefusalKind::StorageFailure;
///
/// // Act
/// let fixed_tuple = (
///     fixed.name(),
///     fixed.capability(),
///     fixed.recovery_action(),
///     fixed.preserves_no_side_effect_guarantee(),
/// );
/// let forbidden_tuple = (
///     forbidden.to_string(),
///     forbidden.capability(),
///     forbidden.recovery_action(),
///     forbidden.preserves_no_side_effect_guarantee(),
/// );
/// let storage_tuple = (
///     storage.name(),
///     storage.capability(),
///     storage.recovery_action(),
///     storage.preserves_no_side_effect_guarantee(),
/// );
///
/// // Assert
/// assert_eq!(
///     fixed_tuple,
///     (
///         "protocol_fixed_override",
///         SettingsCapabilityKind::CatalogueDeclaration,
///         SettingsRecoveryAction::KeepProtocolFixedValue,
///         true,
///     )
/// );
/// assert_eq!(
///     forbidden_tuple,
///     (
///         String::from("forbidden_setting"),
///         SettingsCapabilityKind::SettingsAdmission,
///         SettingsRecoveryAction::RemoveForbiddenSetting,
///         true,
///     )
/// );
/// assert_eq!(
///     storage_tuple,
///     (
///         "storage_failure",
///         SettingsCapabilityKind::CatalogueStorage,
///         SettingsRecoveryAction::InspectStorageAndRetry,
///         false,
///     )
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsCatalogueRefusalKind {
    /// Attempt to override a hash-card or protocol-fixed value (`"protocol_fixed_override"`).
    ProtocolFixedOverride,
    /// Leaf declaration identifier, wire-code, or operational-bound refusal (`"declaration_validation"`).
    DeclarationValidation,
    /// Catalogue setting constraint violation (`"constraint_violation"`).
    ConstraintViolation,
    /// Two distinct `ST-02` store roots assigned to one location (`"coinciding_store_roots"`).
    CoincidingStoreRoots,
    /// Specification-forbidden setting unconditionally refused (`"forbidden_setting"`).
    ForbiddenSetting,
    /// Mutation rejected because caller is not the control principal (`"control_principal_required"`).
    ControlPrincipalRequired,
    /// Mutation rejected because interactive `XA-02` local presence was not confirmed (`"local_presence_required"`).
    LocalPresenceRequired,
    /// Setting mutation conflicts with `PCN-CACHE-ONLY-MODE` zero-identity/zero-network invariants (`"cache_only_mode_conflict"`).
    CacheOnlyModeConflict,
    /// Edit attempted against reserved unavailable `account-link` consent item (`"reserved_unavailable_consent_item"`).
    ReservedUnavailableConsentItem,
    /// Attempt to persist, export, or import secret, key, seed, or decrypt-capable credential bytes (`"secret_material_refused"`).
    SecretMaterialRefused,
    /// Untrusted JSON settings document exceeded pre-parse byte ceiling (`"document_ceiling_exceeded"`).
    DocumentCeilingExceeded,
    /// Unrecognized additive JSON settings document schema version (`"unsupported_document_version"`).
    UnsupportedDocumentVersion,
    /// Secret-free JSON settings document parse, structural, key, or serialization failure (`"document_parse_failure"`).
    DocumentParseFailure,
    /// Exact backup restore refused due to missing, malformed, or unsupported backup record (`"backup_restore_refused"`).
    BackupRestoreRefused,
    /// Repointable `ST-02` store-root migration plan input or ticket refused (`"migration_plan_refused"`).
    MigrationPlanRefused,
    /// Underlying `storage-port` failure carrying boxed [`storage_port::error::StorageError`] (`"storage_failure"`).
    StorageFailure,
}

/// Closed classification of catalogue constraint violations (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsConstraintViolationKind {
    /// Value variant disagrees with the setting's declared value domain (`"value_domain_mismatch"`).
    ValueDomainMismatch,
    /// Numeric or structural setting value fell outside declared bounds (`"out_of_bounds"`).
    OutOfBounds,
    /// Local settlement-tier override attempted to loosen the deployment minimum tier (`"looser_local_settlement_tier"`).
    LooserLocalSettlementTier,
    /// Required non-empty member set was empty (`"empty_required_member_set"`).
    EmptyRequiredMemberSet,
    /// Quorum RPC endpoint list violated count, uniqueness, or format requirements (`"quorum_endpoint_list_invalid"`).
    QuorumEndpointListInvalid,
    /// Repointable `ST-02` store-root path failed path validation (`"invalid_store_root_path"`).
    InvalidStoreRootPath,
    /// Endpoint or upstream registry URL failed canonical URL validation (`"invalid_endpoint_or_registry_url"`).
    InvalidEndpointOrRegistryUrl,
    /// Seeding schedule window collection exceeded bounds or violated invariants (`"schedule_window_collection_invalid"`).
    ScheduleWindowCollectionInvalid,
    /// Mutation attempted against an informational-only non-mutating setting (`"immutable_informational_setting"`).
    ImmutableInformationalSetting,
    /// Change attempted to weaken obligated-holding non-eviction protection (`"obligated_holding_protection_violation"`).
    ObligatedHoldingProtectionViolation,
    /// Root-device-only setting mutated from a non-root device (`"root_device_only_setting"`).
    RootDeviceOnlySetting,
    /// Selected member or policy conflicts with active composition policy (`"incompatible_composition_policy"`).
    IncompatibleCompositionPolicy,
}

/// Closed classification of `PCN-CACHE-ONLY-MODE` zero-identity/zero-network conflicts (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CacheOnlyConflictKind {
    /// Automatic grant requests enabled while `PCN-CACHE-ONLY-MODE` is active (`"automatic_grant_requests_enabled"`).
    AutomaticGrantRequestsEnabled,
    /// Ciphertext prefetch enabled while `PCN-CACHE-ONLY-MODE` is active (`"ciphertext_prefetch_enabled"`).
    CiphertextPrefetchEnabled,
    /// Network or chain activity enabled while `PCN-CACHE-ONLY-MODE` is active (`"network_or_chain_activity_enabled"`).
    NetworkOrChainActivityEnabled,
    /// Identity-scoped operation attempted while `PCN-CACHE-ONLY-MODE` is active (`"identity_operation_disallowed"`).
    IdentityOperationDisallowed,
}

/// Closed classification of secret-free JSON settings document intake and export failures (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsDocumentParseFailureKind {
    /// Input document contained zero bytes (`"empty_document"`).
    EmptyDocument,
    /// Input bytes failed JSON syntax parsing (`"malformed_json_syntax"`).
    MalformedJsonSyntax,
    /// Parsed JSON root was not an object (`"non_object_root"`).
    NonObjectRoot,
    /// Required top-level or entry field was absent (`"missing_required_field"`).
    MissingRequiredField,
    /// Field value had an unexpected JSON type (`"unexpected_field_type"`).
    UnexpectedFieldType,
    /// Document contained an unrecognized setting key (`"unknown_setting_key"`).
    UnknownSettingKey,
    /// Document declared the same setting key more than once (`"duplicate_setting_key"`).
    DuplicateSettingKey,
    /// Closed identifier field contained an unrecognized canonical spelling (`"invalid_identifier_spelling"`).
    InvalidIdentifierSpelling,
    /// Secret-free JSON export serialization failed (`"serialization_failed"`).
    SerializationFailed,
}

/// Closed classification of exact backup-restore refusals (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsBackupRefusalKind {
    /// Requested backup record did not exist in storage (`"backup_not_found"`).
    BackupNotFound,
    /// Stored backup record failed structural or integrity validation (`"backup_record_malformed"`).
    BackupRecordMalformed,
    /// Stored backup record declared an unsupported schema version (`"unsupported_backup_schema_version"`).
    UnsupportedBackupSchemaVersion,
}

/// Closed classification of repointable `ST-02` store-root migration plan refusals (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsMigrationRefusalKind {
    /// Target setting is not one of the six repointable `ST-02` store-root settings (`"setting_not_store_root"`).
    SettingNotStoreRoot,
    /// Requested target directory matches the current store-root path (`"target_matches_current_path"`).
    TargetMatchesCurrentPath,
    /// Required single-use `ST-02` migration ticket was absent (`"missing_migration_ticket"`).
    MissingMigrationTicket,
    /// Supplied single-use migration ticket form disagreed with the migration target (`"migration_ticket_form_mismatch"`).
    MigrationTicketFormMismatch,
}

/// Closed classification of move-only single-use inputs recovered on pre-effect refusal (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsSingleUseInputKind {
    /// Move-only `XA-02` presence confirmation nonce wrapper (`"presence_confirmation_nonce"`).
    PresenceConfirmationNonce,
    /// Move-only `ST-02` store-root migration checkpoint ticket (`"store_root_migration_ticket"`).
    StoreRootMigrationTicket,
}

/// Closed enumeration of all fifteen unordered distinct pairs of `ST-02` [`storage_port::declaration::StorageRootIdentifier`] values in strictly ascending derived `Ord` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DistinctStoreRootPair {
    /// `Configuration` and `PlaintextCas` (`"configuration_and_plaintext_cas"`).
    ConfigurationAndPlaintextCas,
    /// `Configuration` and `OwnedCiphertext` (`"configuration_and_owned_ciphertext"`).
    ConfigurationAndOwnedCiphertext,
    /// `Configuration` and `JobStore` (`"configuration_and_job_store"`).
    ConfigurationAndJobStore,
    /// `Configuration` and `LogsAndMetrics` (`"configuration_and_logs_and_metrics"`).
    ConfigurationAndLogsAndMetrics,
    /// `Configuration` and `Temporary` (`"configuration_and_temporary"`).
    ConfigurationAndTemporary,
    /// `PlaintextCas` and `OwnedCiphertext` (`"plaintext_cas_and_owned_ciphertext"`).
    PlaintextCasAndOwnedCiphertext,
    /// `PlaintextCas` and `JobStore` (`"plaintext_cas_and_job_store"`).
    PlaintextCasAndJobStore,
    /// `PlaintextCas` and `LogsAndMetrics` (`"plaintext_cas_and_logs_and_metrics"`).
    PlaintextCasAndLogsAndMetrics,
    /// `PlaintextCas` and `Temporary` (`"plaintext_cas_and_temporary"`).
    PlaintextCasAndTemporary,
    /// `OwnedCiphertext` and `JobStore` (`"owned_ciphertext_and_job_store"`).
    OwnedCiphertextAndJobStore,
    /// `OwnedCiphertext` and `LogsAndMetrics` (`"owned_ciphertext_and_logs_and_metrics"`).
    OwnedCiphertextAndLogsAndMetrics,
    /// `OwnedCiphertext` and `Temporary` (`"owned_ciphertext_and_temporary"`).
    OwnedCiphertextAndTemporary,
    /// `JobStore` and `LogsAndMetrics` (`"job_store_and_logs_and_metrics"`).
    JobStoreAndLogsAndMetrics,
    /// `JobStore` and `Temporary` (`"job_store_and_temporary"`).
    JobStoreAndTemporary,
    /// `LogsAndMetrics` and `Temporary` (`"logs_and_metrics_and_temporary"`).
    LogsAndMetricsAndTemporary,
}
