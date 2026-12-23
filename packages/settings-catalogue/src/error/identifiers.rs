//! Closed diagnostic identifier `ALL` arrays, canonical lowercase snake-case spellings, `Display`, and
//! `SettingsCatalogueRefusalKind` `XA-04` capability/recovery-action/no-side-effect projections in [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    CacheOnlyConflictKind, DistinctStoreRootPair, SettingsBackupRefusalKind,
    SettingsCapabilityKind, SettingsCatalogueRefusalKind, SettingsConstraintViolationKind,
    SettingsDocumentParseFailureKind, SettingsMigrationRefusalKind, SettingsRecoveryAction,
    SettingsSingleUseInputKind,
};

macro_rules! impl_closed_diagnostic_identifier {
    ($ty:ty, $len:expr, [ $(($var:ident, $name:literal)),+ $(,)? ]) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending derived `Ord` order.
            pub const ALL: [Self; $len] = [ $(Self::$var),+ ];

            /// Total canonical lowercase snake-case spelling for this closed diagnostic identifier.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$var => $name,)+
                }
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}

impl_closed_diagnostic_identifier!(
    SettingsCapabilityKind,
    6,
    [
        (CatalogueDeclaration, "catalogue_declaration"),
        (SettingsAdmission, "settings_admission"),
        (AuthorizationAndPresence, "authorization_and_presence"),
        (DocumentCodec, "document_codec"),
        (StoreRootMigration, "store_root_migration"),
        (CatalogueStorage, "catalogue_storage"),
    ]
);

impl_closed_diagnostic_identifier!(
    SettingsRecoveryAction,
    12,
    [
        (UseDeclaredSettingValue, "use_declared_setting_value"),
        (KeepProtocolFixedValue, "keep_protocol_fixed_value"),
        (
            ChooseDistinctStoreRootPaths,
            "choose_distinct_store_root_paths"
        ),
        (RemoveForbiddenSetting, "remove_forbidden_setting"),
        (
            AuthenticateAsControlPrincipal,
            "authenticate_as_control_principal"
        ),
        (ConfirmLocalPresence, "confirm_local_presence"),
        (DisableCacheOnlyModeFirst, "disable_cache_only_mode_first"),
        (
            AcknowledgeReservedUnavailableItem,
            "acknowledge_reserved_unavailable_item"
        ),
        (
            ProvideValidVersionedDocument,
            "provide_valid_versioned_document"
        ),
        (CreateOrSelectValidBackup, "create_or_select_valid_backup"),
        (ProvideValidMigrationPlan, "provide_valid_migration_plan"),
        (InspectStorageAndRetry, "inspect_storage_and_retry"),
    ]
);

impl_closed_diagnostic_identifier!(
    SettingsCatalogueRefusalKind,
    16,
    [
        (ProtocolFixedOverride, "protocol_fixed_override"),
        (DeclarationValidation, "declaration_validation"),
        (ConstraintViolation, "constraint_violation"),
        (CoincidingStoreRoots, "coinciding_store_roots"),
        (ForbiddenSetting, "forbidden_setting"),
        (ControlPrincipalRequired, "control_principal_required"),
        (LocalPresenceRequired, "local_presence_required"),
        (CacheOnlyModeConflict, "cache_only_mode_conflict"),
        (
            ReservedUnavailableConsentItem,
            "reserved_unavailable_consent_item"
        ),
        (SecretMaterialRefused, "secret_material_refused"),
        (DocumentCeilingExceeded, "document_ceiling_exceeded"),
        (UnsupportedDocumentVersion, "unsupported_document_version"),
        (DocumentParseFailure, "document_parse_failure"),
        (BackupRestoreRefused, "backup_restore_refused"),
        (MigrationPlanRefused, "migration_plan_refused"),
        (StorageFailure, "storage_failure"),
    ]
);

impl SettingsCatalogueRefusalKind {
    /// Projects the failed `settings-catalogue` capability for `XA-04` diagnostics.
    #[must_use]
    pub const fn capability(self) -> SettingsCapabilityKind {
        match self {
            Self::ProtocolFixedOverride | Self::DeclarationValidation => {
                SettingsCapabilityKind::CatalogueDeclaration
            }
            Self::ConstraintViolation
            | Self::CoincidingStoreRoots
            | Self::ForbiddenSetting
            | Self::CacheOnlyModeConflict
            | Self::ReservedUnavailableConsentItem
            | Self::SecretMaterialRefused => SettingsCapabilityKind::SettingsAdmission,
            Self::ControlPrincipalRequired | Self::LocalPresenceRequired => {
                SettingsCapabilityKind::AuthorizationAndPresence
            }
            Self::DocumentCeilingExceeded
            | Self::UnsupportedDocumentVersion
            | Self::DocumentParseFailure => SettingsCapabilityKind::DocumentCodec,
            Self::MigrationPlanRefused => SettingsCapabilityKind::StoreRootMigration,
            Self::BackupRestoreRefused | Self::StorageFailure => {
                SettingsCapabilityKind::CatalogueStorage
            }
        }
    }

    /// Projects the safe non-bypass recovery action for `XA-04` diagnostics.
    #[must_use]
    pub const fn recovery_action(self) -> SettingsRecoveryAction {
        match self {
            Self::ProtocolFixedOverride => SettingsRecoveryAction::KeepProtocolFixedValue,
            Self::DeclarationValidation | Self::ConstraintViolation => {
                SettingsRecoveryAction::UseDeclaredSettingValue
            }
            Self::CoincidingStoreRoots => SettingsRecoveryAction::ChooseDistinctStoreRootPaths,
            Self::ForbiddenSetting | Self::SecretMaterialRefused => {
                SettingsRecoveryAction::RemoveForbiddenSetting
            }
            Self::ControlPrincipalRequired => {
                SettingsRecoveryAction::AuthenticateAsControlPrincipal
            }
            Self::LocalPresenceRequired => SettingsRecoveryAction::ConfirmLocalPresence,
            Self::CacheOnlyModeConflict => SettingsRecoveryAction::DisableCacheOnlyModeFirst,
            Self::ReservedUnavailableConsentItem => {
                SettingsRecoveryAction::AcknowledgeReservedUnavailableItem
            }
            Self::DocumentCeilingExceeded
            | Self::UnsupportedDocumentVersion
            | Self::DocumentParseFailure => SettingsRecoveryAction::ProvideValidVersionedDocument,
            Self::BackupRestoreRefused => SettingsRecoveryAction::CreateOrSelectValidBackup,
            Self::MigrationPlanRefused => SettingsRecoveryAction::ProvideValidMigrationPlan,
            Self::StorageFailure => SettingsRecoveryAction::InspectStorageAndRetry,
        }
    }

    /// Returns `true` on all fifteen pre-effect refusal kinds (`ST-03`, `ST-08`) and `false` on `StorageFailure`,
    /// where side-effect status is determined by the preserved `StorageError::disposition()`.
    #[must_use]
    pub const fn preserves_no_side_effect_guarantee(self) -> bool {
        match self {
            Self::ProtocolFixedOverride
            | Self::DeclarationValidation
            | Self::ConstraintViolation
            | Self::CoincidingStoreRoots
            | Self::ForbiddenSetting
            | Self::ControlPrincipalRequired
            | Self::LocalPresenceRequired
            | Self::CacheOnlyModeConflict
            | Self::ReservedUnavailableConsentItem
            | Self::SecretMaterialRefused
            | Self::DocumentCeilingExceeded
            | Self::UnsupportedDocumentVersion
            | Self::DocumentParseFailure
            | Self::BackupRestoreRefused
            | Self::MigrationPlanRefused => true,
            Self::StorageFailure => false,
        }
    }
}

impl_closed_diagnostic_identifier!(
    SettingsConstraintViolationKind,
    12,
    [
        (ValueDomainMismatch, "value_domain_mismatch"),
        (OutOfBounds, "out_of_bounds"),
        (LooserLocalSettlementTier, "looser_local_settlement_tier"),
        (EmptyRequiredMemberSet, "empty_required_member_set"),
        (QuorumEndpointListInvalid, "quorum_endpoint_list_invalid"),
        (InvalidStoreRootPath, "invalid_store_root_path"),
        (
            InvalidEndpointOrRegistryUrl,
            "invalid_endpoint_or_registry_url"
        ),
        (
            ScheduleWindowCollectionInvalid,
            "schedule_window_collection_invalid"
        ),
        (
            ImmutableInformationalSetting,
            "immutable_informational_setting"
        ),
        (
            ObligatedHoldingProtectionViolation,
            "obligated_holding_protection_violation"
        ),
        (RootDeviceOnlySetting, "root_device_only_setting"),
        (
            IncompatibleCompositionPolicy,
            "incompatible_composition_policy"
        ),
    ]
);

impl_closed_diagnostic_identifier!(
    CacheOnlyConflictKind,
    4,
    [
        (
            AutomaticGrantRequestsEnabled,
            "automatic_grant_requests_enabled"
        ),
        (CiphertextPrefetchEnabled, "ciphertext_prefetch_enabled"),
        (
            NetworkOrChainActivityEnabled,
            "network_or_chain_activity_enabled"
        ),
        (IdentityOperationDisallowed, "identity_operation_disallowed"),
    ]
);

impl_closed_diagnostic_identifier!(
    SettingsDocumentParseFailureKind,
    9,
    [
        (EmptyDocument, "empty_document"),
        (MalformedJsonSyntax, "malformed_json_syntax"),
        (NonObjectRoot, "non_object_root"),
        (MissingRequiredField, "missing_required_field"),
        (UnexpectedFieldType, "unexpected_field_type"),
        (UnknownSettingKey, "unknown_setting_key"),
        (DuplicateSettingKey, "duplicate_setting_key"),
        (InvalidIdentifierSpelling, "invalid_identifier_spelling"),
        (SerializationFailed, "serialization_failed"),
    ]
);

impl_closed_diagnostic_identifier!(
    SettingsBackupRefusalKind,
    3,
    [
        (BackupNotFound, "backup_not_found"),
        (BackupRecordMalformed, "backup_record_malformed"),
        (
            UnsupportedBackupSchemaVersion,
            "unsupported_backup_schema_version"
        ),
    ]
);

impl_closed_diagnostic_identifier!(
    SettingsMigrationRefusalKind,
    4,
    [
        (SettingNotStoreRoot, "setting_not_store_root"),
        (TargetMatchesCurrentPath, "target_matches_current_path"),
        (MissingMigrationTicket, "missing_migration_ticket"),
        (
            MigrationTicketFormMismatch,
            "migration_ticket_form_mismatch"
        ),
    ]
);

impl_closed_diagnostic_identifier!(
    SettingsSingleUseInputKind,
    2,
    [
        (PresenceConfirmationNonce, "presence_confirmation_nonce"),
        (StoreRootMigrationTicket, "store_root_migration_ticket"),
    ]
);

impl_closed_diagnostic_identifier!(
    DistinctStoreRootPair,
    15,
    [
        (
            ConfigurationAndPlaintextCas,
            "configuration_and_plaintext_cas"
        ),
        (
            ConfigurationAndOwnedCiphertext,
            "configuration_and_owned_ciphertext"
        ),
        (ConfigurationAndJobStore, "configuration_and_job_store"),
        (
            ConfigurationAndLogsAndMetrics,
            "configuration_and_logs_and_metrics"
        ),
        (ConfigurationAndTemporary, "configuration_and_temporary"),
        (
            PlaintextCasAndOwnedCiphertext,
            "plaintext_cas_and_owned_ciphertext"
        ),
        (PlaintextCasAndJobStore, "plaintext_cas_and_job_store"),
        (
            PlaintextCasAndLogsAndMetrics,
            "plaintext_cas_and_logs_and_metrics"
        ),
        (PlaintextCasAndTemporary, "plaintext_cas_and_temporary"),
        (OwnedCiphertextAndJobStore, "owned_ciphertext_and_job_store"),
        (
            OwnedCiphertextAndLogsAndMetrics,
            "owned_ciphertext_and_logs_and_metrics"
        ),
        (
            OwnedCiphertextAndTemporary,
            "owned_ciphertext_and_temporary"
        ),
        (JobStoreAndLogsAndMetrics, "job_store_and_logs_and_metrics"),
        (JobStoreAndTemporary, "job_store_and_temporary"),
        (LogsAndMetricsAndTemporary, "logs_and_metrics_and_temporary"),
    ]
);
