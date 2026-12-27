//! Construction (`try_new`), read-only metadata accessors, teardown (`shutdown`), and [`WindowsServiceLifecycleAdapterSetupError`] `Display`/`Error` implementations for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::MAX_DIGEST_KEY_BYTE_LENGTH;
use filesystem_port::declaration::FilesystemIdentifier;
use idempotency_store_port::call::IdempotencyStoreCallParams;
use lifecycle_port::declaration::{LifecycleMemberDeclaration, MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES};

use crate::declaration::{
    WindowsServiceLifecycleDeclarationDeps, WindowsServiceLifecycleDeclarationParams,
    windows_service_lifecycle_declaration,
};
use crate::settings::WindowsServiceLifecycleSettings;

use super::interface::{
    FingerprintContextBuffer, WindowsServiceLifecycleAdapter, WindowsServiceLifecycleAdapterDeps,
    WindowsServiceLifecycleAdapterParams, WindowsServiceLifecycleAdapterSetupError,
    WindowsServiceLifecycleAdapterTryNewReturn,
};
use super::scm_backend::{LocalWindowsScmSupervisor, WindowsScmSupervisor};
use super::setup_validate::{
    validate_filesystem_requirements, validate_idempotency_store_requirements,
};

impl WindowsServiceLifecycleAdapter {
    /// Validates holder-scoped filesystem, idempotency-store, and fingerprint bounds, derives the static `LifecycleMemberDeclaration`, and constructs a sealed [`WindowsServiceLifecycleAdapter`] (`SI-06@v2`, `IC-03@v2`, `XA-03@v2`, `XA-04`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-ADAPTER-NEW-VALID-AND-ACCESSORS
    /// // Contract: WindowsServiceLifecycleAdapter::try_new admits valid ServiceLifecycleStore filesystem and StageLeasesAndOutcomes idempotency-store collaborators and exposes read-only accessors and shutdown().
    /// // Arrange: validated v1 settings, ServiceLifecycleStore FilesystemDeclaration + substitute, Redb IdempotencyStoreCallDeps + StageLeasesAndOutcomes plan, and bounded KMAC256 SecretWrappers.
    /// // Act: construct the adapter via try_new, inspect declaration/settings/filesystem_identifier/store_call_params, and call shutdown().
    /// // Assert: try_new returns Ok binding WindowsService/Windows/SystemElevated and shutdown completes cleanly.
    /// use std::collections::{BTreeMap, BTreeSet};
    /// use std::sync::Arc;
    /// use adapter_lifecycle_windows_service::adapter::{
    ///     DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE, WindowsServiceLifecycleAdapter,
    ///     WindowsServiceLifecycleAdapterDeps, WindowsServiceLifecycleAdapterParams,
    /// };
    /// use adapter_lifecycle_windows_service::settings::{
    ///     AdmitWindowsServiceLifecycleSettingsBytesDeps,
    ///     AdmitWindowsServiceLifecycleSettingsBytesParams,
    ///     admit_windows_service_lifecycle_settings_bytes,
    /// };
    /// use boundary_wrappers::idempotency_primitives::{
    ///     OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    /// };
    /// use boundary_wrappers::secret_wrapper::{
    ///     SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
    /// };
    /// use filesystem_port::declaration::{
    ///     AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor,
    ///     AtomicWriteFormDescriptorParams, FilesystemCrashRepetitionPolicy,
    ///     FilesystemDeclaration, FilesystemDeclarationParams, FilesystemFinalityDeclaration,
    ///     FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    ///     FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
    ///     PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
    /// };
    /// use filesystem_port::port_substitute::{
    ///     FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
    /// };
    /// use idempotency_store_port::call::{
    ///     IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    ///     IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_registered_member,
    /// };
    /// use idempotency_store_port::declaration::{
    ///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    ///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    ///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
    ///     RetentionAndLeasePolicyConstructorParams,
    /// };
    /// use idempotency_store_port::port_substitute::{
    ///     IdempotencyStorePortSubstituteConstructorParamsOverrides,
    ///     build_idempotency_store_port_substitute,
    /// };
    /// use lifecycle_port::declaration::{LifecycleHostPlatform, LifecycleIdentifier};
    ///
    /// // Arrange
    /// let settings = admit_windows_service_lifecycle_settings_bytes(
    ///     &AdmitWindowsServiceLifecycleSettingsBytesDeps {},
    ///     AdmitWindowsServiceLifecycleSettingsBytesParams {},
    ///     br#"{"schema_version":"v1"}"#,
    /// )?;
    /// let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
    ///     holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
    ///     target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
    ///     replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
    ///     payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
    ///     optional_single_use_input: None,
    ///     required_merkle_root_form: None,
    ///     settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
    ///     max_payload_bytes: 4_096,
    /// })?;
    /// let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
    ///     finality_mode: FilesystemFinalityMode::Resumable,
    ///     compensable_wiring: None,
    ///     crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
    ///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
    ///     can_refuse_after_admission: true,
    ///     refusal_can_follow_effect: false,
    /// })?;
    /// let fs_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
    ///     identifier: FilesystemIdentifier::Os,
    ///     holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
    ///     admitted_operations: BTreeSet::from([
    ///         FilesystemOperationKind::EnsureScopedDirectory,
    ///         FilesystemOperationKind::ReadCommittedEntry,
    ///         FilesystemOperationKind::AtomicTempThenRenameWrite,
    ///         FilesystemOperationKind::RemoveScopedEntry,
    ///     ]),
    ///     admitted_path_forms: BTreeSet::from([
    ///         FilesystemPathFormDescriptor::RootDirectory {
    ///             holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
    ///             includes_same_volume_staging_dir: true,
    ///         },
    ///         FilesystemPathFormDescriptor::NamedRelativeEntry {
    ///             holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
    ///             max_relative_depth: 2,
    ///         },
    ///     ]),
    ///     admitted_permission_forms: BTreeSet::from([
    ///         PrincipalPermissionFormDescriptor::DirectoryExclusive,
    ///         PrincipalPermissionFormDescriptor::FileReadWrite,
    ///     ]),
    ///     admitted_atomic_write_forms: BTreeSet::from([write_form]),
    ///     admitted_single_use_forms: BTreeSet::new(),
    ///     admitted_finality_declarations: BTreeSet::from([finality]),
    ///     max_supported_io_bytes: 4_096,
    ///     max_supported_deadline_millis: 10_000,
    /// })?;
    /// let fs_port = Arc::new(build_filesystem_port_substitute(
    ///     FilesystemPortSubstituteConstructorParamsOverrides {
    ///         declaration: Some(fs_decl.clone()),
    ///         ..Default::default()
    ///     },
    /// ));
    /// let store_sub = build_idempotency_store_port_substitute(
    ///     IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    /// );
    /// let idempotency_store = IdempotencyStoreCallDeps {
    ///     members: BTreeMap::from([(
    ///         IdempotencyStoreIdentifier::Redb,
    ///         build_idempotency_store_registered_member(
    ///             Arc::new(store_sub),
    ///             IdempotencyStoreRegisteredMemberOverrides::default(),
    ///         ),
    ///     )]),
    /// };
    /// let store_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
    ///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
    ///         namespace: DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE.to_owned(),
    ///     })?,
    ///     timing_policy: RetentionAndLeasePolicy::try_new(
    ///         RetentionAndLeasePolicyConstructorParams {
    ///             lease_duration_millis: 30_000,
    ///             retention_duration_millis: 86_400_000,
    ///         },
    ///     )?,
    ///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
    ///     additional_tables: BTreeSet::new(),
    ///     primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
    ///     additional_operations: BTreeSet::from([
    ///         IdempotencyStoreOperationKind::ResumeStageByKey,
    ///         IdempotencyStoreOperationKind::SettleStageOutcome,
    ///         IdempotencyStoreOperationKind::ListLapsedRecords,
    ///     ]),
    /// });
    /// let key_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
    ///     form_descriptor: Some(SecretFormDescriptor::WrappingKey {
    ///         declared_byte_length: 32,
    ///     }),
    ///     secret_bytes: Some(vec![0x5A_u8; 32]),
    /// });
    /// let deps = WindowsServiceLifecycleAdapterDeps {
    ///     filesystem_declaration: fs_decl,
    ///     filesystem_port: fs_port,
    ///     idempotency_store,
    /// };
    /// let params = WindowsServiceLifecycleAdapterParams {
    ///     settings,
    ///     filesystem_identifier: FilesystemIdentifier::Os,
    ///     store_call_params: IdempotencyStoreCallParams {
    ///         identifier: IdempotencyStoreIdentifier::Redb,
    ///         plan_params: store_plan,
    ///     },
    ///     fingerprint_secret: key_secret.clone(),
    ///     fingerprint_digest_key: key_secret,
    ///     fingerprint_context: b"doc-example".to_vec(),
    /// };
    ///
    /// // Act
    /// let adapter = WindowsServiceLifecycleAdapter::try_new(deps, params)?;
    ///
    /// // Assert
    /// assert_eq!(adapter.declaration().identifier(), LifecycleIdentifier::WindowsService);
    /// assert_eq!(adapter.declaration().host_platform(), LifecycleHostPlatform::Windows);
    /// assert_eq!(adapter.filesystem_identifier(), FilesystemIdentifier::Os);
    /// assert_eq!(
    ///     adapter.store_call_params().plan_params.namespace().as_str(),
    ///     DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE
    /// );
    /// adapter.shutdown();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new(
        deps: WindowsServiceLifecycleAdapterDeps,
        params: WindowsServiceLifecycleAdapterParams,
    ) -> WindowsServiceLifecycleAdapterTryNewReturn {
        let supervisor: Arc<dyn WindowsScmSupervisor> =
            Arc::new(LocalWindowsScmSupervisor::new(params.settings.clone()));
        Self::try_new_with_supervisor(deps, params, supervisor, 1)
    }

    pub(super) fn try_new_with_supervisor(
        deps: WindowsServiceLifecycleAdapterDeps,
        params: WindowsServiceLifecycleAdapterParams,
        supervisor: Arc<dyn WindowsScmSupervisor>,
        instance_id: u64,
    ) -> WindowsServiceLifecycleAdapterTryNewReturn {
        let filesystem_plan_bundle = validate_filesystem_requirements(
            &deps.filesystem_declaration,
            params.filesystem_identifier,
            params.settings.supervisor_deadline_millis(),
        )?;
        validate_idempotency_store_requirements(&deps, &params.store_call_params)?;

        let key_len = params.fingerprint_digest_key.expose_secret_bytes().len();
        if key_len > MAX_DIGEST_KEY_BYTE_LENGTH {
            return Err(
                WindowsServiceLifecycleAdapterSetupError::FingerprintDigestKeyExceedsMaximum {
                    actual_bytes: key_len,
                    max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
                },
            );
        }
        let ctx_len = params.fingerprint_context.len();
        if ctx_len > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES {
            return Err(
                WindowsServiceLifecycleAdapterSetupError::FingerprintContextExceedsMaximum {
                    actual_bytes: ctx_len,
                    max_bytes: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
                },
            );
        }

        let declaration = windows_service_lifecycle_declaration(
            &WindowsServiceLifecycleDeclarationDeps::empty(),
            WindowsServiceLifecycleDeclarationParams::empty(),
            &params.settings,
        );

        Ok(Self {
            settings: params.settings,
            declaration,
            filesystem_declaration: deps.filesystem_declaration,
            filesystem_identifier: params.filesystem_identifier,
            filesystem_port: deps.filesystem_port,
            filesystem_plan_bundle,
            idempotency_store: deps.idempotency_store,
            store_call_params: params.store_call_params,
            fingerprint_secret: params.fingerprint_secret,
            fingerprint_digest_key: params.fingerprint_digest_key,
            fingerprint_context: FingerprintContextBuffer(params.fingerprint_context),
            supervisor,
            staged_commands: Arc::new(Mutex::new(BTreeMap::new())),
            instance_id,
        })
    }

    /// Returns a read-only reference to the validated [`WindowsServiceLifecycleSettings`].
    #[must_use]
    pub const fn settings(&self) -> &WindowsServiceLifecycleSettings {
        &self.settings
    }

    /// Returns a read-only reference to the static [`LifecycleMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &LifecycleMemberDeclaration {
        &self.declaration
    }

    /// Returns the bound [`FilesystemIdentifier`].
    #[must_use]
    pub const fn filesystem_identifier(&self) -> FilesystemIdentifier {
        self.filesystem_identifier
    }

    /// Returns a read-only reference to the bound [`IdempotencyStoreCallParams`].
    #[must_use]
    pub const fn store_call_params(&self) -> &IdempotencyStoreCallParams {
        &self.store_call_params
    }

    /// Orderly teardown releasing private Windows SCM supervisor handles after in-flight futures drain.
    pub fn shutdown(&self) {
        self.supervisor.shutdown();
    }
}

impl Display for WindowsServiceLifecycleAdapterSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FilesystemScopeMismatch { actual_scope } => write!(
                f,
                "filesystem declaration holder scope mismatch: expected=service_lifecycle_store, actual={}",
                actual_scope.name()
            ),
            Self::FilesystemIdentifierMismatch { expected, actual } => write!(
                f,
                "filesystem identifier mismatch: expected={}, actual={}",
                expected.name(),
                actual.name()
            ),
            Self::FilesystemAcceptance(refusal) => {
                write!(f, "filesystem stage acceptance refused: {refusal}")
            }
            Self::UnregisteredIdempotencyStoreMember { identifier } => write!(
                f,
                "idempotency store member unregistered or miskeyed: identifier={}",
                identifier.name()
            ),
            Self::IdempotencyStoreAcceptance(refusal) => {
                write!(f, "idempotency store acceptance refused: {refusal}")
            }
            Self::FingerprintDigestKeyExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "fingerprint digest key exceeds maximum: actual_bytes={actual_bytes}, max_bytes={max_bytes}"
            ),
            Self::FingerprintContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "fingerprint context exceeds maximum: actual_bytes={actual_bytes}, max_bytes={max_bytes}"
            ),
        }
    }
}

impl Error for WindowsServiceLifecycleAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FilesystemAcceptance(inner) => Some(inner.as_ref()),
            Self::IdempotencyStoreAcceptance(inner) => Some(inner.as_ref()),
            Self::FilesystemScopeMismatch { .. }
            | Self::FilesystemIdentifierMismatch { .. }
            | Self::UnregisteredIdempotencyStoreMember { .. }
            | Self::FingerprintDigestKeyExceedsMaximum { .. }
            | Self::FingerprintContextExceedsMaximum { .. } => None,
        }
    }
}
