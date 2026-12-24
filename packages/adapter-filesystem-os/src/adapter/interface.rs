//! Public adapter constants, constructor parameters, return aliases, [`OsFilesystemAdapter`], and `test-support` contract factory and fixture-controller types for [`super`].

#[cfg(any(test, feature = "test-support"))]
use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH;
#[cfg(any(test, feature = "test-support"))]
use filesystem_port::declaration::FilesystemHolderScope;
use filesystem_port::declaration::{FilesystemDeclaration, FilesystemIdentifier};

use crate::declaration::OS_FILESYSTEM_MEMBER_IDENTIFIER;
use crate::error::OsFilesystemError;
use crate::settings::OsFilesystemSettings;

/// Fixed family member identifier bound to every [`OsFilesystemAdapter`] instance ([`FilesystemIdentifier::Os`]).
pub const OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER: FilesystemIdentifier =
    OS_FILESYSTEM_MEMBER_IDENTIFIER;

/// Non-empty `47`-byte `NIST SP 800-185` `KMAC256` customization tag domain-separating streamed chunk folds of on-disk content-integrity digests.
pub const OS_FILESYSTEM_INTEGRITY_CUSTOMIZATION: &[u8] =
    b"chaintorrent.adapter-filesystem-os.integrity.v1";

/// Non-empty `53`-byte `NIST SP 800-185` `KMAC256` customization tag domain-separating final total-byte-length folds of on-disk content-integrity digests.
pub const OS_FILESYSTEM_INTEGRITY_FINAL_CUSTOMIZATION: &[u8] =
    b"chaintorrent.adapter-filesystem-os.integrity-final.v1";

/// Private owner-only subdirectory name beneath `{holder_root}/tmp/` storing additive-versioned non-secret metadata records (`SI-05`, `PR-04`).
pub const OS_FILESYSTEM_METADATA_SUBDIR_NAME: &str = ".adapter-meta";

/// Additive schema version (`1_u32`) carried by non-secret JSON metadata records under `{holder_root}/tmp/.adapter-meta/`.
pub const OS_FILESYSTEM_METADATA_SCHEMA_VERSION: u32 = 1_u32;

/// Byte ceiling (`512_usize`) on [`OsFilesystemContractSubjectFactoryParams::base_root_directory`], preserving headroom below `MAX_ROOT_DIRECTORY_BYTE_LENGTH` for per-environment holder subdirectories.
#[cfg(any(test, feature = "test-support"))]
pub const MAX_CONTRACT_FACTORY_BASE_ROOT_BYTES: usize = 512_usize;

const _: () = assert!(
    !OS_FILESYSTEM_INTEGRITY_CUSTOMIZATION.is_empty()
        && OS_FILESYSTEM_INTEGRITY_CUSTOMIZATION.len() == 47_usize
        && OS_FILESYSTEM_INTEGRITY_CUSTOMIZATION.len() <= MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH
);
const _: () = assert!(
    !OS_FILESYSTEM_INTEGRITY_FINAL_CUSTOMIZATION.is_empty()
        && OS_FILESYSTEM_INTEGRITY_FINAL_CUSTOMIZATION.len() == 53_usize
        && OS_FILESYSTEM_INTEGRITY_FINAL_CUSTOMIZATION.len()
            <= MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH
);

/// Validated settings and static declaration parameters consumed by [`OsFilesystemAdapter::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsFilesystemAdapterConstructorParams {
    /// Admitted holder-scoped operating-system filesystem settings from [`crate::settings`].
    pub settings: OsFilesystemSettings,
    /// Least-authority static member declaration from [`filesystem_port::declaration`].
    pub declaration: FilesystemDeclaration,
}

/// Two-arm boundary construction return type for [`OsFilesystemAdapter::try_new`].
pub type OsFilesystemAdapterTryNewReturn = Result<OsFilesystemAdapter, OsFilesystemError>;

/// Operating-system `Send`-future [`filesystem_port::port::IFilesystemPort`] adapter confined to one admitted [`OsFilesystemSettings`] root directory and one least-authority [`FilesystemDeclaration`] (`SI-05`, `PR-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05, PR-04, BRANCH-ADAPTER-TRY-NEW-VALID-AND-INSPECTORS, BRANCH-ADAPTER-TRY-NEW-HOLDER-SCOPE-MISMATCH
/// // Contract: OsFilesystemAdapter::try_new constructs without OS I/O when settings and declaration align, renders OS-path-free Debug output, and refuses mismatched holder scopes.
/// // Arrange: aligned PlaintextCasStore settings and declaration plus a ConfigurationStore declaration.
/// // Act: construct OsFilesystemAdapter via try_new for aligned and mismatched declarations and inspect accessors and Debug output.
/// // Assert: aligned construction succeeds with matching accessors and path-free Debug, while mismatched scope returns HolderScopeMismatch.
/// use adapter_filesystem_os::adapter::{
///     OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER, OsFilesystemAdapter,
///     OsFilesystemAdapterConstructorParams,
/// };
/// use adapter_filesystem_os::declaration::{
///     DeclareOsFilesystemDeps, DeclareOsFilesystemParams, DeclareOsFilesystemPayload,
///     declare_os_filesystem,
/// };
/// use adapter_filesystem_os::error::{
///     OsFilesystemError, OsFilesystemErrorNewParams, OsFilesystemFailureDetail,
///     OsFilesystemTypedDisposition,
/// };
/// use adapter_filesystem_os::settings::{
///     AdmitOsFilesystemSettingsDeps, AdmitOsFilesystemSettingsParams, admit_os_filesystem_settings,
/// };
/// use filesystem_port::declaration::{FilesystemHolderScope, FilesystemOperationKind};
/// use filesystem_port::error::FilesystemPreCustodyDisposition;
///
/// // Arrange
/// #[cfg(windows)]
/// let root = r"C:\chaintorrent-doc-example\unique-secret-dir";
/// #[cfg(not(windows))]
/// let root = "/var/lib/chaintorrent-doc-example/unique-secret-dir";
/// let settings = admit_os_filesystem_settings(
///     &AdmitOsFilesystemSettingsDeps {},
///     AdmitOsFilesystemSettingsParams {},
///     serde_json::json!({
///         "schema_version": 1,
///         "holder_scope": "plaintext_cas_store",
///         "root_directory": root,
///     }),
/// )?;
/// let declaration = declare_os_filesystem(
///     &DeclareOsFilesystemDeps {},
///     DeclareOsFilesystemParams {},
///     DeclareOsFilesystemPayload {
///         settings: settings.clone(),
///     },
/// )?;
/// let other_settings = admit_os_filesystem_settings(
///     &AdmitOsFilesystemSettingsDeps {},
///     AdmitOsFilesystemSettingsParams {},
///     serde_json::json!({
///         "schema_version": 1,
///         "holder_scope": "configuration_store",
///         "root_directory": root,
///     }),
/// )?;
/// let other_decl = declare_os_filesystem(
///     &DeclareOsFilesystemDeps {},
///     DeclareOsFilesystemParams {},
///     DeclareOsFilesystemPayload {
///         settings: other_settings,
///     },
/// )?;
///
/// // Act
/// let adapter = OsFilesystemAdapter::try_new(OsFilesystemAdapterConstructorParams {
///     settings: settings.clone(),
///     declaration: declaration.clone(),
/// })?;
/// let mismatch = OsFilesystemAdapter::try_new(OsFilesystemAdapterConstructorParams {
///     settings: settings.clone(),
///     declaration: other_decl,
/// });
/// let debug_text = format!("{adapter:?}");
///
/// // Assert
/// assert_eq!(adapter.settings(), &settings);
/// assert_eq!(adapter.declaration(), &declaration);
/// assert!(debug_text.contains(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER.name()));
/// assert!(!debug_text.contains("unique-secret-dir"));
/// let expected_mismatch = OsFilesystemError::new(OsFilesystemErrorNewParams {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
///     typed_disposition: OsFilesystemTypedDisposition::PreCustody {
///         disposition: FilesystemPreCustodyDisposition::ValueRefusal,
///         optional_recovered_inputs: None,
///     },
///     detail: OsFilesystemFailureDetail::HolderScopeMismatch {
///         adapter_scope: FilesystemHolderScope::PlaintextCasStore,
///         requested_scope: FilesystemHolderScope::ConfigurationStore,
///     },
/// });
/// assert_eq!(mismatch.err(), Some(expected_mismatch));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct OsFilesystemAdapter {
    pub(super) settings: OsFilesystemSettings,
    pub(super) declaration: FilesystemDeclaration,
    pub(super) coordination_lock: SharedCoordinationLock,
}

/// Constructor parameters wrapping an [`OsFilesystemAdapter`] handle into an [`OsFilesystemContractFixtureController`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct OsFilesystemContractFixtureControllerParams {
    /// Adapter instance whose confined `{holder_root}`, coordination lock, and `.adapter-meta/` ledger the fixture controller operates over.
    pub adapter: OsFilesystemAdapter,
}

/// Cohesive [`filesystem_port::port_substitute::IFilesystemPortContractFixtureController`] implementation operating over an [`OsFilesystemAdapter`]'s confined `{holder_root}` and `.adapter-meta/` ledger (`SI-05`, `PR-04`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct OsFilesystemContractFixtureController {
    pub(super) adapter: OsFilesystemAdapter,
}

/// Constructor parameters configuring the host-absolute base root directory for [`OsFilesystemContractSubjectFactory::try_new`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsFilesystemContractSubjectFactoryParams {
    /// Host-absolute, traversal-free, non-symlink base directory under which per-`(host_environment_id, holder_scope)` subdirectories are created (`<= MAX_CONTRACT_FACTORY_BASE_ROOT_BYTES`).
    pub base_root_directory: PathBuf,
}

/// Two-arm construction return type for [`OsFilesystemContractSubjectFactory::try_new`].
#[cfg(any(test, feature = "test-support"))]
pub type OsFilesystemContractSubjectFactoryTryNewReturn =
    Result<OsFilesystemContractSubjectFactory, OsFilesystemError>;

/// Shared coordination lock serializing concurrent same-root metadata and backup transitions inside `spawn_blocking`.
pub(super) type SharedCoordinationLock = Arc<Mutex<()>>;

/// Per-`(host_environment_id, holder_scope)` coordination-lock registry map for [`OsFilesystemContractSubjectFactory`].
#[cfg(any(test, feature = "test-support"))]
pub(super) type ScopeLockMap = BTreeMap<(u64, FilesystemHolderScope), SharedCoordinationLock>;

/// Cohesive [`filesystem_port::port_substitute::IFilesystemPortContractSubjectFactory`] implementation preparing isolated OS-backed subjects under per-`(host_environment_id, holder_scope)` subdirectories (`SI-05`, `PR-04`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct OsFilesystemContractSubjectFactory {
    pub(super) base_root_directory: PathBuf,
    pub(super) scope_locks: Arc<Mutex<ScopeLockMap>>,
}
