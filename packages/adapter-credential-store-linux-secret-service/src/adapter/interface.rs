//! Public constants, setup and control errors, constructor and scoping parameter bundles, and [`LinuxSecretServiceAdapter`] type surface for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreHolderScope, CredentialStoreIdentifier,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};

use crate::settings::LinuxSecretServiceSettings;

use super::backend::LinuxSecretServiceBackendHandle;

/// Tracing target used by every adapter `tracing` span and structured event so tests filter via `telemetry_capture::capture` without local subscribers (`RO-04`, `RO-05@v2`).
pub const ADAPTER_TRACING_TARGET: &str = "adapter_credential_store_linux_secret_service::adapter";

/// Domain-separated `NIST SP 800-185` `KMAC256` customization tag isolating adapter stage `InputFingerprintRecord` digests (`XA-03@v2`, `CR-07`).
pub const STAGE_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.linux-secret-service.stage-fingerprint.v1";

/// Fixed deterministic non-secret domain key width (`32` bytes) passed to `InputFingerprint::from_components` and `SingleUseWrapper::keyed_digest` (`XA-03@v2`, `CR-07`).
pub const STAGE_FINGERPRINT_DIGEST_KEY_BYTES: usize = 32;

/// Uniquely owned secret-free setup refusal returned by [`LinuxSecretServiceAdapter::try_new`] (`IW-04`, `CR-07`, `XA-03@v2`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-ADAPTER-ERROR-DISPLAY-AND-SOURCE
/// // Contract: LinuxSecretServiceAdapterSetupError formats secret-free canonical Display text and reports None from Error::source on local setup variants.
/// // Arrange: DeclarationMemberIdentifierMismatch naming MacosKeychain.
/// // Act: format via Display and inspect std::error::Error::source().
/// // Assert: Display contains "macos_keychain" without Debug variant names and source() is None.
/// use std::error::Error;
///
/// use adapter_credential_store_linux_secret_service::adapter::LinuxSecretServiceAdapterSetupError;
/// use credential_store_port::declaration::CredentialStoreIdentifier;
///
/// // Arrange
/// let err = LinuxSecretServiceAdapterSetupError::DeclarationMemberIdentifierMismatch {
///     declared_identifier: CredentialStoreIdentifier::MacosKeychain,
/// };
///
/// // Act
/// let rendered = err.to_string();
/// let source = err.source();
///
/// // Assert
/// assert!(rendered.contains("macos_keychain"));
/// assert!(!rendered.contains("MacosKeychain"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinuxSecretServiceAdapterSetupError {
    /// Declaration named a credential-store member other than `CredentialStoreIdentifier::LinuxSecretService`.
    DeclarationMemberIdentifierMismatch {
        /// Conflicting credential-store member identifier carried on the declaration.
        declared_identifier: CredentialStoreIdentifier,
    },
    /// Declaration `holder_scope().keystore_namespace()` disagreed with `LinuxSecretServiceSettings::keystore_namespace()`.
    DeclarationNamespaceMismatch,
    /// Declaration `accepted_wrapping_key_widths()` disagreed with `LinuxSecretServiceSettings::accepted_wrapping_key_widths()`.
    DeclarationWidthsMismatch,
    /// Declaration `holder_scope().authorized_principals().len()` exceeded `LinuxSecretServiceSettings::max_authorized_principals()`.
    DeclarationPrincipalsExceedSettingsLimit {
        /// Number of authorized principals on the supplied declaration.
        actual_count: usize,
        /// Admitted maximum authorized principals configured on settings.
        settings_max_principals: usize,
    },
    /// Requested `outcome_record_version` was absent from `declaration.supported_outcome_record_versions()`.
    UnsupportedOutcomeRecordVersion {
        /// Unsupported settlement outcome-record version.
        record_version: SettlementOutcomeRecordVersion,
    },
    /// Backing `idempotency_store_deps.members` omitted `idempotency_store_params.identifier`.
    IdempotencyStoreMemberMissing {
        /// Missing idempotency-store member identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Registered `IdempotencyStoreRegisteredMember` declared a different identifier than requested.
    IdempotencyStoreIdentifierMismatch {
        /// Identifier requested by `idempotency_store_params.identifier`.
        requested_identifier: IdempotencyStoreIdentifier,
        /// Conflicting identifier declared on the registered store member.
        declared_identifier: IdempotencyStoreIdentifier,
    },
    /// `idempotency_store_params.plan_params.admitted_operations()` omitted a required stage-custody operation.
    MissingRequiredIdempotencyStoreOperation {
        /// Earliest canonical required operation omitted from `admitted_operations()`.
        missing_operation: IdempotencyStoreOperationKind,
    },
    /// Pre-construction `accept_idempotency_store_forms` refused the backing idempotency-store wiring.
    IdempotencyStoreAcceptance(Box<IdempotencyStoreCompositionRefusal>),
}

/// Uniquely owned secret-free holder-scoping refusal returned by [`LinuxSecretServiceAdapter::scope_to_holder`] (`IW-04`, `CR-07`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-ADAPTER-ERROR-DISPLAY-AND-SOURCE
/// // Contract: LinuxSecretServiceAdapterControlError formats secret-free Display text and reports None from Error::source.
/// // Arrange: NamespaceMismatch and HolderScopeWideningForbidden { unauthorized_principal_count: 2 }.
/// // Act: format both variants via Display and inspect std::error::Error::source().
/// // Assert: Display text omits raw secrets, reports the unauthorized count, and both source() calls return None.
/// use std::error::Error;
///
/// use adapter_credential_store_linux_secret_service::adapter::LinuxSecretServiceAdapterControlError;
///
/// // Arrange
/// let ns_err = LinuxSecretServiceAdapterControlError::NamespaceMismatch;
/// let widen_err = LinuxSecretServiceAdapterControlError::HolderScopeWideningForbidden {
///     unauthorized_principal_count: 2,
/// };
///
/// // Act
/// let ns_text = ns_err.to_string();
/// let widen_text = widen_err.to_string();
///
/// // Assert
/// assert!(ns_text.contains("namespace"));
/// assert!(widen_text.contains('2'));
/// assert!(ns_err.source().is_none());
/// assert!(widen_err.source().is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxSecretServiceAdapterControlError {
    /// Requested `confined_holder_scope` attempted to change `keystore_namespace`.
    NamespaceMismatch,
    /// Requested `confined_holder_scope` attempted to authorize principals outside the adapter's active `CredentialStoreHolderScope`.
    HolderScopeWideningForbidden {
        /// Count of unauthorized principals absent from the active holder scope.
        unauthorized_principal_count: usize,
    },
}

/// Owned constructor parameter bundle for [`LinuxSecretServiceAdapter::try_new`].
#[derive(Clone)]
pub struct LinuxSecretServiceAdapterConstructorParams {
    /// Validated Linux Secret Service adapter settings from [`crate::settings`].
    pub settings: LinuxSecretServiceSettings,
    /// Validated [`CredentialStoreDeclaration`] bound to `CredentialStoreIdentifier::LinuxSecretService`.
    pub declaration: CredentialStoreDeclaration,
    /// Registered `idempotency-store-port` collaborator handles for lease-fenced saga custody.
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
    /// Holder-scoped `idempotency-store-port` call parameters admitting `AcquireStageLease`, `ResumeStageByKey`, and `SettleStageOutcome`.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Additive settlement outcome-record version persisted and verified on replay.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Direct two-arm return alias for [`LinuxSecretServiceAdapter::try_new`].
pub type LinuxSecretServiceAdapterReturn =
    Result<LinuxSecretServiceAdapter, LinuxSecretServiceAdapterSetupError>;

/// Policy parameter bundle for [`LinuxSecretServiceAdapter::scope_to_holder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeLinuxSecretServiceAdapterParams {
    /// Narrowed holder scope whose namespace matches and whose authorized principals are a subset of the active scope.
    pub confined_holder_scope: CredentialStoreHolderScope,
}

/// Fieldless payload bundle for [`LinuxSecretServiceAdapter::scope_to_holder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeLinuxSecretServiceAdapterPayload {}

/// Direct two-arm return alias for [`LinuxSecretServiceAdapter::scope_to_holder`].
pub type ScopeLinuxSecretServiceAdapterReturn =
    Result<LinuxSecretServiceAdapter, LinuxSecretServiceAdapterControlError>;

/// Linux Secret Service `ICredentialStorePort` process-boundary adapter over private D-Bus Secret Service and kernel-keyring storage and [`idempotency_store_port::call`] (`IW-04`, `CR-07`, `XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-03@v2, BRANCH-ADAPTER-SETUP-VALID, BRANCH-ADAPTER-SCOPE-HOLDER-DERIVED, BRANCH-ADAPTER-ERROR-DISPLAY-AND-SOURCE
/// // Contract: LinuxSecretServiceAdapter::try_new validates settings, declaration, outcome version, and idempotency-store wiring, exposes non-secret accessors and metadata-only Debug, and narrows holder scope via scope_to_holder.
/// // Arrange: admitted LinuxSecretServiceSettings, matching LinuxSecretService declaration with two principals, and a registered IdempotencyStorePortSubstitute.
/// // Act: construct LinuxSecretServiceAdapter::try_new, format via Debug, and narrow to a single-principal holder scope via scope_to_holder.
/// // Assert: construction succeeds, accessors match inputs, Debug omits secret material, and narrowed adapter authorizes only the single principal.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use adapter_credential_store_linux_secret_service::adapter::{
///     LinuxSecretServiceAdapter, LinuxSecretServiceAdapterConstructorParams,
///     ScopeLinuxSecretServiceAdapterParams, ScopeLinuxSecretServiceAdapterPayload,
/// };
/// use adapter_credential_store_linux_secret_service::declaration::{
///     DeclareLinuxSecretServiceDeps, DeclareLinuxSecretServiceParams,
///     DeclareLinuxSecretServicePayload, PRIMARY_OUTCOME_RECORD_VERSION,
///     declare_linux_secret_service,
/// };
/// use adapter_credential_store_linux_secret_service::settings::{
///     AdmitLinuxSecretServiceSettingsDeps, AdmitLinuxSecretServiceSettingsParams,
///     admit_linux_secret_service_settings_bytes,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams,
/// };
/// use idempotency_store_port::call::{
///     IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
///     RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
///     build_idempotency_store_declaration,
/// };
/// use idempotency_store_port::port_substitute::build_idempotency_store_port_substitute;
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let settings = admit_linux_secret_service_settings_bytes(
///     &AdmitLinuxSecretServiceSettingsDeps {},
///     AdmitLinuxSecretServiceSettingsParams {},
///     br#"{"schema_version": 1, "max_authorized_principals": 2}"#,
/// )?;
/// let principal_a = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let principal_b = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let declaration = declare_linux_secret_service(
///     &DeclareLinuxSecretServiceDeps {},
///     DeclareLinuxSecretServiceParams {},
///     DeclareLinuxSecretServicePayload {
///         settings: settings.clone(),
///         authorized_principals: BTreeSet::from([principal_a.clone(), principal_b]),
///     },
/// )?;
/// let store_sub = build_idempotency_store_port_substitute(Default::default());
/// let store_decl = build_idempotency_store_declaration(Default::default());
/// let store_id = store_decl.identifier();
/// let store_deps = IdempotencyStoreCallDeps {
///     members: BTreeMap::from([(
///         store_id,
///         IdempotencyStoreRegisteredMember {
///             declaration: store_decl,
///             port: Arc::new(store_sub),
///         },
///     )]),
/// };
/// let store_params = IdempotencyStoreCallParams {
///     identifier: store_id,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "adapter.lss.doctest".to_owned(),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///         additional_tables: BTreeSet::new(),
///         primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
///         additional_operations: BTreeSet::from([
///             IdempotencyStoreOperationKind::ResumeStageByKey,
///             IdempotencyStoreOperationKind::SettleStageOutcome,
///         ]),
///     }),
/// };
///
/// // Act
/// let adapter = LinuxSecretServiceAdapter::try_new(LinuxSecretServiceAdapterConstructorParams {
///     settings: settings.clone(),
///     declaration: declaration.clone(),
///     idempotency_store_deps: store_deps,
///     idempotency_store_params: store_params,
///     outcome_record_version: PRIMARY_OUTCOME_RECORD_VERSION,
/// })?;
/// let debug_text = format!("{adapter:?}");
/// let narrowed_scope = CredentialStoreHolderScope::try_new(
///     CredentialStoreHolderScopeConstructorParams {
///         keystore_namespace: settings.keystore_namespace().to_owned(),
///         authorized_principals: BTreeSet::from([principal_a.clone()]),
///     },
/// )?;
/// let scoped = adapter.scope_to_holder(
///     ScopeLinuxSecretServiceAdapterParams {
///         confined_holder_scope: narrowed_scope,
///     },
///     ScopeLinuxSecretServiceAdapterPayload {},
/// )?;
///
/// // Assert
/// assert_eq!(adapter.settings(), &settings);
/// assert_eq!(adapter.declaration(), &declaration);
/// assert_eq!(adapter.outcome_record_version(), PRIMARY_OUTCOME_RECORD_VERSION);
/// assert!(debug_text.contains("LinuxSecretServiceAdapter"));
/// assert!(debug_text.contains("linux_secret_service"));
/// assert_eq!(
///     scoped.declaration().holder_scope().authorized_principals().len(),
///     1
/// );
/// assert!(scoped.declaration().holder_scope().contains_principal(&principal_a));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct LinuxSecretServiceAdapter {
    pub(super) settings: LinuxSecretServiceSettings,
    pub(super) declaration: CredentialStoreDeclaration,
    pub(super) idempotency_store_deps: IdempotencyStoreCallDeps,
    pub(super) idempotency_store_params: IdempotencyStoreCallParams,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) backend: LinuxSecretServiceBackendHandle,
}

pub(super) type InternalInvokeResult = Result<
    credential_store_port::port::CredentialStoreOutput,
    Box<credential_store_port::error::CredentialStoreError>,
>;

pub(super) type InternalInspectResult = Result<
    credential_store_port::port::CredentialStoreSlotInspection,
    Box<credential_store_port::error::CredentialStoreError>,
>;
