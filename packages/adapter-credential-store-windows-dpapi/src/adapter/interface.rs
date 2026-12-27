//! Public tracing/domain constants, setup error, constructor/scoping parameters, direct return alias, and [`WindowsDpapiCredentialStoreAdapter`] handle for [`super`].

use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreHolderScope, CredentialStoreIdentifier,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};

use crate::declaration::WindowsDpapiDeclarationError;
use crate::settings::WindowsDpapiSettings;

/// Sole `tracing` target used by [`WindowsDpapiCredentialStoreAdapter`] spans and structured events (`RO-04`, `RO-05@v2`).
pub const WINDOWS_DPAPI_ADAPTER_TRACING_TARGET: &str =
    "adapter_credential_store_windows_dpapi::adapter";

/// Span name wrapping [`credential_store_port::port::ICredentialStorePort::invoke`] executions on [`WindowsDpapiCredentialStoreAdapter`].
pub const WINDOWS_DPAPI_SPAN_INVOKE: &str = "credential_store.windows_dpapi.invoke";

/// Span name wrapping [`credential_store_port::port::ICredentialStorePort::inspect_slot`] executions on [`WindowsDpapiCredentialStoreAdapter`].
pub const WINDOWS_DPAPI_SPAN_INSPECT_SLOT: &str = "credential_store.windows_dpapi.inspect_slot";

/// Domain-separated `NIST SP 800-185` `KMAC256` customization string for idempotency stage input fingerprints.
pub const WINDOWS_DPAPI_STAGE_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.windows-dpapi.stage-fingerprint.v1";

/// Domain-separated `NIST SP 800-185` `KMAC256` customization string for Windows DPAPI `pOptionalEntropy` derivation.
pub const WINDOWS_DPAPI_ENTROPY_DERIVATION_CUSTOMIZATION: &[u8] =
    b"chaintorrent.windows-dpapi.entropy.v1";

/// Strict stack-size upper bound in bytes for [`WindowsDpapiAdapterSetupError`].
pub const MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES: usize = 128;

/// Uniquely owned secret-free setup and holder-scoping refusal for [`WindowsDpapiCredentialStoreAdapter`] (`IW-04`, `CR-07`, `XA-03@v2`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-ADAPTER-DIAGNOSTICS-SECRET-FREE
/// // Contract: WindowsDpapiAdapterSetupError stays strictly below MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES, formats canonical names without Debug variant spellings, and exposes None from Error::source on local setup variants.
/// // Arrange: a DeclarationIdentifierMismatch error pairing WindowsDpapi with MacosKeychain.
/// // Act: measure size_of, format via Display, and inspect std::error::Error::source().
/// // Assert: size_of < MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES, Display contains "windows_dpapi" and "macos_keychain" without "WindowsDpapi", and source() is None.
/// use std::error::Error;
/// use adapter_credential_store_windows_dpapi::adapter::{
///     MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES, WindowsDpapiAdapterSetupError,
/// };
/// use credential_store_port::declaration::CredentialStoreIdentifier;
///
/// // Arrange
/// let err = WindowsDpapiAdapterSetupError::DeclarationIdentifierMismatch {
///     expected: CredentialStoreIdentifier::WindowsDpapi,
///     actual: CredentialStoreIdentifier::MacosKeychain,
/// };
///
/// // Act
/// let err_size = std::mem::size_of::<WindowsDpapiAdapterSetupError>();
/// let rendered = format!("{err}");
/// let source = err.source();
///
/// // Assert
/// assert!(err_size < MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES);
/// assert!(rendered.contains("windows_dpapi"));
/// assert!(rendered.contains("macos_keychain"));
/// assert!(!rendered.contains("WindowsDpapi"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsDpapiAdapterSetupError {
    /// Supplied declaration carried a [`CredentialStoreIdentifier`] unequal to [`crate::declaration::WINDOWS_DPAPI_IDENTIFIER`].
    DeclarationIdentifierMismatch {
        /// Expected fixed Windows DPAPI member identifier.
        expected: CredentialStoreIdentifier,
        /// Conflicting member identifier found on the declaration.
        actual: CredentialStoreIdentifier,
    },
    /// Supplied declaration `keystore_namespace` disagreed with [`WindowsDpapiSettings::keystore_namespace`].
    DeclarationNamespaceMismatch,
    /// Supplied declaration `authorized_principals` count exceeded [`WindowsDpapiSettings::max_authorized_principals`].
    DeclarationPrincipalsExceedSettingsLimit {
        /// Observed authorized principal count in the declaration.
        actual_count: usize,
        /// Maximum principal count admitted by [`WindowsDpapiSettings`].
        max_allowed_by_settings: usize,
    },
    /// Requested `outcome_record_version` was absent from `declaration.supported_outcome_record_versions()`.
    UnsupportedOutcomeRecordVersion {
        /// Adapter member identifier rejecting the outcome record version.
        identifier: CredentialStoreIdentifier,
        /// Unsupported settlement outcome-record version.
        record_version: SettlementOutcomeRecordVersion,
    },
    /// Confined holder scope changed `keystore_namespace` or authorized principals outside the active holder scope.
    ConfinedScopeExceedsDeclaration {
        /// Number of requested principals absent from the active holder scope.
        unauthorized_principal_count: usize,
    },
    /// Backing `idempotency_store_deps.members` omitted `idempotency_store_params.identifier` or held a mismatched declaration identifier.
    IdempotencyStoreMemberUnselected {
        /// Requested backing idempotency-store member identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Backing `idempotency_store_params.plan_params.admitted_operations()` omitted a required stage-lease or settlement operation.
    MissingRequiredIdempotencyStoreOperation {
        /// Earliest canonical required [`IdempotencyStoreOperationKind`] omitted by the plan.
        missing_operation: IdempotencyStoreOperationKind,
    },
    /// Backing `idempotency-store-port` form acceptance refused the store wiring (`XA-03@v2`).
    IdempotencyStoreAcceptance(Box<IdempotencyStoreCompositionRefusal>),
    /// Underlying [`WindowsDpapiDeclarationError`] propagated unchanged.
    Declaration(WindowsDpapiDeclarationError),
}

/// Constructor parameters for [`WindowsDpapiCredentialStoreAdapter::try_new`] (`IW-04`, `XA-03@v2`).
pub struct WindowsDpapiAdapterConstructorParams {
    /// Validated Windows DPAPI settings supplying namespace, entropy scope, retry, and deadline bounds.
    pub settings: WindowsDpapiSettings,
    /// Validated cohesive [`CredentialStoreDeclaration`] bound to [`crate::declaration::WINDOWS_DPAPI_IDENTIFIER`].
    pub declaration: CredentialStoreDeclaration,
    /// Backing `idempotency-store-port` collaborator map coordinating durable stage leases and settlements.
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
    /// Backing `idempotency-store-port` call parameters selecting the store member and holder plan.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Additive settlement outcome-record version supported by `declaration`.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Optional least-authority [`CredentialStoreHolderScope`] confining this adapter handle.
    pub confined_holder_scope: Option<CredentialStoreHolderScope>,
}

/// Narrowing parameters for [`WindowsDpapiCredentialStoreAdapter::scope_to_holder`] (`IW-04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeWindowsDpapiAdapterParams {
    /// Confined holder scope matching the active namespace with principals a subset of the active scope.
    pub confined_holder_scope: CredentialStoreHolderScope,
}

/// Fieldless payload for [`WindowsDpapiCredentialStoreAdapter::scope_to_holder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeWindowsDpapiAdapterPayload {}

/// Direct two-arm return alias for [`WindowsDpapiCredentialStoreAdapter::try_new`] and [`WindowsDpapiCredentialStoreAdapter::scope_to_holder`].
pub type WindowsDpapiAdapterReturn =
    Result<WindowsDpapiCredentialStoreAdapter, WindowsDpapiAdapterSetupError>;

/// Holder-scoped Windows DPAPI [`credential_store_port::port::ICredentialStorePort`] adapter handle (`IW-04`, `CR-07`, `XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-03@v2, BRANCH-ADAPTER-SETUP-VALID, BRANCH-ADAPTER-SCOPE-TO-HOLDER-VALID, BRANCH-ADAPTER-DIAGNOSTICS-SECRET-FREE
/// // Contract: WindowsDpapiCredentialStoreAdapter::try_new validates declaration and idempotency-store wiring, exposes non-secret accessors and Debug, and narrows via scope_to_holder.
/// // Arrange: validated WindowsDpapiSettings, a cohesive WindowsDpapi CredentialStoreDeclaration, and a backing IdempotencyStoreCallDeps/Params pair.
/// // Act: construct WindowsDpapiCredentialStoreAdapter via try_new, narrow via scope_to_holder, and inspect settings, declaration, and Debug output.
/// // Assert: try_new and scope_to_holder return Ok, effective_declaration reflects the confined scope, and Debug contains only metadata.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use adapter_credential_store_windows_dpapi::adapter::{
///     ScopeWindowsDpapiAdapterParams, ScopeWindowsDpapiAdapterPayload,
///     WindowsDpapiAdapterConstructorParams, WindowsDpapiCredentialStoreAdapter,
/// };
/// use adapter_credential_store_windows_dpapi::declaration::{
///     BuildWindowsDpapiDeclarationDeps, BuildWindowsDpapiDeclarationParams,
///     BuildWindowsDpapiDeclarationPayload, WINDOWS_DPAPI_IDENTIFIER,
///     WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION, build_windows_dpapi_declaration,
/// };
/// use adapter_credential_store_windows_dpapi::settings::WindowsDpapiSettings;
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use credential_store_port::declaration::{
///     CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams,
/// };
/// use idempotency_store_port::call::{
///     IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
///     IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreIdentifier,
///     IdempotencyStoreOperationKind, IdempotencyStorePlanParams, LeaseDurationBounds,
///     LeaseDurationBoundsConstructorParams, MAX_LEASE_DURATION_MILLIS,
///     MAX_RETENTION_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS,
///     RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams, RetentionBounds,
///     RetentionBoundsConstructorParams,
/// };
/// use idempotency_store_port::error::{
///     IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
///     IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
/// };
/// use idempotency_store_port::port::{
///     IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
///     IdempotencyStorePortParams,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// struct StubStorePort;
/// impl IIdempotencyStorePort for StubStorePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: IdempotencyStorePortParams,
///         payload: IdempotencyStorePayload,
///     ) -> IdempotencyStoreCallFuture<'a> {
///         let op = payload.input_form.operation_kind();
///         Box::pin(std::future::ready(Err(
///             IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
///                 disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
///                 operation_kind: op,
///                 member_identifier: Some(IdempotencyStoreIdentifier::Redb),
///                 refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
///                     identifier: IdempotencyStoreIdentifier::Redb,
///                 },
///                 unconsumed_single_use_slots: Vec::new(),
///             }),
///         )))
///     }
/// }
///
/// // Arrange
/// let settings = WindowsDpapiSettings::fail_closed_defaults();
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x2A_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let declaration = build_windows_dpapi_declaration(
///     &BuildWindowsDpapiDeclarationDeps::empty(),
///     BuildWindowsDpapiDeclarationParams::empty(),
///     BuildWindowsDpapiDeclarationPayload {
///         settings: settings.clone(),
///         authorized_principals: BTreeSet::from([principal.clone()]),
///     },
/// )?;
/// let store_decl = IdempotencyStoreDeclaration::try_new(
///     IdempotencyStoreDeclarationConstructorParams {
///         identifier: IdempotencyStoreIdentifier::Redb,
///         supported_tables: BTreeSet::from(IdempotencyRecordTableKind::ALL),
///         supported_operations: BTreeSet::from(IdempotencyStoreOperationKind::ALL),
///         supported_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL),
///         lease_duration_bounds: LeaseDurationBounds::try_new(
///             LeaseDurationBoundsConstructorParams {
///                 min_millis: MIN_LEASE_DURATION_MILLIS,
///                 max_millis: MAX_LEASE_DURATION_MILLIS,
///             },
///         )?,
///         retention_bounds: RetentionBounds::try_new(RetentionBoundsConstructorParams {
///             min_millis: MIN_RETENTION_DURATION_MILLIS,
///             max_millis: MAX_RETENTION_DURATION_MILLIS,
///         })?,
///         max_fingerprint_slots: 8,
///         max_single_use_custody_slots: 8,
///         max_saga_compensable_stages: 16,
///         max_scan_batch_records: 128,
///         enforces_at_rest_secret_encryption: true,
///         can_raise_post_admission_failure: true,
///     },
/// )?;
/// let idempotency_store_deps = IdempotencyStoreCallDeps {
///     members: BTreeMap::from([(
///         IdempotencyStoreIdentifier::Redb,
///         IdempotencyStoreRegisteredMember {
///             declaration: store_decl,
///             port: Arc::new(StubStorePort),
///         },
///     )]),
/// };
/// let idempotency_store_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "chaintorrent.dpapi.doctest".to_owned(),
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
/// let confined = CredentialStoreHolderScope::try_new(
///     CredentialStoreHolderScopeConstructorParams {
///         keystore_namespace: settings.keystore_namespace().to_owned(),
///         authorized_principals: BTreeSet::from([principal]),
///     },
/// )?;
///
/// // Act
/// let adapter = WindowsDpapiCredentialStoreAdapter::try_new(
///     WindowsDpapiAdapterConstructorParams {
///         settings: settings.clone(),
///         declaration,
///         idempotency_store_deps,
///         idempotency_store_params,
///         outcome_record_version: WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
///         confined_holder_scope: None,
///     },
/// )?;
/// let scoped = adapter.scope_to_holder(
///     ScopeWindowsDpapiAdapterParams {
///         confined_holder_scope: confined.clone(),
///     },
///     ScopeWindowsDpapiAdapterPayload {},
/// )?;
/// let debug_text = format!("{scoped:?}");
///
/// // Assert
/// assert_eq!(adapter.declaration().identifier(), WINDOWS_DPAPI_IDENTIFIER);
/// assert_eq!(scoped.settings(), &settings);
/// assert_eq!(scoped.confined_holder_scope(), Some(&confined));
/// assert_eq!(scoped.effective_declaration().holder_scope(), &confined);
/// assert_eq!(
///     scoped.outcome_record_version(),
///     WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION
/// );
/// assert!(debug_text.contains("WindowsDpapiCredentialStoreAdapter"));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct WindowsDpapiCredentialStoreAdapter {
    pub(super) settings: WindowsDpapiSettings,
    pub(super) declaration: CredentialStoreDeclaration,
    pub(super) idempotency_store_deps: IdempotencyStoreCallDeps,
    pub(super) idempotency_store_params: IdempotencyStoreCallParams,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) confined_holder_scope: Option<CredentialStoreHolderScope>,
    pub(super) backend: Arc<Mutex<super::dpapi_backend::DpapiBackendState>>,
}
