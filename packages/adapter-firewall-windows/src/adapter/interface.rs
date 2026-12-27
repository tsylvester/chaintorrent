//! Public constants, setup error, four-slot construction surface, and thread-safe [`WindowsFirewallAdapter`] struct for [`super`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallMemberDeclaration,
    FirewallRuleSpec,
};
use firewall_port::reconcile::FirewallReconcileFingerprintContext;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, NamespacedStageKey,
};

use crate::settings::WindowsFirewallSettings;

use super::backend::WindowsFirewallOsBackend;

/// Direct `tracing` target for all Windows Defender Firewall adapter spans and structured events (`RO-04`, `RO-05@v2`).
pub const WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET: &str = "adapter_firewall_windows::adapter";

/// Canonical `InputFingerprintSlot` index holding the `FirewallRuleSpec` keyed digest (`0_u16`).
pub const WINDOWS_FIREWALL_RULE_DIGEST_SLOT_INDEX: u16 = 0_u16;

/// Canonical `InputFingerprintSlot` index holding the `FirewallPresenceNonce` keyed digest (`1_u16`).
pub const WINDOWS_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX: u16 = 1_u16;

/// Separator joining [`WindowsFirewallSettings::rule_label_prefix`] with a validated `FirewallRuleLabel` suffix.
pub const WINDOWS_FIREWALL_RULE_NAME_SEPARATOR: &str = ".";

/// Windows Defender Firewall `INetFwRule` private OS rule-name byte ceiling (`255`).
pub const MAX_WINDOWS_FIREWALL_OS_RULE_NAME_BYTES: usize = 255;

/// Distinct setup construction error returned by [`super::build_windows_firewall_adapter`] and [`WindowsFirewallAdapter::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsFirewallAdapterSetupError {
    /// Upstream `firewall-port/declaration` construction refusal preserved unchanged (`Error::source` returns `Some(inner)`).
    Declaration(FirewallDeclarationError),
    /// Initial Unix timestamp was below `MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
    ZeroInitialTimestamp,
    /// Injected `idempotency-store-port` member registry was empty.
    EmptyIdempotencyStoreMembers,
    /// Selected `store_identifier` was unregistered or mismatched its entry's declared identifier.
    UnregisteredIdempotencyStoreMember {
        /// Store identifier requested by `WindowsFirewallAdapterParams::store_identifier`.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Required durable table (`StageLeasesAndOutcomes`) was missing from store plan parameters or declaration.
    MissingRequiredStoreTable {
        /// Required durable table kind absent from admitted or supported tables.
        required_table: IdempotencyRecordTableKind,
    },
    /// Required durable operation (`AcquireStageLease`, `ResumeStageByKey`, `RenewStageLease`, or `SettleStageOutcome`) was missing.
    MissingRequiredStoreOperation {
        /// Required store operation kind absent from admitted or supported operations.
        required_operation: IdempotencyStoreOperationKind,
    },
}

/// Collaborator dependency slot for [`super::build_windows_firewall_adapter`] (zero production `Default`).
#[derive(Clone)]
pub struct WindowsFirewallAdapterDeps {
    /// Registered `idempotency-store-port/call` collaborator map backing stage leases and settlement.
    pub idempotency_store: IdempotencyStoreCallDeps,
}

/// Fixed adapter construction parameters for [`super::build_windows_firewall_adapter`] (zero production `Default`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsFirewallAdapterParams {
    /// Validated holder-scoped Windows Defender Firewall adapter settings.
    pub settings: WindowsFirewallSettings,
    /// Registered `idempotency-store-port` adapter identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority `idempotency-store-port` plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Initial Unix timestamp in milliseconds (validated `>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Per-construction payload carrying the `KMAC256` fingerprinting context for [`super::build_windows_firewall_adapter`] (zero production `Default`).
#[derive(Clone)]
pub struct WindowsFirewallAdapterPayload {
    /// Validated `KMAC256` fingerprinting context carrying `SecretWrapper`, `digest_key`, and `customization`.
    pub fingerprint_context: FirewallReconcileFingerprintContext,
}

/// Direct two-arm return type for [`super::build_windows_firewall_adapter`] and [`WindowsFirewallAdapter::try_new`].
pub type WindowsFirewallAdapterReturn =
    Result<WindowsFirewallAdapter, WindowsFirewallAdapterSetupError>;

/// Standalone function-pointer signature implemented by [`super::build_windows_firewall_adapter`].
pub type BuildWindowsFirewallAdapterFn = fn(
    &WindowsFirewallAdapterDeps,
    WindowsFirewallAdapterParams,
    WindowsFirewallAdapterPayload,
) -> WindowsFirewallAdapterReturn;

pub(super) struct WindowsFirewallAdapterState {
    pub(super) staged_specs: BTreeMap<NamespacedStageKey, FirewallRuleSpec>,
    pub(super) staged_presence_forms: BTreeMap<NamespacedStageKey, FirewallActivePresenceForm>,
    pub(super) current_unix_millis: u64,
}

impl WindowsFirewallAdapterState {
    pub(super) fn new(initial_unix_millis: u64) -> Self {
        Self {
            staged_specs: BTreeMap::new(),
            staged_presence_forms: BTreeMap::new(),
            current_unix_millis: initial_unix_millis,
        }
    }
}

pub(super) fn lock_adapter_state(
    state: &Mutex<WindowsFirewallAdapterState>,
) -> MutexGuard<'_, WindowsFirewallAdapterState> {
    match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Thread-safe `IFirewallPort` process-boundary adapter for `FirewallIdentifier::Windows` (`SI-19`, `ST-06`, `XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-BUILD-ADAPTER-ZERO-TIMESTAMP, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// // Contract: build_windows_firewall_adapter refuses a zero initial_unix_millis ahead of store inspection with WindowsFirewallAdapterSetupError::ZeroInitialTimestamp carrying secret-free Display and None error source.
/// // Arrange: admitted default WindowsFirewallSettings, empty store deps, default store plan params, fingerprint context, and initial_unix_millis = 0.
/// // Act: call build_windows_firewall_adapter and inspect error variant, Display output, and std::error::Error::source.
/// // Assert: returns Err(ZeroInitialTimestamp), Display is non-empty, and source() is None.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::error::Error;
/// use adapter_firewall_windows::adapter::{
///     WindowsFirewallAdapterDeps, WindowsFirewallAdapterParams, WindowsFirewallAdapterPayload,
///     WindowsFirewallAdapterSetupError, build_windows_firewall_adapter,
/// };
/// use adapter_firewall_windows::settings::{
///     AdmitWindowsFirewallSettingsDeps, AdmitWindowsFirewallSettingsParams,
///     admit_windows_firewall_settings,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use firewall_port::reconcile::{
///     FirewallReconcileFingerprintContext, FirewallReconcileFingerprintContextConstructorParams,
/// };
/// use idempotency_store_port::call::IdempotencyStoreCallDeps;
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyRecordTableKind,
///     IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
///     IdempotencyStorePlanParamsConstructorParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let settings = admit_windows_firewall_settings(
///     &AdmitWindowsFirewallSettingsDeps {},
///     AdmitWindowsFirewallSettingsParams {},
///     json!({ "schema_version": 1 }),
/// )?;
/// let store_plan_params = IdempotencyStorePlanParams::try_new(
///     IdempotencyStorePlanParamsConstructorParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "adapter.winfw.doc".to_owned(),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         admitted_tables: BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
///         admitted_operations: BTreeSet::from([
///             IdempotencyStoreOperationKind::AcquireStageLease,
///             IdempotencyStoreOperationKind::ResumeStageByKey,
///             IdempotencyStoreOperationKind::RenewStageLease,
///             IdempotencyStoreOperationKind::SettleStageOutcome,
///         ]),
///     },
/// )?;
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x42_u8; 32],
/// })?;
/// let fingerprint_context = FirewallReconcileFingerprintContext::try_new(
///     FirewallReconcileFingerprintContextConstructorParams {
///         secret,
///         digest_key: vec![0x11_u8; 32],
///         customization: b"winfw.doc.example".to_vec(),
///     },
/// )?;
/// let deps = WindowsFirewallAdapterDeps {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let params = WindowsFirewallAdapterParams {
///     settings,
///     store_identifier: IdempotencyStoreIdentifier::Redb,
///     store_plan_params,
///     initial_unix_millis: 0,
/// };
/// let payload = WindowsFirewallAdapterPayload {
///     fingerprint_context,
/// };
///
/// // Act
/// let result = build_windows_firewall_adapter(&deps, params, payload);
///
/// // Assert
/// assert_eq!(
///     result.as_ref().err(),
///     Some(&WindowsFirewallAdapterSetupError::ZeroInitialTimestamp)
/// );
/// if let Err(err) = result {
///     assert!(!err.to_string().is_empty());
///     assert!(err.source().is_none());
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct WindowsFirewallAdapter {
    pub(super) settings: WindowsFirewallSettings,
    pub(super) declaration: FirewallMemberDeclaration,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_identifier: IdempotencyStoreIdentifier,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) fingerprint_context: FirewallReconcileFingerprintContext,
    pub(super) backend: Arc<dyn WindowsFirewallOsBackend>,
    pub(super) state: Arc<Mutex<WindowsFirewallAdapterState>>,
}
