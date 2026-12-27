//! Public constants, construction bundles, setup error, simulated fault control, and [`MacosKeychainAdapter`] surface for [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreStagePlanParams,
    WrappingKeySlotId, WrappingKeyWidthClass,
};
use credential_store_port::error::CredentialStoreError;
use credential_store_port::port::{
    CredentialStoreOutput, CredentialStoreSlotInspection, CredentialStoreSlotObservation,
};
use credential_store_port::reconcile::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    InputFingerprintRecord,
};
use idempotency_store_port::port::{
    StageLeaseAcquisitionDecision, StageOutcomeSettledResponse, StageResumeDecision,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::error::{
    MacosKeychainError, MacosKeychainOsFailureKind, MacosKeychainSlotPreconditionKind,
};
use crate::settings::MacosKeychainSettings;

/// Canonical `tracing` span and event target for [`super`], asserted by `telemetry_capture::capture` in `#[cfg(test)]`.
pub const MACOS_KEYCHAIN_TELEMETRY_TARGET: &str =
    "adapter_credential_store_macos_keychain::adapter";

/// `PublicMultiUse` output slot index (`0_u16`) used when persisting settled irreversible slot-receipt witnesses.
pub const MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX: u16 = CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX;

/// Fixed non-secret version-tagged settled slot-receipt witness byte length (`144` bytes) matching `reconcile_credential_store`.
pub const MACOS_KEYCHAIN_SETTLED_RECEIPT_WITNESS_BYTES: usize =
    SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH;

/// Domain-separated `NIST SP 800-185` `KMAC256` customization string for stage `InputFingerprintRecord` derivation.
pub const MACOS_KEYCHAIN_STAGE_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.macos-keychain.stage-fingerprint.v1";

/// Domain-separated `KMAC256` key-derivation prefix combined with `keystore_namespace` and member tag.
pub const MACOS_KEYCHAIN_FINGERPRINT_KEY_DOMAIN: &[u8] =
    b"chaintorrent.macos-keychain.fingerprint-key.v1";

/// Collaborator dependency bundle for [`MacosKeychainAdapter`] holding solely the `idempotency-store-port` collaborator map.
#[derive(Clone)]
pub struct MacosKeychainAdapterDeps {
    /// Durable idempotency-store collaborator map invoked via `call_idempotency_store`.
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
}

/// Static configuration, capability declaration, and idempotency-store wiring parameters for [`MacosKeychainAdapter`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosKeychainAdapterParams {
    /// Admitted macOS Keychain settings from [`crate::settings`].
    pub settings: MacosKeychainSettings,
    /// Validated static [`CredentialStoreDeclaration`] for `CredentialStoreIdentifier::MacosKeychain`.
    pub declaration: CredentialStoreDeclaration,
    /// Holder-scoped `idempotency-store-port` call parameters for stage-lease custody and settlement.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Additive settlement outcome-record version supported by `declaration`.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Composition-root constructor parameter bundle pairing [`MacosKeychainAdapterDeps`] with [`MacosKeychainAdapterParams`].
#[derive(Clone)]
pub struct MacosKeychainAdapterConstructorParams {
    /// Collaborator dependency bundle holding `idempotency-store-port` handles.
    pub deps: MacosKeychainAdapterDeps,
    /// Static settings, declaration, store wiring, and outcome-record version parameters.
    pub params: MacosKeychainAdapterParams,
}

/// Secret-free uniquely owned pre-run setup refusal returned by [`MacosKeychainAdapter::try_new`] (`IW-04`, `CR-07`, `XA-03@v2`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-ADAPTER-SETUP-ERROR-DISPLAY-AND-SOURCE
/// // Contract: MacosKeychainAdapterSetupError formats secret-free Display text using canonical snake-case names and returns None from Error::source on local setup variants.
/// // Arrange: MacosKeychainAdapterSetupError::UnexpectedMemberIdentifier for WindowsDpapi and KeystoreNamespaceMismatch.
/// // Act: format both errors via Display and inspect std::error::Error::source().
/// // Assert: Display contains "windows_dpapi" without Rust Debug variant spellings, and source() is None on both local variants.
/// use std::error::Error;
/// use adapter_credential_store_macos_keychain::adapter::MacosKeychainAdapterSetupError;
/// use credential_store_port::declaration::CredentialStoreIdentifier;
///
/// // Arrange
/// let member_err = MacosKeychainAdapterSetupError::UnexpectedMemberIdentifier {
///     actual_identifier: CredentialStoreIdentifier::WindowsDpapi,
/// };
/// let ns_err = MacosKeychainAdapterSetupError::KeystoreNamespaceMismatch;
///
/// // Act
/// let member_display = member_err.to_string();
/// let ns_display = ns_err.to_string();
///
/// // Assert
/// assert!(member_display.contains("windows_dpapi"));
/// assert!(!member_display.contains("WindowsDpapi"));
/// assert!(!ns_display.is_empty());
/// assert!(member_err.source().is_none());
/// assert!(ns_err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacosKeychainAdapterSetupError {
    /// Declaration named a [`CredentialStoreIdentifier`] other than `MacosKeychain`.
    UnexpectedMemberIdentifier {
        /// Actual member identifier carried by the rejected declaration.
        actual_identifier: CredentialStoreIdentifier,
    },
    /// Declaration holder-scope `keystore_namespace` disagreed with `MacosKeychainSettings::keystore_namespace()`.
    KeystoreNamespaceMismatch,
    /// Declaration holder-scope `authorized_principals` exceeded `MacosKeychainSettings::max_authorized_principals()`.
    AuthorizedPrincipalsExceedSettingsMaximum {
        /// Observed count of authorized principals on the declaration.
        actual_count: usize,
        /// Configured inclusive maximum from `MacosKeychainSettings::max_authorized_principals()`.
        configured_max_count: usize,
    },
    /// Requested `SettlementOutcomeRecordVersion` was absent from `declaration.supported_outcome_record_versions()`.
    UnsupportedOutcomeRecordVersion {
        /// Unsupported settlement outcome-record version.
        record_version: SettlementOutcomeRecordVersion,
    },
    /// Selected `IdempotencyStoreIdentifier` was absent from `idempotency_store_deps.members`.
    MissingIdempotencyStoreMember {
        /// Missing idempotency-store member identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Registered idempotency-store member declaration disagreed with `idempotency_store_params.identifier`.
    IdempotencyStoreIdentifierMismatch {
        /// Requested idempotency-store member identifier.
        requested_identifier: IdempotencyStoreIdentifier,
        /// Conflicting identifier on the registered member's declaration.
        declared_identifier: IdempotencyStoreIdentifier,
    },
    /// Holder `IdempotencyStorePlanParams::admitted_tables()` omitted a required stage table.
    MissingRequiredIdempotencyStoreTable {
        /// Required durable record table omitted from `admitted_tables()`.
        missing_table: IdempotencyRecordTableKind,
    },
    /// Holder `IdempotencyStorePlanParams::admitted_operations()` omitted a required stage operation.
    MissingRequiredIdempotencyStoreOperation {
        /// Required durable store operation omitted from `admitted_operations()`.
        missing_operation: IdempotencyStoreOperationKind,
    },
    /// Backing `idempotency-store-port` form acceptance refused the adapter's stage slot forms.
    IdempotencyStoreAcceptance(Box<IdempotencyStoreCompositionRefusal>),
}

/// Direct two-arm constructor return alias for [`MacosKeychainAdapter::try_new`].
pub type MacosKeychainAdapterTryNewReturn =
    Result<MacosKeychainAdapter, MacosKeychainAdapterSetupError>;

/// Deterministic fault-injection control for cross-OS in-memory Keychain testing behind `#[cfg(any(test, feature = "test-support"))]`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosKeychainSimulatedFault {
    /// Healthy unlocked Keychain behavior (`"none"`, tag `1_u8`).
    None,
    /// Keychain is locked prior to operation (`"keychain_locked"`, tag `2_u8`).
    KeychainLocked,
    /// Keychain ACL or user-presence authorization denied (`"access_denied"`, tag `3_u8`).
    AccessDenied,
    /// Stored Keychain item bytes are corrupt (`"corrupt_item"`, tag `4_u8`).
    CorruptItem,
    /// Keychain operation exceeds `call_deadline_millis` (`"deadline_exceeded"`, tag `5_u8`).
    DeadlineExceeded,
    /// Keychain daemon or backend is unavailable (`"backend_unavailable"`, tag `6_u8`).
    BackendUnavailable,
    /// Operating-system Keychain syscall fails (`"system_call_failed"`, tag `7_u8`).
    SystemCallFailed,
    /// Keychain mutation applies and then fails ambiguously before returning (`"interrupted_after_mutation"`, tag `8_u8`).
    InterruptedAfterMutation,
}

/// Holder-scoped macOS Keychain `ICredentialStorePort` process-boundary adapter (`IW-04`, `CR-07`, `XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-03@v2, BRANCH-SETUP-VALID, BRANCH-ADAPTER-SETUP-ERROR-DISPLAY-AND-SOURCE
/// // Contract: MacosKeychainAdapter::try_new constructs a Send + Sync ICredentialStorePort adapter exposing secret-free accessors and Debug output.
/// // Arrange: valid MacosKeychainSettings, MacosKeychain declaration, and wired Redb IIdempotencyStorePort member.
/// // Act: construct MacosKeychainAdapter::try_new, inspect accessors, format Debug, and verify ICredentialStorePort trait-object bounds.
/// // Assert: returns Ok(MacosKeychainAdapter) whose accessors match inputs, Debug omits secrets, and Arc<MacosKeychainAdapter> coerces to Arc<dyn ICredentialStorePort>.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use adapter_credential_store_macos_keychain::adapter::{
///     MacosKeychainAdapter, MacosKeychainAdapterConstructorParams, MacosKeychainAdapterDeps,
///     MacosKeychainAdapterParams,
/// };
/// use adapter_credential_store_macos_keychain::declaration::{
///     DeclareMacosKeychainMemberDeps, DeclareMacosKeychainMemberParams,
///     DeclareMacosKeychainMemberPayload, declare_macos_keychain_member,
/// };
/// use adapter_credential_store_macos_keychain::settings::{
///     AdmitMacosKeychainSettingsBytesDeps, AdmitMacosKeychainSettingsBytesParams,
///     admit_macos_keychain_settings_bytes,
/// };
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use credential_store_port::port::ICredentialStorePort;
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
///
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
/// let settings = admit_macos_keychain_settings_bytes(
///     &AdmitMacosKeychainSettingsBytesDeps {},
///     AdmitMacosKeychainSettingsBytesParams {},
///     br#"{"schema_version":"v1"}"#,
/// )?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let declaration = declare_macos_keychain_member(
///     &DeclareMacosKeychainMemberDeps {},
///     DeclareMacosKeychainMemberParams {
///         settings: settings.clone(),
///     },
///     DeclareMacosKeychainMemberPayload {
///         authorized_principals: BTreeSet::from([principal]),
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
/// let store_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "stage.macos-keychain.doctest".to_owned(),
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
/// let store_deps = IdempotencyStoreCallDeps {
///     members: BTreeMap::from([(
///         IdempotencyStoreIdentifier::Redb,
///         IdempotencyStoreRegisteredMember {
///             declaration: store_decl,
///             port: Arc::new(StubStorePort),
///         },
///     )]),
/// };
///
/// // Act
/// let adapter = MacosKeychainAdapter::try_new(MacosKeychainAdapterConstructorParams {
///     deps: MacosKeychainAdapterDeps {
///         idempotency_store_deps: store_deps,
///     },
///     params: MacosKeychainAdapterParams {
///         settings: settings.clone(),
///         declaration: declaration.clone(),
///         idempotency_store_params: store_params.clone(),
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// })?;
/// let debug_text = format!("{adapter:?}");
/// let as_port: Arc<dyn ICredentialStorePort> = Arc::new(adapter.clone());
///
/// // Assert
/// assert_eq!(adapter.settings(), &settings);
/// assert_eq!(adapter.declaration(), &declaration);
/// assert_eq!(adapter.idempotency_store_params(), &store_params);
/// assert_eq!(
///     adapter.outcome_record_version(),
///     SettlementOutcomeRecordVersion::V1
/// );
/// assert!(debug_text.contains("MacosKeychainAdapter"));
/// assert!(Arc::strong_count(&as_port) == 1);
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct MacosKeychainAdapter {
    pub(super) settings: MacosKeychainSettings,
    pub(super) declaration: CredentialStoreDeclaration,
    pub(super) idempotency_store_deps: IdempotencyStoreCallDeps,
    pub(super) idempotency_store_params: IdempotencyStoreCallParams,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) backend: Arc<dyn IMacosKeychainBackend>,
}

/// Internal backend failure classification confining platform Keychain outcomes behind `IMacosKeychainBackend`.
pub(super) enum BackendError {
    /// Pre-mutation slot precondition refusal (`ValueRefusal`, `SlotPrecondition`).
    SlotPrecondition {
        kind: MacosKeychainSlotPreconditionKind,
        target_slot_id: WrappingKeySlotId,
    },
    /// Pre-effect OS Keychain failure (`ValueRefusal` on `SlotNotFound`, `PreEffectFailure` on lock/access/unavailable/corrupt/syscall).
    PreEffectOs {
        kind: MacosKeychainOsFailureKind,
        os_status_code: Option<i32>,
        target_slot_id: Option<WrappingKeySlotId>,
    },
    /// Post-mutation ambiguous OS Keychain failure (`AmbiguousInFlightFailure`, zero unconsumed inputs).
    #[cfg(any(test, feature = "test-support"))]
    AmbiguousPostMutation {
        kind: MacosKeychainOsFailureKind,
        os_status_code: Option<i32>,
        target_slot_id: Option<WrappingKeySlotId>,
    },
    /// Simulates a stalled Keychain call that must be interrupted by `tokio::time::timeout`.
    #[cfg(any(test, feature = "test-support"))]
    SimulatedDeadlineStall,
}

/// Internal parameters for [`IMacosKeychainBackend::apply_irreversible_mutation`].
pub(super) struct BackendMutationParams<'a> {
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) stage_key: ExecutionStageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) wrapping_key_bytes: Option<&'a [u8]>,
}

/// Module-private Keychain storage abstraction confining platform handles and enabling deterministic cross-OS testing.
pub(super) trait IMacosKeychainBackend: Send + Sync {
    /// Loads active wrapping-key bytes for `(holder_principal, target_slot_id)` matching `expected_width`.
    fn load_wrapping_key(
        &self,
        holder_principal: &PrincipalId,
        target_slot_id: WrappingKeySlotId,
        expected_width: WrappingKeyWidthClass,
    ) -> Result<Vec<u8>, BackendError>;

    /// Applies a fenced irreversible wrapping-key slot lifecycle transition.
    fn apply_irreversible_mutation(
        &self,
        params: BackendMutationParams<'_>,
    ) -> Result<(), BackendError>;

    /// Observes non-secret slot presence, width, lifecycle state, and recorded fencing token without loading secret bytes.
    fn inspect_slot(
        &self,
        holder_principal: &PrincipalId,
        target_slot_id: WrappingKeySlotId,
    ) -> Result<CredentialStoreSlotObservation, BackendError>;

    /// Reports whether the primary target slot already reflects the operation's resulting state at `<= active_fencing_token`.
    fn is_primary_slot_already_applied(
        &self,
        stage_plan_params: &CredentialStoreStagePlanParams,
        active_fencing_token: FencingToken,
    ) -> bool;

    /// Updates the deterministic fault injection state on in-memory test backends.
    #[cfg(any(test, feature = "test-support"))]
    fn set_simulated_fault(&self, fault: MacosKeychainSimulatedFault);
}

/// Internal active lease context obtained from `AcquireStageLease` or `ResumeStageByKey`.
pub(super) struct ActiveLeaseContext {
    pub(super) active_fencing_token: FencingToken,
    pub(super) granted_at_unix_millis: u64,
    pub(super) recorded_fingerprint: InputFingerprintRecord,
    pub(super) reclaimed_wrapping_key:
        Option<boundary_wrappers::single_use_wrapper::SingleUseWrapper>,
    pub(super) from_reclaimed_resume: bool,
}

/// Internal decision returned after `AcquireStageLease` or `ResumeStageByKey`.
pub(super) enum AcquireOrReplayOutcome {
    ActiveLease(ActiveLeaseContext),
    ReplayedOutput(CredentialStoreOutput),
}

pub(super) type InternalInvokeReturn = Result<CredentialStoreOutput, Box<CredentialStoreError>>;
pub(super) type InternalInspectReturn =
    Result<CredentialStoreSlotInspection, Box<CredentialStoreError>>;
pub(super) type InternalAcquireOrReplayReturn =
    Result<AcquireOrReplayOutcome, Box<CredentialStoreError>>;
pub(super) type InternalLeaseDecisionReturn =
    Result<StageLeaseAcquisitionDecision, Box<CredentialStoreError>>;
pub(super) type InternalResumeDecisionReturn =
    Result<StageResumeDecision, Box<CredentialStoreError>>;
pub(super) type InternalSettledResponseReturn =
    Result<Box<StageOutcomeSettledResponse>, Box<CredentialStoreError>>;
pub(super) type InternalDigestReturn = Result<KeyedDigest, MacosKeychainError>;
pub(super) type InternalFingerprintRecordReturn =
    Result<InputFingerprintRecord, MacosKeychainError>;

#[cfg(test)]
pub(super) type AdapterUnitTestReturn = Result<(), Box<dyn std::error::Error>>;
