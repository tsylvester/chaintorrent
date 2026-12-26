//! Public declaration constants, fixed inner-selection types, settings-bound adapter declaration types, standalone four-slot declaration signature types, and secret-free pre-fold declaration refusal for [`super`] (`XA-03`, `XA-04`, `RO-05`).

use std::collections::BTreeSet;

use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockStagePlanParams,
    ClockTimestampForm,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier,
    IdempotencyStorePlanParams, InputFingerprintSlotForm, MAX_LEASE_DURATION_MILLIS,
    MAX_RETENTION_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS,
    RetentionAndLeasePolicy,
};
use operator_escalation_port::declaration::OperatorEscalationMemberDeclaration;

use crate::settings::{
    IpcOperatorEscalationSettings, MAX_ESCALATION_CALL_DEADLINE_MILLIS,
    MIN_ESCALATION_CALL_DEADLINE_MILLIS,
};

/// Canonical adapter-scoped idempotency namespace root isolating operator-escalation deduplication keys from sibling adapters and workflows (`"adapter.operator_escalation_ipc"`).
pub const OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX: &str = "adapter.operator_escalation_ipc";

/// Dot-delimited child namespace prefix confining nested operator-escalation namespaces while preventing sibling-prefix collisions such as `"adapter.operator_escalation_ipc_other"` (`"adapter.operator_escalation_ipc."`).
pub const OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX: &str = "adapter.operator_escalation_ipc.";

/// Default holder-scoped idempotency namespace for local IPC operator-escalation incident deduplication (`"adapter.operator_escalation_ipc.incidents"`).
pub const DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE: &str =
    "adapter.operator_escalation_ipc.incidents";

/// Recommended lease-headroom multiplier (`2_u64`), doubling admitted IPC call deadlines (`100..=60_000` ms) to `200..=120_000` ms within `idempotency-store-port`'s `100..=3_600_000` ms lease bounds so healthy local IPC dispatches settle well before lease expiry.
pub const ESCALATION_LEASE_DEADLINE_MULTIPLIER: u64 = 2_u64;

/// Default settled-outcome retention window in milliseconds (`86_400_000_u64`, `24` hours within `1_000..=31_536_000_000` ms) so crash-recovery and operator-reconciliation retries observe `DeduplicatedReplay` without unbounded storage retention.
pub const DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS: u64 = 86_400_000_u64;

/// Fixed single-slot output index (`0_u16`) storing canonical settled `OperatorEscalationReceiptProduct` encodings.
pub const ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX: u16 = 0_u16;

const _: () = {
    assert!(matches!(
        MIN_ESCALATION_CALL_DEADLINE_MILLIS.checked_mul(ESCALATION_LEASE_DEADLINE_MULTIPLIER),
        Some(min_lease) if min_lease >= MIN_LEASE_DURATION_MILLIS
    ));
    assert!(matches!(
        MAX_ESCALATION_CALL_DEADLINE_MILLIS.checked_mul(ESCALATION_LEASE_DEADLINE_MULTIPLIER),
        Some(max_lease) if max_lease <= MAX_LEASE_DURATION_MILLIS
    ));
    assert!(DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS >= MAX_LEASE_DURATION_MILLIS);
    assert!(DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS >= MIN_RETENTION_DURATION_MILLIS);
    assert!(DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS <= MAX_RETENTION_DURATION_MILLIS);
};

/// Constructor parameters for [`IpcEscalationIdempotencyStoreSelection::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcEscalationIdempotencyStoreSelectionParams {
    /// Holder-scoped [`IdempotencyNamespace`] confined to [`OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX`] or [`OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX`].
    pub idempotency_namespace: IdempotencyNamespace,
    /// Validated holder lease and outcome-retention [`RetentionAndLeasePolicy`].
    pub timing_policy: RetentionAndLeasePolicy,
}

/// Fixed least-authority inner `idempotency-store-port` selection (`IdempotencyStoreIdentifier::Redb`) sealing `StageLeasesAndOutcomes` operations and secret-free public canonical receipt storage (`XA-03`, `XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-STORE-SELECTION-EXACT-ADAPTER-NAMESPACE, BRANCH-STORE-SELECTION-SCOPED-CHILD-NAMESPACE, BRANCH-STORE-SELECTION-NAMESPACE-OUTSIDE-SCOPE, BRANCH-STORE-SELECTION-INSPECT
/// // Contract: IpcEscalationIdempotencyStoreSelection::try_new admits the exact adapter namespace and dot-delimited children, rejects out-of-scope namespaces, and exposes Redb, StageLeasesAndOutcomes, public fingerprint/receipt forms, and zero secret/single-use custody.
/// // Arrange: validated timing policy plus exact adapter, child, and out-of-scope namespaces.
/// // Act: construct selections via IpcEscalationIdempotencyStoreSelection::try_new and inspect accessors.
/// // Assert: exact and child namespaces admit with Redb, StageLeasesAndOutcomes, MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES fingerprint form, V1 outcome record form, matching timing policy, and zero secret/single-use custody while sibling prefix returns NamespaceOutsideAdapterScope.
/// use std::collections::BTreeSet;
///
/// use adapter_operator_escalation_ipc::declaration::{
///     DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS, DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE,
///     IpcEscalationIdempotencyStoreSelection, IpcEscalationIdempotencyStoreSelectionParams,
///     IpcOperatorEscalationDeclarationError, OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX,
/// };
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyRecordTableKind,
///     IdempotencyStoreIdentifier, InputFingerprintSlotForm, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use operator_escalation_port::declaration::MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES;
///
/// // Arrange
/// let timing_policy = RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///     lease_duration_millis: 10_000,
///     retention_duration_millis: DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS,
/// })?;
/// let exact_ns = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX.to_owned(),
/// })?;
/// let child_ns = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE.to_owned(),
/// })?;
/// let sibling_ns = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "adapter.operator_escalation_ipc_other".to_owned(),
/// })?;
///
/// // Act
/// let exact = IpcEscalationIdempotencyStoreSelection::try_new(
///     IpcEscalationIdempotencyStoreSelectionParams {
///         idempotency_namespace: exact_ns,
///         timing_policy,
///     },
/// )?;
/// let child = IpcEscalationIdempotencyStoreSelection::try_new(
///     IpcEscalationIdempotencyStoreSelectionParams {
///         idempotency_namespace: child_ns,
///         timing_policy,
///     },
/// )?;
/// let refused = IpcEscalationIdempotencyStoreSelection::try_new(
///     IpcEscalationIdempotencyStoreSelectionParams {
///         idempotency_namespace: sibling_ns,
///         timing_policy,
///     },
/// );
///
/// // Assert
/// assert_eq!(exact.identifier(), IdempotencyStoreIdentifier::Redb);
/// assert_eq!(
///     exact.plan_params().admitted_tables(),
///     &BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
/// );
/// assert_eq!(
///     exact.input_fingerprint_slot_form(),
///     InputFingerprintSlotForm::PublicProductEncoding {
///         declared_max_encoded_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
///     },
/// );
/// assert_eq!(
///     exact.outcome_record_form().minimum_record_version(),
///     SettlementOutcomeRecordVersion::V1,
/// );
/// assert_eq!(child.timing_policy(), timing_policy);
/// assert!(!child.requires_single_use_custody());
/// assert!(!child.requires_secret_custody());
/// assert_eq!(refused, Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcEscalationIdempotencyStoreSelection {
    pub(super) identifier: IdempotencyStoreIdentifier,
    pub(super) plan_params: IdempotencyStorePlanParams,
    pub(super) timing_policy: RetentionAndLeasePolicy,
    pub(super) input_fingerprint_slot_form: InputFingerprintSlotForm,
    pub(super) outcome_record_form: IdempotencyOutcomeRecordForm,
}

/// Two-arm construction return type for [`IpcEscalationIdempotencyStoreSelection::try_new`].
pub type IpcEscalationIdempotencyStoreSelectionReturn =
    Result<IpcEscalationIdempotencyStoreSelection, IpcOperatorEscalationDeclarationError>;

/// Fixed least-authority inner `clock-port` selection (`ClockIdentifier::OsClock`, `ClockAuthorityScope::WallAndMonotonicReadOnly`) for receipt/lease timestamps and monotonic call deadlines (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-CLOCK-SELECTION-CANONICAL, BRANCH-CLOCK-SELECTION-INSPECT
/// // Contract: IpcEscalationClockSelection::canonical seals OsClock with WallAndMonotonicReadOnly scope, wall/monotonic request and timestamp forms, and paired ClockStagePlanParams.
/// // Arrange: zero runtime parameters.
/// // Act: construct via IpcEscalationClockSelection::canonical() and inspect every accessor.
/// // Assert: identifier is OsClock, authority scope is WallAndMonotonicReadOnly, and request, timestamp, and stage plan sets contain both wall and monotonic entries.
/// use std::collections::BTreeSet;
///
/// use adapter_operator_escalation_ipc::declaration::IpcEscalationClockSelection;
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockTimestampForm,
/// };
///
/// // Arrange
/// let expected_requests = BTreeSet::from([
///     ClockRequestForm::WallClockSample,
///     ClockRequestForm::MonotonicSample,
/// ]);
///
/// // Act
/// let selection = IpcEscalationClockSelection::canonical();
///
/// // Assert
/// assert_eq!(selection.identifier(), ClockIdentifier::OsClock);
/// assert_eq!(selection.required_authority_scope(), ClockAuthorityScope::WallAndMonotonicReadOnly);
/// assert_eq!(selection.required_request_forms(), &expected_requests);
/// assert_eq!(
///     selection.expected_timestamp_forms(),
///     &BTreeSet::from([ClockTimestampForm::WallClock, ClockTimestampForm::Monotonic]),
/// );
/// assert_eq!(selection.stage_plan_params().len(), 2);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcEscalationClockSelection {
    pub(super) identifier: ClockIdentifier,
    pub(super) required_authority_scope: ClockAuthorityScope,
    pub(super) required_request_forms: BTreeSet<ClockRequestForm>,
    pub(super) expected_timestamp_forms: BTreeSet<ClockTimestampForm>,
    pub(super) stage_plan_params: BTreeSet<ClockStagePlanParams>,
}

/// Constructor parameters for [`IpcOperatorEscalationDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcOperatorEscalationDeclarationParams {
    /// Admitted local IPC sink settings supplying the operational call deadline and frame ceilings.
    pub settings: IpcOperatorEscalationSettings,
    /// Holder-scoped [`IdempotencyNamespace`] confined to the `adapter.operator_escalation_ipc` scope.
    pub idempotency_namespace: IdempotencyNamespace,
    /// Validated holder [`RetentionAndLeasePolicy`] whose lease duration must cover `settings.call_deadline_millis()`.
    pub timing_policy: RetentionAndLeasePolicy,
}

/// Settings-bound pre-fold adapter declaration pairing `OperatorEscalationIdentifier::Ipc`'s canonical `Resumable` member declaration with fixed least-authority inner `idempotency-store-port` and `clock-port` selections (`XA-03`, `XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-CANONICAL-MEMBER-DECLARATION, BRANCH-DECLARATION-TRY-NEW-NAMESPACE-OUTSIDE-SCOPE, BRANCH-DECLARATION-TRY-NEW-VALID, BRANCH-DECLARATION-TRY-NEW-LEASE-SHORTER-THAN-DEADLINE, BRANCH-DECLARATION-INSPECT-PROPERTIES
/// // Contract: IpcOperatorEscalationDeclaration::canonical_member_declaration returns OperatorEscalationIdentifier::Ipc's Resumable declaration, try_new binds valid settings and inner selections, refuses out-of-scope namespaces first, and rejects leases shorter than call_deadline_millis.
/// // Arrange: validated local IPC settings (5_000 ms deadline), default adapter namespace, an out-of-scope namespace, a 10_000 ms lease policy, and a 4_000 ms short-lease policy.
/// // Act: invoke canonical_member_declaration and try_new across valid, out-of-scope, and short-lease inputs.
/// // Assert: valid policy admits and exposes all declaration accessors; out-of-scope returns NamespaceOutsideAdapterScope; short lease returns LeaseShorterThanCallDeadline.
/// use adapter_operator_escalation_ipc::declaration::{
///     DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS, DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE,
///     IpcOperatorEscalationDeclaration, IpcOperatorEscalationDeclarationError,
///     IpcOperatorEscalationDeclarationParams,
/// };
/// use adapter_operator_escalation_ipc::settings::{
///     EscalationSinkEndpoint, EscalationSinkEndpointParams, EscalationSinkTransportKind,
///     IpcOperatorEscalationDefaultSettingsParams, IpcOperatorEscalationSettings,
///     IpcOperatorEscalationSettingsSchemaVersion,
/// };
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use operator_escalation_port::declaration::{
///     OperatorEscalationFinalityMode, OperatorEscalationIdentifier,
/// };
///
/// // Arrange
/// let endpoint = EscalationSinkEndpoint::try_new(EscalationSinkEndpointParams {
///     transport: EscalationSinkTransportKind::UnixDomainSocket,
///     address: "/run/chaintorrent/escalation.sock".to_owned(),
/// })?;
/// let settings = IpcOperatorEscalationSettings::new_with_defaults(
///     IpcOperatorEscalationDefaultSettingsParams {
///         schema_version: IpcOperatorEscalationSettingsSchemaVersion::V1,
///         sink_endpoint: endpoint,
///     },
/// );
/// let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE.to_owned(),
/// })?;
/// let out_of_scope = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "adapter.other.incidents".to_owned(),
/// })?;
/// let valid_policy = RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///     lease_duration_millis: 10_000,
///     retention_duration_millis: DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS,
/// })?;
/// let short_policy = RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///     lease_duration_millis: 4_000,
///     retention_duration_millis: DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS,
/// })?;
///
/// // Act
/// let canonical = IpcOperatorEscalationDeclaration::canonical_member_declaration();
/// let declaration = IpcOperatorEscalationDeclaration::try_new(IpcOperatorEscalationDeclarationParams {
///     settings: settings.clone(),
///     idempotency_namespace: namespace.clone(),
///     timing_policy: valid_policy,
/// })?;
/// let refused_scope = IpcOperatorEscalationDeclaration::try_new(IpcOperatorEscalationDeclarationParams {
///     settings: settings.clone(),
///     idempotency_namespace: out_of_scope,
///     timing_policy: short_policy,
/// });
/// let refused_lease = IpcOperatorEscalationDeclaration::try_new(IpcOperatorEscalationDeclarationParams {
///     settings: settings.clone(),
///     idempotency_namespace: namespace,
///     timing_policy: short_policy,
/// });
///
/// // Assert
/// assert_eq!(canonical.finality_mode(), OperatorEscalationFinalityMode::Resumable);
/// assert_eq!(declaration.identifier(), OperatorEscalationIdentifier::Ipc);
/// assert_eq!(declaration.settings(), &settings);
/// assert_eq!(declaration.member_declaration(), &canonical);
/// assert_eq!(declaration.idempotency_store_selection().timing_policy(), valid_policy);
/// assert_eq!(declaration.clock_selection().stage_plan_params().len(), 2);
/// assert_eq!(
///     refused_scope,
///     Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope),
/// );
/// assert_eq!(
///     refused_lease,
///     Err(IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline {
///         lease_duration_millis: 4_000,
///         call_deadline_millis: 5_000,
///     }),
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcOperatorEscalationDeclaration {
    pub(super) settings: IpcOperatorEscalationSettings,
    pub(super) member_declaration: OperatorEscalationMemberDeclaration,
    pub(super) idempotency_store_selection: IpcEscalationIdempotencyStoreSelection,
    pub(super) clock_selection: IpcEscalationClockSelection,
}

/// Two-arm construction return type for [`IpcOperatorEscalationDeclaration::try_new`].
pub type IpcOperatorEscalationDeclarationReturn =
    Result<IpcOperatorEscalationDeclaration, IpcOperatorEscalationDeclarationError>;

/// Fieldless collaborator dependencies slot for [`super::declare_ipc_operator_escalation`], holding zero process-boundary handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareIpcOperatorEscalationDeps {}

/// Trusted caller parameters slot for [`super::declare_ipc_operator_escalation`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareIpcOperatorEscalationParams {
    /// Holder-scoped [`IdempotencyNamespace`] confined to [`OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX`] or [`OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX`].
    pub idempotency_namespace: IdempotencyNamespace,
    /// Validated holder [`RetentionAndLeasePolicy`] whose lease duration must cover the admitted IPC call deadline.
    pub timing_policy: RetentionAndLeasePolicy,
}

/// Success arm returned by [`super::declare_ipc_operator_escalation`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareIpcOperatorEscalationSuccessReturn {
    /// Sealed settings-bound [`IpcOperatorEscalationDeclaration`].
    pub declaration: IpcOperatorEscalationDeclaration,
}

/// Two-arm outcome returned by [`super::declare_ipc_operator_escalation`].
pub type DeclareIpcOperatorEscalationReturn =
    Result<DeclareIpcOperatorEscalationSuccessReturn, IpcOperatorEscalationDeclarationError>;

/// Standalone four-slot declaration function signature for [`super::declare_ipc_operator_escalation`].
pub type DeclareIpcOperatorEscalationFn = fn(
    &DeclareIpcOperatorEscalationDeps,
    DeclareIpcOperatorEscalationParams,
    IpcOperatorEscalationSettings,
) -> DeclareIpcOperatorEscalationReturn;

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold declaration refusal for `OperatorEscalationIdentifier::Ipc`, separate from runtime family errors and settings admission errors (`XA-03`, `XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, RO-05@v2, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-NONE, BRANCH-ORDERED-DECLARATION-RECORDS
/// // Contract: IpcOperatorEscalationDeclarationError formats secret-free diagnostics naming operator_escalation_ipc and required prefixes/milliseconds, returns None from Error::source(), and orders deterministically in variant declaration order.
/// // Arrange: NamespaceOutsideAdapterScope and LeaseShorterThanCallDeadline { 400, 5_000 }.
/// // Act: format both through Display, query std::error::Error::source(), and compare via Ord.
/// // Assert: Display text is secret-free and informative, source() is None, and NamespaceOutsideAdapterScope < LeaseShorterThanCallDeadline.
/// use std::error::Error;
///
/// use adapter_operator_escalation_ipc::declaration::{
///     IpcOperatorEscalationDeclarationError, OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX,
/// };
///
/// // Arrange
/// let ns_err = IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope;
/// let lease_err = IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline {
///     lease_duration_millis: 400,
///     call_deadline_millis: 5_000,
/// };
///
/// // Act
/// let ns_text = ns_err.to_string();
/// let lease_text = lease_err.to_string();
///
/// // Assert
/// assert!(ns_text.contains("operator_escalation_ipc"));
/// assert!(ns_text.contains(OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX));
/// assert!(lease_text.contains("400"));
/// assert!(lease_text.contains("5000"));
/// assert!(ns_err.source().is_none());
/// assert!(lease_err.source().is_none());
/// assert!(ns_err < lease_err);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcOperatorEscalationDeclarationError {
    /// Holder idempotency namespace lay outside [`OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX`] and [`OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX`].
    NamespaceOutsideAdapterScope,
    /// Idempotency store lease duration was strictly shorter than the admitted local IPC call deadline.
    LeaseShorterThanCallDeadline {
        /// Declared idempotency lease duration in milliseconds.
        lease_duration_millis: u64,
        /// Admitted local IPC call deadline in milliseconds.
        call_deadline_millis: u64,
    },
}
