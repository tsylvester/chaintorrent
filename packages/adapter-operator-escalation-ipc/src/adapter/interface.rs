//! Public framing, child-key derivation, bounded cache, and span constants, setup error, constructor parameter struct, named return alias, and [`IpcOperatorEscalationAdapter`] for [`super`] (`XA-03`, `XA-04`, `RO-05`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use operator_escalation_port::declaration::{
    OperatorEscalationAlertFormDescriptor, OperatorEscalationIdentifier,
    OperatorEscalationMemberDeclaration,
};
use operator_escalation_port::reconcile::EscalationDigestKeyMaterial;

use crate::declaration::IpcOperatorEscalationDeclaration;

/// Local IPC operator-escalation wire protocol version (`1_u8`).
pub const IPC_ESCALATION_WIRE_VERSION_V1: u8 = 1_u8;

/// Exact byte width of the fixed local IPC request control header (`189` bytes: `1` version + `1` op tag + `1` alert form wire code + `105` stage key + `8` fencing sequence + `64` input fingerprint + `8` dispatch timestamp + `1` alert-frame presence flag).
pub const IPC_REQUEST_HEADER_PAYLOAD_BYTES: usize = 189;

/// Exact byte width of the fixed local IPC response status control header (`11` bytes: `1` version + `1` status tag + `1` detail code + `8` auxiliary timestamp or fencing sequence).
pub const IPC_RESPONSE_STATUS_PAYLOAD_BYTES: usize = 11;

/// Little-endian `u32` length-prefix byte width prepended to each local IPC frame (`4`, shared with [`crate::settings::ESCALATION_IPC_FRAME_PREFIX_BYTES`]).
pub const ESCALATION_IPC_FRAME_PREFIX_BYTES: usize =
    crate::settings::ESCALATION_IPC_FRAME_PREFIX_BYTES;

/// Deterministic child-key derivation label mapping `IdempotencyScopeKind::SagaRun` keys onto `StageLeasesAndOutcomes`-admitted `IdempotencyScopeKind::InnerFamilyCall` stage keys.
pub const SAGA_RUN_STAGE_LEASE_DERIVATION_LABEL: &[u8] =
    b"adapter.operator_escalation_ipc.stage_lease";

/// Bounded in-process pending-alert cache ceiling (`256` entries) supporting same-process `ResumeByKey` recovery without unbounded memory growth.
pub const MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES: usize = 256;

/// Canonical `tracing` span name attached to [`IpcOperatorEscalationAdapter`] `escalate_incident` calls (`"adapter_operator_escalation_ipc.escalate_incident"`).
pub const IPC_ESCALATE_SPAN_NAME: &str = "adapter_operator_escalation_ipc.escalate_incident";

/// Canonical `tracing` span name attached to [`IpcOperatorEscalationAdapter`] `reconcile_incident` calls (`"adapter_operator_escalation_ipc.reconcile_incident"`).
pub const IPC_RECONCILE_SPAN_NAME: &str = "adapter_operator_escalation_ipc.reconcile_incident";

const _: () = {
    let expected_request_bytes = 1_usize
        + 1_usize
        + 1_usize
        + (1_usize
            + boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH
            + boundary_wrappers::idempotency_primitives::STAGE_IDENTITY_DIGEST_BYTE_LENGTH
            + 8_usize)
        + 8_usize
        + boundary_wrappers::secret_wrapper::KEYED_DIGEST_BYTE_LENGTH
        + 8_usize
        + 1_usize;
    assert!(IPC_REQUEST_HEADER_PAYLOAD_BYTES == expected_request_bytes);
    assert!(IPC_RESPONSE_STATUS_PAYLOAD_BYTES == 1_usize + 1_usize + 1_usize + 8_usize);
    assert!(ESCALATION_IPC_FRAME_PREFIX_BYTES == 4_usize);
    assert!(MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES > 0_usize);
    assert!(IpcWireOperation::ALL.len() == 3_usize);
    assert!(IpcWireResponseStatus::ALL.len() == 8_usize);
};

/// Uniquely owned secret-free post-fold construction error returned by [`IpcOperatorEscalationAdapter::try_new`] (`XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v5, RO-05@v3, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// // Contract: IpcOperatorEscalationAdapterSetupError formats canonical secret-free identifier names and numeric bounds via Display and returns None from Error::source on local setup refusals.
/// // Arrange: MissingClockMember for ClockIdentifier::OsClock and DigestKeyExceedsMaximum { actual_bytes: 2048, max_bytes: 1024 }.
/// // Act: render Display text and inspect std::error::Error::source on both errors.
/// // Assert: Display text includes canonical identifier names and numeric bounds, and Error::source returns None for both.
/// use std::error::Error;
///
/// use adapter_operator_escalation_ipc::adapter::IpcOperatorEscalationAdapterSetupError;
/// use clock_port::declaration::ClockIdentifier;
///
/// // Arrange
/// let missing_clock = IpcOperatorEscalationAdapterSetupError::MissingClockMember {
///     expected_identifier: ClockIdentifier::OsClock,
/// };
/// let long_key = IpcOperatorEscalationAdapterSetupError::DigestKeyExceedsMaximum {
///     actual_bytes: 2_048,
///     max_bytes: 1_024,
/// };
///
/// // Act
/// let missing_text = missing_clock.to_string();
/// let long_key_text = long_key.to_string();
///
/// // Assert
/// assert!(missing_text.contains(ClockIdentifier::OsClock.name()));
/// assert!(long_key_text.contains("2048"));
/// assert!(long_key_text.contains("1024"));
/// assert!(missing_clock.source().is_none());
/// assert!(long_key.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcOperatorEscalationAdapterSetupError {
    /// `member_declaration_override` targeted a member identifier other than [`OperatorEscalationIdentifier::Ipc`].
    OverrideMemberIdentifierMismatch {
        /// Mismatched member identifier declared on the supplied override.
        actual_identifier: OperatorEscalationIdentifier,
    },
    /// `member_declaration_override` altered `declared_inner_dependencies` from `OperatorEscalationIdentifier::Ipc`'s fixed `{ IdempotencyStore, ProcessClock }` set.
    OverrideInnerDependenciesMismatch,
    /// `member_declaration_override` attempted to admit alert forms outside `declaration.member_declaration().accepted_incident_alert_forms()`.
    OverrideAcceptedFormsWidened,
    /// `digest_witness.key_secret` carried all-zero bytes.
    AllZeroDigestSecretMaterial,
    /// `digest_witness.digest_key` was empty.
    EmptyDigestKey,
    /// `digest_witness.digest_key.len()` exceeded `MAX_DIGEST_KEY_BYTE_LENGTH`.
    DigestKeyExceedsMaximum {
        /// Actual byte length of `digest_witness.digest_key`.
        actual_bytes: usize,
        /// Maximum permitted digest key byte length.
        max_bytes: usize,
    },
    /// `digest_witness.transcript_context.len()` exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    TranscriptContextExceedsMaximum {
        /// Actual byte length of `digest_witness.transcript_context`.
        actual_bytes: usize,
        /// Maximum permitted transcript context byte length.
        max_bytes: usize,
    },
    /// Injected `idempotency_store.members` lacked a matching [`IdempotencyStoreIdentifier::Redb`] member registration.
    MissingIdempotencyStoreMember {
        /// Required idempotency-store identifier absent from or mismatched in `idempotency_store.members`.
        expected_identifier: IdempotencyStoreIdentifier,
    },
    /// Wired `idempotency-store-port` member declaration failed `accept_idempotency_store_forms` against `declaration.idempotency_store_selection().plan_params()`.
    IncompatibleIdempotencyStoreDeclaration {
        /// Preserved composition refusal from [`idempotency_store_port::acceptance`].
        refusal: Box<IdempotencyStoreCompositionRefusal>,
    },
    /// Injected `clock.members` lacked a matching [`ClockIdentifier::OsClock`] member registration.
    MissingClockMember {
        /// Required clock identifier absent from or mismatched in `clock.members`.
        expected_identifier: ClockIdentifier,
    },
    /// Wired `clock-port` member declaration failed to grant `ClockAuthorityScope::WallAndMonotonicReadOnly` or lacked `WallClockSample` or `MonotonicSample`.
    IncompatibleClockDeclaration {
        /// Required read-only clock authority scope.
        required_scope: ClockAuthorityScope,
        /// Actual clock authority scope granted by the wired member declaration.
        granted_scope: ClockAuthorityScope,
    },
}

/// Post-fold constructor parameters consumed by [`IpcOperatorEscalationAdapter::try_new`] (`!Clone`, secret-free metadata-only `Debug`, `Send + Sync + 'static`).
pub struct IpcOperatorEscalationAdapterConstructorParams {
    /// Admitted settings-bound adapter declaration for [`OperatorEscalationIdentifier::Ipc`].
    pub declaration: IpcOperatorEscalationDeclaration,
    /// Optional monotonic least-authority alert-form narrowing over `declaration.member_declaration()`.
    pub member_declaration_override: Option<OperatorEscalationMemberDeclaration>,
    /// Keyed-digest witness material computing deterministic `KMAC256` alert fingerprints.
    pub digest_witness: EscalationDigestKeyMaterial,
    /// Wired inner `idempotency-store-port/call` collaborator table (`IdempotencyStoreIdentifier::Redb`).
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Wired inner `clock-port/call` collaborator table (`ClockIdentifier::OsClock`, `WallAndMonotonicReadOnly`).
    pub clock: CallClockDeps,
}

/// Named two-arm construction return alias for [`IpcOperatorEscalationAdapter::try_new`].
pub type IpcOperatorEscalationAdapterReturn =
    Result<IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterSetupError>;

pub(super) struct CachedPendingAlert {
    pub(super) insertion_order: u64,
    pub(super) alert_form: OperatorEscalationAlertFormDescriptor,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) wire_alert_bytes: Vec<u8>,
}

pub(super) struct PendingAlertCache {
    pub(super) next_order: u64,
    pub(super) entries: BTreeMap<StageIdempotencyKey, CachedPendingAlert>,
}

/// Process-boundary `IOperatorEscalationPort` adapter enforcing key-deduplicated `Resumable` escalation and reconciliation across local OS IPC over injected `idempotency-store-port/call` and `clock-port/call` (`XA-03`, `XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v5, RO-05@v3, BRANCH-TRY-NEW-VALID, BRANCH-ADAPTER-INSPECT, BRANCH-ADAPTER-DEBUG-SECRET-FREE
/// // Contract: IpcOperatorEscalationAdapter::try_new constructs a validated adapter over injected store and clock ports, exposes declaration and effective_member_declaration, and formats secret-free metadata via Debug omitting raw sink endpoint strings.
/// // Arrange: valid IpcOperatorEscalationAdapterConstructorParams built from validated declaration, non-zero digest witness, Redb store substitute, and OsClock substitute.
/// // Act: construct IpcOperatorEscalationAdapter::try_new, inspect declaration() and effective_member_declaration(), and render Debug output.
/// // Assert: construction succeeds, accessors match the admitted declaration, and Debug output names IpcOperatorEscalationAdapter while omitting the raw sink endpoint address.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use adapter_operator_escalation_ipc::adapter::{
///     IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterConstructorParams,
/// };
/// use adapter_operator_escalation_ipc::declaration::{
///     DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS, DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE,
///     IpcOperatorEscalationDeclaration, IpcOperatorEscalationDeclarationParams,
/// };
/// use adapter_operator_escalation_ipc::settings::{
///     EscalationSinkEndpoint, EscalationSinkEndpointParams, EscalationSinkTransportKind,
///     IpcOperatorEscalationDefaultSettingsParams, IpcOperatorEscalationSettings,
///     IpcOperatorEscalationSettingsSchemaVersion,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use clock_port::call::{CallClockDeps, WiredClockMember};
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
///     ClockRequestForm,
/// };
/// use clock_port::port_substitute::{
///     ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyStoreIdentifier,
///     RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
///     build_idempotency_store_declaration,
/// };
/// use idempotency_store_port::port_substitute::{
///     IdempotencyStorePortSubstituteConstructorParamsOverrides,
///     build_idempotency_store_port_substitute,
/// };
/// use operator_escalation_port::declaration::OperatorEscalationIdentifier;
/// use operator_escalation_port::reconcile::EscalationDigestKeyMaterial;
///
/// // Arrange
/// let raw_address = "/run/chaintorrent/secret-endpoint-path.sock";
/// let endpoint = EscalationSinkEndpoint::try_new(EscalationSinkEndpointParams {
///     transport: EscalationSinkTransportKind::UnixDomainSocket,
///     address: raw_address.to_owned(),
/// })?;
/// let settings = IpcOperatorEscalationSettings::new_with_defaults(
///     IpcOperatorEscalationDefaultSettingsParams {
///         schema_version: IpcOperatorEscalationSettingsSchemaVersion::V1,
///         sink_endpoint: endpoint,
///     },
/// );
/// let declaration = IpcOperatorEscalationDeclaration::try_new(
///     IpcOperatorEscalationDeclarationParams {
///         settings,
///         idempotency_namespace: IdempotencyNamespace::try_new(
///             IdempotencyNamespaceConstructorParams {
///                 namespace: DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE.to_owned(),
///             },
///         )?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 10_000,
///                 retention_duration_millis: DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS,
///             },
///         )?,
///     },
/// )?;
/// let digest_witness = EscalationDigestKeyMaterial {
///     key_secret: SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: SecretFormDescriptor::WrappingKey {
///             declared_byte_length: 32,
///         },
///         secret_bytes: vec![0x5A_u8; 32],
///     })?,
///     digest_key: b"example-escalation-digest-key".to_vec(),
///     transcript_context: b"example-escalation-context".to_vec(),
/// };
/// let store_decl = build_idempotency_store_declaration(Default::default());
/// let store_sub = build_idempotency_store_port_substitute(
///     IdempotencyStorePortSubstituteConstructorParamsOverrides {
///         declaration: Some(store_decl.clone()),
///         ..Default::default()
///     },
/// );
/// let idempotency_store = IdempotencyStoreCallDeps {
///     members: BTreeMap::from([(
///         IdempotencyStoreIdentifier::Redb,
///         IdempotencyStoreRegisteredMember {
///             declaration: store_decl,
///             port: Arc::new(store_sub),
///         },
///     )]),
/// };
/// let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     accepted_request_forms: BTreeSet::from([
///         ClockRequestForm::WallClockSample,
///         ClockRequestForm::MonotonicSample,
///     ]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })?;
/// let clock_sub = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
///     declaration: clock_decl.clone(),
///     initial_service_state: ClockSubstituteServiceState::Operational,
///     initial_wall_unix_millis: 1_700_000_000_000,
///     initial_monotonic_millis: 10_000,
///     auto_step_millis: 1,
///     couple_retry_wait_to_wall_clock: false,
///     queued_faults: Vec::new(),
/// })?;
/// let clock = CallClockDeps {
///     members: BTreeMap::from([(
///         ClockIdentifier::OsClock,
///         WiredClockMember {
///             declaration: clock_decl,
///             port: Box::new(clock_sub),
///         },
///     )]),
/// };
///
/// // Act
/// let adapter = IpcOperatorEscalationAdapter::try_new(
///     IpcOperatorEscalationAdapterConstructorParams {
///         declaration: declaration.clone(),
///         member_declaration_override: None,
///         digest_witness,
///         idempotency_store,
///         clock,
///     },
/// )?;
/// let rendered = format!("{adapter:?}");
///
/// // Assert
/// assert_eq!(adapter.declaration(), &declaration);
/// assert_eq!(
///     adapter.effective_member_declaration().identifier(),
///     OperatorEscalationIdentifier::Ipc,
/// );
/// assert!(rendered.contains("IpcOperatorEscalationAdapter"));
/// assert!(!rendered.contains(raw_address));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct IpcOperatorEscalationAdapter {
    pub(super) declaration: IpcOperatorEscalationDeclaration,
    pub(super) effective_member_declaration: OperatorEscalationMemberDeclaration,
    pub(super) digest_witness: EscalationDigestKeyMaterial,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) clock: CallClockDeps,
    pub(super) pending_alerts: Mutex<PendingAlertCache>,
}

/// Internal closed IPC request operation discriminator (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum IpcWireOperation {
    EscalateFresh,
    ReconcileProbe,
    ReconcileRetry,
}

impl IpcWireOperation {
    pub(super) const ALL: [Self; 3] = [
        Self::EscalateFresh,
        Self::ReconcileProbe,
        Self::ReconcileRetry,
    ];
}

/// Internal closed IPC response status discriminator (`1_u8..=8_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum IpcWireResponseStatus {
    ReceiptRecorded,
    PostSettlementNotificationFailed,
    AbsentOnProbe,
    SinkPolicyRejected,
    KeyPayloadMismatch,
    SupersededReconcileToken,
    ObservedRejectionSettled,
    ReplayedObservedRejection,
}

impl IpcWireResponseStatus {
    pub(super) const ALL: [Self; 8] = [
        Self::ReceiptRecorded,
        Self::PostSettlementNotificationFailed,
        Self::AbsentOnProbe,
        Self::SinkPolicyRejected,
        Self::KeyPayloadMismatch,
        Self::SupersededReconcileToken,
        Self::ObservedRejectionSettled,
        Self::ReplayedObservedRejection,
    ];
}

/// Internal decoded wire response returned from the local IPC sink.
pub(super) struct IpcWireResponse {
    pub(super) status: IpcWireResponseStatus,
    pub(super) detail_code: u8,
    pub(super) auxiliary_u64: u64,
    pub(super) receipt_bytes: Option<Vec<u8>>,
}

pub(super) type InternalWireReturn<T> = Result<T, crate::error::IpcOperatorEscalationErrorCause>;

pub(super) type InternalEscalationReturn<T> =
    Result<T, Box<operator_escalation_port::error::OperatorEscalationError>>;

pub(super) type InternalClockSampleReturn = InternalEscalationReturn<u64>;

pub(super) type InternalDecodedReceiptReturn = Result<
    (
        operator_escalation_port::declaration::OperatorEscalationReceiptProduct,
        operator_escalation_port::declaration::OperatorEscalationReceiptView,
    ),
    crate::error::IpcOperatorEscalationErrorCause,
>;

pub(super) type InternalUnitEscalationReturn = InternalEscalationReturn<()>;
