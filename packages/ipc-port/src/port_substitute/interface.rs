//! Closed-set substitute identifiers, opaque transport error, `consent_trace` audit records, ledger snapshot, configuration error, and stateful [`IpcPortSubstitute`] surface for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use boundary_wrappers::secret_wrapper::{
    KeyedDigest, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    IpcIdentifier, IpcMemberDeclaration, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
};

pub use super::interface_contract::{
    IpcPortContractDeps, IpcPortContractFuture, IpcPortContractReport, IpcPortContractReturn,
    IpcPortContractViolation, RunIpcPortContractFn,
};

pub(super) type InternalSubstituteAdmissionReturn<T> = Result<T, IpcSubstituteConfigError>;
pub(super) type IdentifierNameFn<T> = fn(T) -> &'static str;
pub(super) type IdentifierWireCodeFn<T> = fn(T) -> u8;

/// Closed identifier domain typing boundary text and wire-code admission refusals in [`IpcSubstituteConfigError`] (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcSubstituteDomain {
    /// Domain of [`IpcSubstituteDomain`] itself (`"domain"`, `1_u8`).
    Domain,
    /// Domain of [`IpcSubstituteServiceState`] (`"service_state"`, `2_u8`).
    ServiceState,
    /// Domain of [`IpcSubstituteFaultStage`] (`"fault_stage"`, `3_u8`).
    FaultStage,
}

/// Two-arm boundary admission return type for [`IpcSubstituteDomain`].
pub type IpcSubstituteDomainAdmissionReturn = Result<IpcSubstituteDomain, IpcSubstituteConfigError>;

/// Closed initial service state governing outer-edge refusals and transport faults on [`IpcPortSubstitute`] (`1_u8..=7_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-NAME-VALID, BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-VALID
/// // Contract: IpcSubstituteServiceState orders ALL in strictly ascending Ord and wire_code sequence and round-trips canonical names and nonzero wire codes.
/// // Arrange: all seven variants from IpcSubstituteServiceState::ALL.
/// // Act: inspect name(), wire_code(), try_from_name(), and try_from_wire_code(), and collect reversed ALL into a BTreeSet.
/// // Assert: names and wire codes round-trip identically and BTreeSet iteration matches ALL.
/// use std::collections::BTreeSet;
/// use ipc_port::port_substitute::{IpcSubstituteConfigError, IpcSubstituteServiceState};
///
/// // Arrange
/// let all = IpcSubstituteServiceState::ALL;
///
/// // Act
/// let mut reversed = all.to_vec();
/// reversed.reverse();
/// let ordered: Vec<IpcSubstituteServiceState> = BTreeSet::from_iter(reversed).into_iter().collect();
/// let admitted_name = IpcSubstituteServiceState::try_from_name("presence_prompt_rejected")?;
/// let admitted_code = IpcSubstituteServiceState::try_from_wire_code(7)?;
///
/// // Assert
/// assert_eq!(ordered, all);
/// assert_eq!(admitted_name, IpcSubstituteServiceState::PresencePromptRejected);
/// assert_eq!(admitted_code, IpcSubstituteServiceState::PostCustodyTransportFault);
/// assert_eq!(admitted_name.name(), "presence_prompt_rejected");
/// assert_eq!(admitted_code.wire_code(), 7);
/// Ok::<(), IpcSubstituteConfigError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcSubstituteServiceState {
    /// Healthy local daemon IPC endpoint (`"normal"`, `1_u8`).
    Normal,
    /// Outside-fed inbound frame queue saturated at `max_inbound_queue_depth` (`"inbound_queue_saturated"`, `2_u8`).
    InboundQueueSaturated,
    /// Per-call process-boundary deadline elapsed prior to completion (`"deadline_exceeded"`, `3_u8`).
    DeadlineExceeded,
    /// Installing-user OS peer credential authentication rejected (`"peer_credentials_rejected"`, `4_u8`).
    PeerCredentialsRejected,
    /// Operator declined daemon-owned `XA-02` interactive confirmation prompt (`"presence_prompt_rejected"`, `5_u8`).
    PresencePromptRejected,
    /// Local transport failure prior to single-use commit (`"pre_effect_transport_fault"`, `6_u8`).
    PreEffectTransportFault,
    /// Local transport failure after custody or single-use commit (`"post_custody_transport_fault"`, `7_u8`).
    PostCustodyTransportFault,
}

/// Two-arm boundary admission return type for [`IpcSubstituteServiceState`].
pub type IpcSubstituteServiceStateAdmissionReturn =
    Result<IpcSubstituteServiceState, IpcSubstituteConfigError>;

/// Closed fault phase carried by [`IpcSubstituteTransportError`] (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcSubstituteFaultStage {
    /// Transport failure prior to parsing or single-use commit (`"pre_effect"`, `1_u8`).
    PreEffect,
    /// Transport failure after custody or single-use commit (`"post_custody"`, `2_u8`).
    PostCustody,
    /// Internal in-memory ledger `Mutex` lock observed poisoned (`"ledger_lock_poisoned"`, `3_u8`).
    LedgerLockPoisoned,
}

/// Two-arm boundary admission return type for [`IpcSubstituteFaultStage`].
pub type IpcSubstituteFaultStageAdmissionReturn =
    Result<IpcSubstituteFaultStage, IpcSubstituteConfigError>;

/// Concrete-independent opaque member-source transport error boxed inside [`crate::error::IpcError`] by [`IpcPortSubstitute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcSubstituteTransportError {
    /// Closed `ipc-port` member identifier simulated by the substitute.
    pub member_id: IpcIdentifier,
    /// Closed fault stage classifying pre-effect, post-custody, or poisoned-ledger failure.
    pub fault_stage: IpcSubstituteFaultStage,
}

/// Closed audit-record confirmation mode making partial `XA-02` consent-trace states unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcConsentTraceMode {
    /// Authenticated control-principal mutation not requiring interactive `XA-02` local presence.
    ControlPrincipalUnprotected,
    /// Daemon-owned interactive `XA-02` local-presence confirmation pairing surface and consumed nonce digest.
    InteractiveLocalPresence {
        /// Daemon-owned interactive confirmation surface where the operator approved the call.
        confirmation_surface: IpcPresenceConfirmationSurface,
        /// `64`-byte `KMAC256` keyed digest of the consumed single-use presence nonce.
        nonce_digest: KeyedDigest,
    },
}

/// Chronological `consent_trace` audit entry recorded by [`IpcPortSubstitute`] on consent-tracked mutations (`XA-02`, `XA-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcConsentTraceRecord {
    /// Closed local IPC operation identifier recorded in `consent_trace`.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier bound to the request.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Authenticated installing control [`PrincipalId`].
    pub principal: PrincipalId,
    /// Closed confirmation mode (`ControlPrincipalUnprotected` or `InteractiveLocalPresence`).
    pub mode: IpcConsentTraceMode,
    /// Caller-supplied deterministic Unix timestamp in milliseconds when the record was appended.
    pub recorded_at_unix_millis: u64,
    /// Confirmation flag (`true` on every committed consent-trace record).
    pub confirmed: bool,
}

/// Immutable snapshot of cross-call mutable state held by [`IpcPortSubstitute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcSubstituteLedgerSnapshot {
    /// Unordered set of consumed single-use `XA-02` presence-nonce keyed digests preventing replay.
    pub consumed_presence_nonce_digests: BTreeSet<KeyedDigest>,
    /// Chronological audit trail of recorded `consent_trace` mutation records.
    pub recorded_consent_traces: Vec<IpcConsentTraceRecord>,
    /// Total count of completed successful `IIpcPort::invoke` calls on this substitute.
    pub completed_call_count: u64,
}

/// Uniquely owned, secret-free configuration and ledger-access error returned by [`IpcPortSubstitute`] and closed-set admission (`Send + Sync + 'static`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcSubstituteConfigError {
    /// Boundary text failed to match any closed canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed domain whose canonical name lookup failed.
        domain: IpcSubstituteDomain,
    },
    /// Boundary wire byte (`0_u8` or out-of-range) failed to match any closed variant in `domain`.
    UnknownWireCode {
        /// Closed domain whose wire-code lookup failed.
        domain: IpcSubstituteDomain,
        /// Unrecognized wire byte encountered at the boundary.
        wire_code: u8,
    },
    /// `fingerprint_digest_key` carried a [`SecretMaterialKind`] other than `VerificationSecret`.
    InvalidFingerprintDigestKeyMaterial {
        /// Actual secret material kind supplied on `fingerprint_digest_key`.
        actual_kind: SecretMaterialKind,
    },
    /// `control_auth_tokens` contained a key form whose material kind or byte length violated control-token bounds.
    InvalidControlAuthTokenForm {
        /// Offending [`SecretFormDescriptor`] key in `control_auth_tokens`.
        form: SecretFormDescriptor,
    },
    /// `control_auth_tokens` mapped `key_form` to a [`SecretWrapper`] carrying a different form descriptor.
    ControlAuthTokenFormMismatch {
        /// Expected [`SecretFormDescriptor`] key in `control_auth_tokens`.
        key_form: SecretFormDescriptor,
        /// Actual [`SecretFormDescriptor`] carried by the mapped [`SecretWrapper`].
        wrapper_form: SecretFormDescriptor,
    },
    /// `declaration.accepted_principal_forms()` declared a `ControlPrincipalTokenFile` absent from `control_auth_tokens`.
    MissingDeclaredControlAuthToken {
        /// Lowest-ordered declared token [`SecretFormDescriptor`] missing from `control_auth_tokens`.
        expected_form: SecretFormDescriptor,
    },
    /// Configured `response_payload_body` exceeded `MAX_IPC_PAYLOAD_BODY_BYTES`.
    ResponsePayloadExceedsCeiling {
        /// Actual configured response payload byte length.
        actual_bytes: usize,
        /// Maximum permitted payload body ceiling (`1_048_430`).
        max_bytes: usize,
    },
    /// Internal in-memory ledger `std::sync::Mutex` was poisoned by a prior panic.
    LedgerLockPoisoned,
}

/// Validated constructor parameters consumed by [`IpcPortSubstitute::try_new`] with form-descriptor-only `Debug` (`XA-01`, `XA-02`, `XA-09`).
#[derive(Clone, PartialEq, Eq)]
pub struct IpcPortSubstituteConstructorParams {
    /// Validated static member declaration simulated by this substitute.
    pub declaration: IpcMemberDeclaration,
    /// Explicit initial service state controlling outer-edge refusals and transport faults.
    pub service_state: IpcSubstituteServiceState,
    /// Expected memory-only `VerificationSecret` control auth tokens keyed by [`SecretFormDescriptor`].
    pub control_auth_tokens: BTreeMap<SecretFormDescriptor, SecretWrapper>,
    /// Memory-only `VerificationSecret` `KMAC256` digest key for input fingerprinting and nonce digests.
    pub fingerprint_digest_key: SecretWrapper,
    /// Canonical outbound frame payload body returned on successful calls (`<= MAX_IPC_PAYLOAD_BODY_BYTES`).
    pub response_payload_body: Vec<u8>,
    /// Optional pre-seeded set of already-consumed presence-nonce digests for replay testing.
    pub initial_consumed_nonce_digests: BTreeSet<KeyedDigest>,
}

/// Two-arm fallible constructor return type for [`IpcPortSubstitute::try_new`].
pub type IpcPortSubstituteReturn = Result<IpcPortSubstitute, IpcSubstituteConfigError>;

/// Two-arm fallible ledger-snapshot return type for [`IpcPortSubstitute::ledger_snapshot`].
pub type IpcSubstituteLedgerSnapshotReturn =
    Result<IpcSubstituteLedgerSnapshot, IpcSubstituteConfigError>;

pub(super) struct IpcSubstituteLedgerState {
    pub(super) consumed_presence_nonce_digests: BTreeSet<KeyedDigest>,
    pub(super) recorded_consent_traces: Vec<IpcConsentTraceRecord>,
    pub(super) completed_call_count: u64,
}

/// Stateful in-memory `test-support` [`crate::port::IIpcPort`] substitute simulating package-caller isolation, frame bounds, principal auth, and `XA-02` presence confirmation (`!Clone`, `!Copy`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-SUBSTITUTE-TRY-NEW-VALID-AND-DEBUG, BRANCH-SUBSTITUTE-LEDGER-SNAPSHOT-VALID
/// // Contract: IpcPortSubstitute::try_new initializes secret-free Debug metadata and an empty initial ledger snapshot.
/// // Arrange: default IpcPortSubstituteConstructorParams with Normal service state.
/// // Act: construct IpcPortSubstitute via try_new, read declaration(), service_state(), ledger_snapshot(), and Debug output.
/// // Assert: declaration member_id is UnixSocket, service_state is Normal, snapshot starts with zero completed calls and empty consent traces, and Debug includes the struct name while omitting raw secret bytes.
/// use ipc_port::declaration::IpcIdentifier;
/// use ipc_port::port_substitute::{
///     IpcPortSubstitute, IpcPortSubstituteConstructorParamsOverrides, IpcSubstituteConfigError,
///     IpcSubstituteServiceState, build_ipc_port_substitute_constructor_params,
/// };
///
/// // Arrange
/// let params = build_ipc_port_substitute_constructor_params(
///     IpcPortSubstituteConstructorParamsOverrides::default(),
/// );
///
/// // Act
/// let substitute = IpcPortSubstitute::try_new(params)?;
/// let member_id = substitute.declaration().member_id();
/// let snapshot = substitute.ledger_snapshot()?;
/// let debug_text = format!("{substitute:?}");
///
/// // Assert
/// assert_eq!(member_id, IpcIdentifier::UnixSocket);
/// assert_eq!(substitute.service_state(), IpcSubstituteServiceState::Normal);
/// assert_eq!(snapshot.completed_call_count, 0);
/// assert!(snapshot.recorded_consent_traces.is_empty());
/// assert!(debug_text.contains("IpcPortSubstitute"));
/// assert!(!debug_text.contains("chaintorrent-ipc-call-fingerprint-key-01"));
/// Ok::<(), IpcSubstituteConfigError>(())
/// ```
pub struct IpcPortSubstitute {
    pub(super) declaration: IpcMemberDeclaration,
    pub(super) service_state: IpcSubstituteServiceState,
    pub(super) control_auth_tokens: BTreeMap<SecretFormDescriptor, SecretWrapper>,
    pub(super) fingerprint_digest_key: SecretWrapper,
    pub(super) response_payload_body: Vec<u8>,
    pub(super) ledger: Mutex<IpcSubstituteLedgerState>,
}
