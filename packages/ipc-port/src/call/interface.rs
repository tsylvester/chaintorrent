//! Production collaborator, parameter, move-only payload, return, and function-pointer types plus `test-support` contract-runner records and violation error types for [`super`].

use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::future::Future;
#[cfg(any(test, feature = "test-support"))]
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
#[cfg(any(test, feature = "test-support"))]
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

#[cfg(any(test, feature = "test-support"))]
use crate::acceptance::IpcCompositionRefusal;
use crate::declaration::IpcIdentifier;
#[cfg(any(test, feature = "test-support"))]
use crate::declaration::{
    IpcDeclarationDomain, IpcDeclarationError, IpcFrameEnvelopeFormDescriptor,
    IpcMemberDeclaration, IpcOperationIdentifier,
};
#[cfg(any(test, feature = "test-support"))]
use crate::error::IpcDisposition;
use crate::error::IpcError;
use crate::port::{IIpcPort, IpcCallFuture, IpcInput, IpcOutput, IpcPortParams};

/// Dynamically dispatchable shared handle to a constructed `ipc-port` family member.
pub type SharedIpcPort = Arc<dyn IIpcPort>;

/// Totally ordered map of constructed [`SharedIpcPort`] members keyed by closed [`IpcIdentifier`].
pub type IpcPortMemberMap = BTreeMap<IpcIdentifier, SharedIpcPort>;

/// Collaborator record holding only the constructed [`SharedIpcPort`] members dispatched by [`super::call_ipc`] (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BRANCH-CALL-DEPS-DEBUG-MEMBER-KEYS
/// // Contract: IpcCallDeps formats its registered IpcIdentifier keys in deterministic ascending BTreeMap order without requiring Debug on dyn IIpcPort.
/// // Arrange: an empty IpcCallDeps and an IpcCallDeps holding both UnixSocket and NamedPipe handles inserted out of order.
/// // Act: format both IpcCallDeps values through std::fmt::Debug.
/// // Assert: empty deps renders an empty member_ids list and populated deps lists UnixSocket ahead of NamedPipe.
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
/// use ipc_port::call::{IpcCallDeps, IpcPortMemberMap, SharedIpcPort};
/// use ipc_port::declaration::IpcIdentifier;
/// use ipc_port::error::{
///     IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
///     PreEffectRefusalErrorParams,
/// };
/// use ipc_port::port::{IIpcPort, IpcCallFuture, IpcPortParams, IpcPortPayload};
///
/// struct OpaquePort;
///
/// impl IIpcPort for OpaquePort {
///     fn invoke<'a>(&'a self, _params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
///         Box::pin(async move {
///             Err(IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
///                 disposition: IpcPreEffectDisposition::ValueRefusal,
///                 member_id: Some(IpcIdentifier::UnixSocket),
///                 refusal_detail: IpcLiveRefusalDetail::LiveLeaseConflict,
///                 unconsumed_inputs: IpcUnconsumedInputs {
///                     control_principal: Some(payload.input.caller_principal),
///                     presence_nonce: payload.input.presence_nonce,
///                 },
///             }))
///         })
///     }
/// }
///
/// // Arrange
/// let empty = IpcCallDeps { members: IpcPortMemberMap::new() };
/// let port: SharedIpcPort = Arc::new(OpaquePort);
/// let populated = IpcCallDeps {
///     members: BTreeMap::from([
///         (IpcIdentifier::NamedPipe, Arc::clone(&port)),
///         (IpcIdentifier::UnixSocket, port),
///     ]),
/// };
///
/// // Act
/// let empty_debug = format!("{empty:?}");
/// let populated_debug = format!("{populated:?}");
///
/// // Assert
/// assert_eq!(empty_debug, "IpcCallDeps { member_ids: [] }");
/// assert_eq!(populated_debug, "IpcCallDeps { member_ids: [UnixSocket, NamedPipe] }");
/// ```
#[derive(Clone)]
pub struct IpcCallDeps {
    /// Totally ordered map of constructed [`SharedIpcPort`] members keyed by [`IpcIdentifier`].
    pub members: IpcPortMemberMap,
}

/// Family call control parameters pairing the plan-selected [`IpcIdentifier`] with handle-scoped [`IpcPortParams`] (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BRANCH-CALL-TYPES-TOTAL-ORDER
/// // Contract: IpcCallParams derives total deterministic Ord ordering identifier ahead of port_params.
/// // Arrange: two IpcCallParams values carrying UnixSocket and NamedPipe over identical PackageCallerOnly port parameters.
/// // Act: insert both values out of order into a BTreeSet and collect into a Vec.
/// // Assert: iteration yields UnixSocket strictly ahead of NamedPipe.
/// use std::collections::BTreeSet;
/// use ipc_port::call::IpcCallParams;
/// use ipc_port::declaration::{
///     IpcCallerAuthorityTier, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
///     IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor,
///     IpcIdentifier, IpcOperationIdentifier, IpcPlanParameters,
///     IpcPlanParametersConstructorParams, MIN_PRE_PARSE_FRAME_BYTES,
/// };
/// use ipc_port::port::{IpcPortAuthorityBinding, IpcPortParams};
///
/// // Arrange
/// let frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///     max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_inbound_queue_depth: 16,
/// };
/// let port_params = IpcPortParams {
///     plan_params: IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
///         endpoint_label: IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
///             label: "chaintorrent.pkg.v1".to_owned(),
///         })?,
///         frame_bound,
///         allowed_operations: BTreeSet::from([IpcOperationIdentifier::PackageResolve]),
///         max_caller_authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///         required_presence_surfaces: BTreeSet::new(),
///         presence_ttl_millis: None,
///         request_deadline_millis: 1_000,
///     })?,
///     authority_binding: IpcPortAuthorityBinding::PackageCallerOnly,
///     accepted_inbound_frame_forms: BTreeSet::from([
///         IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///             direction: IpcFrameDirection::Inbound,
///             frame_bound,
///             authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///             requires_idempotency_key: false,
///         },
///     ]),
///     emitted_outbound_frame_forms: BTreeSet::from([
///         IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///             direction: IpcFrameDirection::Outbound,
///             frame_bound,
///             authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///             requires_idempotency_key: false,
///         },
///     ]),
/// };
/// let unix_params = IpcCallParams {
///     identifier: IpcIdentifier::UnixSocket,
///     port_params: port_params.clone(),
/// };
/// let pipe_params = IpcCallParams {
///     identifier: IpcIdentifier::NamedPipe,
///     port_params,
/// };
///
/// // Act
/// let ordered: Vec<IpcCallParams> = BTreeSet::from([pipe_params.clone(), unix_params.clone()])
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(ordered, vec![unix_params, pipe_params]);
/// assert!(ordered[0] < ordered[1]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcCallParams {
    /// Plan-selected closed `ipc-port` member identifier (`UnixSocket` or `NamedPipe`).
    pub identifier: IpcIdentifier,
    /// Stage-admitted handle-scoped [`IpcPortParams`].
    pub port_params: IpcPortParams,
}

/// Move-only (`!Clone`, `!Copy`) fresh family invocation payload carrying execution correlation, fingerprint, caller-supplied observation timestamp, and move-only [`IpcInput`] (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-09@v2, BRANCH-CALL-PAYLOAD-INTO-PORT-PAYLOAD-AND-DEBUG
/// // Contract: IpcCallPayload formats form-descriptor-only Debug text free of raw token and nonce bytes and converts by move into IpcPortPayload.
/// // Arrange: an IpcCallPayload carrying a ControlPrincipalTokenFile token "SECRET_TOKEN_BYTES_32_CHARS_LONG" and a SingleUsePresenceNonce "PRESENCE_NONCE_BYTES_32_CHARS!!!".
/// // Act: format the payload via Debug and consume it via into_port_payload().
/// // Assert: Debug text omits raw token and nonce substrings and into_port_payload preserves idempotency_key, input_fingerprint, observed_at_unix_millis, and input form descriptors.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor, SecretWrapper,
///     SecretWrapperConstructorParams,
/// };
/// use ipc_port::call::IpcCallPayload;
/// use ipc_port::declaration::{
///     IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
///     IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
///     IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
///     IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView,
///     IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
///     IpcPrincipalAuthMechanism, MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_PRE_PARSE_FRAME_BYTES,
///     MIN_PRESENCE_NONCE_BYTES, PresenceNonceView, SingleUsePresenceNonce,
///     SingleUsePresenceNonceConstructorParams,
/// };
/// use ipc_port::port::IpcInput;
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let correlation_id = [0x31_u8; CORRELATION_ID_BYTE_LENGTH];
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id,
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let input_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x55_u8; KEYED_DIGEST_BYTE_LENGTH] },
/// })?;
/// let frame_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Inbound,
///     frame_bound: IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///         max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///         max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///         max_inbound_queue_depth: 16,
///     },
///     authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
///     requires_idempotency_key: true,
/// };
/// let inbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
///     form_descriptor: frame_form,
///     view: IpcFrameEnvelopeView {
///         direction: IpcFrameDirection::Inbound,
///         operation: IpcOperationIdentifier::IdentityCreate,
///         correlation_id,
///         idempotency_key: Some(idempotency_key),
///         payload_body: b"create".to_vec(),
///     },
/// })?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let token_secret_form = SecretFormDescriptor::VerificationSecret {
///     declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
/// };
/// let principal_form = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     token_secret_form,
///     allows_local_presence_escalation: true,
/// };
/// let caller_principal = IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
///     form_descriptor: principal_form,
///     view: IpcControlPrincipalView {
///         authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
///         auth_mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
///         principal: Some(principal.clone()),
///         auth_token: Some(SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: token_secret_form,
///             secret_bytes: b"SECRET_TOKEN_BYTES_32_CHARS_LONG".to_vec(),
///         })?),
///     },
/// })?;
/// let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
///     nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
///     max_ttl_millis: 30_000,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
/// };
/// let presence_nonce = SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
///     form_descriptor: nonce_form,
///     view: PresenceNonceView {
///         operation: IpcOperationIdentifier::IdentityCreate,
///         correlation_id,
///         principal,
///         allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
///         issued_at_unix_millis: 1_700_000_000_000,
///         expires_at_unix_millis: 1_700_000_030_000,
///         nonce_bytes: b"PRESENCE_NONCE_BYTES_32_CHARS!!!".to_vec(),
///     },
/// })?;
/// let call_payload = IpcCallPayload {
///     idempotency_key,
///     input_fingerprint,
///     observed_at_unix_millis: 1_700_000_005_000,
///     input: IpcInput {
///         inbound_frame,
///         caller_principal,
///         presence_nonce: Some(presence_nonce),
///     },
/// };
///
/// // Act
/// let debug_text = format!("{call_payload:?}");
/// let port_payload = call_payload.into_port_payload();
///
/// // Assert
/// assert!(!debug_text.contains("SECRET_TOKEN_BYTES"));
/// assert!(!debug_text.contains("PRESENCE_NONCE_BYTES"));
/// assert_eq!(port_payload.idempotency_key, idempotency_key);
/// assert_eq!(port_payload.input_fingerprint, input_fingerprint);
/// assert_eq!(port_payload.observed_at_unix_millis, 1_700_000_005_000);
/// assert_eq!(port_payload.input.inbound_frame.form_descriptor(), frame_form);
/// assert_eq!(port_payload.input.caller_principal.form_descriptor(), principal_form);
/// assert_eq!(
///     port_payload.input.presence_nonce.as_ref().map(|n| n.form_descriptor()),
///     Some(nonce_form)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IpcCallPayload {
    /// Per-run [`StageIdempotencyKey`] carrying non-zero `correlation_id`, `stage_identity_digest`, and `issued_at_unix_millis`.
    pub idempotency_key: StageIdempotencyKey,
    /// Secret-safe `64`-byte `KMAC256` [`InputFingerprint`] detecting payload divergence across mutating retries.
    pub input_fingerprint: InputFingerprint,
    /// Caller-supplied clock-issued observation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
    /// Fresh move-only [`IpcInput`] carrying inbound frame, caller principal, and optional single-use presence nonce.
    pub input: IpcInput,
}

/// Direct two-arm family call outcome returned by [`super::call_ipc`] with zero per-function return wrapper.
pub type IpcCallReturn = Result<IpcOutput, IpcError>;

/// Named standalone function-pointer signature alias for [`super::call_ipc`].
pub type CallIpcFn =
    for<'a> fn(&'a IpcCallDeps, IpcCallParams, IpcCallPayload) -> IpcCallFuture<'a>;

/// Default number of deterministic seeded multi-sample instances materialized per accepted form combination in contract runners (`4`).
#[cfg(any(test, feature = "test-support"))]
pub const DEFAULT_CONTRACT_SAMPLES_PER_FORM: usize = 4;

/// Totally ordered map of memory-only `VerificationSecret` control authentication tokens keyed by [`SecretFormDescriptor`].
#[cfg(any(test, feature = "test-support"))]
pub type IpcControlAuthTokenMap = BTreeMap<SecretFormDescriptor, SecretWrapper>;

/// Deterministic contract-runner parameters selecting the target member declaration, seed, and per-form sample count (`XA-01`, `XA-02`, `XA-09`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcContractRunnerParams {
    /// Validated static member declaration under test.
    pub declaration: IpcMemberDeclaration,
    /// Deterministic RNG seed governing `proptest` sample generation.
    pub seed: u64,
    /// Number of valid multi-sample instances verified per accepted form combination (`>= 1`).
    pub sample_count_per_form: usize,
}

/// Fixture payload supplying installing control principals, memory-only control auth tokens, `KMAC256` fingerprint digest key, and caller-supplied observation timestamp (`XA-01`, `XA-02`, `XA-09`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcContractFixturePayload {
    /// Installing `Base` (`EvmBytes20`) control [`PrincipalId`] fixture.
    pub installing_evm_principal: PrincipalId,
    /// Installing `Chain_PQ` (`ProtocolBytes64`) control [`PrincipalId`] fixture.
    pub installing_pq_principal: PrincipalId,
    /// Ordered map of memory-only `VerificationSecret` control tokens matching declared `ControlPrincipalTokenFile` forms.
    pub control_auth_tokens: IpcControlAuthTokenMap,
    /// Memory-only `VerificationSecret` `KMAC256` digest key for input fingerprinting and nonce digests.
    pub fingerprint_digest_key: SecretWrapper,
    /// Caller-supplied deterministic observation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
}

/// Summary report returned on success by [`super::run_ipc_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcProducerContractReport {
    /// Closed `ipc-port` member identifier verified by the producer contract runner.
    pub member_id: IpcIdentifier,
    /// Count of accepted input form combinations verified (`>= 1`).
    pub verified_combinations: usize,
    /// Count of multi-sample invocations verified across all accepted combinations (`>= 1`).
    pub verified_samples: usize,
}

/// Summary report returned on success by [`super::run_ipc_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcConsumerContractReport {
    /// Closed `ipc-port` member identifier verified by the consumer contract runner.
    pub member_id: IpcIdentifier,
    /// Count of accepted relational input combinations verified (`>= 1`).
    pub verified_accepted_cases: usize,
    /// Count of unaccepted form-descriptor and cross-slot refusals verified (`>= 1`).
    pub verified_unaccepted_descriptor_refusals: usize,
    /// Count of exact at-bound and just-outside-bound checks verified (`>= 1`).
    pub verified_bound_checks: usize,
    /// Count of malformed-encoding and runtime value refusals with intact move-only recovery verified (`>= 1`).
    pub verified_value_refusals_with_recovery: usize,
}

/// Move-only (`!Clone`, `!Copy`) typed violation error returned by [`super::run_ipc_producer_contract`] and [`super::run_ipc_consumer_contract`] (`XA-01`, `XA-02`, `XA-09`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum IpcContractViolation {
    /// Runner parameters declared `sample_count_per_form == 0`.
    ZeroSampleCount,
    /// Fixture payload supplied `observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroObservedTimestamp,
    /// Fixture payload supplied an installing principal carrying the wrong [`PrincipalIdFormDescriptor`].
    InstallingPrincipalForm {
        /// Expected installing principal form descriptor (`EvmBytes20` or `ProtocolBytes64`).
        expected_form: PrincipalIdFormDescriptor,
        /// Actual principal form descriptor supplied in the fixture.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Fixture payload supplied a `fingerprint_digest_key` whose material kind is not `VerificationSecret`.
    FingerprintDigestKeyForm {
        /// Actual secret form descriptor carried by `fingerprint_digest_key`.
        actual_form: SecretFormDescriptor,
    },
    /// Declared `ControlPrincipalTokenFile` token secret form was absent or mismatched in `control_auth_tokens`.
    MissingControlAuthToken {
        /// Missing or mismatched `VerificationSecret` form descriptor.
        expected_form: SecretFormDescriptor,
    },
    /// Target `declaration.member_id()` was absent from `deps.members`.
    UnregisteredMember {
        /// Unregistered closed `ipc-port` member identifier.
        member_id: IpcIdentifier,
    },
    /// Member declaration yielded zero accepted input form combinations.
    NoAcceptedFormCombinations {
        /// Closed `ipc-port` member identifier yielding zero combinations.
        member_id: IpcIdentifier,
    },
    /// Synchronously constructing or fingerprinting a contract sample failed with [`IpcDeclarationError`].
    SampleEncoding {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Underlying declaration validation or encoding error.
        source: IpcDeclarationError,
    },
    /// `accept_ipc_forms` refused a structurally valid combination declared by `member_id`.
    AcceptanceRefusedValidCombination {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Underlying form-composition refusal returned by `accept_ipc_forms`.
        refusal: IpcCompositionRefusal,
    },
    /// `accept_ipc_forms` admitted an unaccepted form descriptor or cross-slot violation.
    AcceptanceAdmittedInvalidCombination {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
    },
    /// An exact declared bound failed at-bound admission or succeeded just outside the bound.
    BoundCheck {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Declaration domain whose exact bound check failed.
        domain: IpcDeclarationDomain,
    },
    /// `call_ipc` returned `Err(source)` for a conforming accepted input sample.
    CallRejectedAcceptedInput {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Underlying family error returned by `call_ipc`.
        source: Box<IpcError>,
    },
    /// `call_ipc` returned `Ok(_)` for an unaccepted descriptor, malformed encoding, or invalid runtime value.
    CallAdmittedInvalidInput {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Local IPC operation identifier admitted erroneously.
        operation: IpcOperationIdentifier,
    },
    /// Emitted outbound frame product carried a form descriptor disagreeing with `accept_ipc_forms`.
    OutboundFrameConformance {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Expected outbound frame envelope form descriptor.
        expected_form: IpcFrameEnvelopeFormDescriptor,
        /// Actual outbound frame envelope form descriptor emitted by the member.
        actual_form: IpcFrameEnvelopeFormDescriptor,
    },
    /// Emitted outbound frame failed pre-parse bound validation or `decode_receipt`.
    OutboundReceiptDecode {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Underlying declaration conformance error.
        source: IpcDeclarationError,
    },
    /// Decoded outbound frame direction, operation, correlation ID, or idempotency key disagreed with the request.
    OutboundEnvelopeSemantics {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Requested local IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Emitted `presence_outcome` or decoded presence receipt semantics disagreed with the request and `accept_ipc_forms`.
    PresenceOutcome {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Requested local IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Emitted `IpcPresenceReceiptProduct` failed `decode_receipt`.
    PresenceReceiptDecode {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Underlying declaration conformance error.
        source: IpcDeclarationError,
    },
    /// Emitted `SingleUseCommitReceipt` disagreed with the accepted single-use nonce form or `SingleUseCommitMode::OutputEmission`.
    PresenceCommitReceipt {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Expected single-use presence-nonce form descriptor.
        expected_single_use_form: SingleUseFormDescriptor,
        /// Actual single-use form descriptor recorded on `commit_receipt`.
        actual_single_use_form: SingleUseFormDescriptor,
        /// Actual single-use commit mode recorded on `commit_receipt`.
        actual_commit_mode: SingleUseCommitMode,
    },
    /// Pre-effect value refusal returned a disposition other than the expected [`IpcDisposition`].
    RefusalDisposition {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Expected family failure disposition (`ValueRefusal`).
        expected: IpcDisposition,
        /// Actual family failure disposition returned by `call_ipc`.
        actual: IpcDisposition,
    },
    /// Pre-effect value refusal omitted or altered the unconsumed [`crate::declaration::IpcControlPrincipalProduct`].
    MissingRecoveredControlPrincipal {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
    },
    /// Pre-effect value refusal omitted, altered, or consumed the unconsumed [`crate::declaration::SingleUsePresenceNonce`].
    MissingRecoveredPresenceNonce {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
    },
}

/// Direct two-arm producer-contract outcome returned by [`super::run_ipc_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type IpcProducerContractReturn = Result<IpcProducerContractReport, IpcContractViolation>;

/// Heap-allocated `Send` future returned by [`super::run_ipc_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type IpcProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = IpcProducerContractReturn> + Send + 'a>>;

/// Named standalone function-pointer signature alias for [`super::run_ipc_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type RunIpcProducerContractFn = for<'a> fn(
    &'a IpcCallDeps,
    IpcContractRunnerParams,
    IpcContractFixturePayload,
) -> IpcProducerContractFuture<'a>;

/// Direct two-arm consumer-contract outcome returned by [`super::run_ipc_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type IpcConsumerContractReturn = Result<IpcConsumerContractReport, IpcContractViolation>;

/// Heap-allocated `Send` future returned by [`super::run_ipc_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type IpcConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = IpcConsumerContractReturn> + Send + 'a>>;

/// Named standalone function-pointer signature alias for [`super::run_ipc_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type RunIpcConsumerContractFn = for<'a> fn(
    &'a IpcCallDeps,
    IpcContractRunnerParams,
    IpcContractFixturePayload,
) -> IpcConsumerContractFuture<'a>;
