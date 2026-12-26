//! Public port-contract runner collaborator, report, violation, and signature-alias types plus internal `pub(super)` helper types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use protocol_products::deployment_identity::PrincipalId;

use crate::acceptance::IpcAcceptedForms;
use crate::call::{
    IpcCallDeps, IpcCallParams, IpcCallPayload, IpcConsumerContractReport,
    IpcContractFixturePayload, IpcContractRunnerParams, IpcContractViolation,
    IpcProducerContractReport,
};
use crate::declaration::{
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcDeclarationError, IpcFrameBoundFormDescriptor, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeView, IpcIdentifier, IpcOperationIdentifier,
    IpcPlanParameters, IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPresenceReceiptProduct, PresenceNonceView,
    SingleUsePresenceNonce,
};
use crate::error::{IpcDisposition, IpcError, IpcLiveRefusalDetail};
use crate::port::IpcPortAuthorityBinding;

use super::interface::IpcSubstituteServiceState;

/// Collaborator scenario map keying trait-typed [`IpcCallDeps`] handles by closed [`IpcSubstituteServiceState`] (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BRANCH-CONTRACT-DEPS-DEBUG-SCENARIO-KEYS
/// // Contract: IpcPortContractDeps formats its scenario keys in ascending BTreeMap IpcSubstituteServiceState order without requiring Debug on dyn IIpcPort.
/// // Arrange: an empty IpcPortContractDeps and a default populated IpcPortContractDeps covering all seven service states.
/// // Act: format both values through std::fmt::Debug.
/// // Assert: empty deps renders an empty scenarios map and populated deps lists Normal ahead of PostCustodyTransportFault.
/// use std::collections::BTreeMap;
/// use ipc_port::port_substitute::{
///     IpcPortContractDeps, IpcPortContractDepsOverrides, build_ipc_port_contract_deps,
/// };
///
/// // Arrange
/// let empty = build_ipc_port_contract_deps(IpcPortContractDepsOverrides {
///     scenarios: Some(BTreeMap::new()),
/// });
/// let populated = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());
///
/// // Act
/// let empty_debug = format!("{empty:?}");
/// let populated_debug = format!("{populated:?}");
///
/// // Assert
/// assert_eq!(empty_debug, "IpcPortContractDeps { scenarios: {} }");
/// let normal_pos = populated_debug.find("Normal");
/// let post_pos = populated_debug.find("PostCustodyTransportFault");
/// assert!(normal_pos.is_some());
/// assert!(post_pos.is_some());
/// assert!(normal_pos < post_pos);
/// ```
#[derive(Clone)]
pub struct IpcPortContractDeps {
    /// Totally ordered map from every [`IpcSubstituteServiceState`] scenario to its trait-typed [`IpcCallDeps`].
    pub scenarios: BTreeMap<IpcSubstituteServiceState, IpcCallDeps>,
}

/// Summary report returned on success by [`super::run_ipc_port_contract`] (`XA-01`, `XA-02`, `XA-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcPortContractReport {
    /// Closed `ipc-port` member identifier verified across all contract phases.
    pub member_id: IpcIdentifier,
    /// Producer contract summary delegated to [`crate::call::run_ipc_producer_contract`].
    pub producer_report: IpcProducerContractReport,
    /// Consumer contract summary delegated to [`crate::call::run_ipc_consumer_contract`].
    pub consumer_report: IpcConsumerContractReport,
    /// Count of outer-edge refusal and transport-fault scenarios verified (`>= 1`).
    pub verified_outer_edge_refusals: usize,
    /// Count of stateful `XA-02` interactive presence confirmation and replay-prevention transitions verified (`>= 1`).
    pub verified_presence_state_transitions: usize,
}

/// Move-only (`!Clone`, `!Copy`) typed violation error returned by [`super::run_ipc_port_contract`] (`XA-01`, `XA-02`, `XA-09`).
#[derive(Debug, PartialEq, Eq)]
pub enum IpcPortContractViolation {
    /// `deps.scenarios` omitted the required [`IpcSubstituteServiceState`] scenario entry.
    MissingScenario {
        /// Lowest-ordered missing [`IpcSubstituteServiceState`].
        state: IpcSubstituteServiceState,
    },
    /// `deps.scenarios[&state].members` omitted `params.declaration.member_id()`.
    UnregisteredScenarioMember {
        /// Service-state scenario lacking the member binding.
        state: IpcSubstituteServiceState,
        /// Missing closed `ipc-port` member identifier.
        member_id: IpcIdentifier,
    },
    /// Delegated [`crate::call::run_ipc_producer_contract`] reported a violation on `Normal`.
    ProducerContract(IpcContractViolation),
    /// Delegated [`crate::call::run_ipc_consumer_contract`] reported a violation on `Normal`.
    ConsumerContract(IpcContractViolation),
    /// Encoding a scenario fixture request failed with [`IpcDeclarationError`].
    ScenarioFixtureEncoding {
        /// Scenario under fixture construction.
        state: IpcSubstituteServiceState,
        /// Underlying declaration encoding or validation error.
        source: IpcDeclarationError,
    },
    /// A refusal or transport-fault scenario returned `Ok(_)` instead of failing.
    UnexpectedScenarioSuccess {
        /// Scenario that erroneously succeeded.
        state: IpcSubstituteServiceState,
        /// Invoked local IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// A scenario returned an [`IpcDisposition`] disagreeing with the expected contract disposition.
    ScenarioDispositionMismatch {
        /// Scenario whose returned disposition disagreed.
        state: IpcSubstituteServiceState,
        /// Expected concrete-independent family disposition.
        expected: IpcDisposition,
        /// Actual disposition observed from `call_ipc`.
        actual: IpcDisposition,
    },
    /// A scenario returned an unexpected refusal detail, absent opaque member source, or invalid presence output.
    ScenarioErrorCauseMismatch {
        /// Scenario whose cause or output semantics disagreed.
        state: IpcSubstituteServiceState,
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
    },
    /// A scenario violated move-only [`crate::error::IpcUnconsumedInputs`] custody expectations.
    ScenarioInputRecoveryMismatch {
        /// Scenario whose unconsumed-input recovery disagreed.
        state: IpcSubstituteServiceState,
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
    },
    /// Re-submitting the recovered [`SingleUsePresenceNonce`] from `PresencePromptRejected` to `Normal` failed.
    RecoveredNonceFollowUpFailed {
        /// Closed `ipc-port` member identifier under test.
        member_id: IpcIdentifier,
        /// Underlying family error returned by the follow-up `call_ipc` invocation.
        source: Box<IpcError>,
    },
}

/// Direct two-arm port-contract outcome returned by [`super::run_ipc_port_contract`].
pub type IpcPortContractReturn = Result<IpcPortContractReport, IpcPortContractViolation>;

/// Heap-allocated `Send` future returned by [`super::run_ipc_port_contract`].
pub type IpcPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = IpcPortContractReturn> + Send + 'a>>;

/// Named standalone function-pointer signature alias for [`super::run_ipc_port_contract`].
pub type RunIpcPortContractFn = for<'a> fn(
    &'a IpcPortContractDeps,
    IpcContractRunnerParams,
    IpcContractFixturePayload,
) -> IpcPortContractFuture<'a>;

pub(super) struct VerifiedNonceInfo {
    pub(super) view: PresenceNonceView,
    pub(super) digest: KeyedDigest,
}

pub(super) struct ValidatedInvokeRequest {
    pub(super) observed_at_unix_millis: u64,
    pub(super) caller_principal: IpcControlPrincipalProduct,
    pub(super) presence_nonce: Option<SingleUsePresenceNonce>,
    pub(super) frame_view: IpcFrameEnvelopeView,
    pub(super) principal_view: IpcControlPrincipalView,
    pub(super) accepted_forms: IpcAcceptedForms,
    pub(super) nonce_info: Option<VerifiedNonceInfo>,
}

pub(super) type ValidatedInvokeRequestReturn = Result<ValidatedInvokeRequest, IpcError>;
pub(super) type PreDecodeFormsOutcome = Option<IpcAcceptedForms>;
pub(super) type PreDecodeFormsReturn = Result<PreDecodeFormsOutcome, IpcLiveRefusalDetail>;

pub(super) struct PreparedPresenceReceipt {
    pub(super) receipt: IpcPresenceReceiptProduct,
    pub(super) installing_principal: PrincipalId,
}

pub(super) struct BuiltCallerPrincipal {
    pub(super) product: IpcControlPrincipalProduct,
    pub(super) installing_principal: Option<PrincipalId>,
}

pub(super) type BuiltCallerPrincipalResult = Result<BuiltCallerPrincipal, IpcPortContractViolation>;

pub(super) struct ScenarioTemplate {
    pub(super) frame_bound: IpcFrameBoundFormDescriptor,
    pub(super) inbound_frame_form: IpcFrameEnvelopeFormDescriptor,
    pub(super) outbound_frame_form: IpcFrameEnvelopeFormDescriptor,
    pub(super) caller_principal_form: IpcControlPrincipalFormDescriptor,
    pub(super) operation: IpcOperationIdentifier,
    pub(super) plan_params: IpcPlanParameters,
    pub(super) authority_binding: IpcPortAuthorityBinding,
    pub(super) presence_nonce_form: Option<IpcPresenceNonceFormDescriptor>,
    pub(super) presence_receipt_form: Option<IpcPresenceReceiptFormDescriptor>,
    pub(super) allowed_surface: Option<IpcPresenceConfirmationSurface>,
}

pub(super) struct BuiltScenarioCall {
    pub(super) call_params: IpcCallParams,
    pub(super) call_payload: IpcCallPayload,
    pub(super) expected_principal: IpcControlPrincipalProduct,
    pub(super) expected_nonce: Option<SingleUsePresenceNonce>,
    pub(super) operation: IpcOperationIdentifier,
    pub(super) correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) inbound_frame_copy: IpcFrameEnvelopeProduct,
    pub(super) nonce_view: Option<PresenceNonceView>,
    pub(super) nonce_digest: Option<KeyedDigest>,
    pub(super) installing_principal: Option<PrincipalId>,
}

pub(super) type PortContractUnitResult = Result<(), IpcPortContractViolation>;
pub(super) type PortContractCountResult = Result<usize, IpcPortContractViolation>;
pub(super) type BuiltScenarioCallResult = Result<BuiltScenarioCall, IpcPortContractViolation>;
pub(super) type ScenarioTemplateResult = Result<ScenarioTemplate, IpcPortContractViolation>;
pub(super) type OptionalScenarioTemplateResult = Option<ScenarioTemplateResult>;

#[cfg(test)]
pub(super) type BoxedSendTestFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
