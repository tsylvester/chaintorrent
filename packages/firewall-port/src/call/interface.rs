//! Public family-call aliases, registered member handle, dependency map, call parameters, move-only payload, and construction error types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{FirewallIdentifier, FirewallMemberDeclaration, FirewallStagePlanParams};
use crate::error::FirewallError;
use crate::port::{FirewallInvocationEnvelope, FirewallOutput, IFirewallPort};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    FIREWALL_CONTRACT_DEFAULT_SEED, FIREWALL_CONTRACT_DIGEST_KEY, FirewallBoundaryProbeKind,
    FirewallBoundaryProbeKindAdmissionReturn, FirewallConsumerContractCheck,
    FirewallConsumerContractCheckAdmissionReturn, FirewallConsumerContractDeps,
    FirewallConsumerContractError, FirewallConsumerContractFailureDetail,
    FirewallConsumerContractFuture, FirewallConsumerContractParams,
    FirewallConsumerContractPayload, FirewallConsumerContractReturn,
    FirewallConsumerContractSuccessReturn, FirewallConsumerRegressionCase,
    FirewallConsumerRegressionSubject, FirewallContractDomain,
    FirewallContractDomainAdmissionReturn, FirewallContractIdentifierError,
    FirewallPresenceNonceSample, FirewallProducerContractCheck,
    FirewallProducerContractCheckAdmissionReturn, FirewallProducerContractDeps,
    FirewallProducerContractError, FirewallProducerContractFailureDetail,
    FirewallProducerContractFuture, FirewallProducerContractParams,
    FirewallProducerContractPayload, FirewallProducerContractReturn,
    FirewallProducerContractSuccessReturn, FirewallProducerRegressionCase,
    MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM, MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
    RunFirewallConsumerContractFn, RunFirewallProducerContractFn,
};

/// Shared dynamically dispatchable handle to a constructed host firewall adapter port.
pub type FirewallPortHandle = Arc<dyn IFirewallPort>;

/// Deterministic ordered registry mapping [`FirewallIdentifier`] to its [`FirewallRegisteredMember`].
pub type FirewallRegisteredMemberMap = BTreeMap<FirewallIdentifier, FirewallRegisteredMember>;

/// Two-arm construction return type for [`FirewallCallDeps::try_new`].
pub type FirewallCallDepsReturn = Result<FirewallCallDeps, FirewallCallConstructionError>;

/// Direct two-arm family-call return type carrying [`FirewallOutput`] or [`FirewallError`] with zero per-function wrapper.
pub type FirewallCallReturn = Result<FirewallOutput, FirewallError>;

/// Family-named heap-allocated sendable future returned by [`super::invoke_firewall`].
pub type FirewallCallFuture<'a> = Pin<Box<dyn Future<Output = FirewallCallReturn> + Send + 'a>>;

/// Function-pointer signature implemented by [`super::invoke_firewall`].
pub type InvokeFirewallFn = for<'a> fn(
    &'a FirewallCallDeps,
    FirewallCallParams,
    FirewallCallPayload,
) -> FirewallCallFuture<'a>;

/// Constructor parameters pairing a validated [`FirewallMemberDeclaration`] with its constructed [`FirewallPortHandle`].
#[derive(Clone)]
pub struct FirewallRegisteredMemberParams {
    /// Validated host firewall adapter member declaration governing composition admission.
    pub declaration: FirewallMemberDeclaration,
    /// Shared dynamically dispatchable [`IFirewallPort`] handle for this member.
    pub port: FirewallPortHandle,
}

/// Validated member registry entry pairing a [`FirewallMemberDeclaration`] with its constructed [`FirewallPortHandle`].
#[derive(Clone)]
pub struct FirewallRegisteredMember {
    pub(super) declaration: FirewallMemberDeclaration,
    pub(super) port: FirewallPortHandle,
}

/// Constructor parameters for [`FirewallCallDeps::try_new`].
#[derive(Clone)]
pub struct FirewallCallDepsConstructorParams {
    /// Non-empty ordered map keyed by each registered member's declared [`FirewallIdentifier`].
    pub members: FirewallRegisteredMemberMap,
}

/// Validated non-empty `firewall-port` family-call dependency registry keyed deterministically by [`FirewallIdentifier`].
///
/// # Examples
///
/// ```
/// // Covers: SI-19@v2, BRANCH-CALL-DEPS-EMPTY-REFUSED, BRANCH-CALL-CONSTRUCTION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: FirewallCallDeps::try_new refuses an empty registered member map with EmptyRegisteredMembers carrying secret-free Display and None error source.
/// // Arrange: an empty FirewallRegisteredMemberMap inside FirewallCallDepsConstructorParams.
/// // Act: invoke FirewallCallDeps::try_new and inspect the returned error Display and std::error::Error::source.
/// // Assert: returns Err(EmptyRegisteredMembers), Display explains the empty registry, and source() is None.
/// use std::collections::BTreeMap;
/// use std::error::Error;
/// use firewall_port::call::{
///     FirewallCallConstructionError, FirewallCallDeps, FirewallCallDepsConstructorParams,
/// };
///
/// // Arrange
/// let params = FirewallCallDepsConstructorParams {
///     members: BTreeMap::new(),
/// };
///
/// // Act
/// let result = FirewallCallDeps::try_new(params);
///
/// // Assert
/// assert_eq!(
///     result.as_ref().err(),
///     Some(&FirewallCallConstructionError::EmptyRegisteredMembers)
/// );
/// if let Err(err) = result {
///     assert!(!err.to_string().is_empty());
///     assert!(err.source().is_none());
/// }
/// ```
#[derive(Clone)]
pub struct FirewallCallDeps {
    pub(super) members: FirewallRegisteredMemberMap,
}

/// Fixed stage parameters selecting the target [`FirewallIdentifier`] and [`FirewallStagePlanParams`] for [`super::invoke_firewall`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallCallParams {
    /// Selected operating-system host firewall adapter member identifier.
    pub identifier: FirewallIdentifier,
    /// Validated stage plan parameters from [`crate::declaration`].
    pub plan_params: FirewallStagePlanParams,
}

/// Move-only per-invocation payload pairing [`StageIdempotencyKey`] with [`FirewallInvocationEnvelope`] (`Fresh` or `ResumeByKey`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19@v2, ST-06@v2, BRANCH-CALL-PAYLOAD-RESUME-BY-KEY-PROJECTIONS-AND-RECOVERY, BRANCH-CALL-PAYLOAD-DESCRIPTOR-ONLY-FORMAT-AND-TEST-EQ
/// // Contract: FirewallCallPayload wrapping ResumeByKey reports ResumeByKey envelope kind, None fresh projections, secret-free Display, and None on single-use extraction.
/// // Arrange: a StageExecution StageIdempotencyKey paired with FirewallInvocationEnvelope::ResumeByKey.
/// // Act: inspect envelope_kind, fresh_input, input_forms, Display output, and into_unconsumed_presence_nonce.
/// // Assert: envelope_kind is ResumeByKey, fresh_input and input_forms are None, Display includes "stage_execution", and into_unconsumed_presence_nonce returns None.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use firewall_port::call::FirewallCallPayload;
/// use firewall_port::port::{FirewallInvocationEnvelope, FirewallInvocationEnvelopeKind};
///
/// // Arrange
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let payload = FirewallCallPayload {
///     idempotency_key,
///     envelope: FirewallInvocationEnvelope::ResumeByKey,
/// };
///
/// // Act
/// let kind = payload.envelope_kind();
/// let fresh_is_none = payload.fresh_input().is_none();
/// let forms_is_none = payload.input_forms().is_none();
/// let rendered = payload.to_string();
/// let recovered = payload.into_unconsumed_presence_nonce();
///
/// // Assert
/// assert_eq!(kind, FirewallInvocationEnvelopeKind::ResumeByKey);
/// assert!(fresh_is_none);
/// assert!(forms_is_none);
/// assert!(rendered.contains("stage_execution"));
/// assert!(recovered.is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FirewallCallPayload {
    /// Per-run stage idempotency key narrowed during pre-effect admission.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh move-only input bundle or key-only durable-custody resumption envelope.
    pub envelope: FirewallInvocationEnvelope,
}

/// Uniquely owned thread-safe construction error returned by [`FirewallCallDeps::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallCallConstructionError {
    /// Registered member map contained zero operating-system firewall adapter entries.
    EmptyRegisteredMembers,
    /// Map key `map_key` disagreed with the registered member's `declared_identifier`.
    MemberKeyIdentifierMismatch {
        /// Map key under which the member entry was inserted.
        map_key: FirewallIdentifier,
        /// Declared member identifier sealed inside [`FirewallRegisteredMember`].
        declared_identifier: FirewallIdentifier,
    },
}
