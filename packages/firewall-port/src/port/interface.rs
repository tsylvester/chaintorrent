//! Public constants, closed domain/envelope/lease/mapping/consent identifiers, and lease-aware port parameters for [`super`], re-exporting I/O, port trait, and construction error types from [`super::interface_io`].

use boundary_wrappers::idempotency_primitives::{FencingToken, OutputSlotCustodyMode};

use crate::declaration::FirewallStagePlanParams;

pub(super) use super::interface_io::InternalPortAdmissionReturn;
pub use super::interface_io::{
    FirewallAdmittedInvocation, FirewallAdmittedPayloadReturn, FirewallCommittedInput,
    FirewallCommittedInputReturn, FirewallInput, FirewallInputCommitError, FirewallInputParts,
    FirewallInvocationEnvelope, FirewallOutput, FirewallOutputConformityReturn,
    FirewallOutputConstructorParams, FirewallOutputDigestParams, FirewallOutputDigestReturn,
    FirewallOutputReturn, FirewallOutputVerifyParams, FirewallPortConstructionError,
    FirewallPortFuture, FirewallPortInputFingerprintParams, FirewallPortPayload,
    FirewallPortReturn, IFirewallPort,
};

/// `NIST SP 800-185` `KMAC256` customization string isolating [`FirewallOutput`] fingerprints (`36` bytes), disjoint from declaration customization strings.
pub const FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.firewall-port.output.v1";

/// Canonical `SettledOutputSlot` index corresponding to [`crate::declaration::FirewallOutputSlot::RuleOutcome`] (`0_u16`).
pub const FIREWALL_RULE_OUTCOME_SLOT_INDEX: u16 = 0_u16;

/// Canonical durable outcome custody mode for [`FirewallOutput`] (`PublicMultiUse`, carrying zero secret material).
pub const FIREWALL_RULE_OUTCOME_CUSTODY_MODE: OutputSlotCustodyMode =
    OutputSlotCustodyMode::PublicMultiUse;

/// Closed identifier naming every unit identifier domain in [`super`] for typed unknown-name refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPortDomain {
    Domain,
    InvocationEnvelopeKind,
    LeaseExecutionMode,
    PortMappingStatus,
    ConsentTraceDisposition,
}

/// Two-arm boundary admission return type for [`FirewallPortDomain`].
pub type FirewallPortDomainAdmissionReturn =
    Result<FirewallPortDomain, FirewallPortConstructionError>;

/// Closed identifier classifying fresh input invocations separately from key-only durable-custody resumptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallInvocationEnvelopeKind {
    Fresh,
    ResumeByKey,
}

/// Two-arm boundary admission return type for [`FirewallInvocationEnvelopeKind`].
pub type FirewallInvocationEnvelopeKindAdmissionReturn =
    Result<FirewallInvocationEnvelopeKind, FirewallPortConstructionError>;

/// Closed identifier distinguishing standard dispatches from lapsed-lease reconciliation dispatches carrying a reclaimed [`FencingToken`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallLeaseExecutionMode {
    StandardExecution,
    ReclaimedLease,
}

/// Two-arm boundary admission return type for [`FirewallLeaseExecutionMode`].
pub type FirewallLeaseExecutionModeAdmissionReturn =
    Result<FirewallLeaseExecutionMode, FirewallPortConstructionError>;

/// Closed effective NAT or gateway port-mapping status reported alongside host firewall rule state (`ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: ST-06, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-PORT-MAPPING-STATUS-ADMITTED, BRANCH-PORT-MAPPING-STATUS-REFUSED
/// // Contract: FirewallPortMappingStatus round-trips canonical names and admits MappedActive only when port mapping is On and the host rule is active.
/// // Arrange: FirewallPortMappingStatus::MappedActive.
/// // Act: inspect name(), admit via try_from_name, and evaluate is_admitted_for under On/CommittedActive vs Off/CommittedActive.
/// // Assert: "mapped_active" round-trips to MappedActive, On/CommittedActive returns true, and Off/CommittedActive returns false.
/// use firewall_port::declaration::{FirewallPortMappingPolicy, FirewallRuleAppliedStatus};
/// use firewall_port::port::{FirewallPortConstructionError, FirewallPortMappingStatus};
///
/// // Arrange
/// let status = FirewallPortMappingStatus::MappedActive;
///
/// // Act
/// let spelling = status.name();
/// let admitted = FirewallPortMappingStatus::try_from_name(spelling)?;
/// let active_on = admitted.is_admitted_for(
///     FirewallPortMappingPolicy::On,
///     FirewallRuleAppliedStatus::CommittedActive,
/// );
/// let active_off = admitted.is_admitted_for(
///     FirewallPortMappingPolicy::Off,
///     FirewallRuleAppliedStatus::CommittedActive,
/// );
///
/// // Assert
/// assert_eq!(spelling, "mapped_active");
/// assert_eq!(admitted, FirewallPortMappingStatus::MappedActive);
/// assert!(active_on);
/// assert!(!active_off);
/// # Ok::<(), FirewallPortConstructionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPortMappingStatus {
    NotRequested,
    MappedActive,
    UnavailableFallback,
    Unmapped,
}

/// Two-arm boundary admission return type for [`FirewallPortMappingStatus`].
pub type FirewallPortMappingStatusAdmissionReturn =
    Result<FirewallPortMappingStatus, FirewallPortConstructionError>;

/// Closed typed `SI-19` shown-and-acted consent outcome recorded for `consent_trace` without raw booleans or free-form text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallConsentTraceDisposition {
    PromptShownAndApproved,
    PreConsentedApplied,
    ReadOnlyNoPrompt,
    CompensationNoPrompt,
}

/// Two-arm boundary admission return type for [`FirewallConsentTraceDisposition`].
pub type FirewallConsentTraceDispositionAdmissionReturn =
    Result<FirewallConsentTraceDisposition, FirewallPortConstructionError>;

/// Lease-execution context distinguishing standard port calls from lapsed-lease reconciliation carrying a reclaimed [`FencingToken`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPortLeaseContext {
    /// Standard stage or family-call dispatch acquiring or checking leases normally.
    StandardExecution,
    /// Lapsed-lease reconciliation dispatch handing its already-reclaimed [`FencingToken`] to [`IFirewallPort::invoke`].
    ReclaimedLease { fencing_token: FencingToken },
}

/// Single-struct parameters for infallible standard-execution construction via [`FirewallPortParams::from_standard_execution`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallStandardPortParams {
    /// Validated stage plan parameters from [`crate::declaration`].
    pub plan_params: FirewallStagePlanParams,
}

/// Fallible constructor parameters for [`FirewallPortParams::try_new`] across all lease execution modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallPortParamsConstructorParams {
    /// Validated stage plan parameters from [`crate::declaration`].
    pub plan_params: FirewallStagePlanParams,
    /// Lease execution context pairing standard execution or a reclaimed [`FencingToken`].
    pub lease_context: FirewallPortLeaseContext,
}

/// Validated lease-aware port call parameters passed to [`IFirewallPort::invoke`] and [`FirewallPortPayload::admit_for_params`].
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-PORT-PARAMS-FROM-STANDARD-EXECUTION, BRANCH-PORT-PARAMS-RECLAIMED-LEASE-ON-READ-ONLY-REFUSED
/// // Contract: FirewallPortParams::from_standard_execution builds standard query params infallibly while try_new refuses ReclaimedLease on read-only inspection.
/// // Arrange: a read-only QueryRule FirewallStagePlanParams and an initial FencingToken.
/// // Act: construct standard params via from_standard_execution and attempt try_new with ReclaimedLease.
/// // Assert: standard construction exposes QueryRule/StandardExecution, and try_new returns ReclaimedLeaseRequiresIrreversibleEffect.
/// use boundary_wrappers::idempotency_primitives::FencingToken;
/// use firewall_port::declaration::{
///     FirewallConsentPolicy, FirewallInterfaceScope, FirewallOperationKind,
///     FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParams,
///     FirewallPortSelectionMode, FirewallPrivilegeScope, FirewallStageEffectMode,
///     FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams, FirewallTransportProtocol,
/// };
/// use firewall_port::port::{
///     FirewallPortConstructionError, FirewallPortLeaseContext, FirewallPortParams,
///     FirewallPortParamsConstructorParams, FirewallStandardPortParams,
/// };
///
/// // Arrange
/// let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///     start_port: 6_881,
///     end_port: 6_881,
/// })
/// .map_err(FirewallPortConstructionError::Declaration)?;
/// let query_plan = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
///     operation_kind: FirewallOperationKind::QueryRule,
///     effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
///     protocol: FirewallTransportProtocol::TcpAndUdp,
///     port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///     port_range,
///     interface_scope: FirewallInterfaceScope::All,
///     port_mapping: FirewallPortMappingPolicy::On,
///     consent_policy: FirewallConsentPolicy::Prompt,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
/// })
/// .map_err(FirewallPortConstructionError::Declaration)?;
/// let token = FencingToken::initial();
///
/// // Act
/// let standard = FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
///     plan_params: query_plan,
/// });
/// let refused = FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
///     plan_params: query_plan,
///     lease_context: FirewallPortLeaseContext::ReclaimedLease {
///         fencing_token: token,
///     },
/// });
///
/// // Assert
/// assert_eq!(standard.operation_kind(), FirewallOperationKind::QueryRule);
/// assert_eq!(
///     standard.lease_context(),
///     FirewallPortLeaseContext::StandardExecution
/// );
/// assert_eq!(
///     refused,
///     Err(
///         FirewallPortConstructionError::ReclaimedLeaseRequiresIrreversibleEffect {
///             fencing_token: token,
///         }
///     )
/// );
/// # Ok::<(), FirewallPortConstructionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallPortParams {
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) lease_context: FirewallPortLeaseContext,
}

/// Two-arm construction return type for [`FirewallPortParams::try_new`].
pub type FirewallPortParamsReturn = Result<FirewallPortParams, FirewallPortConstructionError>;
