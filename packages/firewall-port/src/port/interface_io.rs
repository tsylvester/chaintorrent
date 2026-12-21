//! Move-only inputs and envelopes, validated [`FirewallOutput`], dynamically dispatchable [`IFirewallPort`], and typed [`FirewallPortConstructionError`] surface for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalId, PrincipalIdFormDescriptor,
};

use crate::declaration::{
    FirewallDeclarationError, FirewallInterfaceScope, FirewallInterfaceTarget,
    FirewallOutputFormDescriptor, FirewallPortMappingPolicy, FirewallPortRange,
    FirewallPortSelectionMode, FirewallPresenceNonce, FirewallRuleAppliedStatus, FirewallRuleLabel,
    FirewallRuleSpec, FirewallStageEffectMode,
};
use crate::error::FirewallError;

use super::interface::{
    FirewallConsentTraceDisposition, FirewallPortDomain, FirewallPortMappingStatus,
    FirewallPortParams,
};

/// Owned decomposition and constructor parts pairing [`FirewallRuleSpec`] with optional move-only [`FirewallPresenceNonce`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirewallInputParts {
    /// Validated host firewall rule specification.
    pub rule_spec: FirewallRuleSpec,
    /// Optional single-use interactive presence-confirmation nonce (`Some` for mutations, `None` for read-only queries).
    pub presence_authorization: Option<FirewallPresenceNonce>,
}

/// Move-only host firewall input bundle wrapping [`FirewallRuleSpec`] and optional single-use [`FirewallPresenceNonce`].
pub struct FirewallInput {
    pub(super) rule_spec: FirewallRuleSpec,
    pub(super) presence_authorization: Option<FirewallPresenceNonce>,
}

/// Non-consuming idempotency input-fingerprinting parameters for [`FirewallInput::input_fingerprint`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirewallPortInputFingerprintParams<'a> {
    /// Borrowed [`SecretWrapper`] delegating keyed `KMAC256` computation.
    pub secret: &'a SecretWrapper,
    /// Keying material slice bounded to `1..=1024` bytes.
    pub digest_key: &'a [u8],
    /// Non-empty domain customization string bounded to `1..=256` bytes.
    pub customization: &'a [u8],
    /// Narrowed non-`SagaRun` execution idempotency key.
    pub execution_key: &'a ExecutionStageIdempotencyKey,
}

/// Post-commit input record pairing [`FirewallRuleSpec`] with optional secret-free [`SingleUseCommitReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FirewallCommittedInput {
    /// Validated host firewall rule specification retained after presence-nonce custody commit.
    pub rule_spec: FirewallRuleSpec,
    /// Optional [`SingleUseCommitReceipt`] emitted when a [`FirewallPresenceNonce`] was committed.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`FirewallDeclarationError`] with the intact unconsumed [`FirewallInput`].
pub struct FirewallInputCommitError {
    pub(super) reason: Box<FirewallDeclarationError>,
    pub(super) unconsumed: Box<FirewallInput>,
}

/// Two-arm consuming commit return type for [`FirewallInput::commit_presence`].
pub type FirewallCommittedInputReturn = Result<FirewallCommittedInput, FirewallInputCommitError>;

/// Move-only invocation envelope distinguishing fresh inputs from key-only durable-custody resumptions.
pub enum FirewallInvocationEnvelope {
    /// Fresh invocation carrying a move-only [`FirewallInput`].
    Fresh(FirewallInput),
    /// Key-only resumption for an irreversible stage whose single-use inputs already reside in durable store custody.
    ResumeByKey,
}

/// Move-only port call payload pairing per-run [`StageIdempotencyKey`] with [`FirewallInvocationEnvelope`].
///
/// # Examples
///
/// ```
/// // Covers: SI-19, BRANCH-PAYLOAD-ADMIT-SAGA-RUN-KEY-REFUSED, BRANCH-PAYLOAD-ADMIT-RESUME-BY-KEY-VALID
/// // Contract: admit_for_params refuses SagaRun keys with ReceiptFormRefusal(StagePlanParameters) and admits ResumeByKey on irreversible stages with a StageExecution key.
/// // Arrange: an ApplyRule FirewallPortParams, a SagaRun key payload, and a StageExecution ResumeByKey payload.
/// // Act: call admit_for_params on both payloads.
/// // Assert: SagaRun returns ValueRefusal/ReceiptFormRefusal(StagePlanParameters) and StageExecution ResumeByKey returns Ok(FirewallAdmittedInvocation).
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use firewall_port::declaration::{
///     FirewallConsentPolicy, FirewallFinalityMode, FirewallInterfaceScope, FirewallOperationKind,
///     FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParams,
///     FirewallPortSelectionMode, FirewallPrivilegeScope, FirewallStageEffectMode,
///     FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams, FirewallTransportProtocol,
/// };
/// use firewall_port::error::{
///     FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
///     FirewallPreEffectRefusalParams, FirewallReceiptSlot,
/// };
/// use firewall_port::port::{
///     FirewallInvocationEnvelope, FirewallInvocationEnvelopeKind, FirewallPortParams,
///     FirewallPortPayload, FirewallStandardPortParams,
/// };
///
/// // Arrange
/// let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///     start_port: 6_881,
///     end_port: 6_881,
/// })?;
/// let plan_params = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
///     operation_kind: FirewallOperationKind::ApplyRule,
///     effect_mode: FirewallStageEffectMode::IrreversibleMutation {
///         finality_mode: FirewallFinalityMode::Compensable,
///     },
///     protocol: FirewallTransportProtocol::TcpAndUdp,
///     port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///     port_range,
///     interface_scope: FirewallInterfaceScope::All,
///     port_mapping: FirewallPortMappingPolicy::On,
///     consent_policy: FirewallConsentPolicy::Prompt,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
/// })?;
/// let port_params =
///     FirewallPortParams::from_standard_execution(FirewallStandardPortParams { plan_params });
/// let saga_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let refused_payload = FirewallPortPayload {
///     idempotency_key: saga_key,
///     envelope: FirewallInvocationEnvelope::ResumeByKey,
/// };
/// let admitted_payload = FirewallPortPayload {
///     idempotency_key: stage_key,
///     envelope: FirewallInvocationEnvelope::ResumeByKey,
/// };
///
/// // Act
/// let refused = refused_payload.admit_for_params(port_params);
/// let admitted = admitted_payload.admit_for_params(port_params);
///
/// // Assert
/// let expected_err = FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
///     disposition: FirewallPreEffectDisposition::ValueRefusal,
///     detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
///         slot: FirewallReceiptSlot::StagePlanParameters,
///     },
///     unconsumed_presence_nonce: None,
/// });
/// assert!(refused.is_err());
/// if let Err(err) = refused {
///     assert_eq!(err, expected_err);
/// }
/// assert!(admitted.is_ok());
/// if let Ok(ok_inv) = admitted {
///     assert_eq!(
///         ok_inv.envelope.kind(),
///         FirewallInvocationEnvelopeKind::ResumeByKey
///     );
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FirewallPortPayload {
    /// Per-run stage idempotency key narrowed during pre-effect invocation admission.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh input bundle or key-only durable-custody resumption envelope.
    pub envelope: FirewallInvocationEnvelope,
}

/// Move-only pre-effect admitted invocation pairing validated [`FirewallPortParams`], narrowed [`ExecutionStageIdempotencyKey`], and [`FirewallInvocationEnvelope`].
pub struct FirewallAdmittedInvocation {
    /// Validated lease-aware port parameters.
    pub params: FirewallPortParams,
    /// Narrowed non-`SagaRun` execution idempotency key compatible with `params.operation_kind()`.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Admitted invocation envelope preserving any unconsumed [`FirewallPresenceNonce`].
    pub envelope: FirewallInvocationEnvelope,
}

/// Two-arm pre-effect admission return type for [`FirewallPortPayload::admit_for_params`].
pub type FirewallAdmittedPayloadReturn = Result<FirewallAdmittedInvocation, FirewallError>;

/// Constructor input parameters for [`FirewallOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallOutputConstructorParams {
    /// Validated owned host firewall rule label.
    pub rule_label: FirewallRuleLabel,
    /// Closed output form descriptor derived from input rule form and stage effect mode.
    pub output_form: FirewallOutputFormDescriptor,
    /// Effective post-call or observed host firewall rule status.
    pub applied_status: FirewallRuleAppliedStatus,
    /// Effective listening-port range applied or observed on the host firewall.
    pub effective_port_range: FirewallPortRange,
    /// Effective host network interface bind target applied or observed.
    pub effective_interface_target: FirewallInterfaceTarget,
    /// Effective gateway or NAT port-mapping status (`ST-06`).
    pub port_mapping_status: FirewallPortMappingStatus,
    /// Typed `SI-19` shown-and-acted consent-trace disposition.
    pub consent_trace_disposition: FirewallConsentTraceDisposition,
    /// Validated authorizing principal identifier matching `output_form.base().principal_form`.
    pub authorizing_principal: PrincipalId,
    /// Authoritative settlement [`FencingToken`] (`None` on read-only observation, `Some` on mutating outcomes).
    pub settled_fencing_token: Option<FencingToken>,
}

/// Validated host firewall rule-outcome boundary object emitted by [`IFirewallPort::invoke`] (`SI-19`, `ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-OUTPUT-TRY-NEW-VALID, BRANCH-OUTPUT-VERIFY-VALID
/// // Contract: FirewallOutput::try_new constructs a validated provisional outcome exposing RuleOutcome/PublicMultiUse metadata and verifies against its input FirewallRuleSpec.
/// // Arrange: a valid ApplyConsentedRule FirewallRuleSpec and matching ProvisionalRuleApplied FirewallOutputConstructorParams with FencingToken.
/// // Act: construct FirewallOutput via try_new and verify via verify_against_input_spec.
/// // Assert: output exposes RuleOutcome and PublicMultiUse, and verify_against_input_spec returns Ok(expected_form).
/// use boundary_wrappers::idempotency_primitives::{FencingToken, OutputSlotCustodyMode};
/// use firewall_port::declaration::{
///     FirewallActiveConsentPolicy, FirewallFinalityMode, FirewallIdentifier,
///     FirewallInterfaceScope, FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams,
///     FirewallInterfaceTargetKind, FirewallOutputFormDescriptor, FirewallOutputSlot,
///     FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParams,
///     FirewallPortSelectionMode, FirewallPrivilegeScope, FirewallRuleAppliedStatus,
///     FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallRuleLabel,
///     FirewallRuleLabelConstructorParams, FirewallRuleSpec, FirewallRuleSpecConstructorParams,
///     FirewallStageEffectMode, FirewallTransportProtocol,
/// };
/// use firewall_port::port::{
///     FirewallConsentTraceDisposition, FirewallOutput, FirewallOutputConstructorParams,
///     FirewallOutputVerifyParams, FirewallPortMappingStatus,
/// };
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let base = FirewallRuleBaseForm {
///     platform: FirewallIdentifier::Linux,
///     protocol: FirewallTransportProtocol::TcpAndUdp,
///     port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///     interface_scope: FirewallInterfaceScope::All,
///     port_mapping: FirewallPortMappingPolicy::On,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
/// };
/// let label = FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
///     label: "chaintorrent.seeding.rule_1".to_owned(),
/// })?;
/// let range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///     start_port: 6_881,
///     end_port: 6_881,
/// })?;
/// let target = FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
///     target: FirewallInterfaceTargetKind::AllInterfaces,
/// })?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x44_u8; 20] }),
/// })?;
/// let spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
///     rule_label: label.clone(),
///     rule_form: FirewallRuleFormDescriptor::ApplyConsentedRule {
///         base,
///         consent_policy: FirewallActiveConsentPolicy::Prompt,
///     },
///     port_range: range,
///     interface_target: target,
///     authorizing_principal: principal.clone(),
/// })?;
/// let output_form = FirewallOutputFormDescriptor::ProvisionalRuleApplied {
///     base,
///     consent_policy: FirewallActiveConsentPolicy::Prompt,
/// };
///
/// // Act
/// let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
///     rule_label: label,
///     output_form,
///     applied_status: FirewallRuleAppliedStatus::Provisional,
///     effective_port_range: range,
///     effective_interface_target: target,
///     port_mapping_status: FirewallPortMappingStatus::MappedActive,
///     consent_trace_disposition: FirewallConsentTraceDisposition::PromptShownAndApproved,
///     authorizing_principal: principal,
///     settled_fencing_token: Some(FencingToken::initial()),
/// })?;
/// let verified_form = output.verify_against_input_spec(FirewallOutputVerifyParams {
///     rule_spec: &spec,
///     effect_mode: FirewallStageEffectMode::IrreversibleMutation {
///         finality_mode: FirewallFinalityMode::Compensable,
///     },
/// })?;
///
/// // Assert
/// assert_eq!(output.output_slot(), FirewallOutputSlot::RuleOutcome);
/// assert_eq!(
///     output.output_slot_custody_mode(),
///     OutputSlotCustodyMode::PublicMultiUse
/// );
/// assert_eq!(verified_form, output_form);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallOutput {
    pub(super) rule_label: FirewallRuleLabel,
    pub(super) output_form: FirewallOutputFormDescriptor,
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
    pub(super) consent_trace_disposition: FirewallConsentTraceDisposition,
    pub(super) authorizing_principal: PrincipalId,
    pub(super) settled_fencing_token: Option<FencingToken>,
}

/// Two-arm construction return type for [`FirewallOutput::try_new`].
pub type FirewallOutputReturn = Result<FirewallOutput, FirewallPortConstructionError>;

/// Input-to-output conformity verification parameters for [`FirewallOutput::verify_against_input_spec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallOutputVerifyParams<'a> {
    /// Borrowed input [`FirewallRuleSpec`] governing inherited fields and requested port/interface bounds.
    pub rule_spec: &'a FirewallRuleSpec,
    /// Stage effect posture governing derived [`FirewallOutputFormDescriptor`].
    pub effect_mode: FirewallStageEffectMode,
}

/// Two-arm conformity verification return type for [`FirewallOutput::verify_against_input_spec`].
pub type FirewallOutputConformityReturn =
    Result<FirewallOutputFormDescriptor, FirewallPortConstructionError>;

/// Domain-separated `KMAC256` fingerprinting parameters for [`FirewallOutput::keyed_digest`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirewallOutputDigestParams<'a> {
    /// Borrowed [`SecretWrapper`] delegating keyed `KMAC256` computation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// Keying material slice bounded to `1..=1024` bytes.
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_FIREWALL_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm `64`-byte `KMAC256` keyed-digest return type for [`FirewallOutput::keyed_digest`].
pub type FirewallOutputDigestReturn = Result<KeyedDigest, FirewallPortConstructionError>;

/// Direct two-arm port invocation return type carrying [`FirewallOutput`] or [`FirewallError`] with zero per-function wrapper.
pub type FirewallPortReturn = Result<FirewallOutput, FirewallError>;

/// Family-named heap-allocated sendable future returned by [`IFirewallPort::invoke`].
pub type FirewallPortFuture<'a> = Pin<Box<dyn Future<Output = FirewallPortReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable host firewall adapter port trait (`Send + Sync`, zero leaked concrete or OS-vendor types).
pub trait IFirewallPort: Send + Sync {
    /// Applies, queries, finalizes, or compensates a consented host firewall rule for `(params, payload)`.
    fn invoke<'a>(
        &'a self,
        params: FirewallPortParams,
        payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a>;
}

pub(super) type InternalPortAdmissionReturn<T> = Result<T, FirewallPortConstructionError>;

/// Uniquely owned, thread-safe, secret-free boundary construction error for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallPortConstructionError {
    /// Upstream [`FirewallDeclarationError`] surfaced unchanged.
    Declaration(FirewallDeclarationError),
    /// Upstream [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Boundary string matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        domain: FirewallPortDomain,
        unrecognized_name: String,
    },
    /// [`super::interface::FirewallPortLeaseContext::ReclaimedLease`] was paired with a read-only inspection stage acquiring zero lease.
    ReclaimedLeaseRequiresIrreversibleEffect { fencing_token: FencingToken },
    /// Output [`FirewallRuleAppliedStatus`] disagreed with `output_form.expected_applied_status()`.
    AppliedStatusMismatch {
        output_form: FirewallOutputFormDescriptor,
        expected_status: FirewallRuleAppliedStatus,
        actual_status: FirewallRuleAppliedStatus,
    },
    /// Read-only `ObservedRuleStatus` output carried a non-`None` [`FencingToken`].
    UnexpectedFencingTokenOnReadOnlyOutput { fencing_token: FencingToken },
    /// Mutating output form omitted its authoritative settlement [`FencingToken`].
    MissingSettledFencingToken {
        output_form: FirewallOutputFormDescriptor,
    },
    /// Effective interface target scope disagreed with `output_form.base().interface_scope`.
    OutputInterfaceScopeMismatch {
        expected_scope: FirewallInterfaceScope,
        actual_scope: FirewallInterfaceScope,
    },
    /// Specific socket endpoint port lay outside `effective_range`.
    SpecificEndpointPortOutsideEffectiveRange {
        endpoint_port: u16,
        effective_range: FirewallPortRange,
    },
    /// Gateway port-mapping status disagreed with `(policy, applied_status)`.
    IncompatiblePortMappingStatus {
        policy: FirewallPortMappingPolicy,
        applied_status: FirewallRuleAppliedStatus,
        status: FirewallPortMappingStatus,
    },
    /// Consent-trace disposition disagreed with `output_form` (`SI-19`).
    IncompatibleConsentTraceDisposition {
        output_form: FirewallOutputFormDescriptor,
        disposition: FirewallConsentTraceDisposition,
    },
    /// Authorizing [`PrincipalId::form_descriptor`] disagreed with `output_form.base().principal_form`.
    OutputPrincipalFormMismatch {
        expected_form: PrincipalIdFormDescriptor,
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Emitted `output_form` diverged from the form derived from `(rule_spec.rule_form(), effect_mode)`.
    OutputFormMismatch {
        expected_form: FirewallOutputFormDescriptor,
        actual_form: FirewallOutputFormDescriptor,
    },
    /// Emitted [`FirewallRuleLabel`] diverged from `rule_spec.rule_label()`.
    OutputRuleLabelMismatch {
        expected_label: FirewallRuleLabel,
        actual_label: FirewallRuleLabel,
    },
    /// Emitted authorizing [`PrincipalId`] diverged from `rule_spec.authorizing_principal()`.
    OutputAuthorizingPrincipalMismatch {
        expected_principal: PrincipalId,
        actual_principal: PrincipalId,
    },
    /// Effective port range escaped the requested random envelope or altered an explicit port or range.
    EffectivePortRangeOutsideRequested {
        selection_mode: FirewallPortSelectionMode,
        requested_range: FirewallPortRange,
        effective_range: FirewallPortRange,
    },
    /// Effective interface target diverged from the requested host interface bind target beyond random-mode port resolution.
    EffectiveInterfaceTargetMismatch {
        selection_mode: FirewallPortSelectionMode,
        requested_target: FirewallInterfaceTarget,
        effective_target: FirewallInterfaceTarget,
    },
}
