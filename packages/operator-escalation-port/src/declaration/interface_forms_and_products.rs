//! Closed unresolvable-lease and compensation-alert form descriptors, acknowledgement receipt form descriptors, output inheritance bindings, stage plan parameters, `resumable` member declaration, secret-free diagnostic/protocol/trail views, and owned boundary product wrappers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementFactKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest,
    PaymentAssetId, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ClaimProofClassIdentifier, IntentActionKind, IntentNonce, VoucherNonce,
};
use protocol_products::key_commitment::{HandshakeKeyCommitment, ReplayKeyingModeIdentifier};
use protocol_products::merkle_commitment::{MerkleObjectRole, MerkleRoot};

use super::interface::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, EscalationCrashRepetition, EscalationInheritedProperty,
    EscalationProtocolProfile, OperatorEscalationFinalityMode, OperatorEscalationIdentifier,
    OperatorEscalationIncidentKind, OperatorEscalationInnerDependencyKind,
    OperatorEscalationInputSlot, OperatorRecoveryAction,
};
use super::interface_error::OperatorEscalationDeclarationError;

pub use super::interface_products::{
    HostCompensationAlertView, HostUnresolvableLeaseAlertView, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParams,
    OperatorEscalationAlertProductDecodeReceiptReturn, OperatorEscalationAlertProductReceiptParams,
    OperatorEscalationAlertProductTryNewReturn, OperatorEscalationAlertView,
    OperatorEscalationKeyedDigestReturn, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptProductDecodeReceiptReturn,
    OperatorEscalationReceiptProductReceiptParams, OperatorEscalationReceiptProductTryNewReturn,
    OperatorEscalationReceiptView, ProtocolCompensationAlertView,
    ProtocolUnresolvableLeaseAlertView,
};

/// Closed bounded form descriptor classifying every secret-free incident-alert product crossing `operator-escalation-port`.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, RO-05@v2, BRANCH-ALERT-FORM-INCIDENT-KIND, BRANCH-ALERT-FORM-PROTOCOL-PROFILE, BRANCH-ALERT-FORM-RESOLVE
/// // Contract: OperatorEscalationAlertFormDescriptor::resolve selects the unique alert form for each (incident_kind, protocol_profile) pair without reading runtime payload values.
/// // Arrange: CompensationFailure paired with ChainPq.
/// // Act: resolve the alert form and project its incident_kind and protocol_profile.
/// // Assert: resolves to ChainPqProtocolCompensationAlert with CompensationFailure and ChainPq.
/// use operator_escalation_port::declaration::{
///     EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor,
///     OperatorEscalationIncidentKind,
/// };
///
/// // Arrange
/// let incident_kind = OperatorEscalationIncidentKind::CompensationFailure;
/// let protocol_profile = EscalationProtocolProfile::ChainPq;
///
/// // Act
/// let resolved = OperatorEscalationAlertFormDescriptor::resolve(incident_kind, protocol_profile);
///
/// // Assert
/// assert_eq!(
///     resolved,
///     OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert
/// );
/// assert_eq!(resolved.incident_kind(), incident_kind);
/// assert_eq!(resolved.protocol_profile(), protocol_profile);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationAlertFormDescriptor {
    /// Host-process unresolvable lapsed-lease alert (`"alert_host_process_unresolvable_lease"`, wire code `1_u8`).
    HostProcessUnresolvableLease,
    /// `Base` EVM protocol unresolvable lapsed-lease alert (`"alert_evm_protocol_unresolvable_lease"`, wire code `2_u8`).
    EvmProtocolUnresolvableLease,
    /// `Chain_PQ` post-quantum protocol unresolvable lapsed-lease alert (`"alert_chain_pq_protocol_unresolvable_lease"`, wire code `3_u8`).
    ChainPqProtocolUnresolvableLease,
    /// Host-process halted saga-compensation alert (`"alert_host_process_compensation_failure"`, wire code `4_u8`).
    HostProcessCompensationAlert,
    /// `Base` EVM protocol halted saga-compensation alert (`"alert_evm_protocol_compensation_failure"`, wire code `5_u8`).
    EvmProtocolCompensationAlert,
    /// `Chain_PQ` post-quantum protocol halted saga-compensation alert (`"alert_chain_pq_protocol_compensation_failure"`, wire code `6_u8`).
    ChainPqProtocolCompensationAlert,
}

/// Two-arm boundary admission return type for [`OperatorEscalationAlertFormDescriptor`].
pub type OperatorEscalationAlertFormDescriptorAdmissionReturn =
    Result<OperatorEscalationAlertFormDescriptor, OperatorEscalationDeclarationError>;

/// Output-form property inheritance binding pairing a source [`OperatorEscalationInputSlot`] with an [`EscalationInheritedProperty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalationOutputFieldInheritance {
    /// Source input slot supplying the inherited form property.
    pub source_slot: OperatorEscalationInputSlot,
    /// Closed form property inherited from `source_slot`.
    pub property: EscalationInheritedProperty,
}

/// Closed bounded form descriptor classifying every secret-free acknowledgement receipt product emitted by `operator-escalation-port`.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, RO-05@v2, BRANCH-RECEIPT-FORM-FROM-ALERT-FORM, BRANCH-RECEIPT-FORM-INCIDENT-KIND-AND-PROFILE, BRANCH-RECEIPT-FORM-INHERITED-BINDINGS
/// // Contract: OperatorEscalationReceiptFormDescriptor::from_alert_form maps each alert form 1-to-1 to its receipt form and exposes sorted non-repeating IncidentAlert inheritance bindings.
/// // Arrange: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease.
/// // Act: map to receipt form via from_alert_form and inspect incident_kind, protocol_profile, and inherited_field_bindings.
/// // Assert: yields EvmUnresolvableLeaseRecorded with UnresolvableLease, BaseEvm, and two ascending IncidentAlert bindings.
/// use operator_escalation_port::declaration::{
///     EscalationInheritedProperty, EscalationOutputFieldInheritance, EscalationProtocolProfile,
///     OperatorEscalationAlertFormDescriptor, OperatorEscalationIncidentKind,
///     OperatorEscalationInputSlot, OperatorEscalationReceiptFormDescriptor,
/// };
///
/// // Arrange
/// let alert_form = OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease;
///
/// // Act
/// let receipt_form = OperatorEscalationReceiptFormDescriptor::from_alert_form(alert_form);
/// let bindings = receipt_form.inherited_field_bindings();
///
/// // Assert
/// assert_eq!(
///     receipt_form,
///     OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded
/// );
/// assert_eq!(
///     receipt_form.incident_kind(),
///     OperatorEscalationIncidentKind::UnresolvableLease
/// );
/// assert_eq!(
///     receipt_form.protocol_profile(),
///     EscalationProtocolProfile::BaseEvm
/// );
/// assert_eq!(
///     bindings,
///     &[
///         EscalationOutputFieldInheritance {
///             source_slot: OperatorEscalationInputSlot::IncidentAlert,
///             property: EscalationInheritedProperty::IncidentKind,
///         },
///         EscalationOutputFieldInheritance {
///             source_slot: OperatorEscalationInputSlot::IncidentAlert,
///             property: EscalationInheritedProperty::ProtocolProfile,
///         },
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationReceiptFormDescriptor {
    /// Host-process unresolvable lapsed-lease acknowledgement receipt (`"receipt_host_unresolvable_lease_recorded"`, wire code `1_u8`).
    HostUnresolvableLeaseRecorded,
    /// `Base` EVM protocol unresolvable lapsed-lease acknowledgement receipt (`"receipt_evm_unresolvable_lease_recorded"`, wire code `2_u8`).
    EvmUnresolvableLeaseRecorded,
    /// `Chain_PQ` post-quantum protocol unresolvable lapsed-lease acknowledgement receipt (`"receipt_chain_pq_unresolvable_lease_recorded"`, wire code `3_u8`).
    ChainPqUnresolvableLeaseRecorded,
    /// Host-process compensation-alert acknowledgement receipt (`"receipt_host_compensation_alert_dispatched"`, wire code `4_u8`).
    HostCompensationAlertDispatched,
    /// `Base` EVM protocol compensation-alert acknowledgement receipt (`"receipt_evm_compensation_alert_dispatched"`, wire code `5_u8`).
    EvmCompensationAlertDispatched,
    /// `Chain_PQ` post-quantum protocol compensation-alert acknowledgement receipt (`"receipt_chain_pq_compensation_alert_dispatched"`, wire code `6_u8`).
    ChainPqCompensationAlertDispatched,
}

/// Two-arm boundary admission return type for [`OperatorEscalationReceiptFormDescriptor`].
pub type OperatorEscalationReceiptFormDescriptorAdmissionReturn =
    Result<OperatorEscalationReceiptFormDescriptor, OperatorEscalationDeclarationError>;

/// Stage plan parameters fixing expected incident classification and protocol profile before execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationPlanParams {
    /// Incident classification fixed by the admitted DAG plan stage.
    pub expected_incident_kind: OperatorEscalationIncidentKind,
    /// Protocol-anchor profile fixed by the admitted DAG plan stage.
    pub expected_protocol_profile: EscalationProtocolProfile,
}

/// Constructor input parameters for [`OperatorEscalationMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationMemberDeclarationParams {
    /// Closed member identifier (`OperatorEscalationIdentifier::Ipc`).
    pub identifier: OperatorEscalationIdentifier,
    /// Non-empty ordered set of accepted [`OperatorEscalationInputSlot::IncidentAlert`] form descriptors.
    pub accepted_incident_alert_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>,
    /// Whether acceptance requires a cross-slot relation (`false` on this single-slot family).
    pub requires_cross_slot_relation: bool,
    /// Ordered set of declared inner family/port dependencies ([`OperatorEscalationInnerDependencyKind`]).
    pub declared_inner_dependencies: BTreeSet<OperatorEscalationInnerDependencyKind>,
    /// Whether invoking the port performs a durable irreversible external effect (`true`).
    pub performs_irreversible_side_effect: bool,
    /// Irreversible-stage finality mode (`OperatorEscalationFinalityMode::Resumable`).
    pub finality_mode: OperatorEscalationFinalityMode,
    /// Crash-repetition deduplication guarantee on the driven escalation channel.
    pub crash_repetition: EscalationCrashRepetition,
    /// Whether runtime failure or value refusal can occur after plan admission.
    pub can_fail_after_plan_admission: bool,
    /// Whether a value refusal can follow the stage's own irreversible effect (`false` under `Resumable`).
    pub refusal_can_follow_own_effect: bool,
}

/// Infallible typed constructor input parameters for [`OperatorEscalationMemberDeclaration::new`], guaranteeing a non-empty accepted alert-form set by construction (`XA-04@v3`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, RO-05@v2, BRANCH-CANONICAL-DECLARATION-IPC@v2, BRANCH-DECLARATION-NEW@v2, BRANCH-CLOSED-SET-ORDER@v3
/// // Contract: OperatorEscalationTypedDeclarationParams seals a non-empty accepted alert-form set and declared inner dependencies infallibly via OperatorEscalationMemberDeclaration::new, agrees with OperatorEscalationIdentifier::Ipc.canonical_declaration(), and orders lexicographically under Ord.
/// // Arrange: singleton HostProcessUnresolvableLease typed declaration parameters with empty inner dependencies and canonical Ipc declaration carrying {IdempotencyStore, ProcessClock}.
/// // Act: construct restricted declaration via OperatorEscalationMemberDeclaration::new and canonical declaration via OperatorEscalationIdentifier::Ipc.canonical_declaration().
/// // Assert: restricted declaration accepts only HostProcessUnresolvableLease with empty declared_inner_dependencies (has_inner_family_selections == false), canonical declaration accepts all six alert forms with OperatorEscalationInnerDependencyKind::ALL (has_inner_family_selections == true), and restricted < canonical under Ord.
/// use std::collections::BTreeSet;
/// use operator_escalation_port::declaration::{
///     EscalationCrashRepetition, OperatorEscalationAlertFormDescriptor,
///     OperatorEscalationFinalityMode, OperatorEscalationIdentifier,
///     OperatorEscalationInnerDependencyKind, OperatorEscalationMemberDeclaration,
///     OperatorEscalationTypedDeclarationParams,
/// };
///
/// // Arrange
/// let restricted_params = OperatorEscalationTypedDeclarationParams {
///     identifier: OperatorEscalationIdentifier::Ipc,
///     primary_accepted_alert_form:
///         OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
///     additional_accepted_alert_forms: BTreeSet::new(),
///     declared_inner_dependencies: BTreeSet::new(),
///     crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
///     can_fail_after_plan_admission: true,
/// };
///
/// // Act
/// let restricted = OperatorEscalationMemberDeclaration::new(restricted_params.clone());
/// let canonical = OperatorEscalationIdentifier::Ipc.canonical_declaration();
///
/// // Assert
/// assert_eq!(restricted.finality_mode(), OperatorEscalationFinalityMode::Resumable);
/// assert!(restricted.performs_irreversible_side_effect());
/// assert!(!restricted.refusal_can_follow_own_effect());
/// assert_eq!(restricted.accepted_incident_alert_forms().len(), 1);
/// assert!(restricted.declared_inner_dependencies().is_empty());
/// assert!(!restricted.has_inner_family_selections());
/// assert_eq!(
///     canonical.accepted_incident_alert_forms(),
///     &BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL)
/// );
/// assert_eq!(
///     canonical.declared_inner_dependencies(),
///     &BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)
/// );
/// assert!(canonical.has_inner_family_selections());
/// assert!(restricted < canonical);
/// assert!(
///     OperatorEscalationAlertFormDescriptor::ALL
///         .windows(2)
///         .all(|pair| pair[0] < pair[1])
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationTypedDeclarationParams {
    /// Closed member identifier (`OperatorEscalationIdentifier::Ipc`).
    pub identifier: OperatorEscalationIdentifier,
    /// Guaranteed primary accepted [`OperatorEscalationInputSlot::IncidentAlert`] form descriptor.
    pub primary_accepted_alert_form: OperatorEscalationAlertFormDescriptor,
    /// Optional additional accepted [`OperatorEscalationInputSlot::IncidentAlert`] form descriptors.
    pub additional_accepted_alert_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>,
    /// Ordered set of declared inner family/port dependencies ([`OperatorEscalationInnerDependencyKind`]).
    pub declared_inner_dependencies: BTreeSet<OperatorEscalationInnerDependencyKind>,
    /// Crash-repetition deduplication guarantee on the driven escalation channel.
    pub crash_repetition: EscalationCrashRepetition,
    /// Whether runtime failure or value refusal can occur after plan admission.
    pub can_fail_after_plan_admission: bool,
}

/// Two-arm outcome returned by [`OperatorEscalationMemberDeclaration::try_new`].
pub type OperatorEscalationMemberDeclarationReturn =
    Result<OperatorEscalationMemberDeclaration, OperatorEscalationDeclarationError>;

/// Validated `resumable` member declaration for `operator-escalation-port`.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, RO-05@v2, BRANCH-CANONICAL-DECLARATION-PARAMS-IPC@v2, BRANCH-DECLARATION-TRY-NEW-VALID@v2, BRANCH-DECLARATION-INSPECT-PROPERTIES@v2, BRANCH-DECLARATION-ACCEPTS-ALERT-FORM-TRUE, BRANCH-DECLARATION-ADMITS-PLAN-PARAMS-TRUE, BRANCH-PLAN-PARAMS-EXPECTED-ALERT-FORM, BRANCH-PLAN-PARAMS-EXPECTED-RECEIPT-FORM
/// // Contract: canonical_declaration_params for Ipc builds a valid Resumable declaration accepting all six alert forms and declaring {IdempotencyStore, ProcessClock} with refusal_can_follow_own_effect == false.
/// // Arrange: OperatorEscalationIdentifier::Ipc canonical declaration parameters and BaseEvm UnresolvableLease plan parameters.
/// // Act: construct OperatorEscalationMemberDeclaration::try_new and query properties and plan admission.
/// // Assert: declaration is Resumable, irreversible, declares {IdempotencyStore, ProcessClock}, refuses post-effect refusal, and admits the plan parameters.
/// use std::collections::BTreeSet;
/// use operator_escalation_port::declaration::{
///     EscalationProtocolProfile, OperatorEscalationDeclarationError,
///     OperatorEscalationFinalityMode, OperatorEscalationIdentifier,
///     OperatorEscalationIncidentKind, OperatorEscalationInnerDependencyKind,
///     OperatorEscalationMemberDeclaration, OperatorEscalationPlanParams,
///     OperatorEscalationReceiptFormDescriptor,
/// };
///
/// // Arrange
/// let params = OperatorEscalationIdentifier::Ipc.canonical_declaration_params();
/// let plan_params = OperatorEscalationPlanParams {
///     expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
///     expected_protocol_profile: EscalationProtocolProfile::BaseEvm,
/// };
///
/// // Act
/// let declaration = OperatorEscalationMemberDeclaration::try_new(params)?;
///
/// // Assert
/// assert_eq!(declaration.identifier(), OperatorEscalationIdentifier::Ipc);
/// assert_eq!(declaration.finality_mode(), OperatorEscalationFinalityMode::Resumable);
/// assert_eq!(
///     declaration.declared_inner_dependencies(),
///     &BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)
/// );
/// assert!(declaration.has_inner_family_selections());
/// assert!(declaration.performs_irreversible_side_effect());
/// assert!(!declaration.refusal_can_follow_own_effect());
/// assert!(declaration.admits_plan_params(plan_params));
/// assert_eq!(
///     plan_params.expected_receipt_form(),
///     OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded
/// );
/// # Ok::<(), OperatorEscalationDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationMemberDeclaration {
    pub(super) identifier: OperatorEscalationIdentifier,
    pub(super) accepted_incident_alert_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>,
    pub(super) requires_cross_slot_relation: bool,
    pub(super) declared_inner_dependencies: BTreeSet<OperatorEscalationInnerDependencyKind>,
    pub(super) performs_irreversible_side_effect: bool,
    pub(super) finality_mode: OperatorEscalationFinalityMode,
    pub(super) crash_repetition: EscalationCrashRepetition,
    pub(super) can_fail_after_plan_admission: bool,
    pub(super) refusal_can_follow_own_effect: bool,
}

/// Content-addressed Merkle commitment anchor pairing an object role with a validated [`MerkleRoot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentCommitmentAnchor {
    /// Closed target-object role classified by [`MerkleObjectRole`].
    pub object_role: MerkleObjectRole,
    /// Validated `64`-byte [`MerkleRoot`] commitment.
    pub merkle_root: MerkleRoot,
}

/// Secret-free diagnostic summary of custodied material descriptors and content commitments (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CustodiedMaterialSummary {
    /// Optional `CustodyProtected` [`SecretFormDescriptor`] (`MemoryOnly` refused).
    pub custodied_secret_form: Option<SecretFormDescriptor>,
    /// Optional `CustodyProtected` or `PublicUnscoped` [`SingleUseFormDescriptor`] (`MemoryOnly` refused).
    pub custodied_single_use_form: Option<SingleUseFormDescriptor>,
    /// Optional [`ContentCommitmentAnchor`] identifying committed content state.
    pub content_commitment: Option<ContentCommitmentAnchor>,
}

/// Closed explicit-nonce replay witness summary attached to protocol escalation anchors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EscalationReplayWitness {
    /// Account signed-intent action and monotonic [`IntentNonce`].
    AccountIntent {
        /// Closed signed-intent action identifier.
        action_kind: IntentActionKind,
        /// Monotonic account replay counter (`ReplayKeyingModeIdentifier::IntentCounter`).
        intent_nonce: IntentNonce,
    },
    /// Publisher escrow claim proof class and non-zero [`VoucherNonce`].
    EscrowClaimVoucher {
        /// Closed claim-proof attestation class.
        proof_class: ClaimProofClassIdentifier,
        /// Non-zero claim-voucher replay identifier (`ReplayKeyingModeIdentifier::VoucherIdentifier`).
        voucher_nonce: VoucherNonce,
    },
    /// Post-quantum anchor key rotation non-zero counter under [`ReplayKeyingModeIdentifier::RotationCounter`].
    AnchorKeyRotation {
        /// Non-zero monotonic rotation counter (`>= 1`).
        rotation_counter: u64,
        /// Explicit replay-keying mode (must equal [`ReplayKeyingModeIdentifier::RotationCounter`]).
        replay_mode: ReplayKeyingModeIdentifier,
    },
}

/// Secret-free protocol identity, deployment, entitlement, asset, commitment, and replay-witness anchor for `BaseEvm` and `ChainPq` alerts.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProtocolEscalationAnchor {
    /// Validated `CAIP-2` chain identifier matching the alert form's [`EscalationProtocolProfile`].
    pub caip2_chain_id: Caip2ChainId,
    /// Optional deployment identifier product.
    pub deployment_id: Option<DeploymentId>,
    /// Optional compatibility-suite identifier product.
    pub compatibility_suite_id: Option<CompatibilitySuiteId>,
    /// Optional parameter-set digest product.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional principal identifier product matching the alert form's [`EscalationProtocolProfile`].
    pub principal_id: Option<PrincipalId>,
    /// Optional entitlement identifier product matching the alert form's [`EscalationProtocolProfile`].
    pub entitlement_id: Option<EntitlementId>,
    /// Optional interval-index product.
    pub interval_index: Option<IntervalIndex>,
    /// Optional settlement finality tier identifier.
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional payment-asset identifier product.
    pub payment_asset_id: Option<PaymentAssetId>,
    /// Optional handshake key-commitment product.
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional credential-KEM suite realization identifier.
    pub credential_form: Option<CredentialForm>,
    /// Optional explicit-nonce replay witness summary.
    pub replay_witness: Option<EscalationReplayWitness>,
}

/// Core secret-free diagnostic context shared across all six [`OperatorEscalationAlertFormDescriptor`] forms (`XA-04`, `RO-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EscalationDiagnosticContext {
    /// Stage, run, inner-call, finalizer, or compensation [`StageIdempotencyKey`].
    pub idempotency_key: StageIdempotencyKey,
    /// Active monotonic [`FencingToken`] observed at escalation time.
    pub fencing_token: FencingToken,
    /// Keyed `64`-byte [`InputFingerprint`] of the stage payload.
    pub input_fingerprint: InputFingerprint,
    /// Unix timestamp in milliseconds when escalation was triggered (`>= idempotency_key.issued_at_unix_millis()`).
    pub escalated_at_unix_millis: u64,
    /// Reconciliation or compensation attempt count (`MIN_ESCALATION_ATTEMPT_COUNT..=MAX_ESCALATION_ATTEMPT_COUNT`).
    pub attempt_count: u32,
    /// Optional objective external-service settlement fact observed prior to escalation.
    pub observed_settlement_fact: Option<ObservedSettlementFactKind>,
    /// Closed irreversible capability or stage classification that failed or stalled.
    pub failed_capability: EscalatedCapabilityKind,
    /// Closed degraded external dependency classification (`RO-05`).
    pub degraded_dependency: DegradedDependencyKind,
    /// Closed compatibility decision active when the incident occurred (`RO-05`).
    pub compatibility_status: EscalationCompatibilityStatus,
    /// Closed durable job state compatible with the alert's [`OperatorEscalationIncidentKind`] (`RO-05`).
    pub durable_job_state: EscalatedDurableJobState,
    /// Closed non-bypass operator recovery action recommendation (`XA-04`, `RO-05`).
    pub recovery_action: OperatorRecoveryAction,
    /// Secret-free summary of custodied material descriptors and content commitments.
    pub custodied_material: CustodiedMaterialSummary,
}

/// Reverse-topological compensation-step diagnostic summary carried in compensation-failure trails.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompensationStepSummary {
    /// Compensation step idempotency key (requiring `IdempotencyScopeKind::SagaCompensation` and matching saga `correlation_id`).
    pub step_key: StageIdempotencyKey,
    /// Active monotonic [`FencingToken`] held by the compensation step.
    pub fencing_token: FencingToken,
    /// Closed irreversible capability whose compensation step ran or halted.
    pub failed_capability: EscalatedCapabilityKind,
    /// Optional objective external-service settlement fact observed during compensation.
    pub observed_settlement_fact: Option<ObservedSettlementFactKind>,
}
