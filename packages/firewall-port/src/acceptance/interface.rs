//! Pure deterministic slot, mode, plan-input, accepted-forms, and thread-safe refusal types plus direct two-arm acceptance return and function-pointer aliases for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::swarm_locators::PeerIpReachability;

use crate::declaration::{
    FirewallConsentPolicy, FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation,
    FirewallFinalityMode, FirewallIdentifier, FirewallInputForms, FirewallInterfaceScope,
    FirewallMemberDeclaration, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallOutputInheritanceRule, FirewallOutputSlot, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortSelectionMode, FirewallPresenceSlotFormDescriptor,
    FirewallPrivilegeScope, FirewallRefusalPosture, FirewallRuleFormDescriptor,
    FirewallStageEffectMode, FirewallStagePlanParams, FirewallTransportProtocol,
};

/// Direct two-arm return type for [`super::admit_firewall_composition`], carrying computed output forms or the distinct composition refusal with zero per-function return wrapper.
pub type FirewallAcceptanceReturn = Result<FirewallAcceptedForms, FirewallCompositionRefusal>;

/// Function-pointer type matching [`super::admit_firewall_composition`].
pub type AdmitFirewallCompositionFn = fn(
    &FirewallAcceptanceDeps,
    FirewallAcceptanceParams,
    FirewallAcceptancePayload,
) -> FirewallAcceptanceReturn;

pub(super) type InternalValidationReturn = Result<(), FirewallCompositionRefusal>;
pub(super) type InternalOutputFormReturn =
    Result<FirewallOutputFormDescriptor, FirewallCompositionRefusal>;
pub(super) type InternalReachabilitiesReturn =
    Result<BTreeSet<PeerIpReachability>, FirewallCompositionRefusal>;

/// Empty dependency slot for [`super::admit_firewall_composition`] because acceptance is a pure deterministic check invoking zero process-boundary ports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallAcceptanceDeps;

/// Stage saga-compensation, saga-finalizer, and downstream-of-refusal DAG wiring evaluated during pre-run fold admission (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallFoldFinalityWiring {
    /// Whether the DAG wires a compensating removal stage for a provisional `Compensable` rule application.
    pub compensation_wired: bool,
    /// Whether the DAG wires a saga finalizer stage for a provisional `Compensable` rule application.
    pub finalizer_wired: bool,
    /// Whether the stage is placed strictly downstream of every stage capable of raising a post-admission refusal.
    pub strictly_downstream_of_refusal_stages: bool,
}

/// Acceptance evaluation mode separating runtime pre-decode receipt verification from pre-run DAG fold admission (`IC-05`, `SI-19`, `ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-CLOSED-SET-ORDER
/// // Contract: FirewallAcceptanceMode orders ReceiptCheck strictly ahead of PlanFold and orders PlanFold payloads by declared field order in BTreeSet.
/// // Arrange: ReceiptCheck and two PlanFold values differing in compensation_wired.
/// // Act: collect all three modes into a BTreeSet and drain into a Vec.
/// // Assert: ReceiptCheck sorts first, followed by PlanFold with compensation_wired = false, then compensation_wired = true.
/// use std::collections::BTreeSet;
/// use firewall_port::acceptance::{FirewallAcceptanceMode, FirewallFoldFinalityWiring};
///
/// // Arrange
/// let receipt = FirewallAcceptanceMode::ReceiptCheck;
/// let fold_unwired = FirewallAcceptanceMode::PlanFold(FirewallFoldFinalityWiring {
///     compensation_wired: false,
///     finalizer_wired: false,
///     strictly_downstream_of_refusal_stages: true,
/// });
/// let fold_wired = FirewallAcceptanceMode::PlanFold(FirewallFoldFinalityWiring {
///     compensation_wired: true,
///     finalizer_wired: true,
///     strictly_downstream_of_refusal_stages: false,
/// });
///
/// // Act
/// let ordered: Vec<FirewallAcceptanceMode> =
///     BTreeSet::from([fold_wired, receipt, fold_unwired])
///         .into_iter()
///         .collect();
///
/// // Assert
/// assert_eq!(ordered, vec![receipt, fold_unwired, fold_wired]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallAcceptanceMode {
    /// Runtime pre-decode receipt verification requiring no synthetic DAG-topology booleans.
    ReceiptCheck,
    /// Pre-run declaration-graph fold admission enforcing saga compensation/finalizer wiring and `Resumable` downstream placement.
    PlanFold(FirewallFoldFinalityWiring),
}

/// Fixed member declaration, stage plan parameters, evaluation mode, and optional reachability constraint supplied to [`super::admit_firewall_composition`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallAcceptanceParams {
    /// Selected operating-system host firewall adapter member declaration.
    pub declaration: FirewallMemberDeclaration,
    /// Planned stage operation, effect mode, protocol, port bounds, interface scope, port mapping, consent, and privilege posture.
    pub plan_params: FirewallStagePlanParams,
    /// Runtime receipt-check vs pre-run DAG fold evaluation mode.
    pub check_mode: FirewallAcceptanceMode,
    /// Optional required host listening-interface [`PeerIpReachability`] narrowed against `plan_params.interface_scope()`.
    pub required_reachability: Option<PeerIpReachability>,
}

/// Descriptor-only acceptance payload carrying closed slot form descriptors and optional principal, single-use, and execution-scope expectations with zero runtime payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallAcceptancePayload {
    /// Per-slot `RuleSpec` and `PresenceAuthorization` form descriptors.
    pub input_forms: FirewallInputForms,
    /// Optional expected upstream authorizing [`PrincipalIdFormDescriptor`].
    pub expected_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional explicit [`SingleUseFormDescriptor`] checked for secret exclusion and presence-slot parity.
    pub presence_single_use_form: Option<SingleUseFormDescriptor>,
    /// Optional [`ExecutionIdempotencyScopeKind`] checked against `plan_params.operation_kind()`.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
}

/// Computed output-form and stage-compatibility record returned directly by [`super::admit_firewall_composition`] strictly from declarations, plan parameters, and form descriptors alone.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallAcceptedForms {
    /// Admitted operating-system host firewall adapter member identifier.
    pub member_identifier: FirewallIdentifier,
    /// Output slot identifier (`FirewallOutputSlot::RuleOutcome`).
    pub output_slot: FirewallOutputSlot,
    /// Derived closed output form descriptor for [`FirewallOutputSlot::RuleOutcome`].
    pub rule_outcome_form: FirewallOutputFormDescriptor,
    /// Static table of all eight inherited form fields from [`crate::declaration::FirewallInputSlot::RuleSpec`] to [`FirewallOutputSlot::RuleOutcome`].
    pub output_inheritance_rules: &'static [FirewallOutputInheritanceRule],
    /// Admitted inclusive host listening-port range.
    pub admitted_port_range: FirewallPortRange,
    /// Authorizing principal form descriptor inherited onto the rule outcome.
    pub inherited_principal_form: PrincipalIdFormDescriptor,
    /// Consumed single-use presence wrapper descriptor, or `None` for read-only queries.
    pub consumed_single_use_presence_form: Option<SingleUseFormDescriptor>,
    /// Ordered set of non-bogon host interface reachabilities admitted for this stage.
    pub admitted_interface_reachabilities: BTreeSet<PeerIpReachability>,
    /// Ordered set of execution idempotency scopes admitted for this stage operation.
    pub admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>,
    /// Admitted stage effect mode and finality posture.
    pub effect_mode: FirewallStageEffectMode,
    /// Required crash-repetition recovery posture derived from `effect_mode`.
    pub crash_repetition_behavior: FirewallCrashRepetitionBehavior,
    /// Declared post-admission refusal posture of `member_identifier`.
    pub refusal_posture: FirewallRefusalPosture,
}

/// Distinct thread-safe, secret-free composition refusal returned directly by [`super::admit_firewall_composition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallCompositionRefusal {
    /// Rule form targeted an operating-system firewall platform other than `declared_identifier`.
    PlatformMismatch {
        declared_identifier: FirewallIdentifier,
        actual_platform: FirewallIdentifier,
    },
    /// Rule form's authorizing principal form disagreed with `expected_form`.
    PrincipalFormMismatch {
        expected_form: PrincipalIdFormDescriptor,
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Rule operation kind was incompatible with `stage_effect_mode` during output-form derivation.
    IncompatibleOperationAndEffectMode {
        rule_operation: FirewallOperationKind,
        stage_effect_mode: FirewallStageEffectMode,
    },
    /// Rule operation kind disagreed with `planned_operation`.
    OperationKindMismatch {
        planned_operation: FirewallOperationKind,
        actual_operation: FirewallOperationKind,
    },
    /// Rule consent policy disagreed with `planned_consent_policy`.
    ConsentPolicyMismatch {
        planned_consent_policy: FirewallConsentPolicy,
        actual_consent_policy: FirewallConsentPolicy,
    },
    /// Rule privilege scope disagreed with `planned_privilege_scope`.
    PrivilegeScopeMismatch {
        planned_privilege_scope: FirewallPrivilegeScope,
        actual_privilege_scope: FirewallPrivilegeScope,
    },
    /// Rule transport protocol disagreed with `planned_protocol`.
    TransportProtocolMismatch {
        planned_protocol: FirewallTransportProtocol,
        actual_protocol: FirewallTransportProtocol,
    },
    /// Rule port-selection mode disagreed with `planned_mode`.
    PortSelectionModeMismatch {
        planned_mode: FirewallPortSelectionMode,
        actual_mode: FirewallPortSelectionMode,
    },
    /// Rule interface scope disagreed with `planned_scope`.
    InterfaceScopeMismatch {
        planned_scope: FirewallInterfaceScope,
        actual_scope: FirewallInterfaceScope,
    },
    /// Rule port-mapping policy disagreed with `planned_policy`.
    PortMappingPolicyMismatch {
        planned_policy: FirewallPortMappingPolicy,
        actual_policy: FirewallPortMappingPolicy,
    },
    /// Requested listening-interface reachability lay outside `interface_scope`'s admitted non-bogon set.
    DisallowedInterfaceReachability {
        interface_scope: FirewallInterfaceScope,
        requested_reachability: PeerIpReachability,
    },
    /// Execution idempotency scope was not admitted by `operation`.
    IncompatibleExecutionScope {
        operation: FirewallOperationKind,
        scope: ExecutionIdempotencyScopeKind,
    },
    /// Member declaration did not accept `rejected_form` on `RuleSpec`.
    UnacceptedRuleForm {
        identifier: FirewallIdentifier,
        rejected_form: FirewallRuleFormDescriptor,
    },
    /// Input slot pair `(rule_form, presence_form)` violated required cross-slot `relation`.
    CrossSlotRelationViolation {
        relation: FirewallCrossSlotRelation,
        rule_form: FirewallRuleFormDescriptor,
        presence_form: FirewallPresenceSlotFormDescriptor,
    },
    /// Member declaration did not accept `rejected_form` on `PresenceAuthorization`.
    UnacceptedPresenceForm {
        identifier: FirewallIdentifier,
        rejected_form: FirewallPresenceSlotFormDescriptor,
    },
    /// Secret-backed [`SingleUseFormDescriptor`] carrying `secret_form` was forbidden on `PresenceAuthorization`.
    SecretMaterialForbiddenOnPresenceSlot { secret_form: SecretFormDescriptor },
    /// Non-secret [`SingleUseFormDescriptor`] disagreed with the presence slot's declared single-use form.
    PresenceSingleUseFormMismatch {
        expected_single_use_form: Option<SingleUseFormDescriptor>,
        actual_single_use_form: SingleUseFormDescriptor,
    },
    /// Unprivileged application scope requested listening ports below `min_unprivileged_port`.
    PrivilegedPortRequiresElevatedScope {
        port_range: FirewallPortRange,
        privilege_scope: FirewallPrivilegeScope,
        min_unprivileged_port: u16,
    },
    /// Planned listening-port range extended outside the member's `admitted_envelope`.
    PortRangeOutsideMemberEnvelope {
        planned_range: FirewallPortRange,
        admitted_envelope: FirewallPortRange,
    },
    /// Explicit multi-port range count exceeded `member_max_explicit_ports`.
    ExplicitPortSpanExceedsMemberMaximum {
        port_count: u16,
        member_max_explicit_ports: u16,
    },
    /// Member declaration did not support `requested_finality`.
    UnsupportedFinalityMode {
        identifier: FirewallIdentifier,
        requested_finality: FirewallFinalityMode,
    },
    /// Provisional `Compensable` `ApplyConsentedRule` member omitted required `CompensateRule` and/or `FinalizeProvisionalRule` companion form(s).
    MissingCompensableCompanionForms {
        identifier: FirewallIdentifier,
        missing_compensate_form: bool,
        missing_finalize_form: bool,
    },
    /// Pre-run fold provisional `Compensable` `ApplyRule` stage lacked wired compensation and/or finalizer.
    MissingCompensableSagaWiring {
        compensation_wired: bool,
        finalizer_wired: bool,
    },
    /// Pre-run fold non-provisional stage carried extraneous saga compensation and/or finalizer wiring.
    ExtraneousSagaWiringOnNonProvisionalStage {
        operation: FirewallOperationKind,
        compensation_wired: bool,
        finalizer_wired: bool,
    },
    /// Pre-run fold `Resumable` stage was not strictly downstream of all stages capable of raising post-admission refusals.
    ResumableStageNotDownstreamOfRefusalStages { operation: FirewallOperationKind },
}
