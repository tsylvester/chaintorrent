//! Firewall consent-scope, port-range, and compensable and resumable finality acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::swarm_locators`].
//!
//! This pure deterministic family-acceptance folder depends exclusively on [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::swarm_locators`] with zero process-boundary dependencies and zero runtime payload byte inspection.
//! It owns the single `firewall-port` family acceptance entrypoint `admit_firewall_composition` invoked both during pre-run `plan-orchestrator` declaration-graph fold admission (`IC-05`) and before receipt decoding across sibling `firewall-port` entrypoints and operating-system firewall adapters (`SI-19`, `ST-06`).
//!
//! Requirements:
//! - `IC-05`
//! - `SI-19`
//! - `ST-06`
//!
//! Architectural surface and owned types:
//! - Acceptance signature and direct two-arm outcome aliases (returning the computed output forms or the distinct composition refusal directly with zero per-function return wrapper):
//!   - `FirewallAcceptanceReturn` (`Result<FirewallAcceptedForms, FirewallCompositionRefusal>`).
//!   - `AdmitFirewallCompositionFn` (`fn(&FirewallAcceptanceDeps, FirewallAcceptanceParams, FirewallAcceptancePayload) -> FirewallAcceptanceReturn`).
//!   - `admit_firewall_composition(deps: &FirewallAcceptanceDeps, params: FirewallAcceptanceParams, payload: FirewallAcceptancePayload) -> FirewallAcceptanceReturn`.
//! - Pure deterministic slot, mode, and plan-input types (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `FirewallAcceptanceDeps` (`Copy`, `Default`; fieldless `pub struct FirewallAcceptanceDeps;` because acceptance is a pure deterministic check invoking zero process-boundary ports).
//!   - `FirewallFoldFinalityWiring` (`Copy`; `pub compensation_wired: bool`, `pub finalizer_wired: bool`, `pub strictly_downstream_of_refusal_stages: bool`) capturing the stage's saga compensation, saga finalizer, and downstream-of-refusal DAG wiring during pre-run fold admission.
//!   - `FirewallAcceptanceMode` (`Copy`; `ReceiptCheck`, `PlanFold(FirewallFoldFinalityWiring)`), separating runtime pre-decode receipt verification from pre-run DAG fold admission so receipt callers never supply synthetic DAG-topology booleans while fold callers enforce full saga wiring and `Resumable` finality placement.
//!   - `FirewallAcceptanceParams` (`pub declaration: FirewallMemberDeclaration`, `pub plan_params: FirewallStagePlanParams`, `pub check_mode: FirewallAcceptanceMode`, `pub required_reachability: Option<PeerIpReachability>` over [`crate::declaration`] and `PeerIpReachability` from [`protocol_products::swarm_locators`]).
//!   - `FirewallAcceptancePayload` (`Copy`; `pub input_forms: FirewallInputForms`, `pub expected_principal_form: Option<PrincipalIdFormDescriptor>`, `pub presence_single_use_form: Option<SingleUseFormDescriptor>`, `pub execution_scope: Option<ExecutionIdempotencyScopeKind>` over [`crate::declaration`], [`protocol_products::deployment_identity`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`]), carrying closed form descriptors and execution-scope identifiers alone with zero runtime payload bytes.
//! - Computed output-form and stage-compatibility record (computable strictly from declarations, plan parameters, and form descriptors alone):
//!   - `FirewallAcceptedForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub member_identifier: FirewallIdentifier`, `pub output_slot: FirewallOutputSlot` (`FirewallOutputSlot::RuleOutcome`), `pub rule_outcome_form: FirewallOutputFormDescriptor`, `pub output_inheritance_rules: &'static [FirewallOutputInheritanceRule]` (`&FIREWALL_OUTPUT_INHERITANCE_RULES`), `pub admitted_port_range: FirewallPortRange`, `pub inherited_principal_form: PrincipalIdFormDescriptor`, `pub consumed_single_use_presence_form: Option<SingleUseFormDescriptor>`, `pub admitted_interface_reachabilities: BTreeSet<PeerIpReachability>`, `pub admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>`, `pub effect_mode: FirewallStageEffectMode`, `pub crash_repetition_behavior: FirewallCrashRepetitionBehavior`, and `pub refusal_posture: FirewallRefusalPosture`.
//! - Distinct thread-safe composition refusal `FirewallCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, separate from `FirewallError`, `FirewallDeclarationError`, configuration refusals, and service-declaration refusals, holding zero `Arc`/`Rc` handles and zero raw secret or nonce bytes):
//!   - Platform, principal, operation, consent-scope, seeding-control, reachability, and execution-scope refusals:
//!     `PlatformMismatch { declared_identifier: FirewallIdentifier, actual_platform: FirewallIdentifier }`,
//!     `PrincipalFormMismatch { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`,
//!     `IncompatibleOperationAndEffectMode { rule_operation: FirewallOperationKind, stage_effect_mode: FirewallStageEffectMode }`,
//!     `OperationKindMismatch { planned_operation: FirewallOperationKind, actual_operation: FirewallOperationKind }`,
//!     `ConsentPolicyMismatch { planned_consent_policy: FirewallConsentPolicy, actual_consent_policy: FirewallConsentPolicy }`,
//!     `PrivilegeScopeMismatch { planned_privilege_scope: FirewallPrivilegeScope, actual_privilege_scope: FirewallPrivilegeScope }`,
//!     `TransportProtocolMismatch { planned_protocol: FirewallTransportProtocol, actual_protocol: FirewallTransportProtocol }`,
//!     `PortSelectionModeMismatch { planned_mode: FirewallPortSelectionMode, actual_mode: FirewallPortSelectionMode }`,
//!     `InterfaceScopeMismatch { planned_scope: FirewallInterfaceScope, actual_scope: FirewallInterfaceScope }`,
//!     `PortMappingPolicyMismatch { planned_policy: FirewallPortMappingPolicy, actual_policy: FirewallPortMappingPolicy }`,
//!     `DisallowedInterfaceReachability { interface_scope: FirewallInterfaceScope, requested_reachability: PeerIpReachability }`, and
//!     `IncompatibleExecutionScope { operation: FirewallOperationKind, scope: ExecutionIdempotencyScopeKind }`.
//!   - Member slot-form, cross-slot presence, single-use wrapper, port-range, and finality/saga-wiring refusals:
//!     `UnacceptedRuleForm { identifier: FirewallIdentifier, rejected_form: FirewallRuleFormDescriptor }`,
//!     `CrossSlotRelationViolation { relation: FirewallCrossSlotRelation, rule_form: FirewallRuleFormDescriptor, presence_form: FirewallPresenceSlotFormDescriptor }`,
//!     `UnacceptedPresenceForm { identifier: FirewallIdentifier, rejected_form: FirewallPresenceSlotFormDescriptor }`,
//!     `SecretMaterialForbiddenOnPresenceSlot { secret_form: SecretFormDescriptor }` (over `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], preventing secret custody or memory-only key material from entering an OS firewall presence slot),
//!     `PresenceSingleUseFormMismatch { expected_single_use_form: Option<SingleUseFormDescriptor>, actual_single_use_form: SingleUseFormDescriptor }`,
//!     `PrivilegedPortRequiresElevatedScope { port_range: FirewallPortRange, privilege_scope: FirewallPrivilegeScope, min_unprivileged_port: u16 }`,
//!     `PortRangeOutsideMemberEnvelope { planned_range: FirewallPortRange, admitted_envelope: FirewallPortRange }`,
//!     `ExplicitPortSpanExceedsMemberMaximum { port_count: u16, member_max_explicit_ports: u16 }`,
//!     `UnsupportedFinalityMode { identifier: FirewallIdentifier, requested_finality: FirewallFinalityMode }`,
//!     `MissingCompensableCompanionForms { identifier: FirewallIdentifier, missing_compensate_form: bool, missing_finalize_form: bool }`,
//!     `MissingCompensableSagaWiring { compensation_wired: bool, finalizer_wired: bool }`,
//!     `ExtraneousSagaWiringOnNonProvisionalStage { operation: FirewallOperationKind, compensation_wired: bool, finalizer_wired: bool }`, and
//!     `ResumableStageNotDownstreamOfRefusalStages { operation: FirewallOperationKind }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, standard `<Type>Overrides` and `build_<type>` builders for every owned struct (`FirewallAcceptanceDeps`, `FirewallFoldFinalityWiring`, `FirewallAcceptanceParams`, `FirewallAcceptancePayload`, and `FirewallAcceptedForms`, with zero enum builders on `FirewallAcceptanceMode` or `FirewallCompositionRefusal`).
//!
//! Branches (`admit_firewall_composition`):
//! - `BRANCH-ACCEPT-PLATFORM-MISMATCH`: Condition: `payload.input_forms.rule_spec.base().platform != params.declaration.identifier()`.
//!   Decision: refuses rule forms targeting an operating-system firewall platform other than the selected member's `FirewallIdentifier`. Dependency: `FirewallRuleFormDescriptor::base` and `FirewallMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::PlatformMismatch { declared_identifier: params.declaration.identifier(), actual_platform: payload.input_forms.rule_spec.base().platform })`.
//! - `BRANCH-ACCEPT-PRINCIPAL-FORM-MISMATCH`: Condition: platform parity holds, `payload.expected_principal_form` is `Some(expected_form)`, and `payload.input_forms.rule_spec.base().principal_form != expected_form`.
//!   Decision: refuses rule forms whose authorizing `PrincipalIdFormDescriptor` disagrees with the expected upstream principal slot form. Dependency: `FirewallRuleFormDescriptor::base` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::PrincipalFormMismatch { expected_form, actual_form: payload.input_forms.rule_spec.base().principal_form })`.
//! - `BRANCH-ACCEPT-INCOMPATIBLE-OPERATION-EFFECT-MODE`: Condition: platform and optional principal form match and `FirewallOutputFormDescriptor::derive_from_rule_form(payload.input_forms.rule_spec, params.plan_params.effect_mode())` returns `Err(FirewallDeclarationError::IncompatibleOperationAndEffectMode { .. })`.
//!   Decision: evaluates output-form derivation ahead of `OperationKindMismatch` so `FirewallOutputFormDescriptor::derive_from_rule_form` from [`crate::declaration`] serves as the single source of truth for `(rule_spec, effect_mode)` output mapping without duplicating its matrix or leaving unreachable error arms, refusing read-only rule forms paired with `IrreversibleMutation`, mutating rule forms paired with `ReadOnlyInspection`, and `FinalizeProvisionalRule` paired with `Resumable`. Dependency: `FirewallOutputFormDescriptor::derive_from_rule_form` and `FirewallRuleFormDescriptor::operation_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::IncompatibleOperationAndEffectMode { rule_operation: payload.input_forms.rule_spec.operation_kind(), stage_effect_mode: params.plan_params.effect_mode() })`.
//! - `BRANCH-ACCEPT-OPERATION-KIND-MISMATCH`: Condition: output-form derivation succeeds and `payload.input_forms.rule_spec.operation_kind() != params.plan_params.operation_kind()`.
//!   Decision: refuses rule forms whose `FirewallOperationKind` disagrees with the planned stage operation (such as `CompensateRule` or `FinalizeProvisionalRule` presented to an `ApplyRule` stage). Dependency: `FirewallRuleFormDescriptor::operation_kind` and `FirewallStagePlanParams::operation_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::OperationKindMismatch { planned_operation: params.plan_params.operation_kind(), actual_operation: payload.input_forms.rule_spec.operation_kind() })`.
//! - `BRANCH-ACCEPT-CONSENT-POLICY-MISMATCH`: Condition: operation kind matches and `payload.input_forms.rule_spec.consent_policy() != params.plan_params.consent_policy()`.
//!   Decision: refuses rule forms whose `FirewallConsentPolicy` disagrees with the stage's consented firewall posture (`SI-19`, `ST-06`). Dependency: `FirewallRuleFormDescriptor::consent_policy` and `FirewallStagePlanParams::consent_policy` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::ConsentPolicyMismatch { planned_consent_policy: params.plan_params.consent_policy(), actual_consent_policy: payload.input_forms.rule_spec.consent_policy() })`.
//! - `BRANCH-ACCEPT-PRIVILEGE-SCOPE-MISMATCH`: Condition: consent policy matches and `payload.input_forms.rule_spec.base().privilege_scope != params.plan_params.privilege_scope()`.
//!   Decision: refuses rule forms escalating or downgrading between `UnprivilegedApplicationPrompt` and `ElevatedSystemRule` relative to the planned `FirewallPrivilegeScope` (`SI-19`). Dependency: `FirewallRuleFormDescriptor::base` and `FirewallStagePlanParams::privilege_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::PrivilegeScopeMismatch { planned_privilege_scope: params.plan_params.privilege_scope(), actual_privilege_scope: payload.input_forms.rule_spec.base().privilege_scope })`.
//! - `BRANCH-ACCEPT-TRANSPORT-PROTOCOL-MISMATCH`: Condition: privilege scope matches and `payload.input_forms.rule_spec.base().protocol != params.plan_params.protocol()`.
//!   Decision: refuses rule forms whose `FirewallTransportProtocol` (`Tcp`, `Udp`, `TcpAndUdp`) disagrees with the stage plan (`ST-06`). Dependency: `FirewallRuleFormDescriptor::base` and `FirewallStagePlanParams::protocol` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::TransportProtocolMismatch { planned_protocol: params.plan_params.protocol(), actual_protocol: payload.input_forms.rule_spec.base().protocol })`.
//! - `BRANCH-ACCEPT-PORT-SELECTION-MODE-MISMATCH`: Condition: transport protocol matches and `payload.input_forms.rule_spec.base().port_selection_mode != params.plan_params.port_selection_mode()`.
//!   Decision: refuses rule forms whose `FirewallPortSelectionMode` (`Random`, `ExplicitPort`, `ExplicitRange`) disagrees with the stage plan (`ST-06`). Dependency: `FirewallRuleFormDescriptor::base` and `FirewallStagePlanParams::port_selection_mode` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::PortSelectionModeMismatch { planned_mode: params.plan_params.port_selection_mode(), actual_mode: payload.input_forms.rule_spec.base().port_selection_mode })`.
//! - `BRANCH-ACCEPT-INTERFACE-SCOPE-MISMATCH`: Condition: port-selection mode matches and `payload.input_forms.rule_spec.base().interface_scope != params.plan_params.interface_scope()`.
//!   Decision: refuses rule forms whose `FirewallInterfaceScope` (`All`, `Loopback`, `LocalNetwork`, `GlobalUnicast`, `SpecificEndpoint`) disagrees with the stage plan (`ST-06`). Dependency: `FirewallRuleFormDescriptor::base` and `FirewallStagePlanParams::interface_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::InterfaceScopeMismatch { planned_scope: params.plan_params.interface_scope(), actual_scope: payload.input_forms.rule_spec.base().interface_scope })`.
//! - `BRANCH-ACCEPT-PORT-MAPPING-POLICY-MISMATCH`: Condition: interface scope matches and `payload.input_forms.rule_spec.base().port_mapping != params.plan_params.port_mapping()`.
//!   Decision: refuses rule forms whose `FirewallPortMappingPolicy` (`On`, `Off`) disagrees with the stage plan (`ST-06`), establishing full equality with `params.plan_params.expected_rule_form(params.declaration.identifier(), payload.input_forms.rule_spec.base().principal_form)`. Dependency: `FirewallRuleFormDescriptor::base`, `FirewallStagePlanParams::port_mapping`, and `FirewallStagePlanParams::expected_rule_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::PortMappingPolicyMismatch { planned_policy: params.plan_params.port_mapping(), actual_policy: payload.input_forms.rule_spec.base().port_mapping })`.
//! - `BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY`: Condition: rule-form fields match `params.plan_params`, `params.required_reachability` is `Some(requested_reachability)`, and `requested_reachability` lies outside the non-bogon `PeerIpReachability` set admitted by `params.plan_params.interface_scope()` (`Loopback` admitting `{Loopback}`, `LocalNetwork` admitting `{PrivateOrLan, Loopback}`, `GlobalUnicast` admitting `{GlobalUnicast}`, and `All` or `SpecificEndpoint` admitting `{GlobalUnicast, PrivateOrLan, Loopback}`, excluding `PeerIpReachability::Bogon` under every scope because bogon, unspecified, multicast, and IPv4-mapped IPv6 addresses are never valid host listening-interface rule targets).
//!   Decision: exhaustive `match` on `params.plan_params.interface_scope()` computes the scope's ordered `BTreeSet<PeerIpReachability>` over `PeerIpReachability` from [`protocol_products::swarm_locators`] and refuses `requested_reachability` when absent from that set. Dependency: `FirewallStagePlanParams::interface_scope` from [`crate::declaration`] and `BTreeSet::contains`.
//!   Outcome: returns `Err(FirewallCompositionRefusal::DisallowedInterfaceReachability { interface_scope: params.plan_params.interface_scope(), requested_reachability })`.
//! - `BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE`: Condition: reachability holds, `payload.execution_scope` is `Some(scope)`, and `!params.plan_params.operation_kind().admits_execution_scope(scope)`.
//!   Decision: refuses execution scopes incompatible with the planned `FirewallOperationKind` (isolating `ApplyRule` and `QueryRule` to `StageExecution` and `InnerFamilyCall`, `CompensateRule` from `SagaFinalizer`, and `FinalizeRule` strictly to `SagaFinalizer`). Dependency: `FirewallStagePlanParams::operation_kind` and `FirewallOperationKind::admits_execution_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::IncompatibleExecutionScope { operation: params.plan_params.operation_kind(), scope })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-RULE-FORM`: Condition: plan-parameter, reachability, and execution-scope checks hold and `!params.declaration.accepted_rule_forms().contains(&payload.input_forms.rule_spec)`.
//!   Decision: refuses `FirewallInputSlot::RuleSpec` forms absent from the selected member's `accepted_rule_forms` declaration (`IC-05`). Dependency: `FirewallMemberDeclaration::accepted_rule_forms` from [`crate::declaration`] and `BTreeSet::contains`.
//!   Outcome: returns `Err(FirewallCompositionRefusal::UnacceptedRuleForm { identifier: params.declaration.identifier(), rejected_form: payload.input_forms.rule_spec })`.
//! - `BRANCH-ACCEPT-CROSS-SLOT-RELATION-VIOLATION`: Condition: `RuleSpec` is accepted by `params.declaration` and any `relation` in `params.declaration.required_cross_slot_relations()` fails `payload.input_forms.satisfies_cross_slot_relation(*relation)`.
//!   Decision: evaluates cross-slot presence relations ahead of `accepted_presence_forms` membership so mutating operations lacking single-use presence authorization or read-only queries carrying extraneous presence nonces on dual-mode members fail specifically on the violated `FirewallCrossSlotRelation` (`SI-19`, `IC-05`). Dependency: `FirewallMemberDeclaration::required_cross_slot_relations` and `FirewallInputForms::satisfies_cross_slot_relation` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::CrossSlotRelationViolation { relation, rule_form: payload.input_forms.rule_spec, presence_form: payload.input_forms.presence_authorization })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-PRESENCE-FORM`: Condition: `RuleSpec` and all required cross-slot relations hold and `!params.declaration.accepted_presence_forms().contains(&payload.input_forms.presence_authorization)`.
//!   Decision: refuses `FirewallInputSlot::PresenceAuthorization` forms (such as `32`-byte vs `64`-byte nonce width) absent from the selected member's `accepted_presence_forms` declaration (`IC-05`). Dependency: `FirewallMemberDeclaration::accepted_presence_forms` from [`crate::declaration`] and `BTreeSet::contains`.
//!   Outcome: returns `Err(FirewallCompositionRefusal::UnacceptedPresenceForm { identifier: params.declaration.identifier(), rejected_form: payload.input_forms.presence_authorization })`.
//! - `BRANCH-ACCEPT-SECRET-MATERIAL-ON-PRESENCE-SLOT`: Condition: slot forms and cross-slot relations hold, `payload.presence_single_use_form` is `Some(single_use_form)`, and `single_use_form.secret_form()` returns `Some(secret_form)`.
//!   Decision: refuses secret-backed `SingleUseFormDescriptor` wrappers carrying `SecretFormDescriptor` material from [`boundary_wrappers::secret_wrapper`] on `FirewallInputSlot::PresenceAuthorization` so custody-protected or memory-only secret material never enters an operating-system firewall stage (`SI-19`). Dependency: `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { secret_form })`.
//! - `BRANCH-ACCEPT-PRESENCE-SINGLE-USE-FORM-MISMATCH`: Condition: slot forms hold, `payload.presence_single_use_form` is `Some(actual_single_use_form)` with `actual_single_use_form.secret_form().is_none()`, and `Some(actual_single_use_form) != payload.input_forms.presence_authorization.single_use_form_descriptor()`.
//!   Decision: refuses non-secret `SingleUseFormDescriptor` wrappers whose `PublicSingleUseMaterialKind` or declared byte length disagrees with `payload.input_forms.presence_authorization.single_use_form_descriptor()` (including any single-use wrapper attached when `AbsentForReadOnlyQuery` expects `None`). Dependency: `FirewallPresenceSlotFormDescriptor::single_use_form_descriptor` from [`crate::declaration`] and `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::PresenceSingleUseFormMismatch { expected_single_use_form: payload.input_forms.presence_authorization.single_use_form_descriptor(), actual_single_use_form })`.
//! - `BRANCH-ACCEPT-PRIVILEGED-PORT-REQUIRES-ELEVATED-SCOPE`: Condition: slot and single-use descriptors hold, `params.plan_params.privilege_scope() == FirewallPrivilegeScope::UnprivilegedApplicationPrompt`, and `params.plan_params.port_range().start_port() < MIN_UNPRIVILEGED_FIREWALL_PORT` (`1_024_u16`).
//!   Decision: refuses privileged system listening ports (`1..=1_023`) under non-elevated `UnprivilegedApplicationPrompt` scope (`SI-19`, `ST-06`), requiring `ElevatedSystemRule` whenever a stage targets ports below `MIN_UNPRIVILEGED_FIREWALL_PORT`. Dependency: `FirewallStagePlanParams::privilege_scope`, `FirewallStagePlanParams::port_range`, `FirewallPortRange::start_port`, and `MIN_UNPRIVILEGED_FIREWALL_PORT` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope { port_range: params.plan_params.port_range(), privilege_scope: params.plan_params.privilege_scope(), min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT })`.
//! - `BRANCH-ACCEPT-PORT-RANGE-OUTSIDE-MEMBER-ENVELOPE`: Condition: privilege-scope port gate holds and `!params.plan_params.port_range().is_within(params.declaration.admitted_port_envelope())`.
//!   Decision: refuses planned port ranges extending outside the member's declared `admitted_port_envelope` (`ST-06`, `IC-05`). Dependency: `FirewallStagePlanParams::port_range`, `FirewallMemberDeclaration::admitted_port_envelope`, and `FirewallPortRange::is_within` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope { planned_range: params.plan_params.port_range(), admitted_envelope: params.declaration.admitted_port_envelope() })`.
//! - `BRANCH-ACCEPT-EXPLICIT-PORT-SPAN-EXCEEDS-MEMBER-MAXIMUM`: Condition: port-envelope containment holds and `params.plan_params.port_range().validate_for_selection_mode(params.plan_params.port_selection_mode(), params.declaration.max_explicit_range_ports())` returns `Err(_)`.
//!   Decision: refuses `ExplicitRange` stages whose inclusive `port_count()` exceeds the selected member's `max_explicit_range_ports` ceiling (`ST-06`, `IC-05`). Dependency: `FirewallPortRange::validate_for_selection_mode`, `FirewallPortRange::port_count`, `FirewallStagePlanParams::port_selection_mode`, and `FirewallMemberDeclaration::max_explicit_range_ports` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum { port_count: params.plan_params.port_range().port_count(), member_max_explicit_ports: params.declaration.max_explicit_range_ports() })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-FINALITY-MODE`: Condition: port bounds hold, `params.plan_params.effect_mode()` is `FirewallStageEffectMode::IrreversibleMutation { finality_mode }`, and `!params.declaration.supported_finality_modes().contains(&finality_mode)`.
//!   Decision: refuses irreversible firewall stages requesting a `FirewallFinalityMode` (`Compensable` or `Resumable`) absent from the selected member's `supported_finality_modes` (`IC-05`). Dependency: `FirewallStagePlanParams::effect_mode`, `FirewallMemberDeclaration::supported_finality_modes` from [`crate::declaration`], and `BTreeSet::contains`.
//!   Outcome: returns `Err(FirewallCompositionRefusal::UnsupportedFinalityMode { identifier: params.declaration.identifier(), requested_finality: finality_mode })`.
//! - `BRANCH-ACCEPT-MISSING-COMPENSABLE-COMPANION-FORMS`: Condition: member finality support holds, `payload.input_forms.rule_spec` is `FirewallRuleFormDescriptor::ApplyConsentedRule { base, consent_policy }`, `params.plan_params.effect_mode()` is `FirewallStageEffectMode::IrreversibleMutation { finality_mode: FirewallFinalityMode::Compensable }`, and `params.declaration.accepted_rule_forms()` omits either `FirewallRuleFormDescriptor::CompensateRule { base, consent_policy: consent_policy.into_consent_policy() }` (`missing_compensate_form`) or `FirewallRuleFormDescriptor::FinalizeProvisionalRule { base, consent_policy }` (`missing_finalize_form`).
//!   Decision: enforces in both `ReceiptCheck` and `PlanFold` that any member selected for provisional `Compensable` rule application declares both the matching idempotent `CompensateRule` rollback form and the matching idempotent `FinalizeProvisionalRule` completion form for the stage's exact `FirewallRuleBaseForm` and active consent policy (`IC-05`). Dependency: `FirewallActiveConsentPolicy::into_consent_policy`, `FirewallMemberDeclaration::accepted_rule_forms` from [`crate::declaration`], and `BTreeSet::contains`.
//!   Outcome: returns `Err(FirewallCompositionRefusal::MissingCompensableCompanionForms { identifier: params.declaration.identifier(), missing_compensate_form, missing_finalize_form })`.
//! - `BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING`: Condition: member companion forms hold, `params.check_mode` is `FirewallAcceptanceMode::PlanFold(wiring)`, `params.plan_params.operation_kind() == FirewallOperationKind::ApplyRule`, `params.plan_params.effect_mode()` is `FirewallStageEffectMode::IrreversibleMutation { finality_mode: FirewallFinalityMode::Compensable }`, and `!wiring.compensation_wired || !wiring.finalizer_wired`.
//!   Decision: refuses pre-run DAG compositions in which a provisional `Compensable` `ApplyRule` stage lacks either a wired compensating removal stage or a wired saga finalizer (`IC-05`). Dependency: `FirewallStagePlanParams::operation_kind` and `FirewallStagePlanParams::effect_mode` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::MissingCompensableSagaWiring { compensation_wired: wiring.compensation_wired, finalizer_wired: wiring.finalizer_wired })`.
//! - `BRANCH-ACCEPT-EXTRANEOUS-SAGA-WIRING`: Condition: member finality holds, `params.check_mode` is `FirewallAcceptanceMode::PlanFold(wiring)`, `(params.plan_params.operation_kind(), params.plan_params.effect_mode())` is not `(FirewallOperationKind::ApplyRule, FirewallStageEffectMode::IrreversibleMutation { finality_mode: FirewallFinalityMode::Compensable })`, and `wiring.compensation_wired || wiring.finalizer_wired`.
//!   Decision: refuses extraneous saga compensation or finalizer wiring attached to read-only `QueryRule` inspections, non-provisional `Resumable` `ApplyRule` stages, or lifecycle `CompensateRule` and `FinalizeRule` stages (`IC-05`). Dependency: `FirewallStagePlanParams::operation_kind` and `FirewallStagePlanParams::effect_mode` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage { operation: params.plan_params.operation_kind(), compensation_wired: wiring.compensation_wired, finalizer_wired: wiring.finalizer_wired })`.
//! - `BRANCH-ACCEPT-RESUMABLE-NOT-DOWNSTREAM-OF-REFUSAL-STAGES`: Condition: saga-wiring checks hold, `params.check_mode` is `FirewallAcceptanceMode::PlanFold(wiring)`, `params.plan_params.effect_mode()` is `FirewallStageEffectMode::IrreversibleMutation { finality_mode: FirewallFinalityMode::Resumable }`, and `!wiring.strictly_downstream_of_refusal_stages`.
//!   Decision: refuses pre-run DAG compositions placing a `Resumable` irreversible firewall stage upstream of or parallel to any other stage capable of raising a post-admission refusal (`IC-05`). Dependency: `FirewallStagePlanParams::effect_mode` and `FirewallStagePlanParams::operation_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages { operation: params.plan_params.operation_kind() })`.
//! - `BRANCH-ACCEPT-VALID`: Condition: platform, principal form, operation/effect-mode compatibility, consent and privilege scope, seeding-control parameters, non-bogon interface reachability, execution scope, member `RuleSpec` and `PresenceAuthorization` slot admission, cross-slot presence relation, optional single-use wrapper parity, port-range bounds, member finality and companion-form completeness, and `ReceiptCheck` or `PlanFold` finality wiring all hold.
//!   Decision: narrows `admitted_interface_reachabilities` to `{requested_reachability}` when `params.required_reachability` is `Some(requested_reachability)` (retaining the scope's full non-bogon `BTreeSet<PeerIpReachability>` when `None`), collects `admitted_execution_scopes` by filtering `ExecutionIdempotencyScopeKind::ALL` from [`boundary_wrappers::idempotency_primitives`] through `params.plan_params.operation_kind().admits_execution_scope`, projects `consumed_single_use_presence_form` via `payload.input_forms.presence_authorization.single_use_form_descriptor()`, and constructs `FirewallAcceptedForms` carrying the derived `FirewallOutputFormDescriptor`, `params.declaration.output_inheritance_rules()`, `params.plan_params.port_range()`, `payload.input_forms.rule_spec.base().principal_form`, `params.plan_params.effect_mode()`, `params.plan_params.effect_mode().crash_repetition_behavior()`, and `params.declaration.refusal_posture()`.
//!   Dependency: `FirewallOutputFormDescriptor::derive_from_rule_form`, `FirewallPresenceSlotFormDescriptor::single_use_form_descriptor`, `FirewallOperationKind::admits_execution_scope`, `FirewallStageEffectMode::crash_repetition_behavior`, `FirewallMemberDeclaration::output_inheritance_rules`, and `FirewallMemberDeclaration::refusal_posture` from [`crate::declaration`], plus `ExecutionIdempotencyScopeKind::ALL` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(FirewallAcceptedForms)`.
//!
//! Branches (`FirewallCompositionRefusal::fmt` and `FirewallCompositionRefusal::source`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `FirewallCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders diagnostic text exclusively from closed-set `name()` spellings, `FirewallPortRange` `Display`, descriptor-only `SecretFormDescriptor` and `SingleUseFormDescriptor` `Display`, boolean flags, and non-secret `u16` port bounds with zero raw secret or nonce bytes. Dependency: `<Identifier>::name` and `FirewallPortRange::fmt` from [`crate::declaration`], `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], `ExecutionIdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], `PrincipalIdFormDescriptor::name` from [`protocol_products::deployment_identity`], `PeerIpReachability::name` from [`protocol_products::swarm_locators`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-SOURCE-NONE`: Condition: any `FirewallCompositionRefusal` variant is queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` identifies zero wrapped callee error source because every composition refusal originates directly in `firewall-port/acceptance`. Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (canonical closed-set and record ordering across `FirewallAcceptanceMode` and acceptance records):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: sample values of `FirewallAcceptanceMode` (`ReceiptCheck` and `PlanFold(FirewallFoldFinalityWiring)`), `FirewallAcceptanceDeps`, `FirewallFoldFinalityWiring`, `FirewallAcceptanceParams`, `FirewallAcceptancePayload`, and `FirewallAcceptedForms` are compared under `Ord` and collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `FirewallAcceptanceMode::ReceiptCheck` strictly ahead of `FirewallAcceptanceMode::PlanFold` and orders parameterized variants and records deterministically by declared field order. Dependency: `Ord::cmp`.
//!   Outcome: variant and single-field-varying sequences sort in strictly ascending declared order and round-trip identically through `BTreeSet`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_finality_and_display;
#[cfg(test)]
mod test_refusal_display;
#[cfg(test)]
mod test_refusals;
#[cfg(test)]
mod test_slot_and_port_refusals;
mod validation;

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::FirewallOutputSlot;

use self::validation::{
    validate_finality_and_wiring, validate_member_slots_and_single_use, validate_port_bounds,
    validate_reachability_and_execution_scope, validate_rule_and_plan_parity,
};

pub use self::interface::{
    AdmitFirewallCompositionFn, FirewallAcceptanceDeps, FirewallAcceptanceMode,
    FirewallAcceptanceParams, FirewallAcceptancePayload, FirewallAcceptanceReturn,
    FirewallAcceptedForms, FirewallCompositionRefusal, FirewallFoldFinalityWiring,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    FirewallAcceptanceDepsOverrides, FirewallAcceptanceParamsOverrides,
    FirewallAcceptancePayloadOverrides, FirewallAcceptedFormsOverrides,
    FirewallFoldFinalityWiringOverrides, build_firewall_acceptance_deps,
    build_firewall_acceptance_params, build_firewall_acceptance_payload,
    build_firewall_accepted_forms, build_firewall_fold_finality_wiring,
};

/// Evaluates `firewall-port` consent-scope, port-range, slot-form, cross-slot, single-use, and compensable/resumable finality composition admission strictly from declarations, plan parameters, and closed form descriptors without inspecting runtime payload bytes.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-19, ST-06, BRANCH-ACCEPT-VALID
/// // Contract: admit_firewall_composition admits a consented Compensable ApplyRule composition under PlanFold and computes its member identifier, RuleOutcome slot, derived ProvisionalRuleApplied output form, inheritance rules, narrowed reachability set, execution scopes, and LeaseFencedIdempotent crash repetition.
/// // Arrange: default Linux member declaration, Compensable ApplyRule stage plan, wired PlanFold mode, and matching ApplyConsentedRule + SingleUsePresenceNonce32 input forms.
/// // Act: invoke admit_firewall_composition(&deps, params, payload).
/// // Assert: returns Ok(accepted) with Linux member_identifier, RuleOutcome output_slot, ProvisionalRuleApplied rule_outcome_form, FIREWALL_OUTPUT_INHERITANCE_RULES output_inheritance_rules, narrowed {PrivateOrLan} admitted_interface_reachabilities, {StageExecution, InnerFamilyCall} admitted_execution_scopes, and LeaseFencedIdempotent crash_repetition_behavior.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use firewall_port::acceptance::{
///     FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
///     FirewallAcceptancePayload, FirewallFoldFinalityWiring, admit_firewall_composition,
/// };
/// use firewall_port::declaration::{
///     FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
///     FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallFinalityMode,
///     FirewallIdentifier, FirewallInputForms, FirewallInterfaceScope, FirewallMemberDeclaration,
///     FirewallMemberDeclarationConstructorParams, FirewallOperationKind,
///     FirewallOutputFormDescriptor, FirewallOutputSlot, FirewallPortMappingPolicy,
///     FirewallPortRange, FirewallPortRangeConstructorParams, FirewallPortSelectionMode,
///     FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRefusalPosture,
///     FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallStageEffectMode,
///     FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams,
///     FirewallTransportProtocol, MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_PORT,
///     MIN_UNPRIVILEGED_FIREWALL_PORT,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::swarm_locators::PeerIpReachability;
///
/// // Arrange
/// let base = FirewallRuleBaseForm {
///     platform: FirewallIdentifier::Linux,
///     protocol: FirewallTransportProtocol::TcpAndUdp,
///     port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///     interface_scope: FirewallInterfaceScope::LocalNetwork,
///     port_mapping: FirewallPortMappingPolicy::On,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
/// };
/// let apply_rule = FirewallRuleFormDescriptor::ApplyConsentedRule {
///     base,
///     consent_policy: FirewallActiveConsentPolicy::Prompt,
/// };
/// let declaration = FirewallMemberDeclaration::try_new(
///     FirewallMemberDeclarationConstructorParams {
///         identifier: FirewallIdentifier::Linux,
///         accepted_rule_forms: BTreeSet::from([
///             apply_rule,
///             FirewallRuleFormDescriptor::CompensateRule {
///                 base,
///                 consent_policy: FirewallConsentPolicy::Prompt,
///             },
///             FirewallRuleFormDescriptor::FinalizeProvisionalRule {
///                 base,
///                 consent_policy: FirewallActiveConsentPolicy::Prompt,
///             },
///         ]),
///         accepted_presence_forms: BTreeSet::from([
///             FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///         ]),
///         required_cross_slot_relations: BTreeSet::from([
///             FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
///         ]),
///         admitted_port_envelope: FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///             start_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
///             end_port: MAX_FIREWALL_PORT,
///         })?,
///         max_explicit_range_ports: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
///         supported_finality_modes: BTreeSet::from([FirewallFinalityMode::Compensable]),
///         supported_crash_repetitions: BTreeSet::from([
///             FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
///         ]),
///         refusal_posture: FirewallRefusalPosture::PreEffectRefusalOnly,
///     },
/// )?;
/// let plan_params = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
///     operation_kind: FirewallOperationKind::ApplyRule,
///     effect_mode: FirewallStageEffectMode::IrreversibleMutation {
///         finality_mode: FirewallFinalityMode::Compensable,
///     },
///     protocol: FirewallTransportProtocol::TcpAndUdp,
///     port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///     port_range: FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///         start_port: 6_881,
///         end_port: 6_881,
///     })?,
///     interface_scope: FirewallInterfaceScope::LocalNetwork,
///     port_mapping: FirewallPortMappingPolicy::On,
///     consent_policy: FirewallConsentPolicy::Prompt,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
/// })?;
/// let params = FirewallAcceptanceParams {
///     declaration,
///     plan_params,
///     check_mode: FirewallAcceptanceMode::PlanFold(FirewallFoldFinalityWiring {
///         compensation_wired: true,
///         finalizer_wired: true,
///         strictly_downstream_of_refusal_stages: false,
///     }),
///     required_reachability: Some(PeerIpReachability::PrivateOrLan),
/// };
/// let payload = FirewallAcceptancePayload {
///     input_forms: FirewallInputForms {
///         rule_spec: apply_rule,
///         presence_authorization: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///     },
///     expected_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
///     presence_single_use_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32
///         .single_use_form_descriptor(),
///     execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
/// };
///
/// // Act
/// let accepted = admit_firewall_composition(&FirewallAcceptanceDeps, params, payload)?;
///
/// // Assert
/// assert_eq!(accepted.member_identifier, FirewallIdentifier::Linux);
/// assert_eq!(accepted.output_slot, FirewallOutputSlot::RuleOutcome);
/// assert_eq!(
///     accepted.rule_outcome_form,
///     FirewallOutputFormDescriptor::ProvisionalRuleApplied {
///         base,
///         consent_policy: FirewallActiveConsentPolicy::Prompt,
///     }
/// );
/// assert_eq!(accepted.output_inheritance_rules, &FIREWALL_OUTPUT_INHERITANCE_RULES);
/// assert_eq!(
///     accepted.admitted_interface_reachabilities,
///     BTreeSet::from([PeerIpReachability::PrivateOrLan])
/// );
/// assert_eq!(
///     accepted.admitted_execution_scopes,
///     BTreeSet::from([
///         ExecutionIdempotencyScopeKind::StageExecution,
///         ExecutionIdempotencyScopeKind::InnerFamilyCall,
///     ])
/// );
/// assert_eq!(
///     accepted.crash_repetition_behavior,
///     FirewallCrashRepetitionBehavior::LeaseFencedIdempotent
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: IC-05, SI-19, ST-06, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-NONE
/// // Contract: FirewallCompositionRefusal formats secret-free diagnostics from canonical spellings/bounds and returns None from std::error::Error::source.
/// // Arrange: a FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope refusal on port 443.
/// // Act: format via Display and query std::error::Error::source.
/// // Assert: Display includes "443..=443", "1024", and "unprivileged_application_prompt", and source() is None.
/// use std::error::Error;
/// use firewall_port::acceptance::FirewallCompositionRefusal;
/// use firewall_port::declaration::{
///     FirewallDeclarationError, FirewallPortRange, FirewallPortRangeConstructorParams,
///     FirewallPrivilegeScope, MIN_UNPRIVILEGED_FIREWALL_PORT,
/// };
///
/// // Arrange
/// let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///     start_port: 443,
///     end_port: 443,
/// })?;
/// let refusal = FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope {
///     port_range,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
///     min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
/// };
///
/// // Act
/// let rendered = refusal.to_string();
/// let source = refusal.source();
///
/// // Assert
/// assert!(rendered.contains("443..=443"));
/// assert!(rendered.contains("1024"));
/// assert!(rendered.contains("unprivileged_application_prompt"));
/// assert!(source.is_none());
/// # Ok::<(), FirewallDeclarationError>(())
/// ```
pub fn admit_firewall_composition(
    deps: &FirewallAcceptanceDeps,
    params: FirewallAcceptanceParams,
    payload: FirewallAcceptancePayload,
) -> FirewallAcceptanceReturn {
    let _ = deps;

    let rule_outcome_form = validate_rule_and_plan_parity(&params, &payload)?;
    let admitted_interface_reachabilities =
        validate_reachability_and_execution_scope(&params, &payload)?;
    validate_member_slots_and_single_use(&params, &payload)?;
    validate_port_bounds(&params)?;
    validate_finality_and_wiring(&params, &payload)?;

    let operation = params.plan_params.operation_kind();
    let admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind> =
        ExecutionIdempotencyScopeKind::ALL
            .into_iter()
            .filter(|&scope| operation.admits_execution_scope(scope))
            .collect();
    let effect_mode = params.plan_params.effect_mode();

    Ok(FirewallAcceptedForms {
        member_identifier: params.declaration.identifier(),
        output_slot: FirewallOutputSlot::RuleOutcome,
        rule_outcome_form,
        output_inheritance_rules: params.declaration.output_inheritance_rules(),
        admitted_port_range: params.plan_params.port_range(),
        inherited_principal_form: payload.input_forms.rule_spec.base().principal_form,
        consumed_single_use_presence_form: payload
            .input_forms
            .presence_authorization
            .single_use_form_descriptor(),
        admitted_interface_reachabilities,
        admitted_execution_scopes,
        effect_mode,
        crash_repetition_behavior: effect_mode.crash_repetition_behavior(),
        refusal_posture: params.declaration.refusal_posture(),
    })
}
