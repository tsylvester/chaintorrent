//! Consented host firewall member identifier, listening-port rule form descriptors, and compensable and resumable finality declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::swarm_locators`].
//!
//! This leaf declaration folder sits at the root of `firewall-port` with zero sibling-folder or process-boundary dependencies and owns the host firewall member identifiers, closed listening-port and consent-scope rule form descriptors, output-form field inheritance rules, validated port-range and interface bind targets, move-only single-use interactive presence-confirmation wrapper, stage plan parameters, and `compensable`/`resumable` adapter member declarations consumed across sibling `firewall-port` folders, host firewall adapters, `settings-catalogue`, `concrete-install-stage`, and `plan-orchestrator`.
//!
//! Requirements:
//! - `SI-19`
//! - `ST-06`
//!
//! Architectural surface and owned types:
//! - Port, rule-label, presence-nonce, and `NIST SP 800-185` `KMAC256` domain-separation constants:
//!   - Port bounds: `MIN_FIREWALL_PORT` (`1_u16`, refusing `0_u16` because port zero is an OS wildcard bind sentinel rather than an addressable listening-port firewall rule target), `MAX_FIREWALL_PORT` (`u16::MAX`, `65_535`), `MIN_UNPRIVILEGED_FIREWALL_PORT` (`1_024_u16`, separating privileged system ports `1..=1_023` from unprivileged daemon listening ports), and `MAX_EXPLICIT_FIREWALL_PORT_SPAN` (`64_u16`, capping explicit multi-port rules to `64` contiguous ports so one consented seeding rule never opens a broad host port sweep exposing unrelated local services).
//!   - Rule-label and presence-nonce bounds: `MIN_FIREWALL_RULE_LABEL_BYTES` (`1`) and `MAX_FIREWALL_RULE_LABEL_BYTES` (`128`, requiring non-empty owned-rule identifiers while fitting rule-name ceilings across Windows Defender Firewall, macOS `pf` anchor labels, and Linux `nftables`/`ufw` identifiers), `FIREWALL_PRESENCE_NONCE_BYTES` (`32`, `256`-bit interactive local presence-confirmation nonce width), and `FIREWALL_PRESENCE_NONCE_WIDE_BYTES` (`64`, `512`-bit post-quantum and `KMAC256`-aligned interactive presence-confirmation nonce width).
//!   - Fingerprinting constants: `FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION` (`b"chaintorrent.firewall-port.presence.v1"`, non-empty `38`-byte customization string within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`] isolating single-use presence-nonce digests), `FIREWALL_RULE_DIGEST_CUSTOMIZATION` (`b"chaintorrent.firewall-port.rule.v1"`, `34`-byte customization string isolating `FirewallRuleSpec` transcripts), `FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION` (`b"chaintorrent.firewall-port.input.v1"`, `35`-byte default customization string for `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`]), and `MAX_FIREWALL_DIGEST_CONTEXT_BYTES` (`32_768`, matching `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` from [`protocol_products::deployment_identity`] so composite rule-and-context transcripts fit strictly inside `SecretWrapper`'s `65_536`-byte ceiling).
//! - Closed domain, member, policy, finality, and slot identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each unit closed set declaring `ALL` in strictly ascending `Ord` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, FirewallDeclarationError>`, delegated by `TryFrom<&str>`):
//!   - `FirewallDomain` (`FirewallDomainAdmissionReturn`; `Domain`, `Identifier`, `OperationKind`, `TransportProtocol`, `PortSelectionMode`, `InterfaceScope`, `PortMappingPolicy`, `ConsentPolicy`, `ActiveConsentPolicy`, `PrivilegeScope`, `FinalityMode`, `CrashRepetitionBehavior`, `RefusalPosture`, `InputSlot`, `OutputSlot`, `PresenceSlotForm`, `ActivePresenceForm`, `CrossSlotRelation`, `InheritedFormField`, `RuleAppliedStatus`; canonical snake-case spellings matching each variant) typing `UnknownIdentifierName` refusals without holding closed-set domain names as text.
//!   - `FirewallIdentifier` (`FirewallIdentifierAdmissionReturn`; `Windows`, `Macos`, `Linux`, spellings `"windows"`, `"macos"`, `"linux"`) identifying the supported operating-system host firewall adapter members.
//!   - `FirewallOperationKind` (`FirewallOperationKindAdmissionReturn`; `ApplyRule`, `QueryRule`, `CompensateRule`, `FinalizeRule`, spellings `"apply_rule"`, `"query_rule"`, `"compensate_rule"`, `"finalize_rule"`) with `const fn performs_irreversible_effect(self) -> bool` (`false` on `QueryRule`, `true` on `ApplyRule`, `CompensateRule`, and `FinalizeRule`) and `const fn admits_execution_scope(self, scope: ExecutionIdempotencyScopeKind) -> bool` over `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] (`ApplyRule` and `QueryRule` admitting `StageExecution` and `InnerFamilyCall`; `CompensateRule` admitting `SagaCompensation`, `StageExecution`, and `InnerFamilyCall`; `FinalizeRule` admitting `SagaFinalizer` alone).
//!   - `FirewallTransportProtocol` (`FirewallTransportProtocolAdmissionReturn`; `Tcp`, `Udp`, `TcpAndUdp`, spellings `"tcp"`, `"udp"`, `"tcp_and_udp"`), `FirewallPortSelectionMode` (`FirewallPortSelectionModeAdmissionReturn`; `Random`, `ExplicitPort`, `ExplicitRange`, spellings `"random"`, `"explicit_port"`, `"explicit_range"`), `FirewallInterfaceScope` (`FirewallInterfaceScopeAdmissionReturn`; `All`, `Loopback`, `LocalNetwork`, `GlobalUnicast`, `SpecificEndpoint`, spellings `"all"`, `"loopback"`, `"local_network"`, `"global_unicast"`, `"specific_endpoint"`), and `FirewallPortMappingPolicy` (`FirewallPortMappingPolicyAdmissionReturn`; `On`, `Off`, spellings `"on"`, `"off"`), supplying the canonical `"random"`, `"all"`, and `"on"` `ST-06` seeding-control identifiers.
//!   - `FirewallConsentPolicy` (`FirewallConsentPolicyAdmissionReturn`; `Prompt`, `PreConsented`, `Disabled`, spellings `"prompt"`, `"pre_consented"`, `"disabled"`, supplying the canonical `"prompt"` `SI-19`/`ST-06` default) exposing consuming narrowing `const fn into_narrowing(self) -> FirewallConsentPolicyNarrowing`, narrowed active subset `FirewallActiveConsentPolicy` (`FirewallActiveConsentPolicyAdmissionReturn`; `Prompt`, `PreConsented`, spellings `"prompt"`, `"pre_consented"`, exposing total infallible widening `const fn into_consent_policy(self) -> FirewallConsentPolicy`), and closed narrowing sum `FirewallConsentPolicyNarrowing` (`Active(FirewallActiveConsentPolicy)`, `Disabled`) so unconsented `Disabled` policy is unrepresentable on rule-applying and rule-finalizing form descriptors.
//!   - `FirewallPrivilegeScope` (`FirewallPrivilegeScopeAdmissionReturn`; `UnprivilegedApplicationPrompt`, `ElevatedSystemRule`, spellings `"unprivileged_application_prompt"`, `"elevated_system_rule"`) distinguishing non-elevated OS application firewall approval from consented administrative packet-filter rules (`SI-19`).
//!   - `FirewallFinalityMode` (`FirewallFinalityModeAdmissionReturn`; `Compensable`, `Resumable`, spellings `"compensable"`, `"resumable"`, excluding `terminal` by construction because host firewall mutations are always either provisionally compensable with wired finalizer and compensating removal or idempotently resumable across restarts).
//!   - `FirewallCrashRepetitionBehavior` (`FirewallCrashRepetitionBehaviorAdmissionReturn`; `LeaseFencedIdempotent`, `ReadOnlySafeReplay`, spellings `"lease_fenced_idempotent"`, `"read_only_safe_replay"`) and `FirewallRefusalPosture` (`FirewallRefusalPostureAdmissionReturn`; `NoPostAdmissionRefusal`, `PreEffectRefusalOnly`, `RefusalMayFollowProvisionalEffect`, spellings `"no_post_admission_refusal"`, `"pre_effect_refusal_only"`, `"refusal_may_follow_provisional_effect"`, with `const fn can_raise_post_admission_refusal(self) -> bool` and `const fn refusal_can_follow_effect(self) -> bool` eliminating the contradictory `!can_raise && can_follow` state by construction).
//!   - `FirewallInputSlot` (`FirewallInputSlotAdmissionReturn`; `RuleSpec`, `PresenceAuthorization`, spellings `"rule_spec"`, `"presence_authorization"`), `FirewallOutputSlot` (`FirewallOutputSlotAdmissionReturn`; `RuleOutcome`, spelling `"rule_outcome"`), and `FirewallCrossSlotRelation` (`FirewallCrossSlotRelationAdmissionReturn`; `MutationRequiresSingleUsePresenceAndQueryForbidsPresence`, spelling `"mutation_requires_single_use_presence_and_query_forbids_presence"`, with `const fn is_satisfied_by(self, rule_form: FirewallRuleFormDescriptor, presence_form: FirewallPresenceSlotFormDescriptor) -> bool`).
//!   - `FirewallPresenceSlotFormDescriptor` (`FirewallPresenceSlotFormDescriptorAdmissionReturn`; `AbsentForReadOnlyQuery`, `SingleUsePresenceNonce32`, `SingleUsePresenceNonce64`, spellings `"absent_for_read_only_query"`, `"single_use_presence_nonce_32"`, `"single_use_presence_nonce_64"`, with `const fn into_narrowing(self) -> FirewallPresenceSlotFormNarrowing`, `const fn declared_nonce_bytes(self) -> Option<usize>`, and `const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor>`):
//!     - Exposes narrowed active subset `FirewallActivePresenceForm` (`FirewallActivePresenceFormAdmissionReturn`; `SingleUsePresenceNonce32`, `SingleUsePresenceNonce64`, spellings `"single_use_presence_nonce_32"`, `"single_use_presence_nonce_64"`, with total `const fn into_slot_form(self) -> FirewallPresenceSlotFormDescriptor`, `const fn declared_nonce_bytes(self) -> usize`, and `const fn single_use_form_descriptor(self) -> SingleUseFormDescriptor` mapping to `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length }` from [`boundary_wrappers::single_use_wrapper`]) and closed narrowing sum `FirewallPresenceSlotFormNarrowing` (`Absent`, `Active(FirewallActivePresenceForm)`) so `AbsentForReadOnlyQuery` is unrepresentable on `FirewallPresenceNonce`.
//!   - `FirewallInheritedFormField` (`FirewallInheritedFormFieldAdmissionReturn`; `Platform`, `Protocol`, `PortSelectionMode`, `InterfaceScope`, `PortMappingPolicy`, `ConsentPolicy`, `PrivilegeScope`, `PrincipalForm`, canonical snake-case spellings) and `FirewallRuleAppliedStatus` (`FirewallRuleAppliedStatusAdmissionReturn`; `Absent`, `Provisional`, `CommittedActive`, `CompensatedRemoved`, spellings `"absent"`, `"provisional"`, `"committed_active"`, `"compensated_removed"`).
//! - Parameterized closed form descriptors and output-form inheritance (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, computable strictly from plan parameters and declarations with zero runtime payload values):
//!   - `FirewallRuleBaseForm` (`pub platform: FirewallIdentifier`, `pub protocol: FirewallTransportProtocol`, `pub port_selection_mode: FirewallPortSelectionMode`, `pub interface_scope: FirewallInterfaceScope`, `pub port_mapping: FirewallPortMappingPolicy`, `pub privilege_scope: FirewallPrivilegeScope`, `pub principal_form: PrincipalIdFormDescriptor` over `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]).
//!   - `FirewallRuleFormDescriptor` (`ApplyConsentedRule { base: FirewallRuleBaseForm, consent_policy: FirewallActiveConsentPolicy }`, `QueryRuleState { base: FirewallRuleBaseForm, consent_policy: FirewallConsentPolicy }`, `CompensateRule { base: FirewallRuleBaseForm, consent_policy: FirewallConsentPolicy }`, `FinalizeProvisionalRule { base: FirewallRuleBaseForm, consent_policy: FirewallActiveConsentPolicy }`) with `const fn operation_kind(self) -> FirewallOperationKind`, `const fn base(self) -> FirewallRuleBaseForm`, `const fn consent_policy(self) -> FirewallConsentPolicy`, `const fn active_consent_policy(self) -> Option<FirewallActiveConsentPolicy>`, and `const fn performs_irreversible_effect(self) -> bool`.
//!   - `FirewallInputForms` (`pub rule_spec: FirewallRuleFormDescriptor`, `pub presence_authorization: FirewallPresenceSlotFormDescriptor`) with `const fn satisfies_cross_slot_relation(self, relation: FirewallCrossSlotRelation) -> bool`.
//!   - `FirewallStageEffectMode` (`ReadOnlyInspection`, `IrreversibleMutation { finality_mode: FirewallFinalityMode }`) with `const fn performs_irreversible_effect(self) -> bool`, `const fn finality_mode(self) -> Option<FirewallFinalityMode>`, and `const fn crash_repetition_behavior(self) -> FirewallCrashRepetitionBehavior`.
//!   - `FirewallOutputFormDescriptor` (`ProvisionalRuleApplied { base: FirewallRuleBaseForm, consent_policy: FirewallActiveConsentPolicy }`, `CommittedRuleActive { base: FirewallRuleBaseForm, consent_policy: FirewallActiveConsentPolicy }`, `ObservedRuleStatus { base: FirewallRuleBaseForm, consent_policy: FirewallConsentPolicy }`, `CompensatedRuleRemoved { base: FirewallRuleBaseForm, consent_policy: FirewallConsentPolicy }`) with `const fn base(self) -> FirewallRuleBaseForm`, `const fn consent_policy(self) -> FirewallConsentPolicy`, `const fn expected_applied_status(self) -> Option<FirewallRuleAppliedStatus>`, and `derive_from_rule_form(rule_form: FirewallRuleFormDescriptor, effect_mode: FirewallStageEffectMode) -> FirewallDerivedOutputFormReturn` (`Result<FirewallOutputFormDescriptor, FirewallDeclarationError>`).
//!   - `FirewallOutputInheritanceRule` (`pub output_slot: FirewallOutputSlot`, `pub inherited_field: FirewallInheritedFormField`, `pub source_input_slot: FirewallInputSlot`) and `FIREWALL_OUTPUT_INHERITANCE_RULES` (`[FirewallOutputInheritanceRule; 8]`, declaring all eight inherited properties of `FirewallOutputSlot::RuleOutcome` sourced from `FirewallInputSlot::RuleSpec`).
//! - Validated owned value objects, move-only single-use presence wrapper, stage plan parameters, and member declaration:
//!   - `FirewallRuleLabel` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), holding private `label: String` bounded to `MIN_FIREWALL_RULE_LABEL_BYTES..=MAX_FIREWALL_RULE_LABEL_BYTES` (`[A-Za-z0-9][A-Za-z0-9._-]*` so leading `'-'` never aliases a CLI flag in OS firewall tools and whitespace or shell metacharacters are excluded), constructed via `FirewallRuleLabel::try_new(params: FirewallRuleLabelConstructorParams) -> FirewallRuleLabelReturn` and exposing `as_str(&self) -> &str`.
//!   - `FirewallPortRange` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), holding private `start_port: u16` and `end_port: u16` (`MIN_FIREWALL_PORT <= start_port <= end_port <= MAX_FIREWALL_PORT`), constructed via `FirewallPortRange::try_new(params: FirewallPortRangeConstructorParams) -> FirewallPortRangeReturn` and exposing `const fn start_port(self) -> u16`, `const fn end_port(self) -> u16`, `const fn port_count(self) -> u16`, `const fn contains_port(self, port: u16) -> bool`, `const fn is_within(self, envelope: FirewallPortRange) -> bool`, and `validate_for_selection_mode(self, mode: FirewallPortSelectionMode, max_explicit_span: u16) -> FirewallPortRangeReturn`.
//!   - `FirewallInterfaceTarget` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), wrapping private `FirewallInterfaceTargetKind` (`AllInterfaces`, `LoopbackOnly`, `LocalNetworkOnly`, `GlobalUnicastOnly`, `SpecificIpv4(Ipv4PeerEndpoint)`, `SpecificIpv6(Ipv6PeerEndpoint)` over `Ipv4PeerEndpoint`, `Ipv6PeerEndpoint`, and `PeerIpReachability` from [`protocol_products::swarm_locators`]), constructed via `FirewallInterfaceTarget::try_new(params: FirewallInterfaceTargetConstructorParams) -> FirewallInterfaceTargetReturn` (refusing port `0_u16` and `PeerIpReachability::Bogon` bind sockets) and exposing `const fn kind(self) -> FirewallInterfaceTargetKind`, `const fn scope(self) -> FirewallInterfaceScope`, and `const fn specific_port(self) -> Option<u16>`.
//!   - Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`) `FirewallPresenceNonce` wrapping private `active_form: FirewallActivePresenceForm` and private `wrapper: SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`]:
//!     - Construction and inspection: constructed via `FirewallPresenceNonce::try_new(params: FirewallPresenceNonceConstructorParams) -> FirewallPresenceNonceReturn` (refusing `AbsentForReadOnlyQuery` and all-zero nonce buffers), exposing `const fn active_form(&self) -> FirewallActivePresenceForm`, `const fn slot_form(&self) -> FirewallPresenceSlotFormDescriptor`, `const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor`, non-consuming `inspect_for_receipt(&self, expected_slot_form: FirewallPresenceSlotFormDescriptor) -> FirewallPresenceInspectReturn<'_>`, and non-consuming `keyed_digest(&self, digest_key: &[u8], context: &[u8]) -> FirewallKeyedDigestReturn`.
//!     - Custody commit and diagnostics: consuming `commit(self, params: SingleUseCommitParams) -> FirewallPresenceCommitReturn` (`Result<SingleUseCommitReceipt, FirewallPresenceNonceCommitError>`, where move-only `FirewallPresenceNonceCommitError` exposes `reason(&self) -> &FirewallDeclarationError` and `into_unconsumed(self) -> FirewallPresenceNonce`), descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//!   - `FirewallRuleSpec` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), holding private `rule_label: FirewallRuleLabel`, `rule_form: FirewallRuleFormDescriptor`, `port_range: FirewallPortRange`, `interface_target: FirewallInterfaceTarget`, and `authorizing_principal: PrincipalId` (from [`protocol_products::deployment_identity`]):
//!     - Constructed via `FirewallRuleSpec::try_new(params: FirewallRuleSpecConstructorParams) -> FirewallRuleSpecReturn` and exposing field getters (`rule_label`, `rule_form`, `port_range`, `interface_target`, `authorizing_principal`).
//!     - Exposes domain-separated `keyed_digest(&self, params: FirewallRuleDigestParams<'_>) -> FirewallKeyedDigestReturn` (`FirewallRuleDigestParams<'a> { pub secret: &'a SecretWrapper, pub digest_key: &'a [u8], pub context: &'a [u8] }` over `SecretWrapper` from [`boundary_wrappers::secret_wrapper`]) and idempotency `input_fingerprint(&self, params: FirewallInputFingerprintParams<'_>) -> FirewallInputFingerprintReturn` (`FirewallInputFingerprintParams<'a> { pub secret: &'a SecretWrapper, pub digest_key: &'a [u8], pub customization: &'a [u8], pub execution_key: &'a ExecutionStageIdempotencyKey, pub presence_nonce: Option<&'a FirewallPresenceNonce> }` producing `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`]).
//!   - `FirewallStagePlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), constructed via `FirewallStagePlanParams::try_new(params: FirewallStagePlanParamsConstructorParams) -> FirewallStagePlanParamsReturn` over `operation_kind`, `effect_mode`, `protocol`, `port_selection_mode`, `port_range`, `interface_scope`, `port_mapping`, `consent_policy`, and `privilege_scope`, exposing `const fn` getters and total `const fn expected_rule_form(self, platform: FirewallIdentifier, principal_form: PrincipalIdFormDescriptor) -> FirewallRuleFormDescriptor`.
//!   - `FirewallMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Constructed via `FirewallMemberDeclaration::try_new(params: FirewallMemberDeclarationConstructorParams) -> FirewallMemberDeclarationReturn` over `identifier: FirewallIdentifier`, non-empty `accepted_rule_forms: BTreeSet<FirewallRuleFormDescriptor>`, non-empty `accepted_presence_forms: BTreeSet<FirewallPresenceSlotFormDescriptor>`, non-empty `required_cross_slot_relations: BTreeSet<FirewallCrossSlotRelation>`, `admitted_port_envelope: FirewallPortRange`, `max_explicit_range_ports: u16`, non-empty `supported_finality_modes: BTreeSet<FirewallFinalityMode>`, non-empty `supported_crash_repetitions: BTreeSet<FirewallCrashRepetitionBehavior>`, and `refusal_posture: FirewallRefusalPosture`.
//!     - Exposes getters, `const fn inner_family_selection_count(&self) -> usize` (`0`), and `const fn output_inheritance_rules(&self) -> &'static [FirewallOutputInheritanceRule]` (`&FIREWALL_OUTPUT_INHERITANCE_RULES`).
//! - Uniquely owned thread-safe error `FirewallDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret or nonce bytes):
//!   - Upstream callee variants delegating `std::error::Error::source` to `Some(inner)`: `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, and `DeploymentIdentity(DeploymentIdentityError)`.
//!   - Identifier, label, port-range, interface, and single-use presence variants: `UnknownIdentifierName { domain: FirewallDomain, unrecognized_name: String }`, `EmptyRuleLabel`, `RuleLabelExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidRuleLabelSyntax { offending_byte: u8, byte_offset: usize }`, `ZeroFirewallPort`, `InvertedPortRange { start_port: u16, end_port: u16 }`, `PortRangeCountMismatchForSelectionMode { mode: FirewallPortSelectionMode, port_count: u16, max_explicit_span: u16 }`, `BogonInterfaceEndpointRefused { reachability: PeerIpReachability }`, `AbsentPresenceFormCarriesNoNonce`, and `AllZeroPresenceNonce { declared_byte_length: usize }`.
//!   - Rule-spec, plan-parameter, and fingerprint variants: `IncompatibleOperationAndEffectMode { operation: FirewallOperationKind, effect_mode: FirewallStageEffectMode }`, `DisabledConsentPolicyForbidsMutation { operation: FirewallOperationKind }`, `InterfaceScopeMismatch { expected_scope: FirewallInterfaceScope, actual_scope: FirewallInterfaceScope }`, `SpecificEndpointPortOutsideRange { endpoint_port: u16, range: FirewallPortRange }`, `PrincipalFormMismatch { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `IncompatibleExecutionScope { operation: FirewallOperationKind, scope: ExecutionIdempotencyScopeKind }`, and `CrossSlotPresenceViolation { operation: FirewallOperationKind, presence_form: FirewallPresenceSlotFormDescriptor }`.
//!   - Member-declaration variants: `EmptyAcceptedSlotForms { slot: FirewallInputSlot }`, `MissingMandatoryCrossSlotRelation { relation: FirewallCrossSlotRelation }`, `DeclaredRuleFormPlatformMismatch { declared_identifier: FirewallIdentifier, offending_platform: FirewallIdentifier }`, `UnsatisfiableDeclaredCrossSlotForms { operation: FirewallOperationKind }`, `InvalidMaxExplicitRangePorts { max_explicit_range_ports: u16, envelope_port_count: u16 }`, `EmptySupportedFinalityModes`, `FinalizerFormRequiresCompensableFinality`, `PostEffectRefusalRequiresStrictlyCompensableFinality`, and `MissingRequiredCrashRepetition { required: FirewallCrashRepetitionBehavior }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, standard `<Type>Overrides` and `build_<type>` builders for `FirewallRuleBaseForm`, `FirewallInputForms`, `FirewallOutputInheritanceRule`, every `*ConstructorParams` struct (`FirewallRuleLabel`, `FirewallPortRange`, `FirewallInterfaceTarget`, `FirewallPresenceNonce`, `FirewallRuleSpec`, `FirewallStagePlanParams`, `FirewallMemberDeclaration`), `FirewallPresenceNonceCommitError`, `FirewallRuleDigestParams` (taking handed `secret`, `digest_key`, and `context` ahead of `overrides`), `FirewallInputFingerprintParams` (taking handed `secret`, `digest_key`, `customization`, `execution_key`, and `presence_nonce` ahead of `overrides`), and real validated instances (`build_firewall_rule_label`, `build_firewall_port_range`, `build_firewall_interface_target`, `build_firewall_presence_nonce`, `build_firewall_rule_spec`, `build_firewall_stage_plan_params`, `build_firewall_member_declaration`).
//!
//! Branches (closed-set canonical `Ord` and `ALL` ordering across unit identifiers and parameterized form descriptors):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every unit closed-set identifier (`FirewallDomain`, `FirewallIdentifier`, `FirewallOperationKind`, `FirewallTransportProtocol`, `FirewallPortSelectionMode`, `FirewallInterfaceScope`, `FirewallPortMappingPolicy`, `FirewallConsentPolicy`, `FirewallActiveConsentPolicy`, `FirewallPrivilegeScope`, `FirewallFinalityMode`, `FirewallCrashRepetitionBehavior`, `FirewallRefusalPosture`, `FirewallInputSlot`, `FirewallOutputSlot`, `FirewallPresenceSlotFormDescriptor`, `FirewallActivePresenceForm`, `FirewallCrossSlotRelation`, `FirewallInheritedFormField`, `FirewallRuleAppliedStatus`) and sample instances across `FirewallConsentPolicyNarrowing`, `FirewallPresenceSlotFormNarrowing`, `FirewallRuleBaseForm`, `FirewallRuleFormDescriptor`, `FirewallInputForms`, `FirewallStageEffectMode`, `FirewallOutputFormDescriptor`, `FirewallOutputInheritanceRule`, and `FirewallInterfaceTargetKind` are compared under `Ord` and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit closed set in strictly ascending `ALL` declaration order and orders parameterized closed-set variants by declared variant order then declared field order. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order with deterministic parameterized form-descriptor ordering.
//!
//! Branches (`name` across all unit closed-set identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any variant of a unit closed-set identifier in this folder is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"windows"`, `"macos"`, `"linux"` on `FirewallIdentifier`; `"random"`, `"all"`, `"on"`, `"prompt"` on the `ST-06`/`SI-19` default variants; and each domain's declared spellings). Dependency: none.
//!   Outcome: returns the variant's distinct canonical static spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all unit closed-set identifiers):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one canonical spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` selects the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed with the target's typed `FirewallDomain`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(FirewallDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`FirewallConsentPolicy::into_narrowing` and `FirewallActiveConsentPolicy::into_consent_policy`):
//! - `BRANCH-CONSENT-NARROW-ACTIVE`: Condition: `self` is `FirewallConsentPolicy::Prompt` or `FirewallConsentPolicy::PreConsented`.
//!   Decision: exhaustive `match` maps `Prompt` to `FirewallActiveConsentPolicy::Prompt` and `PreConsented` to `FirewallActiveConsentPolicy::PreConsented` with zero runtime re-validation. Dependency: none.
//!   Outcome: returns `FirewallConsentPolicyNarrowing::Active(active_policy)`.
//! - `BRANCH-CONSENT-NARROW-DISABLED`: Condition: `self` is `FirewallConsentPolicy::Disabled`.
//!   Decision: exhaustive `match` classifies disabled firewall rule posture separately from active consented policies. Dependency: none.
//!   Outcome: returns `FirewallConsentPolicyNarrowing::Disabled`.
//! - `BRANCH-ACTIVE-CONSENT-WIDEN`: Condition: `self` is `FirewallActiveConsentPolicy::Prompt` or `FirewallActiveConsentPolicy::PreConsented`.
//!   Decision: exhaustive `match` widens `Prompt` to `FirewallConsentPolicy::Prompt` and `PreConsented` to `FirewallConsentPolicy::PreConsented`. Dependency: none.
//!   Outcome: returns the corresponding `FirewallConsentPolicy`.
//!
//! Branches (`FirewallOperationKind::performs_irreversible_effect` and `FirewallOperationKind::admits_execution_scope`):
//! - `BRANCH-OPERATION-IRREVERSIBLE-MUTATION`: Condition: `self` is `ApplyRule`, `CompensateRule`, or `FinalizeRule` queried via `performs_irreversible_effect(self)`.
//!   Decision: exhaustive `match` classifies host-firewall-mutating operations as performing an irreversible OS side effect. Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-OPERATION-READ-ONLY-QUERY`: Condition: `self` is `QueryRule` queried via `performs_irreversible_effect(self)`.
//!   Decision: exhaustive `match` classifies read-only rule inspection as performing zero irreversible side effect. Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-OPERATION-SCOPE-ADMITTED`: Condition: `(self, scope)` is `(ApplyRule | QueryRule, StageExecution | InnerFamilyCall)`, `(CompensateRule, SagaCompensation | StageExecution | InnerFamilyCall)`, or `(FinalizeRule, SagaFinalizer)`.
//!   Decision: exhaustive `match` over `(self, scope)` admits execution scopes compatible with the operation's lifecycle role. Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-OPERATION-SCOPE-REFUSED`: Condition: `(self, scope)` is `(ApplyRule | QueryRule, SagaCompensation | SagaFinalizer)`, `(CompensateRule, SagaFinalizer)`, or `(FinalizeRule, StageExecution | InnerFamilyCall | SagaCompensation)`.
//!   Decision: exhaustive `match` over `(self, scope)` refuses execution scopes that violate compensation or finalizer isolation. Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`FirewallRefusalPosture::can_raise_post_admission_refusal` and `FirewallRefusalPosture::refusal_can_follow_effect`):
//! - `BRANCH-REFUSAL-POSTURE-NONE`: Condition: `self` is `FirewallRefusalPosture::NoPostAdmissionRefusal`.
//!   Decision: exhaustive `match` reports zero post-admission refusal capability and zero post-effect refusal capability. Dependency: none.
//!   Outcome: `can_raise_post_admission_refusal` returns `false` and `refusal_can_follow_effect` returns `false`.
//! - `BRANCH-REFUSAL-POSTURE-PRE-EFFECT`: Condition: `self` is `FirewallRefusalPosture::PreEffectRefusalOnly`.
//!   Decision: exhaustive `match` reports post-admission refusal strictly ahead of host firewall mutation. Dependency: none.
//!   Outcome: `can_raise_post_admission_refusal` returns `true` and `refusal_can_follow_effect` returns `false`.
//! - `BRANCH-REFUSAL-POSTURE-POST-PROVISIONAL`: Condition: `self` is `FirewallRefusalPosture::RefusalMayFollowProvisionalEffect`.
//!   Decision: exhaustive `match` reports that a post-admission refusal may follow provisional host firewall mutation, requiring `Compensable` finality. Dependency: none.
//!   Outcome: `can_raise_post_admission_refusal` returns `true` and `refusal_can_follow_effect` returns `true`.
//!
//! Branches (`FirewallPresenceSlotFormDescriptor::into_narrowing`, `declared_nonce_bytes`, `single_use_form_descriptor`, and `FirewallActivePresenceForm`):
//! - `BRANCH-PRESENCE-FORM-ABSENT`: Condition: `self` is `FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery`.
//!   Decision: exhaustive `match` classifies read-only inspection slots as absent with zero single-use presence material. Dependency: none.
//!   Outcome: `into_narrowing` returns `FirewallPresenceSlotFormNarrowing::Absent`, `declared_nonce_bytes` returns `None`, and `single_use_form_descriptor` returns `None`.
//! - `BRANCH-PRESENCE-FORM-SINGLE-USE-NONCE`: Condition: `self` is `SingleUsePresenceNonce32` or `SingleUsePresenceNonce64`.
//!   Decision: exhaustive `match` narrows active presence slot forms into `FirewallActivePresenceForm` and delegates `declared_nonce_bytes` and `single_use_form_descriptor` through it. Dependency: `FirewallActivePresenceForm::declared_nonce_bytes` and `FirewallActivePresenceForm::single_use_form_descriptor`.
//!   Outcome: `into_narrowing` returns `FirewallPresenceSlotFormNarrowing::Active(active_form)`, `declared_nonce_bytes` returns `Some(32)` or `Some(64)`, and `single_use_form_descriptor` returns `Some(SingleUseFormDescriptor::PublicUnscoped { .. })`.
//! - `BRANCH-ACTIVE-PRESENCE-FORM-PROJECTION`: Condition: `self` is `FirewallActivePresenceForm::SingleUsePresenceNonce32` or `FirewallActivePresenceForm::SingleUsePresenceNonce64`.
//!   Decision: exhaustive `match` widens `into_slot_form` to the matching `FirewallPresenceSlotFormDescriptor`, maps `declared_nonce_bytes` to `FIREWALL_PRESENCE_NONCE_BYTES` (`32`) or `FIREWALL_PRESENCE_NONCE_WIDE_BYTES` (`64`), and projects `single_use_form_descriptor` into `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length }` from [`boundary_wrappers::single_use_wrapper`]. Dependency: none.
//!   Outcome: returns the widened `FirewallPresenceSlotFormDescriptor`, exact byte width `32` or `64`, or total `SingleUseFormDescriptor::PublicUnscoped { .. }`.
//!
//! Branches (`FirewallRuleFormDescriptor`, `FirewallCrossSlotRelation::is_satisfied_by`, `FirewallInputForms::satisfies_cross_slot_relation`, `FirewallStageEffectMode`, and `FirewallOutputFormDescriptor`):
//! - `BRANCH-RULE-FORM-PROJECTION`: Condition: any `FirewallRuleFormDescriptor` variant (`ApplyConsentedRule`, `QueryRuleState`, `CompensateRule`, `FinalizeProvisionalRule`) is queried via `operation_kind`, `base`, `consent_policy`, `active_consent_policy`, or `performs_irreversible_effect`.
//!   Decision: exhaustive `match` extracts the variant's `FirewallOperationKind`, `FirewallRuleBaseForm`, widened `FirewallConsentPolicy` (via `FirewallActiveConsentPolicy::into_consent_policy` on `ApplyConsentedRule` and `FinalizeProvisionalRule`), `Option<FirewallActiveConsentPolicy>` (`Some` on `ApplyConsentedRule` and `FinalizeProvisionalRule`; `into_narrowing` on `QueryRuleState` and `CompensateRule`), and irreversible-effect flag. Dependency: `FirewallActiveConsentPolicy::into_consent_policy`, `FirewallConsentPolicy::into_narrowing`, and `FirewallOperationKind::performs_irreversible_effect`.
//!   Outcome: returns the exact projected closed-set value or `bool`.
//! - `BRANCH-CROSS-SLOT-RELATION-SATISFIED`: Condition: under `FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence`, either `rule_form.performs_irreversible_effect()` is `true` and `presence_form` is `SingleUsePresenceNonce32` or `SingleUsePresenceNonce64`, or `rule_form` is `QueryRuleState` and `presence_form` is `AbsentForReadOnlyQuery`.
//!   Decision: exhaustive check confirms mutating firewall forms pair with a single-use presence-confirmation nonce form while read-only query forms omit single-use presence nonces. Dependency: `FirewallRuleFormDescriptor::performs_irreversible_effect` and `FirewallPresenceSlotFormDescriptor::single_use_form_descriptor`.
//!   Outcome: `is_satisfied_by` and `FirewallInputForms::satisfies_cross_slot_relation` return `true`.
//! - `BRANCH-CROSS-SLOT-RELATION-VIOLATED`: Condition: under `FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence`, either a mutating `rule_form` pairs with `AbsentForReadOnlyQuery` or `QueryRuleState` pairs with `SingleUsePresenceNonce32` or `SingleUsePresenceNonce64`.
//!   Decision: detects missing presence authorization on an irreversible host firewall mutation or extraneous single-use presence material on a read-only query. Dependency: `FirewallRuleFormDescriptor::performs_irreversible_effect` and `FirewallPresenceSlotFormDescriptor::single_use_form_descriptor`.
//!   Outcome: `is_satisfied_by` and `FirewallInputForms::satisfies_cross_slot_relation` return `false`.
//! - `BRANCH-STAGE-EFFECT-MODE-READ-ONLY`: Condition: `self` is `FirewallStageEffectMode::ReadOnlyInspection`.
//!   Decision: exhaustive `match` classifies the stage as non-irreversible with `FirewallCrashRepetitionBehavior::ReadOnlySafeReplay`. Dependency: none.
//!   Outcome: `performs_irreversible_effect` returns `false`, `finality_mode` returns `None`, and `crash_repetition_behavior` returns `FirewallCrashRepetitionBehavior::ReadOnlySafeReplay`.
//! - `BRANCH-STAGE-EFFECT-MODE-IRREVERSIBLE`: Condition: `self` is `FirewallStageEffectMode::IrreversibleMutation { finality_mode }`.
//!   Decision: exhaustive `match` classifies the stage as an irreversible host mutation under `finality_mode` (`Compensable` or `Resumable`) with `FirewallCrashRepetitionBehavior::LeaseFencedIdempotent`. Dependency: none.
//!   Outcome: `performs_irreversible_effect` returns `true`, `finality_mode` returns `Some(finality_mode)`, and `crash_repetition_behavior` returns `FirewallCrashRepetitionBehavior::LeaseFencedIdempotent`.
//! - `BRANCH-OUTPUT-FORM-PROJECTION`: Condition: any `FirewallOutputFormDescriptor` variant (`ProvisionalRuleApplied`, `CommittedRuleActive`, `ObservedRuleStatus`, `CompensatedRuleRemoved`) is queried via `base`, `consent_policy`, or `expected_applied_status`.
//!   Decision: exhaustive `match` projects `FirewallRuleBaseForm`, widened `FirewallConsentPolicy`, and `Some(Provisional)`, `Some(CommittedActive)`, `None` (on `ObservedRuleStatus`, which may observe any host rule status), or `Some(CompensatedRemoved)`. Dependency: `FirewallActiveConsentPolicy::into_consent_policy`.
//!   Outcome: returns the exact projected base form, consent policy, or `Option<FirewallRuleAppliedStatus>`.
//! - `BRANCH-DERIVE-OUTPUT-FORM-PROVISIONAL`: Condition: `FirewallOutputFormDescriptor::derive_from_rule_form` receives `(ApplyConsentedRule { base, consent_policy }, IrreversibleMutation { finality_mode: Compensable })`.
//!   Decision: inherits all eight `FIREWALL_OUTPUT_INHERITANCE_RULES` fields from `FirewallInputSlot::RuleSpec` into provisional `Compensable` rule output form. Dependency: none.
//!   Outcome: returns `Ok(FirewallOutputFormDescriptor::ProvisionalRuleApplied { base, consent_policy })`.
//! - `BRANCH-DERIVE-OUTPUT-FORM-COMMITTED`: Condition: `FirewallOutputFormDescriptor::derive_from_rule_form` receives `(ApplyConsentedRule { base, consent_policy }, IrreversibleMutation { finality_mode: Resumable })` or `(FinalizeProvisionalRule { base, consent_policy }, IrreversibleMutation { finality_mode: Compensable })`.
//!   Decision: inherits all eight `FIREWALL_OUTPUT_INHERITANCE_RULES` fields from `FirewallInputSlot::RuleSpec` into committed active rule output form. Dependency: none.
//!   Outcome: returns `Ok(FirewallOutputFormDescriptor::CommittedRuleActive { base, consent_policy })`.
//! - `BRANCH-DERIVE-OUTPUT-FORM-OBSERVED`: Condition: `FirewallOutputFormDescriptor::derive_from_rule_form` receives `(QueryRuleState { base, consent_policy }, ReadOnlyInspection)`.
//!   Decision: inherits all eight `FIREWALL_OUTPUT_INHERITANCE_RULES` fields from `FirewallInputSlot::RuleSpec` into read-only observed status output form. Dependency: none.
//!   Outcome: returns `Ok(FirewallOutputFormDescriptor::ObservedRuleStatus { base, consent_policy })`.
//! - `BRANCH-DERIVE-OUTPUT-FORM-COMPENSATED`: Condition: `FirewallOutputFormDescriptor::derive_from_rule_form` receives `(CompensateRule { base, consent_policy }, IrreversibleMutation { finality_mode: Compensable | Resumable })`.
//!   Decision: inherits all eight `FIREWALL_OUTPUT_INHERITANCE_RULES` fields from `FirewallInputSlot::RuleSpec` into compensated rule-removal output form. Dependency: none.
//!   Outcome: returns `Ok(FirewallOutputFormDescriptor::CompensatedRuleRemoved { base, consent_policy })`.
//! - `BRANCH-DERIVE-OUTPUT-FORM-INCOMPATIBLE`: Condition: `FirewallOutputFormDescriptor::derive_from_rule_form` receives `QueryRuleState` with `IrreversibleMutation`, a mutating `rule_form` with `ReadOnlyInspection`, or `FinalizeProvisionalRule` with `IrreversibleMutation { finality_mode: Resumable }`.
//!   Decision: refuses mismatched operation kind and stage effect/finality posture. Dependency: `FirewallRuleFormDescriptor::operation_kind`.
//!   Outcome: returns `Err(FirewallDeclarationError::IncompatibleOperationAndEffectMode { operation: rule_form.operation_kind(), effect_mode })`.
//!
//! Branches (`FirewallRuleLabel::try_new`, `FirewallRuleLabel::as_str`, and `FirewallRuleLabel::fmt`):
//! - `BRANCH-RULE-LABEL-EMPTY`: Condition: `params.label.is_empty()`.
//!   Decision: rejects empty rule label below `MIN_FIREWALL_RULE_LABEL_BYTES` (`1`). Dependency: none.
//!   Outcome: returns `Err(FirewallDeclarationError::EmptyRuleLabel)`.
//! - `BRANCH-RULE-LABEL-EXCEEDS-MAXIMUM`: Condition: `params.label.len() > MAX_FIREWALL_RULE_LABEL_BYTES` (`128`).
//!   Decision: rejects oversized rule label exceeding OS firewall identifier bounds. Dependency: none.
//!   Outcome: returns `Err(FirewallDeclarationError::RuleLabelExceedsMaximum { actual_bytes: params.label.len(), max_bytes: MAX_FIREWALL_RULE_LABEL_BYTES })`.
//! - `BRANCH-RULE-LABEL-INVALID-SYNTAX`: Condition: `params.label.len()` lies in `1..=MAX_FIREWALL_RULE_LABEL_BYTES` and either byte `0` fails `u8::is_ascii_alphanumeric` or a subsequent byte lies outside `[A-Za-z0-9._-]`.
//!   Decision: rejects leading non-alphanumeric bytes (including leading `'-'`) and non-identifier bytes so rule labels cannot inject CLI flags, whitespace, or metacharacters. Dependency: none.
//!   Outcome: returns `Err(FirewallDeclarationError::InvalidRuleLabelSyntax { offending_byte, byte_offset })`.
//! - `BRANCH-RULE-LABEL-VALID`: Condition: `params.label.len()` lies in `1..=MAX_FIREWALL_RULE_LABEL_BYTES` and satisfies `[A-Za-z0-9][A-Za-z0-9._-]*`.
//!   Decision: admits `params.label` into `FirewallRuleLabel`, borrowing `&self.label` in `as_str` and writing `self.label` in `std::fmt::Display`. Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns `Ok(FirewallRuleLabel)` and formats the canonical label string.
//!
//! Branches (`FirewallPortRange::try_new`, `port_count`, `contains_port`, `is_within`, `validate_for_selection_mode`, and `fmt`):
//! - `BRANCH-PORT-RANGE-ZERO-PORT`: Condition: `params.start_port == 0_u16` or `params.end_port == 0_u16`.
//!   Decision: rejects port `0_u16` below `MIN_FIREWALL_PORT` (`1_u16`). Dependency: none.
//!   Outcome: returns `Err(FirewallDeclarationError::ZeroFirewallPort)`.
//! - `BRANCH-PORT-RANGE-INVERTED`: Condition: `params.start_port >= MIN_FIREWALL_PORT`, `params.end_port >= MIN_FIREWALL_PORT`, and `params.start_port > params.end_port`.
//!   Decision: rejects inverted inclusive port bounds. Dependency: none.
//!   Outcome: returns `Err(FirewallDeclarationError::InvertedPortRange { start_port: params.start_port, end_port: params.end_port })`.
//! - `BRANCH-PORT-RANGE-VALID`: Condition: `MIN_FIREWALL_PORT <= params.start_port <= params.end_port <= MAX_FIREWALL_PORT`.
//!   Decision: constructs `FirewallPortRange`, computes `port_count` via `self.end_port.saturating_sub(self.start_port).saturating_add(1)` (yielding the exact inclusive count in `1..=65_535` without bare arithmetic operators because `start_port >= 1`), evaluates `contains_port` and `is_within` by inclusive bound comparisons, and formats `<start_port>..=<end_port>` in `Display`. Dependency: `u16::saturating_sub`, `u16::saturating_add`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `Ok(FirewallPortRange)` with exact port count, containment predicates, and `Display` rendering.
//! - `BRANCH-PORT-RANGE-SELECTION-MODE-ADMITTED`: Condition: `1 <= max_explicit_span <= MAX_EXPLICIT_FIREWALL_PORT_SPAN` (`64`) and either `mode == FirewallPortSelectionMode::Random`, `mode == FirewallPortSelectionMode::ExplicitPort` with `self.port_count() == 1`, or `mode == FirewallPortSelectionMode::ExplicitRange` with `2 <= self.port_count() <= max_explicit_span`.
//!   Decision: admits the port range for the declared `FirewallPortSelectionMode` within `max_explicit_span`. Dependency: `FirewallPortRange::port_count`.
//!   Outcome: returns `Ok(self)`.
//! - `BRANCH-PORT-RANGE-SELECTION-MODE-REFUSED`: Condition: `max_explicit_span == 0`, `max_explicit_span > MAX_EXPLICIT_FIREWALL_PORT_SPAN`, `mode == FirewallPortSelectionMode::ExplicitPort` with `self.port_count() != 1`, or `mode == FirewallPortSelectionMode::ExplicitRange` with `self.port_count() < 2` or `self.port_count() > max_explicit_span`.
//!   Decision: rejects port-count mismatch or out-of-bounds explicit range span. Dependency: `FirewallPortRange::port_count`.
//!   Outcome: returns `Err(FirewallDeclarationError::PortRangeCountMismatchForSelectionMode { mode, port_count: self.port_count(), max_explicit_span })`.
//!
//! Branches (`FirewallInterfaceTarget::try_new`, `kind`, `scope`, and `specific_port`):
//! - `BRANCH-INTERFACE-TARGET-SCOPE-WIDE-VALID`: Condition: `params.target` is `AllInterfaces`, `LoopbackOnly`, `LocalNetworkOnly`, or `GlobalUnicastOnly`.
//!   Decision: admits the host-wide interface category, projecting `scope` to `All`, `Loopback`, `LocalNetwork`, or `GlobalUnicast` and `specific_port` to `None`. Dependency: none.
//!   Outcome: returns `Ok(FirewallInterfaceTarget)`.
//! - `BRANCH-INTERFACE-TARGET-SPECIFIC-ZERO-PORT`: Condition: `params.target` is `SpecificIpv4(endpoint)` or `SpecificIpv6(endpoint)` with `endpoint.port == 0_u16`.
//!   Decision: rejects wildcard port `0_u16` on a specific host interface socket target. Dependency: none.
//!   Outcome: returns `Err(FirewallDeclarationError::ZeroFirewallPort)`.
//! - `BRANCH-INTERFACE-TARGET-SPECIFIC-BOGON-REFUSED`: Condition: `params.target` is `SpecificIpv4(endpoint)` or `SpecificIpv6(endpoint)` with `endpoint.port != 0_u16` and `endpoint.reachability() == PeerIpReachability::Bogon`.
//!   Decision: classifies the socket IP via `Ipv4PeerEndpoint::reachability` or `Ipv6PeerEndpoint::reachability` from [`protocol_products::swarm_locators`] and rejects IANA bogon, multicast, broadcast, unspecified, and IPv4-mapped IPv6 interface addresses. Dependency: `Ipv4PeerEndpoint::reachability` and `Ipv6PeerEndpoint::reachability` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(FirewallDeclarationError::BogonInterfaceEndpointRefused { reachability: PeerIpReachability::Bogon })`.
//! - `BRANCH-INTERFACE-TARGET-SPECIFIC-VALID`: Condition: `params.target` is `SpecificIpv4(endpoint)` or `SpecificIpv6(endpoint)` with `endpoint.port != 0_u16` and `endpoint.reachability()` in `GlobalUnicast`, `PrivateOrLan`, or `Loopback`.
//!   Decision: admits the specific host interface socket target, projecting `scope` to `FirewallInterfaceScope::SpecificEndpoint` and `specific_port` to `Some(endpoint.port)`. Dependency: `Ipv4PeerEndpoint::reachability` and `Ipv6PeerEndpoint::reachability` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Ok(FirewallInterfaceTarget)`.
//!
//! Branches (`FirewallPresenceNonce` and `FirewallPresenceNonceCommitError`):
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-ABSENT-FORM`: Condition: `params.slot_form.into_narrowing()` yields `FirewallPresenceSlotFormNarrowing::Absent`.
//!   Decision: scrubs `params.nonce_bytes` with `0_u8` and refuses constructing a presence nonce under the read-only absent slot form. Dependency: `FirewallPresenceSlotFormDescriptor::into_narrowing`.
//!   Outcome: returns `Err(FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce)`.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-WRAPPER-REFUSAL`: Condition: `params.slot_form.into_narrowing()` yields `FirewallPresenceSlotFormNarrowing::Active(active_form)` (`32` or `64` bytes) and `params.nonce_bytes.len()` disagrees with `active_form.declared_nonce_bytes()`.
//!   Decision: delegates length validation and buffer scrubbing to `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`] under `active_form.single_use_form_descriptor()`. Dependency: `FirewallPresenceSlotFormDescriptor::into_narrowing`, `FirewallActivePresenceForm::single_use_form_descriptor`, and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(FirewallDeclarationError::SingleUseWrapper(error))` carrying `SingleUseWrapperError` unchanged.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-ALL-ZERO`: Condition: `params.slot_form.into_narrowing()` yields `FirewallPresenceSlotFormNarrowing::Active(active_form)` with `params.nonce_bytes.len() == active_form.declared_nonce_bytes()` and every byte of `params.nonce_bytes` equals `0_u8`.
//!   Decision: scrubs `params.nonce_bytes` in place and refuses uninitialized all-zero presence-confirmation nonces ahead of wrapper construction. Dependency: `FirewallPresenceSlotFormDescriptor::into_narrowing` and `FirewallActivePresenceForm::declared_nonce_bytes`.
//!   Outcome: returns `Err(FirewallDeclarationError::AllZeroPresenceNonce { declared_byte_length: active_form.declared_nonce_bytes() })`.
//! - `BRANCH-PRESENCE-NONCE-TRY-NEW-VALID`: Condition: `params.slot_form.into_narrowing()` yields `FirewallPresenceSlotFormNarrowing::Active(active_form)`, `params.nonce_bytes.len() == active_form.declared_nonce_bytes()`, and `params.nonce_bytes` contains at least one nonzero byte.
//!   Decision: wraps `SingleUseMaterial::Public(params.nonce_bytes)` inside move-only `SingleUseWrapper` under `active_form.single_use_form_descriptor()`, exposing `active_form`, `slot_form` (via `into_slot_form`), and `single_use_form_descriptor` as total `const fn` accessors. Dependency: `FirewallPresenceSlotFormDescriptor::into_narrowing`, `FirewallActivePresenceForm::single_use_form_descriptor`, `FirewallActivePresenceForm::into_slot_form`, and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(FirewallPresenceNonce)` holding private `active_form` and move-only `SingleUseWrapper`.
//! - `BRANCH-PRESENCE-NONCE-INSPECT-ABSENT-FORM`: Condition: `inspect_for_receipt` receives `expected_slot_form == FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery`.
//!   Decision: refuses absent slot form expectation without consuming `self`. Dependency: `FirewallPresenceSlotFormDescriptor::single_use_form_descriptor`.
//!   Outcome: returns `Err(FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce)`.
//! - `BRANCH-PRESENCE-NONCE-INSPECT-FORM-MISMATCH`: Condition: `expected_slot_form` yields `Some(accepted_form)` differing from `self.single_use_form_descriptor()`.
//!   Decision: delegates receipt form check to `SingleUseWrapper::inspect_for_receipt`, refusing mismatched nonce width without consuming `self`. Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(FirewallDeclarationError::SingleUseWrapper(error))`.
//! - `BRANCH-PRESENCE-NONCE-INSPECT-VALID`: Condition: `expected_slot_form == self.slot_form()`.
//!   Decision: borrows the validated nonce slice in place via `SingleUseWrapper::inspect_for_receipt` with zero allocation and zero consumption of `self`. Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(&[u8])` of exact length `32` or `64`.
//! - `BRANCH-PRESENCE-NONCE-KEYED-DIGEST-REFUSAL`: Condition: `digest_key` (`1..=1024` bytes) or `context` (`0..=65_535` bytes) violates `SingleUseWrapper::keyed_digest` bounds under `FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION`.
//!   Decision: surfaces the `SingleUseWrapperError` bound refusal unchanged without copying payload bytes or consuming `self`. Dependency: `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(FirewallDeclarationError::SingleUseWrapper(error))`.
//! - `BRANCH-PRESENCE-NONCE-KEYED-DIGEST-VALID`: Condition: `digest_key` and `context` satisfy `SingleUseWrapper::keyed_digest` bounds.
//!   Decision: computes the `64`-byte domain-separated `NIST SP 800-185` `KMAC256` `KeyedDigest` under `FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION` without copying payload bytes or consuming `self`. Dependency: `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(KeyedDigest)` from [`boundary_wrappers::secret_wrapper`].
//! - `BRANCH-PRESENCE-NONCE-COMMIT-REFUSAL`: Condition: `FirewallPresenceNonce::commit` receives `params.mode == SingleUseCommitMode::HolderAssistedGrantEmission` (refused on `SingleUseScope::Unscoped`).
//!   Decision: recovers the unconsumed `SingleUseWrapper` via `SingleUseCommitError::into_unconsumed` and wraps `FirewallDeclarationError::SingleUseWrapper(reason)` alongside the reconstructed unconsumed `FirewallPresenceNonce`. Dependency: `SingleUseWrapper::commit` and `SingleUseCommitError::into_unconsumed` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(FirewallPresenceNonceCommitError)` preserving unconsumed `self` for pre-effect single-use recovery.
//! - `BRANCH-PRESENCE-NONCE-COMMIT-VALID`: Condition: `FirewallPresenceNonce::commit` receives `params.mode` equal to `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::OutputEmission`.
//!   Decision: consumes `self.wrapper` once via `SingleUseWrapper::commit(params)`, scrubbing wrapped nonce bytes on drop. Dependency: `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SingleUseCommitReceipt)`.
//! - `BRANCH-PRESENCE-NONCE-DESCRIPTOR-ONLY-FORMAT`: Condition: `FirewallPresenceNonce` or `FirewallPresenceNonceCommitError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats `self.active_form.name()`, `reason` (on commit error), and `SingleUseWrapper`'s form-descriptor-only summary alone without reading or emitting wrapped nonce bytes. Dependency: `FirewallActivePresenceForm::name`, `FirewallDeclarationError::fmt`, and `SingleUseWrapper::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-PRESENCE-COMMIT-ERROR-ACCESSORS`: Condition: `FirewallPresenceNonceCommitError` is queried via `reason(&self)`, `std::error::Error::source`, or consuming `into_unconsumed(self)`.
//!   Decision: borrows `&self.reason`, exposes `Some(&self.reason)` as the error source, or moves out the unconsumed `FirewallPresenceNonce` intact. Dependency: none.
//!   Outcome: returns `&FirewallDeclarationError`, `Some(&self.reason)`, or the unconsumed `FirewallPresenceNonce` by move.
//! - `BRANCH-PRESENCE-NONCE-TEST-CT-EQ`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `FirewallPresenceNonce` values are compared via `subtle::ConstantTimeEq::ct_eq` and `PartialEq::eq`, or two `FirewallPresenceNonceCommitError` values are compared via `PartialEq::eq`.
//!   Decision: delegates constant-time wrapper comparison to `SingleUseWrapper::ct_eq` (converting `subtle::Choice` via `bool::from` in `PartialEq::eq`) and combines `reason` equality with constant-time `unconsumed` equality on `FirewallPresenceNonceCommitError`. Dependency: `subtle::ConstantTimeEq::ct_eq` and `SingleUseWrapper::ct_eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Choice` `1_u8` / `true` on identical form and nonce bytes (and matching `reason`), and `Choice` `0_u8` / `false` whenever slot form, `reason`, or any nonce byte differs.
//!
//! Branches (`FirewallRuleSpec::try_new`, `FirewallRuleSpec::keyed_digest`, and `FirewallRuleSpec::input_fingerprint`):
//! - `BRANCH-RULE-SPEC-INTERFACE-SCOPE-MISMATCH`: Condition: `params.interface_target.scope() != params.rule_form.base().interface_scope`.
//!   Decision: refuses mismatched bind target category and declared `FirewallInterfaceScope`. Dependency: `FirewallInterfaceTarget::scope` and `FirewallRuleFormDescriptor::base`.
//!   Outcome: returns `Err(FirewallDeclarationError::InterfaceScopeMismatch { expected_scope: params.rule_form.base().interface_scope, actual_scope: params.interface_target.scope() })`.
//! - `BRANCH-RULE-SPEC-PORT-SELECTION-MISMATCH`: Condition: `params.interface_target.scope() == params.rule_form.base().interface_scope` and `params.port_range.validate_for_selection_mode(params.rule_form.base().port_selection_mode, MAX_EXPLICIT_FIREWALL_PORT_SPAN)` fails.
//!   Decision: refuses port range whose span disagrees with `port_selection_mode`. Dependency: `FirewallPortRange::validate_for_selection_mode`.
//!   Outcome: returns `Err(FirewallDeclarationError::PortRangeCountMismatchForSelectionMode { .. })`.
//! - `BRANCH-RULE-SPEC-SPECIFIC-PORT-OUTSIDE-RANGE`: Condition: interface scope and port-selection mode hold, `params.interface_target.specific_port()` is `Some(endpoint_port)`, and `!params.port_range.contains_port(endpoint_port)`.
//!   Decision: refuses specific host socket port lying outside `params.port_range`. Dependency: `FirewallInterfaceTarget::specific_port` and `FirewallPortRange::contains_port`.
//!   Outcome: returns `Err(FirewallDeclarationError::SpecificEndpointPortOutsideRange { endpoint_port, range: params.port_range })`.
//! - `BRANCH-RULE-SPEC-PRINCIPAL-FORM-MISMATCH`: Condition: interface target and port range hold and `params.authorizing_principal.form_descriptor() != params.rule_form.base().principal_form`.
//!   Decision: refuses authorizing `PrincipalId` whose form descriptor disagrees with `rule_form.base().principal_form`. Dependency: `PrincipalId::form_descriptor` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(FirewallDeclarationError::PrincipalFormMismatch { expected_form: params.rule_form.base().principal_form, actual_form: params.authorizing_principal.form_descriptor() })`.
//! - `BRANCH-RULE-SPEC-VALID`: Condition: interface scope, port-selection span, optional specific-endpoint port containment, and `PrincipalId` form descriptor all agree with `params.rule_form`.
//!   Decision: constructs `FirewallRuleSpec` holding the validated rule label, form descriptor, port range, interface target, and authorizing principal. Dependency: none.
//!   Outcome: returns `Ok(FirewallRuleSpec)`.
//! - `BRANCH-RULE-SPEC-KEYED-DIGEST-SECRET-REFUSAL`: Condition: in `FirewallRuleSpec::keyed_digest`, `params.secret.keyed_digest` over the canonical rule-header transcript under `FIREWALL_RULE_DIGEST_CUSTOMIZATION` fails (empty or oversized `params.digest_key`).
//!   Decision: surfaces `SecretWrapperError` unchanged before principal digest composition. Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(FirewallDeclarationError::SecretWrapper(error))`.
//! - `BRANCH-RULE-SPEC-KEYED-DIGEST-PRINCIPAL-REFUSAL`: Condition: rule-header `SecretWrapper::keyed_digest` succeeds and `self.authorizing_principal.keyed_digest(ProductKeyedDigestParams { secret: params.secret, digest_key: params.digest_key, context: params.context })` fails (such as `params.context.len() > MAX_FIREWALL_DIGEST_CONTEXT_BYTES` `32_768`).
//!   Decision: delegates context bound enforcement and principal fingerprinting to `PrincipalId::keyed_digest` and surfaces `DeploymentIdentityError` unchanged. Dependency: `PrincipalId::keyed_digest` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(FirewallDeclarationError::DeploymentIdentity(error))`.
//! - `BRANCH-RULE-SPEC-KEYED-DIGEST-VALID`: Condition: `params.digest_key` lies in `1..=1024` bytes and `params.context.len() <= MAX_FIREWALL_DIGEST_CONTEXT_BYTES`.
//!   Decision: computes `rule_header_digest` (framing canonical `rule_label`, `rule_form`, `port_range`, and `interface_target`) and `principal_digest`, then binds `[rule_header_digest.bytes, principal_digest.bytes, u32::try_from(params.context.len()) LE bytes, params.context]` via `SecretWrapper::keyed_digest` under `FIREWALL_RULE_DIGEST_CUSTOMIZATION`. Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`] and `PrincipalId::keyed_digest` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(KeyedDigest)`.
//! - `BRANCH-RULE-SPEC-FINGERPRINT-SCOPE-REFUSAL`: Condition: in `FirewallRuleSpec::input_fingerprint`, `!self.rule_form.operation_kind().admits_execution_scope(params.execution_key.execution_scope_kind())`.
//!   Decision: refuses execution keys whose `ExecutionIdempotencyScopeKind` disagrees with `self.rule_form.operation_kind()`. Dependency: `FirewallOperationKind::admits_execution_scope` and `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(FirewallDeclarationError::IncompatibleExecutionScope { operation: self.rule_form.operation_kind(), scope: params.execution_key.execution_scope_kind() })`.
//! - `BRANCH-RULE-SPEC-FINGERPRINT-PRESENCE-VIOLATION`: Condition: execution scope is admitted and `presence_form` (`params.presence_nonce.map(FirewallPresenceNonce::slot_form)` or `AbsentForReadOnlyQuery`) fails `FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence.is_satisfied_by(self.rule_form, presence_form)`.
//!   Decision: refuses mutating calls lacking a single-use `FirewallPresenceNonce` and read-only queries supplying an extraneous `FirewallPresenceNonce`. Dependency: `FirewallCrossSlotRelation::is_satisfied_by`.
//!   Outcome: returns `Err(FirewallDeclarationError::CrossSlotPresenceViolation { operation: self.rule_form.operation_kind(), presence_form })`.
//! - `BRANCH-RULE-SPEC-FINGERPRINT-UPSTREAM-REFUSAL`: Condition: execution scope and cross-slot presence hold, and `self.keyed_digest(...)`, optional `nonce.keyed_digest(...)`, or `InputFingerprint::from_components(...)` fails (such as empty/oversized `params.digest_key` or empty/oversized `params.customization`).
//!   Decision: surfaces the underlying `SecretWrapperError`, `SingleUseWrapperError`, or `IdempotencyPrimitiveError` unchanged without consuming `presence_nonce`. Dependency: `FirewallRuleSpec::keyed_digest`, `FirewallPresenceNonce::keyed_digest`, and `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(FirewallDeclarationError::SecretWrapper(error))`, `Err(FirewallDeclarationError::SingleUseWrapper(error))`, or `Err(FirewallDeclarationError::IdempotencyPrimitive(error))`.
//! - `BRANCH-RULE-SPEC-FINGERPRINT-VALID`: Condition: execution scope, cross-slot presence, `params.digest_key`, and `params.customization` all satisfy declared bounds.
//!   Decision: serializes injective `execution_key` bytes (`scope_kind().tag()`, `correlation_id`, `stage_identity_digest`, `issued_at_unix_millis.to_le_bytes()`), combines `rule_digest` and optional `nonce_digest` via `InputFingerprint::from_components` under `params.customization` without consuming `presence_nonce`. Dependency: `FirewallRuleSpec::keyed_digest`, `FirewallPresenceNonce::keyed_digest`, and `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(InputFingerprint)`.
//!
//! Branches (`FirewallStagePlanParams::try_new` and `FirewallStagePlanParams::expected_rule_form`):
//! - `BRANCH-STAGE-PLAN-PARAMS-EFFECT-MODE-MISMATCH`: Condition: `(params.operation_kind, params.effect_mode)` is `(QueryRule, IrreversibleMutation { .. })`, `(ApplyRule | CompensateRule | FinalizeRule, ReadOnlyInspection)`, or `(FinalizeRule, IrreversibleMutation { finality_mode: Resumable })`.
//!   Decision: refuses contradictory stage operation and effect/finality configuration. Dependency: none.
//!   Outcome: returns `Err(FirewallDeclarationError::IncompatibleOperationAndEffectMode { operation: params.operation_kind, effect_mode: params.effect_mode })`.
//! - `BRANCH-STAGE-PLAN-PARAMS-DISABLED-CONSENT-MUTATION`: Condition: operation and effect mode agree, `params.operation_kind` is `ApplyRule` or `FinalizeRule`, and `params.consent_policy == FirewallConsentPolicy::Disabled`.
//!   Decision: narrows `params.consent_policy` via `FirewallConsentPolicy::into_narrowing` and refuses rule installation or finalization under disabled consent (`SI-19`). Dependency: `FirewallConsentPolicy::into_narrowing`.
//!   Outcome: returns `Err(FirewallDeclarationError::DisabledConsentPolicyForbidsMutation { operation: params.operation_kind })`.
//! - `BRANCH-STAGE-PLAN-PARAMS-PORT-SELECTION-MISMATCH`: Condition: operation, effect mode, and consent policy hold, and `params.port_range.validate_for_selection_mode(params.port_selection_mode, MAX_EXPLICIT_FIREWALL_PORT_SPAN)` fails.
//!   Decision: refuses planned port range incompatible with `params.port_selection_mode`. Dependency: `FirewallPortRange::validate_for_selection_mode`.
//!   Outcome: returns `Err(FirewallDeclarationError::PortRangeCountMismatchForSelectionMode { .. })`.
//! - `BRANCH-STAGE-PLAN-PARAMS-VALID-AND-EXPECTED-FORM`: Condition: operation, effect mode, consent policy, and port-selection range bounds all hold.
//!   Decision: stores validated stage plan parameters with narrowed active consent on `ApplyRule` and `FinalizeRule`, and `expected_rule_form(self, platform, principal_form)` constructs the exact `FirewallRuleFormDescriptor` via one exhaustive `match`. Dependency: `FirewallConsentPolicy::into_narrowing`.
//!   Outcome: `try_new` returns `Ok(FirewallStagePlanParams)` and `expected_rule_form` returns `FirewallRuleFormDescriptor`.
//!
//! Branches (`FirewallMemberDeclaration::try_new`, `inner_family_selection_count`, and `output_inheritance_rules`):
//! - `BRANCH-DECLARATION-EMPTY-SLOT-FORMS`: Condition: `params.accepted_rule_forms.is_empty()` or `params.accepted_presence_forms.is_empty()`.
//!   Decision: refuses member declaration leaving `FirewallInputSlot::RuleSpec` or `FirewallInputSlot::PresenceAuthorization` with zero admitted forms. Dependency: none.
//!   Outcome: returns `Err(FirewallDeclarationError::EmptyAcceptedSlotForms { slot })`.
//! - `BRANCH-DECLARATION-MISSING-CROSS-SLOT-RELATION`: Condition: both slot form sets are non-empty and `!params.required_cross_slot_relations.contains(&FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence)`.
//!   Decision: refuses member declaration omitting the mandatory presence cross-slot relation. Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(FirewallDeclarationError::MissingMandatoryCrossSlotRelation { relation: FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence })`.
//! - `BRANCH-DECLARATION-PLATFORM-MISMATCH`: Condition: slot sets and cross-slot relations hold and any `rule_form` in `params.accepted_rule_forms` has `rule_form.base().platform != params.identifier`.
//!   Decision: refuses rule forms targeting a host firewall platform other than `params.identifier`. Dependency: `FirewallRuleFormDescriptor::base`.
//!   Outcome: returns `Err(FirewallDeclarationError::DeclaredRuleFormPlatformMismatch { declared_identifier: params.identifier, offending_platform: rule_form.base().platform })`.
//! - `BRANCH-DECLARATION-UNSATISFIABLE-CROSS-SLOT-FORMS`: Condition: platform parity holds and any `rule_form` in `params.accepted_rule_forms` has zero `presence_form` in `params.accepted_presence_forms` satisfying `MutationRequiresSingleUsePresenceAndQueryForbidsPresence`.
//!   Decision: refuses dead declared rule forms whose required presence slot form is absent from `accepted_presence_forms`. Dependency: `FirewallCrossSlotRelation::is_satisfied_by`.
//!   Outcome: returns `Err(FirewallDeclarationError::UnsatisfiableDeclaredCrossSlotForms { operation: rule_form.operation_kind() })`.
//! - `BRANCH-DECLARATION-INVALID-MAX-EXPLICIT-SPAN`: Condition: slot forms and cross-slot satisfiability hold and `params.max_explicit_range_ports == 0`, `params.max_explicit_range_ports > MAX_EXPLICIT_FIREWALL_PORT_SPAN`, or `params.max_explicit_range_ports > params.admitted_port_envelope.port_count()`.
//!   Decision: refuses zero, over-ceiling, or envelope-exceeding explicit range port ceilings. Dependency: `FirewallPortRange::port_count`.
//!   Outcome: returns `Err(FirewallDeclarationError::InvalidMaxExplicitRangePorts { max_explicit_range_ports: params.max_explicit_range_ports, envelope_port_count: params.admitted_port_envelope.port_count() })`.
//! - `BRANCH-DECLARATION-FINALITY-OR-POSTURE-INVALID`: Condition: port ceilings hold and either `params.supported_finality_modes.is_empty()`, `params.accepted_rule_forms` contains `FinalizeProvisionalRule` without `FirewallFinalityMode::Compensable` in `params.supported_finality_modes`, or `params.refusal_posture == FirewallRefusalPosture::RefusalMayFollowProvisionalEffect` and `params.supported_finality_modes` is not strictly `{FirewallFinalityMode::Compensable}`.
//!   Decision: enforces non-empty finality declaration, requires `Compensable` support when `FinalizeProvisionalRule` is declared, and restricts post-provisional-effect refusal adapters strictly to `Compensable` finality. Dependency: `BTreeSet::contains` and `FirewallRefusalPosture::refusal_can_follow_effect`.
//!   Outcome: returns `Err(FirewallDeclarationError::EmptySupportedFinalityModes)`, `Err(FirewallDeclarationError::FinalizerFormRequiresCompensableFinality)`, or `Err(FirewallDeclarationError::PostEffectRefusalRequiresStrictlyCompensableFinality)`.
//! - `BRANCH-DECLARATION-MISSING-CRASH-REPETITION`: Condition: finality and refusal posture hold and either `params.supported_crash_repetitions` omits `LeaseFencedIdempotent` while `params.accepted_rule_forms` contains an irreversible mutating form, or `params.supported_crash_repetitions` omits `ReadOnlySafeReplay` while `params.accepted_rule_forms` contains `QueryRuleState` (or `params.supported_crash_repetitions` is empty).
//!   Decision: enforces crash-repetition coverage for every declared mutating and read-only rule form. Dependency: `BTreeSet::contains` and `FirewallRuleFormDescriptor::performs_irreversible_effect`.
//!   Outcome: returns `Err(FirewallDeclarationError::MissingRequiredCrashRepetition { required })`.
//! - `BRANCH-DECLARATION-VALID`: Condition: all slot-form, cross-slot, platform, port-ceiling, finality, refusal-posture, and crash-repetition invariants hold.
//!   Decision: constructs `FirewallMemberDeclaration`, reporting `0` inner family selections via `inner_family_selection_count` and `&FIREWALL_OUTPUT_INHERITANCE_RULES` via `output_inheritance_rules`. Dependency: none.
//!   Outcome: returns `Ok(FirewallMemberDeclaration)`.
//!
//! Branches (`FirewallDeclarationError::fmt` and `FirewallDeclarationError::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `FirewallDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders diagnostic text exclusively from closed-set `name()` spellings, non-secret numeric port and byte bounds, and upstream secret-free `Display` outputs without reading raw secret or nonce bytes. Dependency: `<Identifier>::name`, `SecretWrapperError::fmt`, `SingleUseWrapperError::fmt`, `IdempotencyPrimitiveError::fmt`, `DeploymentIdentityError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `SecretWrapper(inner)`, `SingleUseWrapper(inner)`, `IdempotencyPrimitive(inner)`, or `DeploymentIdentity(inner)` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` surfaces the wrapped upstream error reference intact. Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local `FirewallDeclarationError` variant originating in `firewall-port/declaration` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` identifies zero lower error source. Dependency: none.
//!   Outcome: returns `None`.

mod error_fmt;
mod forms_and_values;
mod identifiers;
mod identifiers_policies;
mod interface;
mod interface_forms;
mod interface_types;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod presence_and_rule_spec;
mod stage_and_declaration;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_forms;
#[cfg(test)]
mod test_identifiers;
#[cfg(test)]
mod test_presence_nonce;
#[cfg(test)]
mod test_rule_spec;
#[cfg(test)]
mod test_stage_and_declaration;
#[cfg(test)]
mod test_value_objects;

pub use self::interface::{
    FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION, FIREWALL_OUTPUT_INHERITANCE_RULES,
    FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION, FIREWALL_PRESENCE_NONCE_BYTES,
    FIREWALL_PRESENCE_NONCE_WIDE_BYTES, FIREWALL_RULE_DIGEST_CUSTOMIZATION,
    FirewallActiveConsentPolicy, FirewallActiveConsentPolicyAdmissionReturn,
    FirewallActivePresenceForm, FirewallActivePresenceFormAdmissionReturn, FirewallConsentPolicy,
    FirewallConsentPolicyAdmissionReturn, FirewallConsentPolicyNarrowing,
    FirewallCrashRepetitionBehavior, FirewallCrashRepetitionBehaviorAdmissionReturn,
    FirewallCrossSlotRelation, FirewallCrossSlotRelationAdmissionReturn, FirewallDeclarationError,
    FirewallDerivedOutputFormReturn, FirewallDomain, FirewallDomainAdmissionReturn,
    FirewallFinalityMode, FirewallFinalityModeAdmissionReturn, FirewallIdentifier,
    FirewallIdentifierAdmissionReturn, FirewallInheritedFormField,
    FirewallInheritedFormFieldAdmissionReturn, FirewallInputFingerprintParams,
    FirewallInputFingerprintReturn, FirewallInputForms, FirewallInputSlot,
    FirewallInputSlotAdmissionReturn, FirewallInterfaceScope,
    FirewallInterfaceScopeAdmissionReturn, FirewallInterfaceTarget,
    FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind,
    FirewallInterfaceTargetReturn, FirewallKeyedDigestReturn, FirewallMemberDeclaration,
    FirewallMemberDeclarationConstructorParams, FirewallMemberDeclarationReturn,
    FirewallOperationKind, FirewallOperationKindAdmissionReturn, FirewallOutputFormDescriptor,
    FirewallOutputInheritanceRule, FirewallOutputSlot, FirewallOutputSlotAdmissionReturn,
    FirewallPortMappingPolicy, FirewallPortMappingPolicyAdmissionReturn, FirewallPortRange,
    FirewallPortRangeConstructorParams, FirewallPortRangeReturn, FirewallPortSelectionMode,
    FirewallPortSelectionModeAdmissionReturn, FirewallPresenceCommitReturn,
    FirewallPresenceInspectReturn, FirewallPresenceNonce, FirewallPresenceNonceCommitError,
    FirewallPresenceNonceConstructorParams, FirewallPresenceNonceReturn,
    FirewallPresenceSlotFormDescriptor, FirewallPresenceSlotFormDescriptorAdmissionReturn,
    FirewallPresenceSlotFormNarrowing, FirewallPrivilegeScope,
    FirewallPrivilegeScopeAdmissionReturn, FirewallRefusalPosture,
    FirewallRefusalPostureAdmissionReturn, FirewallRuleAppliedStatus,
    FirewallRuleAppliedStatusAdmissionReturn, FirewallRuleBaseForm, FirewallRuleDigestParams,
    FirewallRuleFormDescriptor, FirewallRuleLabel, FirewallRuleLabelConstructorParams,
    FirewallRuleLabelReturn, FirewallRuleSpec, FirewallRuleSpecConstructorParams,
    FirewallRuleSpecReturn, FirewallStageEffectMode, FirewallStagePlanParams,
    FirewallStagePlanParamsConstructorParams, FirewallStagePlanParamsReturn,
    FirewallTransportProtocol, FirewallTransportProtocolAdmissionReturn,
    MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_DIGEST_CONTEXT_BYTES, MAX_FIREWALL_PORT,
    MAX_FIREWALL_RULE_LABEL_BYTES, MIN_FIREWALL_PORT, MIN_FIREWALL_RULE_LABEL_BYTES,
    MIN_UNPRIVILEGED_FIREWALL_PORT,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    FirewallInputFingerprintParamsOverrides, FirewallInputFormsOverrides,
    FirewallInterfaceTargetConstructorParamsOverrides,
    FirewallMemberDeclarationConstructorParamsOverrides, FirewallOutputInheritanceRuleOverrides,
    FirewallPortRangeConstructorParamsOverrides, FirewallPresenceNonceCommitErrorOverrides,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallRuleBaseFormOverrides,
    FirewallRuleDigestParamsOverrides, FirewallRuleLabelConstructorParamsOverrides,
    FirewallRuleSpecConstructorParamsOverrides, FirewallStagePlanParamsConstructorParamsOverrides,
    build_firewall_input_fingerprint_params, build_firewall_input_forms,
    build_firewall_interface_target, build_firewall_interface_target_constructor_params,
    build_firewall_member_declaration, build_firewall_member_declaration_constructor_params,
    build_firewall_output_inheritance_rule, build_firewall_port_range,
    build_firewall_port_range_constructor_params, build_firewall_presence_nonce,
    build_firewall_presence_nonce_commit_error, build_firewall_presence_nonce_constructor_params,
    build_firewall_rule_base_form, build_firewall_rule_digest_params, build_firewall_rule_label,
    build_firewall_rule_label_constructor_params, build_firewall_rule_spec,
    build_firewall_rule_spec_constructor_params, build_firewall_stage_plan_params,
    build_firewall_stage_plan_params_constructor_params,
};
